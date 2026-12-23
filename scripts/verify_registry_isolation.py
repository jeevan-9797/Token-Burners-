"""Opt-in release check. Requires a real local Docker worker and public registry access."""

import argparse
import io
import json
import os
import shutil
import subprocess
import sys
from collections import defaultdict
from contextlib import redirect_stderr
from pathlib import Path
from tempfile import TemporaryDirectory
from time import perf_counter
from unittest.mock import patch
from uuid import uuid4
from zipfile import ZIP_DEFLATED, ZipFile

from fastapi.testclient import TestClient
from jsonschema import Draft202012Validator

from chainproof.config import Settings
from chainproof.main import create_app
from chainproof.registry import isolation
from chainproof.schemas.models import ScanReport
from chainproof.services.development import demo_bundle
from chainproof.services.interfaces import AnalysisMetadata, ApplicationContext, ArtifactPair
from chainproof.services.scan import ScanError

ROOT = Path(__file__).resolve().parents[1]
COMPARISONS = (
    ("npm", "is-number", "6.0.0", "7.0.0"),
    ("pypi", "six", "1.16.0", "1.17.0"),
)
ARTIFACTS = ("report.json", "report.sarif", "comment.md")
PROBE = """
import os
import socket
from pathlib import Path

assert os.geteuid() == os.getegid() == 65534
assert {name for _, name in socket.if_nameindex()} == {"lo"}
assert not Path("/var/run/docker.sock").exists()
assert "CHAINPROOF_HOST_PROBE" not in os.environ
assert all(os.statvfs(path).f_flag & os.ST_RDONLY for path in
           ("/", "/inputs/old", "/inputs/new", "/inputs/app"))
for path in ("/inputs/old/write-probe", "/inputs/new/write-probe", "/inputs/app/write-probe"):
    try:
        Path(path).write_text("probe")
    except OSError:
        pass
    else:
        raise AssertionError("input mount is writable")
Path("/tmp/chainproof-probe").write_text("probe")
status_lines = Path("/proc/self/status").read_text().splitlines()
process_status = dict(line.split(":", 1) for line in status_lines)
assert int(process_status["CapEff"], 16) == 0 and process_status["NoNewPrivs"].strip() == "1"
cgroup = Path("/sys/fs/cgroup")
assert int((cgroup / "memory.max").read_text()) == 256 * 1024 * 1024
assert int((cgroup / "memory.swap.max").read_text()) == 0
quota, period = (cgroup / "cpu.max").read_text().split()
assert int(quota) == int(period)
assert int((cgroup / "pids.max").read_text()) == 64
print("container isolation checks passed")
"""


def verify_worker(root: Path, image: str) -> dict:
    worker = isolation.DockerAnalyzer(image, 20)
    worker.check_ready()
    bundle = demo_bundle("review")
    assert bundle is not None and bundle.app_root is not None
    old_root = shutil.copytree(bundle.snapshots[0].root, root / "old")
    new_root = shutil.copytree(bundle.snapshots[1].root, root / "new")
    app_root = shutil.copytree(bundle.app_root, root / "app")
    (new_root / "demo_lib" / "never_execute.py").write_text(
        'raise RuntimeError("this file must only be parsed")\n', encoding="utf-8"
    )
    metadata = AnalysisMetadata(
        old={"repository": "example/repo", "maintainers": ["demo"]},
        new={"repository": "example/repo", "maintainers": ["demo"]},
    )
    fixture = ScanReport.model_validate_json((ROOT / "contracts/review.json").read_bytes())
    pair = ArtifactPair(fixture.dependencies[0].dependency, old_root, new_root)
    app = ApplicationContext(app_root)

    config = root / "docker-config"
    config.mkdir()
    docker = worker._docker(config)
    name = f"chainproof-probe-{uuid4().hex}"
    mounts = [
        *worker._mount(old_root, "old"),
        *worker._mount(new_root, "new"),
        *worker._mount(app_root, "app"),
    ]
    probe = worker._run_args(docker, name, mounts)
    with patch.dict(os.environ, {"CHAINPROOF_HOST_PROBE": "inert-host-marker"}):
        try:
            status, output = isolation._command([*probe[:-4], "-I", "-B", "-c", PROBE], b"", 20)
            assert status == 0 and b"isolation checks passed" in output
        finally:
            isolation._command([*docker, "rm", "--force", name], b"", 5)
    result = worker.analyze(pair, app, metadata)
    schema = json.loads((ROOT / "contracts/analyzer.schema.json").read_bytes())
    Draft202012Validator(schema).validate(result.model_dump(mode="json"))
    assert result.reachability == "call" and result.coverage == "complete"
    assert result.factors is not None and result.factors.R == 100

    original_command = isolation._command
    launched = []

    def record_worker(command, payload, timeout, limit=isolation.OUTPUT_LIMIT):
        if "run" in command:
            launched.append(command[command.index("--name") + 1])
        return original_command(command, payload, timeout, limit)

    with patch.object(isolation, "_command", record_worker):
        worker.analyze(pair, app, metadata)
    (successful,) = launched
    status, _ = original_command([*docker, "container", "inspect", successful], b"", 5)
    assert status != 0, "Successful Docker container is still present"
    launched.clear()

    def sleep_in_worker(command, payload, timeout, limit=isolation.OUTPUT_LIMIT):
        if "run" in command:
            launched.append(command[command.index("--name") + 1])
            script = "import time\ntime.sleep(60)"
            command = [*command[:-4], "-I", "-B", "-c", script]
        return original_command(command, payload, timeout, limit)

    with patch.object(isolation, "_command", sleep_in_worker):
        try:
            isolation.DockerAnalyzer(image, 3).analyze(pair, app, metadata)
        except ScanError as exc:
            assert exc.code == "ANALYSIS_TIMEOUT", exc.code
        else:
            raise AssertionError("Worker exceeded its deadline without a timeout")
    assert launched
    status, _ = original_command([*docker, "container", "inspect", launched[0]], b"", 5)
    assert status != 0, "Timed-out Docker container is still present"
    worker.check_ready()
    return {
        "sandbox": output.decode().strip(),
        "analysis": result.model_dump(mode="json"),
        "success_cleanup": "passed",
        "timeout_cleanup": "passed",
    }


def stage_durations(log: str, scan_id: str) -> dict[str, float]:
    totals: dict[str, float] = defaultdict(float)
    for line in log.splitlines():
        if not line.startswith("{"):
            continue
        event = json.loads(line)
        if event.get("event") == "scan_stage" and event.get("scan_id") == scan_id:
            totals[event["stage"]] += event["duration_ms"]
    for stage in ("registry_download", "extract", "analyze"):
        assert stage in totals, f"Expected timings for {stage}"
    return {name: round(value, 2) for name, value in totals.items()}


def write_manifest(path: Path, ecosystem: str, package: str, version: str) -> None:
    body = f"{package}=={version}\n"
    if ecosystem == "npm":
        body = json.dumps(
            {
                "lockfileVersion": 3,
                "packages": {f"node_modules/{package}": {"version": version}},
            }
        )
    path.write_text(body, encoding="utf-8")


def verify_comparisons(root: Path, output: Path, image: str) -> dict:
    database = root / "reports.sqlite3"
    env = dict(
        os.environ,
        CHAINPROOF_SCAN_MODE="real",
        CHAINPROOF_ANALYZER="disabled",
        CHAINPROOF_REPORT_STORE="sqlite",
        CHAINPROOF_REPORT_DB_PATH=str(database),
        CHAINPROOF_REGISTRY_ENABLED="true",
        CHAINPROOF_REGISTRY_WORKER_IMAGE=image,
        CHAINPROOF_LOG_LEVEL="INFO",
        CHAINPROOF_ANALYSIS_TIMEOUT_SECONDS="20",
    )
    settings = Settings(
        scan_mode="real",
        analyzer="disabled",
        report_store="sqlite",
        report_db_path=database,
        registry_enabled=True,
        registry_worker_image=image,
        analysis_timeout_seconds=20,
        log_level="INFO",
    )
    report_schema = json.loads((ROOT / "contracts/report.schema.json").read_bytes())
    timings = {}
    api_log = io.StringIO()
    with redirect_stderr(api_log), TestClient(create_app(settings)) as client:
        for ecosystem, package, old, new in COMPARISONS:
            case = output / ecosystem
            api_output = case / "api"
            api_output.mkdir(parents=True, exist_ok=True)
            started = perf_counter()
            response = client.post(
                "/v1/registry-scans",
                json={
                    "ecosystem": ecosystem,
                    "package": package,
                    "old": old,
                    "new": new,
                },
            )
            api_ms = (perf_counter() - started) * 1000
            assert response.status_code == 201, response.text
            report = response.json()
            Draft202012Validator(report_schema).validate(report)
            assert report["source_mode"] == "registry" and report["synthetic"] is False
            (dependency,) = report["dependencies"]
            assert [item["version"] for item in dependency["artifacts"]] == [old, new]
            assert all(item["integrity"] == "verified" for item in dependency["artifacts"])
            path = f"/v1/scans/{report['scan_id']}"
            assert client.get(path).json() == report
            for name in ARTIFACTS:
                artifact = client.get(f"{path}/{name}")
                assert artifact.status_code == 200
                (api_output / name).write_bytes(artifact.content)

            manifest = "package.json" if ecosystem == "npm" else "requirements.txt"
            app_source = (
                ("app.js", f'import isNumber from "{package}";\nisNumber(42);\n')
                if ecosystem == "npm"
                else ("app.py", f"import {package}\n{package}.text_type(42)\n")
            )
            zip_buffer = io.BytesIO()
            with ZipFile(zip_buffer, "w", ZIP_DEFLATED) as entries:
                entries.writestr(
                    manifest,
                    json.dumps({"dependencies": {package: old}})
                    if ecosystem == "npm"
                    else f"{package}=={old}\n",
                )
                entries.writestr(*app_source)
            response = client.post(
                "/v1/application-scans/zip",
                params={"ecosystem": ecosystem, "package": package, "old": old, "new": new},
                content=zip_buffer.getvalue(),
                headers={"Content-Type": "application/zip"},
            )
            assert response.status_code == 201, response.text
            application_report = response.json()
            Draft202012Validator(report_schema).validate(application_report)
            assert application_report["application_source"] == {"kind": "zip", "manifest": manifest}
            (application_dependency,) = application_report["dependencies"]
            assert application_dependency["artifacts"] == dependency["artifacts"]
            assert application_dependency["application_reachability"]["status"] in {
                "no_detected_path",
                "unknown",
            }
            assert (
                client.get(f"/v1/scans/{application_report['scan_id']}/report.json").json()
                == application_report
            )
            (case / "application-report.json").write_bytes(response.content)

            base, head = root / f"{ecosystem}-base", root / f"{ecosystem}-head"
            write_manifest(base, ecosystem, package, old)
            write_manifest(head, ecosystem, package, new)
            cli_output = case / "cli"
            started = perf_counter()
            process = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "chainproof",
                    "scan",
                    "--base",
                    str(base),
                    "--head",
                    str(head),
                    "--ecosystem",
                    ecosystem,
                    "--out",
                    str(cli_output),
                ],
                cwd=ROOT,
                env=env,
                capture_output=True,
                text=True,
                timeout=240,
                check=False,
            )
            cli_ms = (perf_counter() - started) * 1000
            assert process.returncode == (1 if report["decision"] == "BLOCK" else 0), process.stderr
            assert all((cli_output / name).is_file() for name in ARTIFACTS)
            cli_report = json.loads((cli_output / "report.json").read_bytes())
            assert client.get(f"/v1/scans/{cli_report['scan_id']}").json() == cli_report
            assert report["dependencies"] == cli_report["dependencies"]
            timings[ecosystem] = {
                "package": package,
                "old": old,
                "new": new,
                "decision": report["decision"],
                "dependency": dependency,
                "api": {"scan_id": report["scan_id"], "total_ms": round(api_ms, 2)},
                "cli": {
                    "scan_id": cli_report["scan_id"],
                    "total_ms": round(cli_ms, 2),
                    "stages_ms": stage_durations(process.stderr, cli_report["scan_id"]),
                },
            }
    for row in timings.values():
        api = row["api"]
        api["stages_ms"] = stage_durations(api_log.getvalue(), api["scan_id"])
    return timings


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", default="chainproof-analyzer:local")
    parser.add_argument("--out", type=Path, default=Path("out/release-verification"))
    args = parser.parse_args()
    if not __debug__:
        parser.error("Isolation verification requires Python assertions to be enabled")
    args.out.mkdir(parents=True, exist_ok=True)
    try:
        with TemporaryDirectory(prefix="chainproof-release-") as scratch:
            root = Path(scratch)
            worker = verify_worker(root, args.image)
            (args.out / "isolation.json").write_text(
                json.dumps(worker, indent=2) + "\n", encoding="utf-8"
            )
            summary = verify_comparisons(root, args.out, args.image)
        (args.out / "live-summary.json").write_text(
            json.dumps(summary, indent=2) + "\n", encoding="utf-8"
        )
    except ScanError as exc:
        print(f"{exc.code}: {exc}", file=sys.stderr)
        return 2
    print("Docker isolation and both live registry comparisons verified.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
