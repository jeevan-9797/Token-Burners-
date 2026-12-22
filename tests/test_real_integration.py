import json
import os
import socket
import sqlite3
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from jsonschema import Draft202012Validator

from chainproof.config import Settings
from chainproof.main import create_app
from chainproof.schemas.models import ErrorResponse, ScanReport
from chainproof.services.runtime import real_service
from chainproof.services.sqlite_store import SQLiteReportStore

ROOT = Path(__file__).resolve().parents[1]
EXPECTED = {
    "clean": ("ALLOW", 0, "none", [0, 0, 0, 0, 0], []),
    "review": (
        "WARN",
        51,
        "call",
        [60, 0, 100, 0, 100],
        [("demo_lib/client.py", 3, "new network call")],
    ),
    "hook": (
        "BLOCK",
        70,
        "install",
        [100, 20, 100, 0, 100],
        [("metadata.json", 3, "repository change"), ("package.json", 5, "new postinstall hook")],
    ),
}


def write_files(directory, files):
    for name, contents in files.items():
        path = directory / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(contents, encoding="utf-8")


def prepare_cases(catalog):
    """Build inert source trees for the actual analyzer and its application reachability checks."""
    install_path = "node_modules/demo-lib"
    for name in EXPECTED:
        directory = catalog / name
        npm = name != "review"
        ecosystem = "npm" if npm else "pypi"
        versions = {"base": "1.0.0", "head": "1.0.1"}
        bundle = {
            "case_id": name,
            "ecosystem": ecosystem,
            "snapshots": [],
        }
        for side, version in versions.items():
            bundle[f"{side}_manifest"] = (
                json.dumps({"lockfileVersion": 3, "packages": {install_path: {"version": version}}})
                if npm
                else f"demo-lib=={version}\n"
            )
            bundle["snapshots"].append(
                {
                    "package_id": f"{ecosystem}:demo-lib",
                    "install_path": install_path if npm else None,
                    "version": version,
                    "root": side,
                }
            )
            repo = "example/head" if name == "hook" and side == "head" else "example/base"
            files = {
                "metadata.json": f'{{\n  "version": "{version}",\n  "repository": "{repo}"\n}}\n'
            }
            if npm:
                package = {"name": "demo-lib", "version": version}
                if name == "hook" and side == "head":
                    package["scripts"] = {"postinstall": "exit 23"}
                files["package.json"] = json.dumps(package, indent=2)
                files["index.js"] = "export function read() { return 1; }\n"
                if name == "clean" and side == "head":
                    files["index.js"] = "// Source-only check\n" + files["index.js"]
            else:
                files["pyproject.toml"] = f'[project]\nname = "demo-lib"\nversion = "{version}"\n'
                files["demo_lib/__init__.py"] = "from .client import fetch\n"
                files["demo_lib/client.py"] = (
                    "def fetch():\n    return None\n"
                    if side == "base"
                    else "from urllib.request import urlopen\n"
                    "def fetch():\n    return urlopen('https://example.invalid')\n"
                )
            write_files(directory / side, files)
        if not npm:
            bundle["app_root"] = "app"
            write_files(
                directory / "app",
                {
                    "pyproject.toml": (
                        '[project]\nname = "app"\ndependencies = ["demo-lib==1.0.1"]\n'
                    ),
                    "app/main.py": "from demo_lib import fetch\nfetch()\n",
                },
            )
        write_files(directory, {"bundle.json": json.dumps(bundle)})


@pytest.fixture
def real_settings(tmp_path):
    catalog = tmp_path / "cases"
    prepare_cases(catalog)
    return Settings(
        environment="test",
        scan_mode="real",
        analyzer="static",
        report_store="sqlite",
        report_db_path=tmp_path / "reports.sqlite3",
        case_dir=catalog,
    )


def assert_real_result(data, case):
    decision, score, reachability, factors, locations = EXPECTED[case]
    report = ScanReport.model_validate(data)
    assert report.decision == decision
    assert report.synthetic is False
    (item,) = report.dependencies
    assert item.dependency.old == "1.0.0"
    assert item.dependency.new == "1.0.1"
    assert item.dependency.change == "upgrade"
    assert item.coverage == "complete"
    assert item.score == score
    assert item.reachability == reachability
    assert list(item.factors.model_dump().values()) == factors
    assert [(e.path, e.line) for e in item.evidence] == [(p, n) for p, n, _ in locations]
    for e, (_, _, message) in zip(item.evidence, locations, strict=True):
        assert e.message.startswith(message)
    assert "exit 23" not in report.model_dump_json()
    return report


@pytest.mark.parametrize("case", EXPECTED)
def test_actual_analyzer_storage_restart_and_exports(real_settings, case):
    with TestClient(create_app(real_settings)) as client:
        response = client.post("/v1/scans", json={"case_id": case})
        assert response.status_code == 201, response.text
        report = assert_real_result(response.json(), case)
    with TestClient(create_app(real_settings)) as restarted:
        path = f"/v1/scans/{report.scan_id}"
        assert restarted.get(path).json() == response.json()
        assert restarted.get("/v1/scans").json() == [response.json()]
        report_json = restarted.get(path + "/report.json")
        assert report_json.json() == response.json()
        schema = json.loads((ROOT / "contracts/report.schema.json").read_bytes())
        Draft202012Validator(schema).validate(report_json.json())
        properties = restarted.get(path + "/report.sarif").json()["runs"][0]["properties"]
        context = properties.pop("dependencyContext")
        assert context == [
            {
                "dependency": item["dependency"],
                "security_mappings": item["security_mappings"],
            }
            for item in response.json()["dependencies"]
        ]
        assert properties == {
            "scanId": report.scan_id,
            "caseId": case,
            "synthetic": False,
            "decision": report.decision.value,
        }
        comment = restarted.get(path + "/comment.md").text
        assert f"ChainProof scan — {report.decision.value}" in comment
        assert "Synthetic demonstration" not in comment


def test_concurrent_actual_scans_are_unique_and_durable(real_settings):
    with TestClient(create_app(real_settings)) as client, ThreadPoolExecutor(max_workers=3) as pool:
        responses = list(
            pool.map(lambda case: client.post("/v1/scans", json={"case_id": case}), EXPECTED)
        )
    assert [r.status_code for r in responses] == [201, 201, 201]
    scan_ids = {r.json()["scan_id"] for r in responses}
    assert len(scan_ids) == 3
    store = SQLiteReportStore(real_settings.report_db_path)
    assert {report.scan_id for report in store.list_recent()} == scan_ids


def test_static_path_uses_no_subprocess_network_or_explanations(real_settings, monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail("Static scan attempted execution, network I/O, or an explanation")

    with monkeypatch.context() as patch:
        patch.setattr(subprocess, "Popen", forbidden)
        patch.setattr(os, "system", forbidden)
        patch.setattr(socket, "create_connection", forbidden)
        patch.setattr(socket.socket, "connect", forbidden)
        patch.setattr("chainproof.analyzer.explain.explain_analysis", forbidden)
        service = real_service(real_settings)
        try:
            for case in ("review", "hook"):
                assert_real_result(service.scan_case(case).model_dump(mode="json"), case)
        finally:
            service.close()


def test_duplicate_id_keeps_original_and_never_reports_success(real_settings, monkeypatch):
    monkeypatch.setattr("chainproof.services.scan.uuid4", lambda: "deliberate-collision")
    with TestClient(create_app(real_settings)) as client:
        first = client.post("/v1/scans", json={"case_id": "clean"})
        failed = client.post("/v1/scans", json={"case_id": "hook"})
        assert first.status_code == 201
        assert failed.status_code == 503
        assert ErrorResponse.model_validate(failed.json()).code == "STORE_UNAVAILABLE"
        assert client.get("/v1/scans").json() == [first.json()]


def test_failed_sqlite_transaction_has_no_success_or_history_entry(real_settings):
    app = create_app(real_settings)
    with closing(sqlite3.connect(real_settings.report_db_path)) as connection:
        connection.execute("""
            CREATE TRIGGER reject_report BEFORE INSERT ON reports BEGIN
                SELECT RAISE(ABORT, 'test transaction failure');
            END
        """)
        connection.commit()
    with TestClient(app) as client:
        response = client.post("/v1/scans", json={"case_id": "clean"})
        assert response.status_code == 503
        assert ErrorResponse.model_validate(response.json()).code == "STORE_UNAVAILABLE"
        assert client.get("/v1/scans").json() == []
    assert SQLiteReportStore(real_settings.report_db_path).list_recent() == []


def test_bad_database_path_leaves_health_available_and_scans_unavailable(real_settings, tmp_path):
    db_path = tmp_path / "directory-not-database"
    db_path.mkdir()
    settings = real_settings.model_copy(update={"report_db_path": db_path})
    with TestClient(create_app(settings)) as client:
        assert client.get("/health").status_code == 200
        for response in (
            client.post("/v1/scans", json={"case_id": "clean"}),
            client.get("/v1/scans"),
        ):
            assert response.status_code == 503
            assert ErrorResponse.model_validate(response.json()).code == "STORE_UNAVAILABLE"


def test_unsupported_source_marks_partial_and_requires_review(real_settings):
    write_files(real_settings.case_dir / "clean" / "head", {"native.node": "inert test bytes"})
    with TestClient(create_app(real_settings)) as client:
        response = client.post("/v1/scans", json={"case_id": "clean"})
    assert response.status_code == 201
    result = response.json()
    assert result["decision"] == "WARN"
    dependency = result["dependencies"][0]
    assert dependency["coverage"] == "partial"
    assert "PARTIAL_COVERAGE" in dependency["reasons"]
    assert {
        "path": "native.node",
        "line": None,
        "message": "unsupported source file",
    } in dependency["evidence"]


def test_prepared_bundle_cannot_access_snapshot_outside_case(real_settings):
    descriptor = real_settings.case_dir / "clean" / "bundle.json"
    bundle = json.loads(descriptor.read_bytes())
    bundle["snapshots"][0]["root"] = "../hook/base"
    descriptor.write_text(json.dumps(bundle), encoding="utf-8")
    with TestClient(create_app(real_settings)) as client:
        response = client.post("/v1/scans", json={"case_id": "clean"})
        assert response.status_code == 422
        assert ErrorResponse.model_validate(response.json()).code == "INVALID_BUNDLE"
        assert client.get("/v1/scans").json() == []


@pytest.mark.parametrize("path", ["../.env", "C:/private.txt", "https://example.invalid/file"])
def test_injected_analyzer_evidence_is_revalidated(real_settings, path):
    class InvalidEvidenceAnalyzer:
        def analyze(self, pair, app, metadata):
            return {
                "coverage": "complete",
                "reachability": "none",
                "new_capabilities": [],
                "factors": {"C": 0, "P": 0, "R": 0, "O": 0, "E": 0},
                "evidence": [{"path": path, "line": 1, "message": "Invalid location"}],
            }

    with TestClient(create_app(real_settings, analyzer=InvalidEvidenceAnalyzer())) as client:
        response = client.post("/v1/scans", json={"case_id": "clean"})
        assert response.status_code == 500
        assert ErrorResponse.model_validate(response.json()).code == "INVALID_ANALYZER_RESULT"
        assert client.get("/v1/scans").json() == []


def test_real_cli_persists_report_for_api_retrieval(real_settings, tmp_path):
    output = tmp_path / "out"
    environment = dict(
        os.environ,
        CHAINPROOF_SCAN_MODE="real",
        CHAINPROOF_ANALYZER="static",
        CHAINPROOF_REPORT_STORE="sqlite",
        CHAINPROOF_REPORT_DB_PATH=str(real_settings.report_db_path),
    )
    process = subprocess.run(
        [
            sys.executable,
            "-m",
            "chainproof",
            "scan",
            "--bundle",
            str(real_settings.case_dir / "hook"),
            "--out",
            str(output),
        ],
        cwd=ROOT,
        env=environment,
        check=False,
        capture_output=True,
        text=True,
        timeout=25,
    )
    assert process.returncode == 1, process.stderr
    assert {file.name for file in output.iterdir()} == {"report.json", "report.sarif", "comment.md"}
    data = json.loads((output / "report.json").read_bytes())
    report = assert_real_result(data, "hook")
    with TestClient(create_app(real_settings)) as client:
        assert client.get(f"/v1/scans/{report.scan_id}").json() == data
