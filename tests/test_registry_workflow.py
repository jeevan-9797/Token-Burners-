import argparse
import json
import subprocess
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Event

import pytest
from fastapi.testclient import TestClient
from jsonschema import Draft202012Validator
from test_registry_acquisition import mock_http, npm_metadata, npm_tar, pypi_metadata, wheel_zip

from chainproof.cli import _run_scan
from chainproof.config import Settings
from chainproof.main import create_app
from chainproof.registry import isolation
from chainproof.registry.http import RegistryHTTP
from chainproof.registry.worker import analyze_inputs
from chainproof.registry.workflow import _copy_consumer
from chainproof.schemas.models import ErrorResponse
from chainproof.services.scan import ScanError

ROOT = Path(__file__).resolve().parents[1]


def test_registry_saturation_rejects_second_request_without_a_report(
    registry_settings, inert_registry, emulated_worker, monkeypatch
):
    settings = registry_settings.model_copy(update={"registry_concurrency": 1})
    entered, resume = Event(), Event()
    original = isolation.DockerAnalyzer.check_ready

    def hold_worker(self):
        entered.set()
        assert resume.wait(10)
        original(self)

    monkeypatch.setattr(isolation.DockerAnalyzer, "check_ready", hold_worker)
    payload = {"ecosystem": "npm", "package": "other", "new": "1.0.1"}
    with TestClient(create_app(settings)) as client, ThreadPoolExecutor(1) as pool:
        scan = pool.submit(client.post, "/v1/registry-scans", json=payload)
        try:
            assert entered.wait(10)
            rejected = client.post("/v1/registry-scans", json=payload)
            assert rejected.status_code == 429
            assert rejected.json()["code"] == "REGISTRY_BUSY"
            assert client.get("/v1/scans").json() == []
        finally:
            resume.set()
        completed = scan.result()
        assert completed.status_code == 201
        assert client.get("/v1/scans").json() == [completed.json()]


def test_upstream_registry_failure_is_never_a_completed_scan(
    registry_settings, emulated_worker, monkeypatch
):
    def unavailable(*args, **kwargs):
        raise ScanError("REGISTRY_UNAVAILABLE", "The registry connection could not be completed.")

    monkeypatch.setattr(RegistryHTTP, "get", unavailable)
    with TestClient(create_app(registry_settings)) as client:
        response = client.post(
            "/v1/registry-scans", json={"ecosystem": "npm", "package": "demo", "new": "1.0.1"}
        )
        assert response.status_code == 502
        assert response.json()["code"] == "REGISTRY_UNAVAILABLE"
        assert "decision" not in response.json()
        assert client.get("/v1/scans").json() == []


def test_advisory_outage_preserves_real_policy_and_discloses_unavailable(
    registry_settings, inert_registry, emulated_worker, monkeypatch
):
    def unavailable(*args, **kwargs):
        raise ScanError("REGISTRY_UNAVAILABLE", "The advisory connection could not be completed.")

    monkeypatch.setattr(RegistryHTTP, "post_json", unavailable)
    settings = registry_settings.model_copy(update={"advisory_lookup_enabled": True})
    with TestClient(create_app(settings)) as client:
        response = client.post(
            "/v1/registry-scans",
            json={"ecosystem": "npm", "package": "demo", "old": "1.0.0", "new": "1.0.1"},
        )
        assert response.status_code == 201
        report = response.json()
        assert report["decision"] == "BLOCK"
        (dependency,) = report["dependencies"]
        assert dependency["score"] == 70
        assert dependency["advisory_lookup"] == {
            "source": "OSV",
            "status": "unavailable",
            "advisories": [],
        }
        assert client.get("/v1/scans").json() == [report]


def test_exact_advisories_are_additive_and_survive_restart(
    registry_settings, inert_registry, emulated_worker, monkeypatch
):
    settings = registry_settings.model_copy(
        update={"analyzer": "static", "demo_cases_enabled": True, "advisory_lookup_enabled": True}
    )
    queries = []

    def post_json(self, url, hosts, sink, limit, body):
        queries.append(json.loads(body))
        sink.write(
            json.dumps(
                {
                    "vulns": [
                        {
                            "id": "GHSA-fixture-1",
                            "aliases": ["CVE-2025-12345", "OTHER"],
                            "severity": [
                                {
                                    "type": "CVSS_V3",
                                    "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                                }
                            ],
                        },
                        {"id": "GHSA-no-vector"},
                        {"id": "GHSA-withdrawn", "withdrawn": "2025-01-01T00:00:00Z"},
                    ]
                }
            ).encode()
        )

    monkeypatch.setattr(RegistryHTTP, "post_json", post_json)
    with TestClient(create_app(settings)) as client:
        demo = client.post("/v1/scans", json={"case_id": "clean"}).json()
        demo_dependency = demo["dependencies"][0]
        assert "advisory_lookup" not in demo_dependency
        assert {item["identifier"] for item in demo_dependency["security_mappings"]} == {"ID.RA-07"}
        response = client.post(
            "/v1/registry-scans",
            json={"ecosystem": "npm", "package": "other", "old": "1.0.0", "new": "1.0.1"},
        )
        assert response.status_code == 201
        report = response.json()
        assert report["decision"] == "ALLOW"
        dependency = report["dependencies"][0]
        assert dependency["score"] == 0
        lookup = dependency["advisory_lookup"]
        assert lookup["status"] == "complete"
        with_cvss, without_cvss = lookup["advisories"]
        assert with_cvss["cve_ids"] == ["CVE-2025-12345"]
        assert with_cvss["version"] == "1.0.1" and with_cvss["cvss"][0]["score"] == 9.8
        assert without_cvss["cvss"] == []
        mappings = {item["identifier"]: item for item in dependency["security_mappings"]}
        assert set(mappings) == {"ID.RA-07", "ID.RA-09", "PW.4.4"}
        assert "verified_artifact_digest" in mappings["ID.RA-09"]["supporting_signals"]
        assert "exact_version_advisory_match" in mappings["PW.4.4"]["supporting_signals"]
    assert queries == [{"version": "1.0.1", "package": {"name": "other", "ecosystem": "npm"}}]
    with TestClient(create_app(settings)) as client:
        path = f"/v1/scans/{report['scan_id']}"
        assert client.get(path).json() == client.get(f"{path}/report.json").json() == report
        assert client.get("/v1/scans").json() == [report, demo]
        run = client.get(f"{path}/report.sarif").json()["runs"][0]
        assert run["results"] == []
        assert run["properties"]["dependencyContext"][0]["advisory_lookup"] == lookup
        assert "OSV advisory lookup: complete" in client.get(f"{path}/comment.md").text
    Draft202012Validator(json.loads((ROOT / "contracts/report.schema.json").read_bytes())).validate(
        report
    )


def test_integrity_error_has_a08_mapping_and_no_report(
    registry_settings, inert_registry, emulated_worker, monkeypatch
):
    def mismatch(*args, **kwargs):
        raise ScanError("INTEGRITY_MISMATCH", "The artifact digest did not match metadata.")

    monkeypatch.setattr("chainproof.registry.client.RegistryClient.acquire", mismatch)
    with TestClient(create_app(registry_settings)) as client:
        response = client.post(
            "/v1/registry-scans", json={"ecosystem": "npm", "package": "demo", "new": "1.0.1"}
        )
        assert response.status_code == 502
        error = ErrorResponse.model_validate(response.json())
        assert error.code == "INTEGRITY_MISMATCH"
        assert error.security_mappings is not None
        (mapping,) = error.security_mappings
        assert mapping.identifier == "A08:2025"
        assert mapping.supporting_signals == ["INTEGRITY_MISMATCH"]
        assert client.get("/v1/scans").json() == []


def test_registry_and_packaged_demos_share_durable_history(
    registry_settings, inert_registry, emulated_worker
):
    settings = registry_settings.model_copy(
        update={"analyzer": "static", "demo_cases_enabled": True}
    )
    with TestClient(create_app(settings)) as client:
        demo = client.post("/v1/scans", json={"case_id": "hook_fixed"})
        registry = client.post(
            "/v1/registry-scans",
            json={"ecosystem": "npm", "package": "demo", "old": "1.0.0", "new": "1.0.1"},
        )
        assert demo.status_code == registry.status_code == 201
        assert demo.json()["synthetic"] is False
        assert "source_mode" not in demo.json()
        assert registry.json()["source_mode"] == "registry"
        assert client.get("/v1/scans").json() == [registry.json(), demo.json()]
        assert len(emulated_worker) == 1 and len(inert_registry) == 4

    with TestClient(create_app(settings)) as restarted:
        assert restarted.get("/v1/scans").json() == [registry.json(), demo.json()]
        for report in (demo.json(), registry.json()):
            assert report["dependencies"][0]["explanation"]["source"] == "template"
            path = f"/v1/scans/{report['scan_id']}"
            assert restarted.get(path).json() == report
            assert restarted.get(f"{path}/report.json").json() == report


def test_packaged_demos_work_when_docker_is_unavailable(
    registry_settings, inert_registry, monkeypatch
):
    settings = registry_settings.model_copy(
        update={"analyzer": "static", "demo_cases_enabled": True}
    )

    def no_docker(*args, **kwargs):
        raise FileNotFoundError

    monkeypatch.setattr(isolation, "_command", no_docker)
    with TestClient(create_app(settings)) as client:
        demo = client.post("/v1/scans", json={"case_id": "clean"})
        registry = client.post(
            "/v1/registry-scans", json={"ecosystem": "npm", "package": "demo", "new": "1.0.1"}
        )
        assert demo.status_code == 201
        assert registry.status_code == 503
        assert registry.json()["code"] == "DOCKER_UNAVAILABLE"
        assert client.get("/v1/scans").json() == [demo.json()]
    assert not inert_registry


@pytest.fixture
def registry_settings(tmp_path, monkeypatch):
    database = tmp_path / "reports.sqlite3"
    for key, value in {
        "ENVIRONMENT": "test",
        "SCAN_MODE": "real",
        "REGISTRY_ENABLED": "true",
        "ANALYZER": "disabled",
        "REPORT_STORE": "sqlite",
        "REPORT_DB_PATH": str(database),
    }.items():
        monkeypatch.setenv(f"CHAINPROOF_{key}", value)
    return Settings()


@pytest.fixture
def inert_registry(monkeypatch):
    responses = {}
    for version in ("1.0.0", "1.0.1"):
        for name in ("demo", "other"):
            package = {"name": name, "version": version}
            if name == "demo" and version == "1.0.1":
                package["scripts"] = {"postinstall": "exit 23"}
            archive = npm_tar(
                {
                    "package/package.json": json.dumps(package, indent=2).encode(),
                    "package/index.js": b"module.exports.value = 1;\n",
                    "package/metadata.json": b'{"repository":"untrusted archive repository"}',
                }
            )
            url = f"https://registry.npmjs.org/{name}/-/{name}-{version}.tgz"
            data = npm_metadata(name, version, url, archive)
            if name == "demo" and version == "1.0.1":
                data["repository"] = "https://example.invalid/renamed"
            responses[f"https://registry.npmjs.org/{name}/{version}"] = json.dumps(data).encode()
            responses[url] = archive
        wheel = wheel_zip(
            {
                "demo_pkg/__init__.py": b"def ok():\n    return 1\n",
                "pyproject.toml": f'[project]\nname="demo-pkg"\nversion="{version}"\n'.encode(),
            }
        )
        url = f"https://files.pythonhosted.org/demo_pkg-{version}-py3-none-any.whl"
        responses[f"https://pypi.org/pypi/demo-pkg/{version}/json"] = json.dumps(
            pypi_metadata("demo-pkg", version, url, wheel)
        ).encode()
        responses[url] = wheel
    return mock_http(monkeypatch, responses)


@pytest.fixture
def emulated_worker(monkeypatch):
    """Replace Docker transport in tests only; run the actual worker logic on inert archives."""
    roots = []

    def reject_reanalysis(*args, **kwargs):
        pytest.fail("Registry explanations must use the worker's existing analyzer result")

    monkeypatch.setattr("chainproof.analyzer.explain.analyze_detailed", reject_reanalysis)

    def command(args, payload, timeout, limit=isolation.OUTPUT_LIMIT):
        if "inspect" in args:
            return 0, b"sha256:mocked-test-image"
        assert "run" in args and args[args.index("--network") + 1] == "none"
        prefix = "type=bind,src="
        mount = next(arg for arg in args if arg.endswith(",dst=/inputs/new,readonly"))
        root = Path(mount.removeprefix(prefix).removesuffix(",dst=/inputs/new,readonly")).parent
        roots.append(root)
        return 0, analyze_inputs(payload, root).encode()

    monkeypatch.setattr(isolation, "_command", command)
    return roots


@pytest.mark.parametrize(
    ("ecosystem", "package", "old", "new", "decision", "count"),
    [
        ("npm", "demo", "1.0.0", "1.0.1", "BLOCK", 2),
        ("pypi", "Demo_Pkg", "1.0.0", "1.0.1", "ALLOW", 2),
        ("npm", "other", None, "1.0.1", "ALLOW", 1),
        ("pypi", "demo-pkg", "1.0.1", "1.0.0", "ALLOW", 2),
    ],
)
def test_registry_api_real_analysis_with_mocked_transport(
    registry_settings,
    inert_registry,
    emulated_worker,
    ecosystem,
    package,
    old,
    new,
    decision,
    count,
):
    with TestClient(create_app(registry_settings)) as client:
        response = client.post(
            "/v1/registry-scans",
            json={
                "ecosystem": ecosystem,
                "package": package,
                "old": old,
                "new": new,
            },
        )
        assert response.status_code == 201, response.text
        report = response.json()
        assert report["source_mode"] == "registry" and report["synthetic"] is False
        assert report["decision"] == decision
        dependency = report["dependencies"][0]
        assert len(dependency["artifacts"]) == count
        assert {item["integrity"] for item in dependency["artifacts"]} == {"verified"}
        assert dependency["dependency"]["old"] == old
        assert dependency["explanation"]["source"] == "template"
        assert dependency["explanation"]["summary"]
        if decision == "BLOCK":
            assert dependency["score"] == 70
            assert dependency["new_capabilities"] == ["NEW_HOOK"]
            assert "exit 23" not in response.text
        assert len(inert_registry) == 2 * count
        assert len(emulated_worker) == 1
        assert not emulated_worker[0].exists()
    with TestClient(create_app(registry_settings)) as client:
        path = f"/v1/scans/{report['scan_id']}"
        assert client.get(path + "/report.json").json() == report
        schema = json.loads((ROOT / "contracts/report.schema.json").read_bytes())
        Draft202012Validator(schema).validate(report)
        sarif = client.get(path + "/report.sarif").json()
        run = sarif["runs"][0]
        assert sarif["version"] == "2.1.0"
        assert run["properties"]["sourceMode"] == "registry"
        if decision != "ALLOW":
            assert run["results"][0]["properties"]["artifacts"] == dependency["artifacts"]
        comment = client.get(path + "/comment.md").text
        assert "official registry artifacts" in comment and "SHA-256" in comment


def test_registry_cli_batch_same_policy_as_api(
    registry_settings,
    inert_registry,
    emulated_worker,
    tmp_path,
):
    def manifest(version):
        return json.dumps(
            {
                "lockfileVersion": 3,
                "packages": {
                    f"node_modules/{name}": {"version": version} for name in ("demo", "other")
                },
            }
        )

    base = tmp_path / "base.json"
    head = tmp_path / "head.json"
    base.write_text(manifest("1.0.0"), encoding="utf-8")
    head.write_text(manifest("1.0.1"), encoding="utf-8")
    out = tmp_path / "out"
    code = _run_scan(
        argparse.Namespace(
            bundle=None,
            base=base,
            head=head,
            ecosystem="npm",
            app=None,
            out=out,
        )
    )
    assert code == 1
    assert {file.name for file in out.iterdir()} == {"report.json", "report.sarif", "comment.md"}
    cli = json.loads((out / "report.json").read_bytes())
    assert cli["decision"] == "BLOCK" and len(cli["dependencies"]) == 2
    assert cli["dependencies"][1]["decision"] == "ALLOW"
    assert {item["explanation"]["action"] for item in cli["dependencies"]} == {
        "Hold the update and review the evidence with a maintainer."
    }
    with TestClient(create_app(registry_settings)) as client:
        assert client.get(f"/v1/scans/{cli['scan_id']}").json() == cli
        api = client.post(
            "/v1/registry-scans",
            json={
                "ecosystem": "npm",
                "package": "demo",
                "old": "1.0.0",
                "new": "1.0.1",
            },
        )
        assert api.status_code == 201
        assert cli["dependencies"][0] == api.json()["dependencies"][0]
    assert all(not path.exists() for path in emulated_worker)


def test_consumer_copy_excludes_dotfiles_and_other_private_metadata(tmp_path):
    source, copy = tmp_path / "source", tmp_path / "copy"
    source.mkdir()
    (source / "main.py").write_text("import demo_pkg")
    (source / ".env").write_text("DEV_FIXTURE=should-not-be-copied")
    (source / "private.txt").write_text("should-not-be-copied")
    _copy_consumer(source, copy)
    assert {file.name for file in copy.iterdir()} == {"main.py"}


def test_docker_unavailable_is_explicit_and_no_registry_or_host_fallback(
    registry_settings,
    inert_registry,
    monkeypatch,
):
    def no_docker(*args, **kwargs):
        raise FileNotFoundError

    monkeypatch.setattr(isolation, "_command", no_docker)
    with TestClient(create_app(registry_settings)) as client:
        response = client.post(
            "/v1/registry-scans",
            json={
                "ecosystem": "npm",
                "package": "demo",
                "old": "1.0.0",
                "new": "1.0.1",
            },
        )
        assert response.status_code == 503
        assert ErrorResponse.model_validate(response.json()).code == "DOCKER_UNAVAILABLE"
        assert client.get("/v1/scans").json() == []
    assert not inert_registry


def test_registry_endpoint_rejects_unexpected_fields_and_ranges(registry_settings):
    with TestClient(create_app(registry_settings)) as client:
        for change in ({"app_root": "C:/private"}, {"new": "^1.0.1"}):
            response = client.post(
                "/v1/registry-scans",
                json={
                    "ecosystem": "npm",
                    "package": "demo",
                    "new": "1.0.1",
                    **change,
                },
            )
            assert response.status_code == 422


def test_isolated_timeout_discards_batch_and_requests_cleanup(
    registry_settings,
    inert_registry,
    monkeypatch,
):
    cleaned = []

    def command(args, data, timeout, limit=isolation.OUTPUT_LIMIT):
        if "inspect" in args:
            return 0, b""
        if "rm" in args:
            cleaned.append(args[-1])
            return 0, b""
        raise subprocess.TimeoutExpired(args, timeout)

    monkeypatch.setattr(isolation, "_command", command)
    with TestClient(create_app(registry_settings)) as client:
        response = client.post(
            "/v1/registry-scans",
            json={
                "ecosystem": "npm",
                "package": "demo",
                "old": "1.0.0",
                "new": "1.0.1",
            },
        )
        assert response.status_code == 504
        assert ErrorResponse.model_validate(response.json()).code == "ANALYSIS_TIMEOUT"
        assert client.get("/v1/scans").json() == []
    assert len(cleaned) == 1
