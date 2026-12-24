import io
import json
import os
import re
from dataclasses import replace
from pathlib import Path
from uuid import uuid4
from zipfile import ZIP_DEFLATED, ZipFile

import pytest
from fastapi.testclient import TestClient
from test_registry_workflow import emulated_worker as emulated_worker
from test_registry_workflow import inert_registry as inert_registry

psycopg = pytest.importorskip("psycopg")
pytest.importorskip("vercel")

from psycopg.types.json import Jsonb  # noqa: E402
from vercel.headers import HeadersContext, get_headers  # noqa: E402

from chainproof.cloud.api import secured_app  # noqa: E402
from chainproof.cloud.sandbox import VercelSandboxAnalyzer, pack_inputs  # noqa: E402
from chainproof.cloud.sandbox_worker import unpack  # noqa: E402
from chainproof.cloud.store import PostgresReportStore, current_owner  # noqa: E402
from chainproof.registry.http import RegistryHTTP  # noqa: E402
from chainproof.registry.isolation import DockerAnalyzer  # noqa: E402
from chainproof.schemas.models import AnalyzerResult, DependencyChange, ScanReport  # noqa: E402
from chainproof.services.interfaces import (  # noqa: E402
    AnalysisMetadata,
    ApplicationContext,
    ArtifactPair,
)
from chainproof.services.scan import ScanError, ScanService  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]


def make_phase_11_report(scan_id: str) -> ScanReport:
    report = json.loads((ROOT / "contracts/hook.json").read_text(encoding="utf-8"))
    report["scan_id"] = scan_id
    report["application_source"] = {"kind": "zip", "manifest": "app/package.json"}
    report["dependencies"][0]["application_reachability"] = {
        "status": "confirmed_static",
        "coverage": "complete",
        "limitations": ["bounded_static_analysis"],
        "paths": [
            {
                "kind": "call",
                "consumer": {"path": "src/index.js", "line": 12},
                "affected": {"path": "src/client.js", "line": 4},
                "affected_function": "fetch",
            }
        ],
    }
    return ScanReport.model_validate(report)


@pytest.fixture
def artifact_pair(tmp_path):
    source = tmp_path / "input"
    source.mkdir()
    (source / "package.json").write_text('{"name":"demo"}', encoding="utf-8")
    return ArtifactPair(
        DependencyChange.model_validate(
            {
                "ecosystem": "npm",
                "package": "demo",
                "old": None,
                "new": "1.0.0",
                "package_id": "npm:demo",
                "install_path": "node_modules/demo",
                "change": "added",
            }
        ),
        None,
        source,
    )


def test_bundle_paths_and_worker_unpack(tmp_path, artifact_pair):
    archive = tmp_path / "input.zip"
    archive.write_bytes(pack_inputs(artifact_pair, ApplicationContext()))
    destination = tmp_path / "unpacked"
    destination.mkdir()
    unpack(archive, destination)
    assert (destination / "new/package.json").read_text() == '{"name":"demo"}'
    malicious = io.BytesIO()
    with ZipFile(malicious, "w") as entries:
        entries.writestr("new/../../escape", "marker")
    archive.write_bytes(malicious.getvalue())
    with pytest.raises((ValueError, ScanError)):
        unpack(archive, destination)
    assert not (tmp_path / "escape").exists()


def test_prepared_sandbox_worker_no_longer_needs_snapshot_paths(artifact_pair, monkeypatch):
    analyzer = VercelSandboxAnalyzer("snap_test")
    captured = {}

    def run(archive, payload):
        with ZipFile(io.BytesIO(archive)) as entries:
            captured["package"] = entries.read("new/package.json")

    monkeypatch.setattr(analyzer, "_run", run)
    work = analyzer.prepare(artifact_pair, ApplicationContext(), AnalysisMetadata())
    (artifact_pair.new_root / "package.json").unlink()
    work()
    assert captured["package"] == b'{"name":"demo"}'


def test_large_packed_snapshots_merge_without_a_directory_walk(tmp_path, artifact_pair):
    snapshots = [tmp_path / name for name in ("old.zip", "new.zip")]
    for root in snapshots:
        with ZipFile(root, "w") as snapshot:
            for index in range(1100):
                snapshot.writestr(f"lib/member-{index}.js", "module.exports = 1;")
    pair = replace(artifact_pair, old_root=snapshots[0], new_root=snapshots[1], packed=True)
    with ZipFile(io.BytesIO(pack_inputs(pair, ApplicationContext()))) as bundle:
        assert len(bundle.infolist()) == 2200
        assert bundle.read("old/lib/member-0.js") == b"module.exports = 1;"
        assert bundle.read("new/lib/member-1099.js") == b"module.exports = 1;"


def test_prepared_worker_receives_request_context(artifact_pair, monkeypatch):
    analyzer = VercelSandboxAnalyzer("snap_test")
    received = []
    result = AnalyzerResult.model_validate(
        {
            "coverage": "complete",
            "reachability": "none",
            "new_capabilities": [],
            "evidence": [],
            "factors": {"C": 0, "P": 0, "R": 0, "O": 0, "E": 0},
        }
    )

    def run(archive, payload):
        received.append(get_headers())
        return result

    monkeypatch.setattr(analyzer, "_run", run)
    service = ScanService(analyzer, None)
    try:
        for headers in ({"x-vercel-oidc-token": "test-marker"}, None):
            with HeadersContext(headers).use():
                assert (
                    service._analyze(artifact_pair, ApplicationContext(), AnalysisMetadata())
                    == result
                )
    finally:
        service.close()
    assert received == [{"x-vercel-oidc-token": "test-marker"}, None]


@pytest.fixture
def cloud_db():
    dsn = os.environ.get("CHAINPROOF_TEST_POSTGRES")
    if not dsn:
        pytest.skip("Requires the disposable PostgreSQL CI service")
    assert re.match(r"postgresql://postgres:[^@]+@127\.0\.0\.1:\d+/chainproof_test$", dsn)
    with psycopg.connect(dsn, autocommit=True) as admin:
        admin.execute("create schema auth")
        admin.execute("create table auth.users (id uuid primary key)")
        admin.execute((ROOT / "deploy/supabase/001_chainproof.sql").read_text())
        admin.execute("create role chainproof_test login password 'disposable_ci'")
        admin.execute("grant chainproof_writer to chainproof_test")
        owners = (uuid4(), uuid4(), uuid4())
        for owner in owners:
            admin.execute("insert into auth.users values (%s)", (owner,))
        runtime = dsn.replace(re.search(r"//[^@]+@", dsn)[0], "//chainproof_test:disposable_ci@")
        yield PostgresReportStore(runtime, sslmode="disable"), owners, admin
        admin.execute("drop schema chainproof cascade")
        admin.execute("drop schema auth cascade")
        admin.execute("drop role chainproof_test")
        admin.execute("drop role chainproof_writer")


def test_postgres_round_trips_phase_11_and_reads_legacy_reports(cloud_db):
    store, (alice, bob, _), admin = cloud_db
    report = make_phase_11_report(str(uuid4()))
    legacy_data = json.loads((ROOT / "contracts/hook.json").read_text(encoding="utf-8"))
    legacy_data["scan_id"] = str(uuid4())
    legacy_report = ScanReport.model_validate(legacy_data)
    assert "application_source" not in legacy_data
    assert "application_reachability" not in legacy_data["dependencies"][0]

    token = current_owner.set(alice)
    try:
        store.save(report)
        actual = store.get(report.scan_id)
        assert actual == report
        assert actual is not None
        assert actual.application_source == report.application_source
        reachability = actual.dependencies[0].application_reachability
        assert reachability is not None
        assert reachability.status == "confirmed_static"
        assert reachability.coverage.value == "complete"
        assert reachability.limitations == ["bounded_static_analysis"]
        assert [path.model_dump(mode="json") for path in reachability.paths] == [
            {
                "kind": "call",
                "consumer": {"path": "src/index.js", "line": 12},
                "affected": {"path": "src/client.js", "line": 4},
                "affected_function": "fetch",
            }
        ]

        admin.execute(
            """INSERT INTO chainproof.reports (scan_id, owner_id, report)
               VALUES (%s, %s, %s)""",
            (legacy_report.scan_id, alice, Jsonb(legacy_data)),
        )
        assert store.get(legacy_report.scan_id) == legacy_report

        other_owner_token = current_owner.set(bob)
        try:
            assert store.get(report.scan_id) is None
            assert store.get(legacy_report.scan_id) is None
        finally:
            current_owner.reset(other_owner_token)
    finally:
        current_owner.reset(token)


def test_real_database_ownership_downloads_quota_and_rls(cloud_db):
    store, (alice, bob, carol), admin = cloud_db

    def authenticate(value):
        for name, owner in (("alice", alice), ("bob", bob)):
            if value == "Bearer " + name:
                return owner
        raise ScanError("AUTH_REQUIRED", "Authentication required.")

    with TestClient(
        secured_app(store, authenticate, object(), ["https://dashboard.example"])
    ) as client:
        assert client.get("/v1/scans").status_code == 401
        a, b = {"Authorization": "Bearer alice"}, {"Authorization": "Bearer bob"}
        report = client.post("/v1/scans", json={"case_id": "hook"}, headers=a)
        assert report.status_code == 201, report.text
        assert report.json()["decision"] == "BLOCK"
        path = f"/v1/scans/{report.json()['scan_id']}"
        assert client.get(path, headers=b).status_code == 404
        assert client.get("/v1/scans", headers=b).json() == []
        for suffix in ("report.json", "report.sarif", "comment.md"):
            assert client.get(f"{path}/{suffix}", headers=b).status_code == 404
            authorized = client.get(f"{path}/{suffix}", headers=a)
            assert authorized.status_code == 200
            assert authorized.headers["cache-control"] == "no-store"
        assert client.get(f"{path}/report.json", headers=a).json() == report.json()
        rejected = client.post("/v1/scans", json={"case_id": "hook"}, headers=a)
        assert rejected.status_code == 429 and rejected.json()["code"] == "SCAN_QUOTA"

    # Verify RLS independently of the owner predicate in the application.
    with admin.transaction():
        admin.execute("set local role chainproof_writer")
        admin.execute("select set_config('chainproof.owner', %s, true)", (str(bob),))
        assert admin.execute("select scan_id from chainproof.reports").fetchall() == []

    with TestClient(secured_app(store, authenticate, object(), [])) as restarted:
        assert restarted.get(path, headers=a).json() == report.json()

    admin.execute("delete from chainproof.scan_leases")
    token = current_owner.set(alice)
    try:
        with store.reserve_scan():
            current_owner.set(bob)
            with store.reserve_scan():
                current_owner.set(carol)
                with pytest.raises(ScanError, match="quota"), store.reserve_scan():
                    pytest.fail("A third concurrent reservation was admitted.")
    finally:
        current_owner.reset(token)


def test_application_zip_uses_cloud_auth_owner_and_quota(
    cloud_db, inert_registry, emulated_worker, monkeypatch
):
    store, (alice, bob, _), _ = cloud_db
    monkeypatch.setattr(
        RegistryHTTP, "post_json", lambda self, url, hosts, sink, limit, body: sink.write(b"{}")
    )

    def authenticate(value):
        if value == "Bearer alice":
            return alice
        if value == "Bearer bob":
            return bob
        raise ScanError("AUTH_REQUIRED", "Authentication required.")

    payload = io.BytesIO()
    with ZipFile(payload, "w", ZIP_DEFLATED) as entries:
        entries.writestr("package.json", '{"dependencies":{"demo":"1.0.0"}}')
        entries.writestr("index.js", "export const unused = 1;")
        entries.writestr("image.png", os.urandom(8192))
    assert len(payload.getvalue()) > 4096
    app = secured_app(store, authenticate, DockerAnalyzer("test", 5), [])
    params = {"ecosystem": "npm", "package": "demo", "old": "1.0.0", "new": "1.0.1"}
    route = "/v1/application-scans/zip"
    with TestClient(app) as client:
        headers = {"Content-Type": "application/zip"}
        content = payload.getvalue()
        assert (
            client.post(route, params=params, content=content, headers=headers).status_code == 401
        )
        alice_headers = {**headers, "Authorization": "Bearer alice"}
        response = client.post(route, params=params, content=content, headers=alice_headers)
        assert response.status_code == 201, response.text
        report = response.json()
        base = f"/v1/scans/{report['scan_id']}"
        assert client.get(f"{base}/report.json", headers=alice_headers).json() == report
        bob_headers = {"Authorization": "Bearer bob"}
        assert client.get(base, headers=bob_headers).status_code == 404
        assert client.get("/v1/scans", headers=bob_headers).json() == []
        response = client.post(route, params=params, content=content, headers=alice_headers)
        assert response.status_code == 429 and response.json()["code"] == "SCAN_QUOTA"
