import json
import shutil

import pytest
from fastapi.testclient import TestClient

from chainproof.config import Settings
from chainproof.main import create_app
from chainproof.services.development import demo_bundle

DEMO_RESULTS = [
    ("clean", 0, "ALLOW"),
    ("review", 51, "WARN"),
    ("hook", 70, "BLOCK"),
    ("hook_fixed", 0, "ALLOW"),
]


@pytest.fixture
def settings(tmp_path):
    return Settings(
        scan_mode="real",
        analyzer="static",
        report_store="sqlite",
        report_db_path=tmp_path / "reports.sqlite3",
        case_dir=tmp_path / "catalog",
        demo_cases_enabled=True,
    )


@pytest.mark.parametrize(("case_id", "score", "decision"), DEMO_RESULTS)
def test_real_packaged_cases_use_actual_analysis(settings, monkeypatch, case_id, score, decision):
    def reject_fixture(*args, **kwargs):
        pytest.fail("Real mode must analyze the packaged snapshots")

    monkeypatch.setattr("chainproof.services.development.FixtureAnalyzer.analyze", reject_fixture)
    with TestClient(create_app(settings)) as client:
        response = client.post("/v1/scans", json={"case_id": case_id})
        assert response.status_code == 201
        report = response.json()
        assert report["synthetic"] is False and "source_mode" not in report
        assert report["decision"] == decision
        (dependency,) = report["dependencies"]
        assert dependency["score"] == score
        assert dependency["explanation"]["source"] == "template"
        if case_id == "review":
            assert dependency["reachability"] == "call"
            assert dependency["evidence"][0]["path"] == "demo_lib/client.py"
        elif case_id == "hook":
            assert any(item.get("lifecycle_hook") == "install" for item in dependency["evidence"])
        elif case_id == "hook_fixed":
            change = dependency["dependency"]
            assert (change["old"], change["new"]) == ("1.0.1", "1.0.2")
        url = f"/v1/scans/{report['scan_id']}"
        assert client.get(f"{url}/report.json").json() == report
        assert client.get(f"{url}/report.sarif").status_code == 200
        assert "Source: prepared local snapshots." in client.get(f"{url}/comment.md").text


def test_packaged_cases_are_disabled_by_default(settings, monkeypatch):
    monkeypatch.delenv("CHAINPROOF_DEMO_CASES_ENABLED", raising=False)
    assert Settings(_env_file=None).demo_cases_enabled is False
    with TestClient(
        create_app(settings.model_copy(update={"demo_cases_enabled": False}))
    ) as client:
        response = client.post("/v1/scans", json={"case_id": "clean"})
        assert response.status_code == 422
        assert response.json()["code"] == "UNKNOWN_CASE"


def test_unknown_case_with_packaged_catalog_enabled(settings):
    with TestClient(create_app(settings)) as client:
        response = client.post("/v1/scans", json={"case_id": "unknown_case"})
        assert response.status_code == 422
        assert response.json()["code"] == "UNKNOWN_CASE"
        assert client.get("/v1/scans").json() == []


@pytest.mark.parametrize("case_id", ["custom", "clean"])
def test_local_case_provider_precedes_packaged_cases(settings, case_id):
    bundle = demo_bundle("hook")
    assert bundle is not None and settings.case_dir is not None
    directory = settings.case_dir / case_id
    directory.mkdir(parents=True)
    descriptor = bundle.model_dump(mode="json")
    descriptor["case_id"] = case_id
    for snapshot, name in zip(descriptor["snapshots"], ("base", "head"), strict=True):
        shutil.copytree(snapshot["root"], directory / name)
        snapshot["root"] = name
    (directory / "bundle.json").write_text(json.dumps(descriptor), encoding="utf-8")
    with TestClient(create_app(settings)) as client:
        response = client.post("/v1/scans", json={"case_id": case_id})
        assert response.status_code == 201
        assert response.json()["decision"] == "BLOCK"
        assert response.json()["dependencies"][0]["score"] == 70
        assert client.post("/v1/scans", json={"case_id": "review"}).json()["decision"] == "WARN"


def test_invalid_local_alias_is_not_hidden_by_packaged_case(settings):
    assert settings.case_dir is not None
    directory = settings.case_dir / "clean"
    directory.mkdir(parents=True)
    (directory / "bundle.json").write_text("{invalid", encoding="utf-8")
    with TestClient(create_app(settings)) as client:
        response = client.post("/v1/scans", json={"case_id": "clean"})
        assert response.status_code == 422
        assert response.json()["code"] == "INVALID_BUNDLE"
        assert client.get("/v1/scans").json() == []


def test_explicit_case_provider_replaces_configured_catalog(settings):
    def injected(case_id):
        if case_id == "custom":
            bundle = demo_bundle("clean")
            assert bundle is not None
            return bundle.model_copy(update={"case_id": case_id})
        return None

    with TestClient(create_app(settings, cases=injected)) as client:
        assert client.post("/v1/scans", json={"case_id": "custom"}).status_code == 201
        response = client.post("/v1/scans", json={"case_id": "clean"})
        assert response.status_code == 422
        assert response.json()["code"] == "UNKNOWN_CASE"


def test_fixture_mode_remains_synthetic_even_when_both_options_enabled(settings):
    fixture_settings = settings.model_copy(
        update={"scan_mode": "fixture", "registry_enabled": True}
    )
    with TestClient(create_app(fixture_settings)) as client:
        for case_id, score, decision in DEMO_RESULTS:
            response = client.post("/v1/scans", json={"case_id": case_id})
            assert response.status_code == 201
            assert response.json()["synthetic"] is True
            assert response.json()["decision"] == decision
            assert response.json()["dependencies"][0]["score"] == score
        assert len(client.get("/v1/scans").json()) == 4
        response = client.post(
            "/v1/registry-scans", json={"ecosystem": "pypi", "package": "six", "new": "1.17.0"}
        )
        assert response.status_code == 503
        assert response.json()["code"] == "REGISTRY_DISABLED"
    assert not settings.report_db_path.exists()
