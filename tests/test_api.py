import json

import pytest
from fastapi.testclient import TestClient

from chainproof.config import Settings
from chainproof.main import create_app
from chainproof.schemas.models import ErrorResponse, ScanReport
from chainproof.services.development import FixtureAnalyzer, InMemoryReportStore, demo_bundle


@pytest.fixture
def client():
    with TestClient(create_app(Settings(environment="test", scan_mode="real"))) as test_client:
        yield test_client


@pytest.fixture
def fixture_client():
    with TestClient(create_app(Settings(environment="test", scan_mode="fixture"))) as test_client:
        yield test_client


def test_startup_and_health(capsys):
    with TestClient(create_app(Settings(environment="test"))) as client:
        response = client.get("/health")
        assert response.status_code == 200
        assert response.json() == {"status": "ok"}
    logs = [json.loads(line) for line in capsys.readouterr().err.splitlines()]
    assert [entry["event"] for entry in logs] == ["startup", "shutdown"]
    assert all(entry["environment"] == "test" and entry["level"] == "INFO" for entry in logs)


def test_settings_environment_overrides_dotenv(monkeypatch, tmp_path):
    dotenv = tmp_path / ".env"
    dotenv.write_text("CHAINPROOF_ENVIRONMENT=production\nCHAINPROOF_LOG_LEVEL=WARNING\n")
    monkeypatch.setenv("CHAINPROOF_LOG_LEVEL", "DEBUG")
    monkeypatch.delenv("CHAINPROOF_ENVIRONMENT", raising=False)
    settings = Settings(_env_file=dotenv)
    assert settings.environment == "production"
    assert settings.log_level == "DEBUG"


def test_swagger_and_openapi(client):
    docs = client.get("/docs")
    assert docs.status_code == 200
    assert "SwaggerUIBundle" in docs.text
    spec = client.get("/openapi.json").json()
    assert spec == client.app.openapi()
    paths = spec["paths"]
    assert set(paths) == {
        "/health",
        "/v1/application-scans/github",
        "/v1/application-scans/zip",
        "/v1/registry-scans",
        "/v1/scans",
        "/v1/scans/{id}",
        "/v1/scans/{id}/report.json",
        "/v1/scans/{id}/report.sarif",
        "/v1/scans/{id}/comment.md",
    }
    scan_post = paths["/v1/scans"]["post"]
    assert "201" in scan_post["responses"]
    assert scan_post["responses"]["422"]["content"]["application/json"]["schema"] == {
        "$ref": "#/components/schemas/ErrorResponse"
    }
    assert set(paths["/v1/scans/{id}/report.sarif"]["get"]["responses"]["200"]["content"]) == {
        "application/sarif+json"
    }
    assert set(paths["/v1/scans/{id}/comment.md"]["get"]["responses"]["200"]["content"]) == {
        "text/markdown"
    }


@pytest.mark.parametrize(
    ("method", "path", "body"),
    [
        ("POST", "/v1/scans", {"case_id": "hook"}),
        ("GET", "/v1/scans", None),
        ("GET", "/v1/scans/synthetic-hook", None),
        ("GET", "/v1/scans/synthetic-hook/report.json", None),
        ("GET", "/v1/scans/synthetic-hook/report.sarif", None),
        ("GET", "/v1/scans/synthetic-hook/comment.md", None),
    ],
)
def test_scan_routes_unavailable(client, method, path, body):
    response = client.request(method, path, json=body)
    assert response.status_code == 503
    error = ErrorResponse.model_validate(response.json())
    assert error.code == ("ANALYZER_UNAVAILABLE" if method == "POST" else "STORE_UNAVAILABLE")
    assert "dependencies" not in response.json()


def test_validation_error(client):
    response = client.post("/v1/scans", json={"case_id": "INVALID CASE"})
    assert response.status_code == 422
    error = ErrorResponse.model_validate(response.json())
    assert error.code == "VALIDATION_ERROR"
    assert error.details[0].location == ["body", "case_id"]


@pytest.mark.parametrize("limit", [0, 101])
def test_invalid_list_limit(client, limit):
    response = client.get("/v1/scans", params={"limit": limit})
    assert response.status_code == 422
    error = ErrorResponse.model_validate(response.json())
    assert error.details[0].location == ["query", "limit"]


def test_framework_http_error(client):
    response = client.post("/health")
    assert response.status_code == 405
    assert response.headers["allow"] == "GET"
    assert ErrorResponse.model_validate(response.json()).code == "HTTP_405"


def test_unexpected_error_has_generic_response():
    app = create_app(Settings(environment="test"))

    @app.get("/failure")
    async def fail():
        raise RuntimeError("private exception details")

    with TestClient(app, raise_server_exceptions=False) as client:
        response = client.get("/failure")
    assert response.status_code == 500
    assert ErrorResponse.model_validate(response.json()).code == "INTERNAL_ERROR"
    assert "private exception details" not in response.text


def test_fixture_create_retrieve_history_and_downloads(fixture_client):
    clean = fixture_client.post("/v1/scans", json={"case_id": "clean"})
    response = fixture_client.post("/v1/scans", json={"case_id": "hook"})
    assert clean.status_code == response.status_code == 201
    report = ScanReport.model_validate(response.json())
    assert report.synthetic and report.decision == "BLOCK"
    base = f"/v1/scans/{report.scan_id}"
    assert fixture_client.get(base).json() == response.json()
    assert fixture_client.get("/v1/scans", params={"limit": 1}).json() == [response.json()]

    download = fixture_client.get(f"{base}/report.json")
    assert download.status_code == 200
    assert download.json() == response.json()
    assert download.headers["content-disposition"] == 'attachment; filename="report.json"'
    sarif = fixture_client.get(f"{base}/report.sarif")
    assert sarif.status_code == 200
    assert sarif.headers["content-type"] == "application/sarif+json"
    assert sarif.json()["runs"][0]["properties"]["scanId"] == report.scan_id
    markdown = fixture_client.get(f"{base}/comment.md")
    assert markdown.status_code == 200
    assert markdown.headers["content-type"].startswith("text/markdown")
    assert "Synthetic demonstration" in markdown.text


@pytest.mark.parametrize(
    ("suffix", "kind"),
    [
        ("", "id"),
        ("/report.json", "json"),
        ("/report.sarif", "sarif"),
        ("/comment.md", "markdown"),
    ],
)
def test_missing_scan_and_exports(fixture_client, suffix, kind):
    response = fixture_client.get(f"/v1/scans/unknown{suffix}")
    assert response.status_code == 404, kind
    assert ErrorResponse.model_validate(response.json()).code == "SCAN_NOT_FOUND"


def test_unknown_case_and_request_cannot_switch_modes(fixture_client):
    response = fixture_client.post("/v1/scans", json={"case_id": "unknown"})
    assert response.status_code == 422
    assert ErrorResponse.model_validate(response.json()).code == "UNKNOWN_CASE"
    response = fixture_client.post("/v1/scans", json={"case_id": "hook", "mode": "real"})
    assert response.status_code == 422
    assert ErrorResponse.model_validate(response.json()).code == "VALIDATION_ERROR"


def test_real_mode_requires_case_provider():
    app = create_app(
        Settings(environment="test", scan_mode="real"),
        analyzer=FixtureAnalyzer(),
        store=InMemoryReportStore(),
    )
    with TestClient(app) as client:
        response = client.post("/v1/scans", json={"case_id": "hook"})
    assert response.status_code == 503
    assert ErrorResponse.model_validate(response.json()).code == "CASE_PROVIDER_UNAVAILABLE"


def test_real_mode_uses_injected_adapters(tmp_path):
    from chainproof.schemas.models import AnalyzerResult, RiskFactors
    from chainproof.services.scan import ScanBundle, SourceSnapshot

    class Analyzer:
        def analyze(self, pair, app, metadata):
            assert pair.old_root is None
            assert pair.new_root == tmp_path
            assert metadata.new == {"origin": "test catalog"}
            return AnalyzerResult(
                coverage="complete",
                reachability="none",
                new_capabilities=[],
                evidence=[],
                factors=RiskFactors(C=0, P=0, R=0, O=0, E=0),
            )

    bundle = ScanBundle(
        case_id="internal",
        ecosystem="pypi",
        base_manifest="",
        head_manifest="demo==2",
        snapshots=(
            SourceSnapshot(
                package_id="pypi:demo",
                version="2",
                root=tmp_path,
                metadata={"origin": "test catalog"},
            ),
        ),
    )
    store = InMemoryReportStore()
    app = create_app(
        Settings(environment="test", scan_mode="real"),
        analyzer=Analyzer(),
        store=store,
        cases=lambda case_id: bundle if case_id == "internal" else None,
    )
    with TestClient(app) as client:
        response = client.post("/v1/scans", json={"case_id": "internal"})
        assert response.status_code == 201
        report = ScanReport.model_validate(response.json())
        assert report.synthetic is False
        assert report.decision == "ALLOW"
        assert store.get(report.scan_id) == report


@pytest.mark.parametrize(
    ("failure", "status", "code"),
    [(TimeoutError(), 504, "ANALYSIS_TIMEOUT"), (RuntimeError(), 500, "ANALYZER_FAILED")],
)
def test_injected_analyzer_errors_are_explicit(failure, status, code):
    class FailingAnalyzer:
        def analyze(self, pair, app, metadata):
            raise failure

    app = create_app(
        Settings(environment="test", scan_mode="real"),
        analyzer=FailingAnalyzer(),
        store=InMemoryReportStore(),
        cases=demo_bundle,
    )
    with TestClient(app) as client:
        response = client.post("/v1/scans", json={"case_id": "hook"})
        assert client.get("/v1/scans").json() == []
    assert response.status_code == status
    assert ErrorResponse.model_validate(response.json()).code == code


def test_cors_allows_configured_frontend(monkeypatch):
    monkeypatch.setenv("CHAINPROOF_CORS_ORIGINS", '["http://localhost:3000"]')
    with TestClient(create_app(Settings(environment="test"))) as client:
        response = client.options(
            "/v1/scans",
            headers={
                "Origin": "http://localhost:3000",
                "Access-Control-Request-Method": "POST",
                "Access-Control-Request-Headers": "content-type",
            },
        )
        denied = client.get("/health", headers={"Origin": "https://example.invalid"})
    assert response.status_code == 200
    assert response.headers["access-control-allow-origin"] == "http://localhost:3000"
    assert "access-control-allow-origin" not in denied.headers
