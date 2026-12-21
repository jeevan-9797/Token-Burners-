import json

import pytest
from fastapi.testclient import TestClient

from chainproof.config import Settings
from chainproof.main import create_app
from chainproof.schemas.models import ErrorResponse


@pytest.fixture
def client():
    with TestClient(create_app(Settings(environment="test"))) as test_client:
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
    assert response.status_code == 501
    assert ErrorResponse.model_validate(response.json()).code == "NOT_IMPLEMENTED"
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
