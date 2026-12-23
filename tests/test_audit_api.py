from concurrent.futures import ThreadPoolExecutor

from fastapi.testclient import TestClient
from jsonschema import Draft202012Validator

from chainproof.config import Settings
from chainproof.main import create_app


def test_published_openapi_matches_actual_http_responses(tmp_path):
    settings = Settings(
        scan_mode="real",
        analyzer="static",
        demo_cases_enabled=True,
        registry_enabled=False,
        report_db_path=tmp_path / "audit.sqlite3",
        _env_file=None,
    )
    with TestClient(create_app(settings)) as client:
        spec = client.get("/openapi.json").json()
        for path in ("/docs", "/redoc"):
            assert client.get(path).status_code == 200

        def validate(response, route, method, status):
            assert response.status_code == status, response.text
            media = response.headers["content-type"].split(";")[0]
            content = spec["paths"][route][method]["responses"][str(status)]["content"]
            schema = content[media]["schema"]
            body = response.text if media == "text/markdown" else response.json()
            Draft202012Validator({**schema, "components": spec["components"]}).validate(body)
            return body

        validate(client.get("/health"), "/health", "get", 200)
        cases = ("clean", "review", "hook", "hook_fixed")
        with ThreadPoolExecutor(max_workers=len(cases)) as pool:
            responses = list(
                pool.map(lambda id: client.post("/v1/scans", json={"case_id": id}), cases)
            )
        reports = [validate(response, "/v1/scans", "post", 201) for response in responses]
        assert len({report["scan_id"] for report in reports}) == len(cases)
        assert {report["case_id"]: report["decision"] for report in reports} == {
            "clean": "ALLOW",
            "review": "WARN",
            "hook": "BLOCK",
            "hook_fixed": "ALLOW",
        }
        history = validate(client.get("/v1/scans"), "/v1/scans", "get", 200)
        assert {item["scan_id"] for item in history} == {item["scan_id"] for item in reports}
        for report in reports:
            route = "/v1/scans/{id}"
            url = f"/v1/scans/{report['scan_id']}"
            assert validate(client.get(url), route, "get", 200) == report
            assert (
                validate(client.get(url + "/report.json"), route + "/report.json", "get", 200)
                == report
            )
            sarif = validate(client.get(url + "/report.sarif"), route + "/report.sarif", "get", 200)
            assert sarif["runs"][0]["properties"]["scanId"] == report["scan_id"]
            comment = validate(client.get(url + "/comment.md"), route + "/comment.md", "get", 200)
            assert f"ChainProof scan — {report['decision']}" in comment
        for suffix in ("", "/report.json", "/report.sarif", "/comment.md"):
            validate(
                client.get("/v1/scans/missing" + suffix), "/v1/scans/{id}" + suffix, "get", 404
            )
        for kwargs in ({}, {"content": "{"}, {"json": {"case_id": "nonexistent"}}):
            validate(client.post("/v1/scans", **kwargs), "/v1/scans", "post", 422)
        validate(client.get("/v1/scans?limit=0"), "/v1/scans", "get", 422)
        validate(client.post("/v1/registry-scans", json={}), "/v1/registry-scans", "post", 422)
        disabled = client.post(
            "/v1/registry-scans", json={"ecosystem": "npm", "package": "is-number", "new": "7.0.0"}
        )
        assert validate(disabled, "/v1/registry-scans", "post", 503)["code"] == "REGISTRY_DISABLED"
        assert client.get("/v1/scans").json() == history
