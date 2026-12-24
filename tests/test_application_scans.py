import io
import json
import shutil
import stat
from zipfile import ZIP_DEFLATED, ZipFile, ZipInfo

import pytest
from fastapi.testclient import TestClient
from test_registry_workflow import emulated_worker as emulated_worker
from test_registry_workflow import inert_registry as inert_registry
from test_registry_workflow import registry_settings as registry_settings

from chainproof.application import extract_application
from chainproof.config import Settings
from chainproof.main import create_app
from chainproof.registry.worker import analyze_inputs
from chainproof.schemas.models import AnalyzerResult
from chainproof.services.development import demo_bundle
from chainproof.services.scan import ScanError


def archive(files):
    target = io.BytesIO()
    with ZipFile(target, "w", ZIP_DEFLATED) as zipped:
        for name, content in files.items():
            zipped.writestr(name, content)
    return target.getvalue()


@pytest.mark.parametrize("name", ["../escape.py", "C:/app.py", "app\\file.py", "aux.py"])
def test_unsafe_paths(tmp_path, name):
    raw_name = ZipInfo(name.replace("\\", "/"))
    raw_name.filename = name
    with pytest.raises(ScanError, match="unsafe"):
        extract_application(archive({raw_name: "pass"}), tmp_path)
    assert not list(tmp_path.iterdir())


def test_application_archive_filters_and_limits(tmp_path):
    content = archive(
        {
            "app.py": "pass",
            ".env": "secret",
            "node_modules/other.js": "secret",
            "auth/credentials.py": "secret",
            "image.png": "binary",
        }
    )
    extract_application(content, tmp_path)
    assert [path.name for path in tmp_path.iterdir()] == ["app.py"]
    with pytest.raises(ScanError, match="limits"):
        extract_application(archive({"large.py": "x" * (1024 * 1024 + 1)}), tmp_path)
    link = ZipInfo("link.py")
    link.create_system = 3
    link.external_attr = (stat.S_IFLNK | 0o777) << 16
    with pytest.raises(ScanError, match="unsafe"):
        extract_application(archive({link: "../outside"}), tmp_path)


@pytest.mark.parametrize(
    ("consumer", "expected", "factor"),
    [
        ("from demo_lib import fetch\nfetch()\n", "confirmed_static", 100),
        ("import demo_lib\n", "no_detected_path", 50),
        ("__import__(input())\n", "unknown", 0),
    ],
)
def test_application_worker_context(tmp_path, consumer, expected, factor):
    bundle = demo_bundle("review")
    assert bundle is not None
    for name, snapshot in zip(("old", "new"), bundle.snapshots, strict=True):
        shutil.copytree(snapshot.root, tmp_path / name)
    app = tmp_path / "app"
    app.mkdir()
    (app / "src.py").write_text(consumer, encoding="utf-8")
    payload = {
        "dependency": {
            "package": "demo-lib",
            "package_id": "pypi:demo-lib",
            "ecosystem": "pypi",
            "change": "upgrade",
            "old": "1.0.0",
            "new": "1.1.0",
        },
        "has_old": True,
        "has_app": True,
        "application_reachability": True,
        "old_metadata": {"repository": "example/repo", "maintainers": ["demo"]},
        "new_metadata": {"repository": "example/repo", "maintainers": ["demo"]},
    }
    result = AnalyzerResult.model_validate_json(
        analyze_inputs(json.dumps(payload).encode(), tmp_path)
    )
    assert result.application_reachability.status == expected
    assert result.factors.R == factor
    if expected == "confirmed_static":
        (path,) = result.application_reachability.paths
        assert (path.consumer.path, path.consumer.line, path.affected_function) == (
            "src.py",
            2,
            "fetch",
        )
    assert all(" via " not in item.message for item in result.evidence)


def test_zip_api_validates_selection_and_limits(tmp_path, monkeypatch):
    settings = Settings(
        _env_file=None,
        scan_mode="real",
        analyzer="disabled",
        report_store="sqlite",
        report_db_path=tmp_path / "reports.db",
        registry_enabled=True,
    )
    app = create_app(settings)
    params = {"ecosystem": "pypi", "package": "six", "old": "1.16.0", "new": "1.17.0"}
    request_options = {"params": params, "headers": {"Content-Type": "application/zip"}}
    captured = []

    def verify_bundle(bundle):
        assert bundle.application_source.manifest == "requirements.txt"
        assert sorted(path.name for path in bundle.app_root.iterdir()) == [
            "app.py",
            "requirements.txt",
        ]
        captured.append(bundle.app_root)
        raise ScanError("DOCKER_UNAVAILABLE", "Test unavailable Docker adapter.")

    monkeypatch.setattr(app.state.registry_workflow, "scan", verify_bundle)
    with TestClient(app) as client:
        path = "/v1/application-scans/zip"
        assert client.post(path, params=params, content=b"x").status_code == 415
        assert client.post(path, content=b"x", **request_options).status_code == 422
        assert client.post(path, content=b"x" * (2**21 + 1), **request_options).status_code == 413
        wrong_pin = archive({"requirements.txt": "six==1.12.0\n"})
        assert client.post(path, content=wrong_pin, **request_options).json()["code"] == (
            "APPLICATION_VERSION_UNVERIFIED"
        )
        accepted = archive({"requirements.txt": "six==1.16.0\n", "app.py": "import six"})
        extra = client.post(
            path,
            params={**params, "path": "application-scans/zip"},
            headers=request_options["headers"],
            content=accepted,
        )
        assert extra.status_code == 422
        assert extra.json()["details"][0]["location"] == ["query", "path"]
        response = client.post(path, content=accepted, **request_options)
        assert response.status_code == 503
        assert response.json()["code"] == "DOCKER_UNAVAILABLE"
    assert len(captured) == 1 and not captured[0].exists()


def test_application_registry_report_preserves_install_risk_and_history(
    registry_settings, inert_registry, emulated_worker
):
    content = archive(
        {"package.json": '{"devDependencies":{"demo":"1.0.0"}}', "index.js": "const x = 1;"}
    )
    params = {"ecosystem": "npm", "package": "demo", "old": "1.0.0", "new": "1.0.1"}
    with TestClient(create_app(registry_settings)) as client:
        response = client.post(
            "/v1/application-scans/zip",
            params=params,
            content=content,
            headers={"Content-Type": "application/zip"},
        )
        assert response.status_code == 201, response.text
        report = response.json()
        assert report["decision"] == "BLOCK"
        (dependency,) = report["dependencies"]
        assert dependency["factors"]["R"] == dependency["factors"]["E"] == 100
        assert dependency["application_reachability"]["status"] == "install"
        assert dependency["application_reachability"]["paths"] == []
    with TestClient(create_app(registry_settings)) as client:
        path = f"/v1/scans/{report['scan_id']}"
        assert client.get(path).json() == client.get(f"{path}/report.json").json() == report
        assert client.get("/v1/scans").json() == [report]


def test_github_scan_checks_exact_public_revision(
    registry_settings, inert_registry, emulated_worker, monkeypatch
):
    from chainproof.registry.http import RegistryHTTP

    commit = "a" * 40
    original = RegistryHTTP.get
    called = []

    def get(self, url, hosts, sink, limit, *, allow_redirects=True):
        if not any(host.endswith("github.com") for host in hosts):
            return original(self, url, hosts, sink, limit)
        assert not allow_redirects
        called.append(url)
        sink.seek(0)
        sink.truncate()
        if url == "https://api.github.com/repos/team/project":
            sink.write(b'{"private":false}')
        elif url == f"https://api.github.com/repos/team/project/git/commits/{commit}":
            sink.write(json.dumps({"sha": commit}).encode())
        else:
            assert url == f"https://codeload.github.com/team/project/zip/{commit}"
            sink.write(
                archive({f"project-{commit}/package.json": '{"dependencies":{"demo":"1.0.0"}}'})
            )

    monkeypatch.setattr(RegistryHTTP, "get", get)
    with TestClient(create_app(registry_settings)) as client:
        path = "/v1/application-scans/github"
        body = {
            "owner": "team",
            "repository": "project",
            "commit": commit,
            "ecosystem": "npm",
            "package": "demo",
            "old": "1.0.0",
            "new": "1.0.1",
        }
        assert client.post(path, json={**body, "commit": "main"}).status_code == 422
        assert client.post(path, json={**body, "repository": "../../project"}).status_code == 422
        assert not called
        response = client.post(path, json=body)
        assert response.status_code == 201, response.text
        assert response.json()["application_source"] == {
            "kind": "github",
            "manifest": "package.json",
            "commit": commit,
        }
        assert len(called) == 3
