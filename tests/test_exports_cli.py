import json
import subprocess
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from jsonschema import Draft202012Validator

from chainproof.config import Settings
from chainproof.exports import markdown_comment, sarif_report
from chainproof.main import create_app
from chainproof.schemas.models import Evidence, ScanReport

ROOT = Path(__file__).resolve().parents[1]


def scan_cli(bundle, output):
    return subprocess.run(
        [sys.executable, "-m", "chainproof", "scan", "--bundle", str(bundle), "--out", str(output)],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
        timeout=20,
    )


@pytest.mark.parametrize(
    ("case_id", "code", "decision"),
    [
        ("clean", 0, "ALLOW"),
        ("review", 0, "WARN"),
        ("hook", 1, "BLOCK"),
    ],
)
def test_cli_artifacts_and_api_agree(case_id, code, decision, tmp_path):
    result = scan_cli(ROOT / "cases" / case_id, tmp_path)
    assert result.returncode == code, result.stderr
    assert "Synthetic scan" in result.stdout
    assert ("Human review required." in result.stdout) == (decision == "WARN")
    assert {file.name for file in tmp_path.iterdir()} == {
        "report.json",
        "report.sarif",
        "comment.md",
    }
    payload = json.loads((tmp_path / "report.json").read_bytes())
    schema = json.loads((ROOT / "contracts/report.schema.json").read_bytes())
    Draft202012Validator(schema).validate(payload)
    assert payload["decision"] == decision
    assert payload["synthetic"] is True
    sarif = json.loads((tmp_path / "report.sarif").read_bytes())
    assert sarif["version"] == "2.1.0"
    run = sarif["runs"][0]
    assert run["tool"]["driver"]["name"] == "ChainProof"
    assert run["properties"]["synthetic"] is True
    assert run["properties"]["scanId"] == payload["scan_id"]
    assert [item["level"] for item in run["results"]] == {
        "ALLOW": [],
        "WARN": ["warning"],
        "BLOCK": ["error"],
    }[decision]
    comment = (tmp_path / "comment.md").read_text(encoding="utf-8")
    assert decision in comment
    assert "Synthetic demonstration" in comment
    with TestClient(create_app(Settings(environment="test", scan_mode="fixture"))) as client:
        response = client.post("/v1/scans", json={"case_id": case_id})
        assert response.status_code == 201
    api = response.json()
    assert payload.pop("scan_id") != api.pop("scan_id")
    assert payload == api


def test_cli_failure_has_exit_two_and_no_artifacts(tmp_path):
    output = tmp_path / "out"
    result = scan_cli(tmp_path / "missing", output)
    assert result.returncode == 2
    assert "INVALID_BUNDLE" in result.stderr
    assert not output.exists()


def test_cli_never_substitutes_fixtures_for_real_bundle(tmp_path):
    (tmp_path / "bundle.json").write_text(
        json.dumps(
            {
                "case_id": "hook",
                "ecosystem": "npm",
                "base_manifest": "",
                "head_manifest": "",
            }
        )
    )
    output = tmp_path / "out"
    result = scan_cli(tmp_path, output)
    assert result.returncode == 2
    assert "ANALYZER_UNAVAILABLE" in result.stderr
    assert not output.exists()


def test_exporters_treat_metadata_as_text_and_reject_unsafe_locations():
    report = ScanReport.model_validate_json((ROOT / "contracts/hook.json").read_bytes())
    item = report.dependencies[0]
    item.dependency.package_id = "npm:[click](javascript:bad)<script>@team\n#"
    item.reasons = ["[link](https://example.invalid)<img>"]
    item.evidence = [
        Evidence(path=path, line=5, message="sample")
        for path in ("../private", "https://example.invalid", "C:/private", "dir/safe file.py")
    ]
    markdown = markdown_comment(report)
    assert "<script>" not in markdown and "<img>" not in markdown
    assert "[click](" not in markdown and "@team" not in markdown and "\n#" not in markdown[1:]
    result = sarif_report(report)["runs"][0]["results"][0]
    assert "markdown" not in result["message"]
    assert result["locations"] == [
        {
            "physicalLocation": {
                "artifactLocation": {"uri": "dir/safe%20file.py"},
                "region": {"startLine": 5},
            }
        }
    ]
