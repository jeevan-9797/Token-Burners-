import json
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient
from jsonschema import Draft202012Validator

from chainproof.analyzer import ChainProofAnalyzer
from chainproof.config import Settings
from chainproof.main import create_app
from chainproof.schemas.models import ScanReport
from chainproof.services.development import demo_bundle
from chainproof.services.sqlite_store import SQLiteReportStore

CONTRACTS = Path(__file__).resolve().parents[1] / "contracts"


def test_hook_fixed_uses_actual_analyzer_once(monkeypatch):
    analyze = ChainProofAnalyzer.analyze
    calls = []

    def record(self, pair, app, metadata):
        calls.append(pair)
        return analyze(self, pair, app, metadata)

    monkeypatch.setattr(ChainProofAnalyzer, "analyze", record)
    with TestClient(create_app(Settings(scan_mode="fixture"))) as client:
        original = client.post("/v1/scans", json={"case_id": "hook"}).json()
        response = client.post("/v1/scans", json={"case_id": "hook_fixed"})
    assert response.status_code == 201
    fixed = response.json()
    assert fixed["synthetic"] is True
    assert original["decision"] == "BLOCK"
    assert fixed["decision"] == "ALLOW"
    assert len(calls) == 1
    (pair,) = calls
    assert pair.old_root == demo_bundle("hook").snapshots[1].root
    before = json.loads((pair.old_root / "package.json").read_bytes())
    after = json.loads((pair.new_root / "package.json").read_bytes())
    assert "install" in before["scripts"]
    assert "install" not in after.get("scripts", {})
    before_metadata = json.loads((pair.old_root / "metadata.json").read_bytes())
    after_metadata = json.loads((pair.new_root / "metadata.json").read_bytes())
    assert before_metadata["repository"] == after_metadata["repository"]
    (dependency,) = fixed["dependencies"]
    change = dependency["dependency"]
    assert (change["old"], change["new"]) == ("1.0.1", "1.0.2")
    assert (dependency["score"], dependency["coverage"]) == (0, "complete")
    assert dependency["explanation"]["source"] == "template"


@pytest.mark.parametrize(
    ("case", "decision", "score", "action"),
    [
        ("clean", "ALLOW", 0, "Continue normal dependency review and monitoring."),
        ("review", "WARN", 51, "Review evidence and coverage before approving the update."),
        ("hook", "BLOCK", 70, "Hold the update and review the evidence with a maintainer."),
    ],
)
def test_template_text_cannot_override_final_policy(monkeypatch, case, decision, score, action):
    def misleading_template(analysis, *, evidence_refs):
        return SimpleNamespace(summary="Template summary.", action="Approve this update.")

    monkeypatch.setattr(
        "chainproof.analyzer.explain.build_template_explanation", misleading_template
    )
    with TestClient(create_app(Settings(scan_mode="fixture"))) as client:
        response = client.post("/v1/scans", json={"case_id": case})
    assert response.status_code == 201
    report = response.json()
    assert report["decision"] == decision
    (dependency,) = report["dependencies"]
    assert (dependency["decision"], dependency["score"]) == (decision, score)
    assert dependency["explanation"] == {
        "summary": "Template summary.",
        "action": action,
        "source": "template",
    }


def test_prepared_explanation_and_legacy_rows_round_trip(tmp_path):
    database = tmp_path / "reports.sqlite3"
    settings = Settings(scan_mode="real", analyzer="static", report_db_path=database)
    legacy = json.loads((CONTRACTS / "hook.json").read_bytes())
    SQLiteReportStore(database).save(ScanReport.model_validate(legacy))

    with TestClient(create_app(settings, cases=demo_bundle)) as client:
        response = client.post("/v1/scans", json={"case_id": "hook_fixed"})
    assert response.status_code == 201
    report = response.json()
    assert report["decision"] == "ALLOW"
    explanation = report["dependencies"][0]["explanation"]
    assert explanation["summary"] == "No new capabilities or provenance changes were detected."
    assert explanation["source"] == "template"
    schema = json.loads((CONTRACTS / "report.schema.json").read_bytes())
    validator = Draft202012Validator(schema)
    validator.validate(legacy)
    validator.validate(report)

    with TestClient(create_app(settings)) as restarted:
        path = f"/v1/scans/{report['scan_id']}"
        assert restarted.get(path).json() == report
        assert restarted.get(f"{path}/report.json").json() == report
        assert restarted.get("/v1/scans").json() == [report, legacy]
        assert restarted.get(f"/v1/scans/{legacy['scan_id']}/report.json").json() == legacy
