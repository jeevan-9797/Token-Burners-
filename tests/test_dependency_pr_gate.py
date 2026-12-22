import json
import runpy
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
verdict = runpy.run_path(str(ROOT / "scripts/scan_dependency_pr.py"))["verdict"]


@pytest.mark.parametrize(("decision", "exit_code"), [("ALLOW", 0), ("WARN", 0), ("BLOCK", 1)])
def test_gate_distinguishes_completed_policy_decisions(tmp_path, decision, exit_code):
    report = {
        "schema_version": "1.0",
        "scan_id": "ci-fixture",
        "case_id": "registry",
        "synthetic": False,
        "source_mode": "registry",
        "coverage": "complete",
        "decision": decision,
        "dependencies": [],
    }
    (tmp_path / "report.json").write_text(json.dumps(report), encoding="utf-8")
    (tmp_path / "report.sarif").touch()
    (tmp_path / "comment.md").touch()
    assert verdict(exit_code, tmp_path) == decision
    with pytest.raises(ValueError, match="disagrees"):
        verdict(1 - exit_code, tmp_path)


@pytest.mark.parametrize(("exit_code", "error"), [(0, "missing scan artifact"), (2, "scan failed")])
def test_gate_rejects_technical_failures_and_missing_reports(tmp_path, exit_code, error):
    with pytest.raises(ValueError, match=error):
        verdict(exit_code, tmp_path)


def test_gate_rejects_implicit_fixture_fallback(tmp_path):
    (tmp_path / "report.json").write_bytes((ROOT / "contracts/clean.json").read_bytes())
    (tmp_path / "report.sarif").touch()
    (tmp_path / "comment.md").touch()
    with pytest.raises(ValueError, match="expected a real registry report"):
        verdict(0, tmp_path)
