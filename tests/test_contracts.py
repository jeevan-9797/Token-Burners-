import json
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator
from pydantic import ValidationError

from chainproof.cli import contract_documents
from chainproof.schemas.models import AnalyzerResult, DependencyChange, ScanReport

CONTRACTS = Path(__file__).resolve().parents[1] / "contracts"


def read_contract(name: str) -> dict:
    return json.loads((CONTRACTS / name).read_text(encoding="utf-8"))


@pytest.mark.parametrize(
    ("case_id", "score", "decision"),
    [("hook", 70, "BLOCK"), ("clean", 0, "ALLOW"), ("review", 51, "WARN")],
)
def test_synthetic_report(case_id, score, decision):
    payload = read_contract(f"{case_id}.json")
    Draft202012Validator(read_contract("report.schema.json")).validate(payload)
    report = ScanReport.model_validate(payload)
    assert report.model_dump(mode="json") == payload
    assert report.synthetic is True
    assert report.case_id == case_id
    assert report.decision == decision
    assert len(report.dependencies) == 1
    assert report.dependencies[0].score == score
    assert report.dependencies[0].decision == decision


def test_hook_exact_values():
    dependency = read_contract("hook.json")["dependencies"][0]
    change = dependency["dependency"]
    assert (change["package"], change["ecosystem"], change["old"], change["new"]) == (
        "demo-lib",
        "npm",
        "1.0.0",
        "1.0.1",
    )
    assert (dependency["coverage"], dependency["reachability"]) == ("complete", "install")
    assert dependency["factors"] == {"C": 100, "P": 20, "R": 100, "O": 0, "E": 100}
    assert dependency["reasons"] == ["HIGH_SCORE", "NEW_HOOK"]
    assert dependency["evidence"] == [
        {
            "path": "package.json",
            "line": 5,
            "message": "new install hook",
            "lifecycle_hook": "install",
        },
        {"path": "metadata.json", "line": 3, "message": "repository change"},
    ]


def test_npm_nested_instances_and_nullable_old_version():
    original = read_contract("hook.json")["dependencies"][0]["dependency"]
    root = DependencyChange.model_validate(original)
    nested = DependencyChange.model_validate(
        {
            **original,
            "install_path": "node_modules/parent/node_modules/demo-lib",
            "change": "added",
            "old": None,
        }
    )
    assert nested.package_id == root.package_id
    assert nested.install_path != root.install_path
    assert nested.old is None


@pytest.mark.parametrize(
    "updates",
    [
        {"change": "added"},
        {"old": None},
        {"old": "1.0.1"},
        {"package_id": "pypi:demo-lib"},
        {"ecosystem": "pypi", "package_id": "pypi:demo-lib"},
    ],
)
def test_invalid_dependency_change(updates):
    original = read_contract("hook.json")["dependencies"][0]["dependency"]
    with pytest.raises(ValidationError):
        DependencyChange.model_validate({**original, **updates})


def test_analyzer_schema_round_trip_and_rejects_invalid_coverage():
    payload = {
        "coverage": "partial",
        "reachability": "unknown",
        "new_capabilities": ["NEW_HOOK"],
        "evidence": [{"path": "package.json", "line": None, "message": "new install hook"}],
    }
    schema = read_contract("analyzer.schema.json")
    Draft202012Validator.check_schema(schema)
    validator = Draft202012Validator(schema)
    validator.validate(payload)
    assert (
        AnalyzerResult.model_validate(payload).model_dump(mode="json", exclude_unset=True)
        == payload
    )
    assert not validator.is_valid({**payload, "coverage": "invalid"})


def test_generated_contracts_are_current():
    for name, document in contract_documents().items():
        assert document == read_contract(name)
