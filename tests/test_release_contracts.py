import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from jsonschema import Draft202012Validator
from pydantic import ValidationError

from chainproof.analyzer import ChainProofAnalyzer
from chainproof.config import Settings
from chainproof.main import create_app
from chainproof.schemas.models import AnalyzerResult, DependencyChange
from chainproof.services.development import InMemoryReportStore, demo_bundle
from chainproof.services.interfaces import AnalysisMetadata, ApplicationContext, ArtifactPair
from chainproof.services.scan import ScanService

ROOT = Path(__file__).resolve().parents[1]


def test_review_fixture_and_real_traced_call_agree():
    bundle = demo_bundle("review")
    assert bundle is not None and bundle.app_root is not None
    with TestClient(create_app(Settings(environment="test", scan_mode="fixture"))) as client:
        response = client.post("/v1/scans", json={"case_id": "review"})
    assert response.status_code == 201
    fixture = response.json()
    assert fixture["synthetic"] is True

    service = ScanService(ChainProofAnalyzer(), InMemoryReportStore())
    try:
        actual = service.scan_bundle(bundle)
        unknown = service.scan_bundle(bundle.model_copy(update={"app_root": None}))
    finally:
        service.close()
    contract = json.loads((ROOT / "contracts/review.json").read_bytes())
    actual_fields = actual.model_dump(mode="json")["dependencies"][0]
    mappings = actual_fields.pop("security_mappings")
    assert any(mapping["identifier"] == "A03:2025" for mapping in mappings)
    assert [actual_fields] == fixture["dependencies"]
    saved_fields = fixture["dependencies"][0].copy()
    assert saved_fields.pop("explanation")["source"] == "template"
    assert [saved_fields] == contract["dependencies"]
    dependency = actual.dependencies[0]
    assert dependency.coverage == "complete" and dependency.reachability == "call"
    assert dependency.factors.R == 100
    assert dependency.score == 51
    assert dependency.evidence[0].message.endswith(
        "app/main.py -> demo_lib.fetch -> urllib.request.urlopen"
    )
    untraced = unknown.dependencies[0]
    assert (untraced.reachability, untraced.factors.R) == ("unknown", 0)
    assert (untraced.coverage, untraced.score, unknown.decision) == ("partial", 31, "WARN")


@pytest.mark.parametrize("hook", ["install", "preinstall", "postinstall"])
def test_actual_lifecycle_name_is_available_in_evidence(tmp_path, hook):
    root = tmp_path / "new"
    root.mkdir()
    (root / "package.json").write_text(
        json.dumps({"name": "demo", "scripts": {hook: "echo fixture"}}, indent=2),
        encoding="utf-8",
    )
    dependency = DependencyChange(
        package_id="npm:demo",
        package="demo",
        ecosystem="npm",
        change="added",
        old=None,
        new="1.0.0",
    )
    analysis = ChainProofAnalyzer().analyze(
        ArtifactPair(dependency, None, root),
        ApplicationContext(),
        AnalysisMetadata(new={"repository": "example/repo", "maintainers": ["demo"]}),
    )
    evidence = next(item for item in analysis.evidence if item.path == "package.json")
    assert evidence.lifecycle_hook == hook
    assert evidence.message == f"new {hook} hook"
    assert analysis.reachability == "install" and analysis.factors.R == 100


@pytest.mark.parametrize(
    ("repository", "expected_p"),
    [
        (None, 0),
        ("example/old", 20),
    ],
)
def test_registry_provenance_gaps_are_disclosed_without_invented_changes(
    tmp_path, repository, expected_p
):
    roots = [tmp_path / name for name in ("old", "new")]
    for root in roots:
        root.mkdir()
        (root / "package.json").write_text('{"name":"demo"}', encoding="utf-8")
        (root / "metadata.json").write_text(
            '{"maintainers":["archive-controlled"], "repository":"archive-controlled"}',
            encoding="utf-8",
        )
    dependency = DependencyChange(
        package_id="npm:demo",
        package="demo",
        ecosystem="npm",
        change="upgrade",
        old="1.0.0",
        new="1.0.1",
    )
    analysis = ChainProofAnalyzer().analyze(
        ArtifactPair(dependency, *roots),
        ApplicationContext(),
        AnalysisMetadata(
            old={"repository": repository, "maintainers": ["alice"]},
            new={"repository": "example/new", "maintainers": None},
            registry_only=True,
        ),
    )
    assert analysis.coverage == "partial"
    assert analysis.factors.P == expected_p
    messages = {item.message for item in analysis.evidence}
    assert "registry maintainer metadata unavailable" in messages
    assert "maintainer change" not in messages
    assert ("repository change" in messages) == bool(expected_p)
    assert ("registry repository metadata unavailable" in messages) == (repository is None)


def test_json_schema_and_pydantic_reject_r100_when_reachability_unknown():
    schema = json.loads((ROOT / "contracts/analyzer.schema.json").read_bytes())
    payload = {
        "coverage": "partial",
        "reachability": "unknown",
        "evidence": [],
        "new_capabilities": ["NEW_NETWORK_ACCESS"],
        "factors": {"C": 60, "P": 0, "R": 100, "O": 0, "E": 100},
    }
    validator = Draft202012Validator(schema)
    assert not validator.is_valid(payload)
    with pytest.raises(ValidationError, match="R must be 0"):
        AnalyzerResult.model_validate(payload)
    payload["factors"]["R"] = 0
    assert validator.is_valid(payload)
    assert AnalyzerResult.model_validate(payload).factors.R == 0
