import json
from pathlib import Path

import pytest
from pydantic import ValidationError

from chainproof.analyzer import (
    AnalysisMetadata,
    AnalyzerInput,
    AnalyzerResult,
    ApplicationContext,
    ArtifactPair,
    Capability,
    ChainProofAnalyzer,
    Change,
    Coverage,
    DependencyChange,
    Ecosystem,
    EvidenceItem,
    EvidenceObservation,
    Factors,
    Reachability,
    analyze,
)
from chainproof.policy import build_dependency_report
from chainproof.schemas.models import AnalyzerResult as SchemaAnalyzerResult

REPO_ROOT = Path(__file__).resolve().parents[2]
CONTRACTS_DIR = REPO_ROOT / "contracts"
DEMO_CASES_DIR = REPO_ROOT / "chainproof" / "services" / "demo_cases"


def _read_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def test_hook_example_serialization_and_contract_alignment():
    e1 = EvidenceObservation(
        id="e1",
        kind="hook",
        file="package.json",
        line=5,
        path=("package.json", "scripts", "install"),
        delta="added",
        message="new install hook",
        lifecycle_hook="install",
    ).to_evidence_item()
    e2 = EvidenceObservation(
        id="e2",
        kind="repo_change",
        file="metadata.json",
        line=3,
        path=("repository",),
        delta="changed",
        message="repository change",
    ).to_evidence_item()

    result = AnalyzerResult(
        coverage=Coverage.COMPLETE,
        reachability=Reachability.INSTALL,
        new_capabilities=[Capability.NEW_HOOK],
        factors=Factors(C=100, P=20, R=100, O=0, E=100),
        evidence=[e1, e2],
    )

    serialized = result.model_dump(mode="json")
    assert serialized == _read_json(DEMO_CASES_DIR / "hook" / "head" / "analysis.json")
    assert serialized == {
        "coverage": "complete",
        "reachability": "install",
        "new_capabilities": ["NEW_HOOK"],
        "factors": {"C": 100, "P": 20, "R": 100, "O": 0, "E": 100},
        "evidence": [
            {
                "path": "package.json",
                "line": 5,
                "message": "new install hook",
                "lifecycle_hook": "install",
            },
            {"path": "metadata.json", "line": 3, "message": "repository change"},
        ],
    }
    assert json.loads(result.model_dump_json()) == serialized

    # Verify strict compatibility with the backend schema model and policy engine.
    schema_result = SchemaAnalyzerResult.model_validate(serialized)
    assert isinstance(result, SchemaAnalyzerResult)

    hook_contract = _read_json(CONTRACTS_DIR / "hook.json")["dependencies"][0]
    dependency = DependencyChange.model_validate(hook_contract["dependency"])
    report = build_dependency_report(dependency, schema_result)
    assert report.score == hook_contract["score"] == 70
    assert report.decision == hook_contract["decision"] == "BLOCK"
    assert report.reasons == hook_contract["reasons"] == ["HIGH_SCORE", "NEW_HOOK"]
    assert report.model_dump(mode="json")["evidence"] == hook_contract["evidence"]


@pytest.mark.parametrize("case_id", ["clean", "hook", "review"])
def test_demo_case_analyses_validate_against_analyzer_result(case_id: str):
    payload = _read_json(DEMO_CASES_DIR / case_id / "head" / "analysis.json")
    result = AnalyzerResult.model_validate(payload)
    assert result.model_dump(mode="json") == payload


@pytest.mark.parametrize(
    "bad_path",
    [
        "/etc/passwd",
        "/abs/package.json",
        "C:/repo/package.json",
        "C:\\repo\\package.json",
        "\\\\server\\share\\file.js",
        "sub\\file.js",
        "../package.json",
        "./package.json",
        "a//b.js",
        "file:///tmp/package.json",
        "",
        " package.json",
        "package.json\n",
    ],
)
def test_rejects_absolute_or_unsafe_evidence_paths(bad_path: str):
    with pytest.raises(ValidationError):
        EvidenceItem(path=bad_path, line=1, message="new install hook")

    with pytest.raises(ValueError):
        EvidenceObservation(
            id="e1",
            kind="hook",
            file=bad_path,
            line=1,
            path=("package.json", "postinstall"),
            delta="added",
            message="new install hook",
        )


@pytest.mark.parametrize(
    "extra_payload",
    [
        {"raw_source": "require('child_process').exec('curl ...')"},
        {"snippet": "echo pwn"},
        {"source": "eval(x)"},
        {"secret": "ghp_secret"},
        {"id": "e1"},
        {"kind": "hook"},
        {"file": "package.json"},
        {"delta": "added"},
    ],
)
def test_rejects_raw_source_or_undeclared_evidence_fields(extra_payload: dict):
    base = {"path": "package.json", "line": 5, "message": "new install hook"}
    with pytest.raises(ValidationError):
        EvidenceItem.model_validate({**base, **extra_payload})


def test_rejects_raw_source_or_legacy_fields_on_analyzer_result():
    valid = {
        "coverage": "complete",
        "reachability": "install",
        "new_capabilities": ["NEW_HOOK"],
        "factors": {"C": 100, "P": 20, "R": 100, "O": 0, "E": 100},
        "evidence": [{"path": "package.json", "line": 5, "message": "new install hook"}],
    }
    assert set(AnalyzerResult.model_validate(valid).model_dump()) == {
        "coverage",
        "reachability",
        "new_capabilities",
        "factors",
        "evidence",
    }

    with pytest.raises(ValidationError):
        AnalyzerResult.model_validate({**valid, "reach": "install"})

    with pytest.raises(ValidationError):
        AnalyzerResult.model_validate({**valid, "raw_source": "console.log(1)"})

    with pytest.raises(ValidationError):
        EvidenceItem(path="package.json", line=5, message="line1\nline2")


def test_factor_domains_and_unknown_coverage_constraints():
    with pytest.raises(ValidationError):
        Factors(C=50, P=20, R=100, O=0, E=100)  # invalid C tier

    with pytest.raises(ValidationError):
        Factors(C=100, P=10, R=100, O=0, E=100)  # invalid P tier

    with pytest.raises(ValidationError):
        Factors(C=100, P=20, R=25, O=0, E=100)  # invalid R tier

    with pytest.raises(ValidationError):
        Factors(C=100, P=20, R=100, O=50, E=100)  # invalid O tier

    with pytest.raises(ValidationError):
        Factors(C=100, P=20, R=100, O=0, E=50)  # invalid E tier

    with pytest.raises(ValidationError):
        AnalyzerResult(
            coverage=Coverage.COMPLETE,
            reachability=Reachability.UNKNOWN,
            new_capabilities=[],
            factors=Factors(C=0, P=0, R=0, O=0, E=0),
            evidence=[],
        )


def test_input_models_and_full_ecosystem_dispatch(tmp_path: Path):
    old_root = tmp_path / "base"
    new_root = tmp_path / "head"
    app_root = tmp_path / "app"
    old_root.mkdir()
    new_root.mkdir()
    app_root.mkdir()
    (old_root / "package.json").write_text(
        '{"name": "demo-lib", "version": "1.0.0"}', encoding="utf-8"
    )
    (new_root / "package.json").write_text(
        '{"name": "demo-lib", "version": "1.0.1"}', encoding="utf-8"
    )
    (old_root / "metadata.json").write_text('{"repository": "example/base"}', encoding="utf-8")
    (new_root / "metadata.json").write_text('{"repository": "example/head"}', encoding="utf-8")

    dependency = DependencyChange(
        package_id="npm:demo-lib",
        package="demo-lib",
        ecosystem=Ecosystem.NPM,
        install_path="node_modules/demo-lib",
        change=Change.UPGRADE,
        old="1.0.0",
        new="1.0.1",
    )
    pair = ArtifactPair(dependency=dependency, old_root=old_root, new_root=new_root)
    app = ApplicationContext(root=app_root)
    metadata = AnalysisMetadata(
        old={"version": "1.0.0", "repository": "example/base"},
        new={"version": "1.0.1", "repository": "example/head"},
    )
    bundled = AnalyzerInput(pair=pair, app=app, metadata=metadata)
    assert bundled.pair.dependency.package == "demo-lib"

    npm_result = analyze(pair, app, metadata)
    assert npm_result.factors.P == 20
    assert ChainProofAnalyzer().analyze(pair, app, metadata) == npm_result

    pypi_dep = DependencyChange(
        package_id="pypi:demo-lib",
        package="demo-lib",
        ecosystem=Ecosystem.PYPI,
        install_path=None,
        change=Change.UPGRADE,
        old="1.0.0",
        new="1.0.1",
    )
    pypi_pair = ArtifactPair(dependency=pypi_dep, old_root=old_root, new_root=new_root)
    pypi_result = analyze(pypi_pair, app, metadata)
    assert pypi_result.factors.P == 20
    assert ChainProofAnalyzer().analyze(pypi_pair, app, metadata) == pypi_result
