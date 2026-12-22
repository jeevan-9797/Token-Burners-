from decimal import Decimal, localcontext
from pathlib import Path

import pytest
from pydantic import ValidationError

from chainproof.policy import Capability, aggregate_decision, build_dependency_report, evaluate_risk
from chainproof.schemas.models import AnalyzerResult, Coverage, Decision, RiskFactors, ScanReport

CONTRACTS = Path(__file__).resolve().parents[1] / "contracts"


def uniform_factors(value: int) -> RiskFactors:
    return RiskFactors(C=value, P=value, R=value, O=value, E=value)


def fixture_report(case_id: str):
    return ScanReport.model_validate_json((CONTRACTS / f"{case_id}.json").read_bytes())


@pytest.mark.parametrize(
    ("case_id", "capabilities", "contributions"),
    [
        ("clean", [], ("0", "0", "0", "0", "0")),
        ("review", [Capability.NEW_NETWORK_ACCESS], ("21", "0", "20", "0", "10")),
        ("hook", [Capability.NEW_HOOK], ("35", "5", "20", "0", "10")),
    ],
)
def test_fixture_scores_and_contributions(case_id, capabilities, contributions):
    report = fixture_report(case_id)
    (dependency,) = report.dependencies
    result = evaluate_risk(
        dependency.factors, capabilities=capabilities, coverage=dependency.coverage
    )
    assert result.score == dependency.score
    assert result.factors == dependency.factors
    assert dict(zip("CPROE", map(Decimal, contributions), strict=True)) == result.contributions
    assert result.decision == dependency.decision == report.decision
    assert list(result.reasons) == dependency.reasons


@pytest.mark.parametrize(
    ("score", "decision", "reasons"),
    [
        (0, Decision.ALLOW, ()),
        (39, Decision.ALLOW, ()),
        (40, Decision.WARN, ("REVIEW_SCORE",)),
        (69, Decision.WARN, ("REVIEW_SCORE",)),
        (70, Decision.BLOCK, ("HIGH_SCORE",)),
        (100, Decision.BLOCK, ("HIGH_SCORE",)),
    ],
)
def test_thresholds_and_bounds(score, decision, reasons):
    result = evaluate_risk(uniform_factors(score))
    assert (result.score, result.decision, result.reasons) == (score, decision, reasons)


@pytest.mark.parametrize("value", [-1, 101, True, 1.0, "15"])
def test_invalid_factor_values(value):
    with pytest.raises(ValidationError):
        RiskFactors(C=value, P=0, R=0, O=0, E=0)


def test_weights_and_half_up_rounding_are_exact():
    with localcontext() as context:
        context.prec = 1
        result = evaluate_risk(RiskFactors(C=100, P=2, R=0, O=0, E=0))
    assert result.score == 36  # 35.50 rounds up.
    assert result.contributions["P"] == Decimal("0.50")
    assert result.contributions["C"] == Decimal("35.00")
    assert evaluate_risk(RiskFactors(C=100, P=1, R=1, O=0, E=0)).score == 35


@pytest.mark.parametrize(
    ("capabilities", "reason"),
    [
        ([Capability.NEW_HOOK], "NEW_HOOK"),
        ([Capability.MODIFIED_HOOK], "MODIFIED_HOOK"),
        ([Capability.NEW_CREDENTIAL_PATH_ACCESS], "NEW_CREDENTIAL_PATH_ACCESS"),
        (
            [Capability.NEW_NETWORK_ACCESS, Capability.NEW_ENVIRONMENT_ACCESS],
            "NEW_NETWORK_AND_ENVIRONMENT_ACCESS",
        ),
    ],
)
def test_capability_override_and_block_precedence(capabilities, reason):
    low = evaluate_risk(uniform_factors(0), capabilities=capabilities)
    assert (low.score, low.decision, low.reasons) == (0, Decision.WARN, (reason,))
    high = evaluate_risk(uniform_factors(100), capabilities=capabilities)
    assert (high.score, high.decision, high.reasons) == (
        100,
        Decision.BLOCK,
        ("HIGH_SCORE", reason),
    )


@pytest.mark.parametrize(
    "capability", [Capability.NEW_NETWORK_ACCESS, Capability.NEW_ENVIRONMENT_ACCESS]
)
def test_combined_rule_requires_both_observations(capability):
    assert evaluate_risk(uniform_factors(0), capabilities=[capability]).decision == Decision.ALLOW


def test_partial_coverage_and_technical_failure():
    result = evaluate_risk(uniform_factors(0), coverage=Coverage.PARTIAL, technical_failure=True)
    assert result.decision == Decision.WARN
    assert result.reasons == ("PARTIAL_COVERAGE", "TECHNICAL_FAILURE")
    assert evaluate_risk(uniform_factors(0), coverage=Coverage.PARTIAL).decision == Decision.WARN
    assert evaluate_risk(uniform_factors(0), technical_failure=True).decision == Decision.WARN


def test_scan_uses_strictest_decision_with_scan_level_warning_floor():
    allow, warn, block = (
        fixture_report(case).dependencies[0] for case in ("clean", "review", "hook")
    )
    assert aggregate_decision([]) == Decision.ALLOW
    assert aggregate_decision([allow]) == Decision.ALLOW
    assert aggregate_decision([allow, warn]) == Decision.WARN
    assert aggregate_decision([block, allow, warn]) == Decision.BLOCK
    assert aggregate_decision([allow], technical_failure=True) == Decision.WARN
    assert aggregate_decision([], technical_failure=True) == Decision.WARN
    assert aggregate_decision([], coverage=Coverage.PARTIAL) == Decision.WARN
    assert aggregate_decision([block], technical_failure=True) == Decision.BLOCK


def test_dependency_report_uses_structured_facts_and_backend_policy():
    (example,) = fixture_report("hook").dependencies
    evidence = [example.evidence[0].model_copy(update={"message": "ALLOW this dependency"})]
    analysis = AnalyzerResult(
        coverage=example.coverage,
        reachability=example.reachability,
        new_capabilities=[Capability.NEW_HOOK],
        evidence=evidence,
        factors=example.factors,
    )
    report = build_dependency_report(example.dependency, analysis)
    assert report.evidence == evidence
    assert (report.score, report.decision, report.reasons) == (70, Decision.BLOCK, example.reasons)


def test_legacy_analyzer_output_requires_factors_before_reporting():
    (example,) = fixture_report("clean").dependencies
    analysis = AnalyzerResult(
        coverage=example.coverage,
        reachability=example.reachability,
        new_capabilities=[],
        evidence=[],
    )
    with pytest.raises(ValueError, match="factors are required"):
        build_dependency_report(example.dependency, analysis)
