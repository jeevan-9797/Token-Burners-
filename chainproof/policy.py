"""Deterministic factor scoring and minimum-decision rules."""

from collections.abc import Iterable
from dataclasses import dataclass
from decimal import Decimal
from enum import StrEnum

from chainproof.schemas.models import (
    AnalyzerResult,
    Coverage,
    Decision,
    DependencyChange,
    DependencyReport,
    RiskFactors,
)

# Integer weights express exact hundredths.
WEIGHTS = (("C", 35), ("P", 25), ("R", 20), ("O", 10), ("E", 10))
SEVERITY = {Decision.ALLOW: 0, Decision.WARN: 1, Decision.BLOCK: 2}


class Capability(StrEnum):
    NEW_HOOK = "NEW_HOOK"
    MODIFIED_HOOK = "MODIFIED_HOOK"
    NEW_CREDENTIAL_PATH_ACCESS = "NEW_CREDENTIAL_PATH_ACCESS"
    NEW_NETWORK_ACCESS = "NEW_NETWORK_ACCESS"
    NEW_ENVIRONMENT_ACCESS = "NEW_ENVIRONMENT_ACCESS"


MINIMUM_WARN_CAPABILITIES = (
    Capability.NEW_HOOK,
    Capability.MODIFIED_HOOK,
    Capability.NEW_CREDENTIAL_PATH_ACCESS,
)


@dataclass(frozen=True)
class RiskAssessment:
    score: int
    factors: RiskFactors
    contributions: dict[str, Decimal]
    reasons: tuple[str, ...]
    decision: Decision


def evaluate_risk(
    factors: RiskFactors,
    *,
    capabilities: Iterable[str] = (),
    coverage: Coverage = Coverage.COMPLETE,
    technical_failure: bool = False,
) -> RiskAssessment:
    """Compute the score and enforce policy floors from structured observations."""
    factors = RiskFactors.model_validate(factors.model_dump())
    values = factors.model_dump()
    weighted_hundredths = {name: values[name] * weight for name, weight in WEIGHTS}
    score = (sum(weighted_hundredths.values()) + 50) // 100
    contributions = {name: Decimal(f"{value}e-2") for name, value in weighted_hundredths.items()}
    reasons = []
    decision = Decision.ALLOW
    if score >= 70:
        decision = Decision.BLOCK
        reasons.append("HIGH_SCORE")
    elif score >= 40:
        decision = Decision.WARN
        reasons.append("REVIEW_SCORE")

    capability_set = set(capabilities)
    overrides = [
        capability.value for capability in MINIMUM_WARN_CAPABILITIES if capability in capability_set
    ]
    if {Capability.NEW_NETWORK_ACCESS, Capability.NEW_ENVIRONMENT_ACCESS} <= capability_set:
        overrides.append("NEW_NETWORK_AND_ENVIRONMENT_ACCESS")
    if coverage == Coverage.PARTIAL:
        overrides.append("PARTIAL_COVERAGE")
    if technical_failure:
        overrides.append("TECHNICAL_FAILURE")
    if overrides and decision == Decision.ALLOW:
        decision = Decision.WARN
    return RiskAssessment(score, factors, contributions, tuple(reasons + overrides), decision)


def build_dependency_report(
    dependency: DependencyChange, analysis: AnalyzerResult
) -> DependencyReport:
    """Create a report from analyzer facts and a backend-owned policy assessment."""
    if analysis.factors is None:
        raise ValueError("Analyzer risk factors are required")
    assessment = evaluate_risk(
        analysis.factors, capabilities=analysis.new_capabilities, coverage=analysis.coverage
    )
    return DependencyReport(
        dependency=dependency,
        coverage=analysis.coverage,
        reachability=analysis.reachability,
        factors=assessment.factors,
        score=assessment.score,
        decision=assessment.decision,
        reasons=list(assessment.reasons),
        evidence=analysis.evidence,
    )


def aggregate_decision(
    reports: Iterable[DependencyReport],
    *,
    coverage: Coverage = Coverage.COMPLETE,
    technical_failure: bool = False,
) -> Decision:
    """Return the strictest dependency decision, with a scan-level warning floor."""
    floor = Decision.WARN if technical_failure or coverage == Coverage.PARTIAL else Decision.ALLOW
    highest = max((report.decision for report in reports), key=SEVERITY.__getitem__, default=floor)
    return max(floor, highest, key=SEVERITY.__getitem__)
