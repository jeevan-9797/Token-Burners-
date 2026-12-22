"""Evidence-triggered associations with specific published security outcomes."""

import re

from chainproof.schemas.models import Decision, DependencyReport, SecurityMapping

CSF = "https://doi.org/10.6028/NIST.CSWP.29"
SSDF = "https://doi.org/10.6028/NIST.SP.800-218"
OWASP = "https://top10.owasp.org/2025"
BEHAVIOR = re.compile(
    r"(?:new|modified) [A-Za-z]+ hook$|"
    r"new (?:network call|environment access|credential path read|process launch|"
    r"encoded literal|encoded payload with dynamic evaluation)(?: via |$)"
)


def dependency_mappings(report: DependencyReport) -> list[SecurityMapping]:
    behavior = [item for item in report.evidence if BEHAVIOR.match(item.message)]
    provenance = [
        item
        for item in report.evidence
        if item.path == "metadata.json"
        and item.message in {"repository change", "maintainer change"}
    ]
    mappings = []
    if behavior or provenance:
        mappings.append(
            SecurityMapping(
                framework="OWASP Top 10:2025",
                identifier="A03:2025",
                title="Software Supply Chain Failures",
                status="implemented",
                justification="The update introduced behavior or changed comparable provenance.",
                reference_url=f"{OWASP}/A03_2025-Software_Supply_Chain_Failures/",
                evidence=behavior + provenance,
                supporting_signals=[
                    *(["introduced_behavior"] if behavior else []),
                    *(["changed_provenance"] if provenance else []),
                ],
            )
        )
    mappings.append(
        SecurityMapping(
            framework="NIST CSF 2.0",
            identifier="ID.RA-07",
            title="Risk assessment and tracking of changes",
            status="partial",
            justification="The dependency delta, review priority, and decision are recorded.",
            reference_url=CSF,
            supporting_signals=["dependency_delta", "policy_decision"],
        )
    )
    if report.decision != Decision.ALLOW and report.explanation:
        mappings.append(
            SecurityMapping(
                framework="NIST CSF 2.0",
                identifier="ID.RA-06",
                title="Prioritize and communicate risk responses",
                status="partial",
                justification="The report communicates a review or hold action based on policy.",
                reference_url=CSF,
                supporting_signals=["policy_decision", "template_action"],
            )
        )
    if report.artifacts:
        mappings.append(
            SecurityMapping(
                framework="NIST CSF 2.0",
                identifier="ID.RA-09",
                title="Software authenticity and integrity assessment",
                status="partial",
                justification="Artifact digests were verified against registry or lockfile data.",
                reference_url=CSF,
                supporting_signals=["verified_artifact_digest"],
            )
        )
    signals = []
    if behavior:
        signals.append("introduced_behavior")
    if report.artifacts:
        signals.append("verified_artifact_digest")
    if report.advisory_lookup and report.advisory_lookup.advisories:
        signals.append("exact_version_advisory_match")
    if signals:
        mappings.append(
            SecurityMapping(
                framework="NIST SSDF 1.1",
                identifier="PW.4.4",
                title="Verify acquired third-party components against security requirements",
                status="partial",
                justification="Review uses static findings, digest checks, or advisory matches.",
                reference_url=SSDF,
                evidence=behavior,
                supporting_signals=signals,
            )
        )
    return mappings


def integrity_failure_mapping() -> SecurityMapping:
    return SecurityMapping(
        framework="OWASP Top 10:2025",
        identifier="A08:2025",
        title="Software or Data Integrity Failures",
        status="implemented",
        justification="Downloaded bytes failed verification against the expected artifact digest.",
        reference_url=f"{OWASP}/A08_2025-Software_or_Data_Integrity_Failures/",
        supporting_signals=["INTEGRITY_MISMATCH"],
    )
