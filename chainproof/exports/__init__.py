"""JSON, SARIF, and Markdown from the shared scan report."""

import json
from urllib.parse import quote

from chainproof.schemas.models import Decision, Evidence, ScanReport, is_artifact_relative_path

LEVEL = {Decision.WARN: "warning", Decision.BLOCK: "error"}
RULE_ID = "CHAINPROOF_DEPENDENCY_RISK"
SARIF_SCHEMA = (
    "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"
)


def _sarif_location(evidence: Evidence) -> dict | None:
    path = evidence.path
    if not is_artifact_relative_path(path):
        return None
    physical: dict = {"artifactLocation": {"uri": quote(path, safe="/")}}
    if evidence.line is not None:
        physical["region"] = {"startLine": evidence.line}
    location = {"physicalLocation": physical}
    if evidence.lifecycle_hook is not None:
        location["properties"] = {"lifecycleHook": evidence.lifecycle_hook}
    return location


def sarif_report(report: ScanReport) -> dict:
    results = []
    for dependency in report.dependencies:
        if dependency.decision == Decision.ALLOW:
            continue
        change = dependency.dependency
        result = {
            "ruleId": RULE_ID,
            "level": LEVEL[dependency.decision],
            "message": {
                "text": f"{change.package_id} {change.new}: "
                f"{dependency.decision.value} ({dependency.score}/100)"
            },
            "properties": {"reasons": dependency.reasons},
        }
        locations = [
            location
            for item in dependency.evidence
            if (location := _sarif_location(item)) is not None
        ]
        if locations:
            result["locations"] = locations
        if report.source_mode == "registry":
            result["properties"].update(
                {
                    "oldVersion": change.old,
                    "newVersion": change.new,
                    "riskScore": dependency.score,
                    "decision": dependency.decision.value,
                    "reachability": dependency.reachability.value,
                    "coverage": dependency.coverage.value,
                    "capabilities": dependency.new_capabilities,
                    "artifacts": [
                        record.model_dump(mode="json") for record in dependency.artifacts or []
                    ],
                    "remediation": dependency.remediation,
                }
            )
        results.append(result)
    properties = {
        "scanId": report.scan_id,
        "caseId": report.case_id,
        "synthetic": report.synthetic,
        "decision": report.decision.value,
    }
    if report.source_mode == "registry":
        properties.update({"sourceMode": report.source_mode, "coverage": report.coverage})
    context = []
    for dependency in report.dependencies:
        fields = dependency.model_dump(
            mode="json", include={"security_mappings", "advisory_lookup"}
        )
        if fields:
            context.append({"dependency": dependency.dependency.model_dump(mode="json"), **fields})
    if context:
        properties["dependencyContext"] = context
    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "ChainProof",
                        "rules": [
                            {
                                "id": RULE_ID,
                                "shortDescription": {"text": "Dependency risk decision"},
                            }
                        ],
                    }
                },
                "properties": properties,
                "results": results,
            }
        ],
    }


def _markdown_text(value: str) -> str:
    # Encode punctuation before rendering, including Markdown, HTML, and autolink delimiters.
    return "".join(
        char if char.isalnum() or char == " " else f"&#{ord(char)};"
        for char in "".join(char if char.isprintable() else " " for char in value)
    )


def markdown_comment(report: ScanReport) -> str:
    lines = [f"## ChainProof scan — {report.decision.value}", ""]
    if report.synthetic:
        lines.extend(["**Synthetic demonstration.** Uses predefined fixture observations.", ""])
    elif report.source_mode == "registry":
        lines.extend(["Source: official registry artifacts. Static analysis ran in isolation.", ""])
    else:
        lines.extend(["Source: prepared local snapshots.", ""])
    lines.extend([f"Scan ID: {_markdown_text(report.scan_id)}", ""])
    if report.decision == Decision.WARN:
        lines.extend(["Human review required.", ""])
        if all(item.decision == Decision.ALLOW for item in report.dependencies):
            lines.extend(["Dependency manifest coverage was partial.", ""])
    if not report.dependencies:
        lines.append("No resolved dependency changes to report.")
    for dependency in report.dependencies:
        change = dependency.dependency
        package = _markdown_text(change.package_id)
        old = _markdown_text(change.old or "added")
        new = _markdown_text(change.new)
        lines.append(
            f"- **{dependency.decision.value}** {package} ({old} → {new}), "
            f"score {dependency.score}/100."
        )
        if dependency.reasons:
            lines.append("  Reasons: " + ", ".join(map(_markdown_text, dependency.reasons)))
        hooks = sorted({item.lifecycle_hook for item in dependency.evidence if item.lifecycle_hook})
        if hooks:
            lines.append("  Lifecycle hooks: " + ", ".join(map(_markdown_text, hooks)) + ".")
        if report.source_mode == "registry":
            lines.append(
                f"  Severity: {dependency.severity}. Coverage: {dependency.coverage.value}. "
                f"Reachability: {dependency.reachability.value}."
            )
            if dependency.new_capabilities:
                capabilities = ", ".join(map(_markdown_text, dependency.new_capabilities))
                lines.append(f"  Capabilities: {capabilities}.")
            for record in dependency.artifacts or []:
                checks = ", ".join(record.verified_against)
                lines.append(
                    f"  Artifact {_markdown_text(record.version)} verified against {checks} "
                    f"at {_markdown_text(record.source)}. SHA-256: {record.sha256}."
                )
            for evidence in dependency.evidence:
                if is_artifact_relative_path(evidence.path):
                    location = (
                        f"{evidence.path}:{evidence.line}" if evidence.line else evidence.path
                    )
                    lines.append(f"  Evidence: {_markdown_text(location)}.")
            if dependency.remediation:
                lines.append(f"  {_markdown_text(dependency.remediation)}")
        for mapping in dependency.security_mappings or []:
            label = f"{mapping.framework} {mapping.identifier} — {mapping.title}"
            lines.append(f"  Standards: {_markdown_text(label)} ({mapping.status}).")
        if lookup := dependency.advisory_lookup:
            lines.append(f"  OSV advisory lookup: {lookup.status}.")
            for advisory in lookup.advisories:
                severity = ", ".join(
                    f"CVSS {item.version} {item.score:g}" for item in advisory.cvss
                )
                label = " — ".join(filter(None, [advisory.advisory_id, severity]))
                lines.append(f"  Advisory: {_markdown_text(label)}.")
    return "\n".join(lines) + "\n"


def report_files(report: ScanReport) -> dict[str, str]:
    return {
        "report.json": report.model_dump_json(indent=2) + "\n",
        "report.sarif": json.dumps(sarif_report(report), indent=2) + "\n",
        "comment.md": markdown_comment(report),
    }
