"""JSON, SARIF, and Markdown from the shared scan report."""

import json
from urllib.parse import quote

from chainproof.schemas.models import Decision, Evidence, ScanReport

LEVEL = {Decision.WARN: "warning", Decision.BLOCK: "error"}
RULE_ID = "CHAINPROOF_DEPENDENCY_RISK"
SARIF_SCHEMA = (
    "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"
)


def _sarif_location(evidence: Evidence) -> dict | None:
    path = evidence.path
    if (
        "\\" in path
        or ":" in path
        or any(not char.isprintable() for char in path)
        or any(part in {"", ".", ".."} for part in path.split("/"))
    ):
        return None
    physical: dict = {"artifactLocation": {"uri": quote(path, safe="/")}}
    if evidence.line is not None:
        physical["region"] = {"startLine": evidence.line}
    return {"physicalLocation": physical}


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
        results.append(result)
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
                "properties": {
                    "scanId": report.scan_id,
                    "caseId": report.case_id,
                    "synthetic": report.synthetic,
                    "decision": report.decision.value,
                },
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
    return "\n".join(lines) + "\n"


def report_files(report: ScanReport) -> dict[str, str]:
    return {
        "report.json": report.model_dump_json(indent=2) + "\n",
        "report.sarif": json.dumps(sarif_report(report), indent=2) + "\n",
        "comment.md": markdown_comment(report),
    }
