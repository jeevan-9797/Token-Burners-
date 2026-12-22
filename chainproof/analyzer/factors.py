"""Risk factor computation, capability mapping, and safe evidence formatting."""

from chainproof.analyzer._shared import Finding, SnapshotParseResult
from chainproof.analyzer.diff import SnapshotDiffResult
from chainproof.analyzer.manifest import MetadataData, PackageManifestData
from chainproof.analyzer.models import (
    AnalyzerResult,
    Coverage,
    EvidenceItem,
    EvidenceObservation,
    Factors,
    Reachability,
)
from chainproof.analyzer.reachability import ReachabilityResult
from chainproof.policy import Capability

_CATEGORY_MESSAGES: dict[str, str] = {
    "process_launch": "new process launch",
    "credential_read": "new credential path read",
    "network": "new network call",
    "env_access": "new environment access",
    "file_write": "new file write",
}


def _finding_message(
    finding: Finding, base_msg: str, call_traces: dict[tuple[str, str, int], str]
) -> str:
    trace = call_traces.get((finding.file, finding.enclosing_symbol, finding.line))
    return f"{base_msg} via {trace}" if trace else base_msg


def _add_unique(
    items: list[EvidenceItem],
    observations: list[EvidenceObservation],
    seen: set[tuple[str, int | None, str]],
    *,
    kind: str,
    file: str,
    line: int | None,
    path: tuple[str, ...],
    delta: str,
    message: str,
) -> None:
    key = (file, line, message)
    if key in seen:
        return
    seen.add(key)
    obs = EvidenceObservation(
        id=f"e{len(observations) + 1}",
        kind=kind,
        file=file,
        line=line,
        path=path,
        delta=delta,  # type: ignore[arg-type]
        message=message,
    )
    observations.append(obs)
    items.append(obs.to_evidence_item())


def build_detailed_result(
    *,
    has_old_root: bool,
    diff: SnapshotDiffResult,
    reachability: ReachabilityResult,
    old_manifest: PackageManifestData,
    new_manifest: PackageManifestData,
    old_metadata: MetadataData,
    new_metadata: MetadataData,
    old_js: SnapshotParseResult,
    new_js: SnapshotParseResult,
    dev_only: bool,
) -> tuple[AnalyzerResult, list[EvidenceObservation]]:
    """Assemble validated AnalyzerResult plus internal EvidenceObservation details."""
    capabilities: set[str] = set()
    evidence: list[EvidenceItem] = []
    observations: list[EvidenceObservation] = []
    seen_evidence: set[tuple[str, int | None, str]] = set()

    # 1. Lifecycle hooks (C=100).
    capability_score = 0
    for hook in diff.hook_diffs:
        capability_score = 100
        if hook.delta == "added":
            capabilities.add(Capability.NEW_HOOK)
            msg = "new install hook"
        else:
            capabilities.add(Capability.MODIFIED_HOOK)
            msg = "modified install hook"
        _add_unique(
            evidence,
            observations,
            seen_evidence,
            kind="hook",
            file=hook.file,
            line=hook.line,
            path=(hook.file, "scripts", hook.hook_name)
            if hook.file == "package.json"
            else (hook.file, hook.hook_name),
            delta=hook.delta,
            message=msg,
        )

    # 2. Metadata provenance changes (P=60 maintainer, P=20 repo).
    provenance_score = 0
    metadata_incomplete = (
        old_metadata.malformed
        or new_metadata.malformed
        or new_metadata.missing
        or (has_old_root and old_metadata.missing)
    )
    if not metadata_incomplete:
        for meta_diff in diff.metadata_diffs:
            provenance_score = max(provenance_score, meta_diff.provenance_score)
            _add_unique(
                evidence,
                observations,
                seen_evidence,
                kind=meta_diff.kind,
                file="metadata.json",
                line=meta_diff.line,
                path=(meta_diff.kind,),
                delta="changed",
                message=meta_diff.message,
            )

    # 3. Source AST capability findings.
    for cap_diff in diff.capability_diffs:
        finding = cap_diff.finding
        capability_score = max(capability_score, finding.severity)
        if finding.capability:
            capabilities.add(finding.capability)
        base_msg = _CATEGORY_MESSAGES.get(finding.target_category, "new package capability")
        trace = reachability.call_traces.get((finding.file, finding.enclosing_symbol, finding.line))
        obs_path = (
            tuple(trace.split(" -> "))
            if trace
            else (finding.file, finding.enclosing_symbol, finding.target_id)
        )
        _add_unique(
            evidence,
            observations,
            seen_evidence,
            kind=finding.target_category,
            file=finding.file,
            line=finding.line,
            path=obs_path,
            delta="added",
            message=_finding_message(finding, base_msg, reachability.call_traces),
        )

    # 4. Obfuscation findings (O=100 paired encoded+eval, O=30 encoded literal alone).
    obfuscation_score = diff.obfuscation_score
    if obfuscation_score == 100:
        capabilities.add("NEW_DYNAMIC_EVAL_OBFUSCATION")
        for eval_diff in diff.paired_eval_diffs:
            finding = eval_diff.finding
            trace = reachability.call_traces.get(
                (finding.file, finding.enclosing_symbol, finding.line)
            )
            obs_path = (
                tuple(trace.split(" -> "))
                if trace
                else (finding.file, finding.enclosing_symbol, finding.target_id)
            )
            _add_unique(
                evidence,
                observations,
                seen_evidence,
                kind="obfuscation",
                file=finding.file,
                line=finding.line,
                path=obs_path,
                delta="added",
                message=_finding_message(
                    finding,
                    "new encoded payload with dynamic evaluation",
                    reachability.call_traces,
                ),
            )
    elif obfuscation_score == 30:
        capabilities.add("NEW_ENCODED_PAYLOAD")
        for enc_diff in diff.encoded_diffs:
            finding = enc_diff.finding
            trace = reachability.call_traces.get(
                (finding.file, finding.enclosing_symbol, finding.line)
            )
            obs_path = (
                tuple(trace.split(" -> "))
                if trace
                else (finding.file, finding.enclosing_symbol, finding.target_id)
            )
            _add_unique(
                evidence,
                observations,
                seen_evidence,
                kind="obfuscation",
                file=finding.file,
                line=finding.line,
                path=obs_path,
                delta="added",
                message=_finding_message(
                    finding, "new encoded literal", reachability.call_traces
                ),
            )

    # 5. Coverage & sanitized parse diagnostics.
    manifest_incomplete = (
        new_manifest.malformed
        or new_manifest.missing
        or (has_old_root and (old_manifest.malformed or old_manifest.missing))
    )
    js_incomplete = bool(old_js.parse_errors or new_js.parse_errors)
    is_partial = (
        manifest_incomplete
        or metadata_incomplete
        or js_incomplete
        or reachability.force_partial
        or reachability.reachability == Reachability.UNKNOWN
    )

    def add_diag(file_path: str, line_num: int | None, diag_msg: str) -> None:
        _add_unique(
            evidence,
            observations,
            seen_evidence,
            kind="diagnostic",
            file=file_path,
            line=line_num,
            path=(file_path,),
            delta="added",
            message=diag_msg,
        )

    new_mfile = new_manifest.manifest_file
    old_mfile = old_manifest.manifest_file
    if new_manifest.malformed:
        add_diag(new_mfile, new_manifest.error_line, f"malformed {new_mfile}")
    elif new_manifest.missing:
        add_diag(new_mfile, None, f"missing {new_mfile}")
    elif has_old_root and old_manifest.malformed:
        add_diag(old_mfile, None, f"malformed base {old_mfile}")
    elif has_old_root and old_manifest.missing:
        add_diag(old_mfile, None, f"missing base {old_mfile}")

    if new_metadata.malformed:
        add_diag("metadata.json", new_metadata.error_line, "malformed metadata.json")
    elif new_metadata.missing:
        add_diag("metadata.json", None, "missing metadata.json")
    elif has_old_root and old_metadata.malformed:
        add_diag("metadata.json", None, "malformed base metadata.json")
    elif has_old_root and old_metadata.missing:
        add_diag("metadata.json", None, "missing base metadata.json")

    for rel_file, line, msg in new_js.parse_errors:
        add_diag(rel_file, line, msg)
    for rel_file, _line, msg in old_js.parse_errors:
        add_diag(rel_file, None, f"base {msg}")

    # 6. Reachability & Exposure invariants.
    has_signal = capability_score > 0 or provenance_score > 0 or obfuscation_score > 0
    if not has_signal:
        reachability_enum = (
            Reachability.UNKNOWN
            if reachability.reachability == Reachability.UNKNOWN
            else Reachability.NONE
        )
        reachability_score = 0
        exposure_score = 0
    else:
        reachability_enum = reachability.reachability
        reachability_score = reachability.score
        exposure_score = 0 if dev_only else 100

    coverage = Coverage.PARTIAL if is_partial else Coverage.COMPLETE
    factors = Factors(
        C=capability_score,
        P=provenance_score,
        R=reachability_score,
        O=obfuscation_score,
        E=exposure_score,
    )

    result = AnalyzerResult(
        coverage=coverage,
        reachability=reachability_enum,
        new_capabilities=sorted(capabilities),
        factors=factors,
        evidence=evidence,
    )
    return result, observations


def build_analyzer_result(
    *,
    has_old_root: bool,
    diff: SnapshotDiffResult,
    reachability: ReachabilityResult,
    old_manifest: PackageManifestData,
    new_manifest: PackageManifestData,
    old_metadata: MetadataData,
    new_metadata: MetadataData,
    old_js: SnapshotParseResult,
    new_js: SnapshotParseResult,
    dev_only: bool,
) -> AnalyzerResult:
    """Assemble validated AnalyzerResult from diffs, reachability, and parse status."""
    result, _ = build_detailed_result(
        has_old_root=has_old_root,
        diff=diff,
        reachability=reachability,
        old_manifest=old_manifest,
        new_manifest=new_manifest,
        old_metadata=old_metadata,
        new_metadata=new_metadata,
        old_js=old_js,
        new_js=new_js,
        dev_only=dev_only,
    )
    return result
