"""Stable identity diff engine for package hooks, metadata, and JS AST findings."""

from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from chainproof.analyzer.js_parser import Finding
from chainproof.analyzer.manifest import MetadataData, PackageManifestData

FindingIdentity = tuple[str, str, str, str, str]


@dataclass(frozen=True)
class HookDiff:
    """Added or modified install/lifecycle hook."""

    hook_name: str
    delta: Literal["added", "changed"]
    line: int
    file: str = "package.json"


@dataclass(frozen=True)
class MetadataDiff:
    """Provenance change between old and new package metadata."""

    kind: Literal["maintainer_change", "repo_change"]
    line: int | None
    provenance_score: int
    message: str


@dataclass(frozen=True)
class FindingDiff:
    """Newly introduced AST finding after line-insensitive identity matching."""

    finding: Finding
    delta: Literal["added"] = "added"


@dataclass(frozen=True)
class SnapshotDiffResult:
    """Complete diff across hooks, provenance metadata, and JS AST capabilities."""

    hook_diffs: list[HookDiff]
    metadata_diffs: list[MetadataDiff]
    capability_diffs: list[FindingDiff]
    encoded_diffs: list[FindingDiff]
    paired_eval_diffs: list[FindingDiff]
    obfuscation_score: int


def _finding_identity(finding: Finding) -> FindingIdentity:
    return (
        finding.kind,
        finding.file,
        finding.enclosing_symbol,
        finding.target_category,
        finding.target_id,
    )


def _unmatched_new_findings(
    old_findings: list[Finding], new_findings: list[Finding]
) -> list[Finding]:
    """Match findings by stable identity multiset, ignoring line shifts."""
    old_by_id: dict[FindingIdentity, list[Finding]] = defaultdict(list)
    new_by_id: dict[FindingIdentity, list[Finding]] = defaultdict(list)
    for finding in old_findings:
        old_by_id[_finding_identity(finding)].append(finding)
    for finding in new_findings:
        new_by_id[_finding_identity(finding)].append(finding)

    unmatched: list[Finding] = []
    for identity, new_group in new_by_id.items():
        old_group = old_by_id.get(identity, [])
        if len(new_group) <= len(old_group):
            continue
        if not old_group:
            unmatched.extend(new_group)
            continue

        # Greedily pair existing occurrences by nearest line so truly new lines remain unmatched.
        remaining_indices = set(range(len(new_group)))
        candidate_pairs: list[tuple[int, int, int]] = []
        for o_idx, old_item in enumerate(old_group):
            for n_idx, new_item in enumerate(new_group):
                candidate_pairs.append((abs(new_item.line - old_item.line), o_idx, n_idx))
        candidate_pairs.sort()

        matched_old: set[int] = set()
        for _, o_idx, n_idx in candidate_pairs:
            if o_idx in matched_old or n_idx not in remaining_indices:
                continue
            matched_old.add(o_idx)
            remaining_indices.remove(n_idx)
            if len(matched_old) == len(old_group):
                break

        for idx in sorted(remaining_indices):
            unmatched.append(new_group[idx])

    unmatched.sort(key=lambda item: (item.file, item.line, item.target_category, item.target_id))
    return unmatched


def diff_hooks(
    old_manifest: PackageManifestData,
    new_manifest: PackageManifestData,
) -> list[HookDiff]:
    """Compare lifecycle hooks by name and command SHA-256 digest."""
    old_hooks = old_manifest.hooks or {}
    new_hooks = new_manifest.hooks or {}
    diffs: list[HookDiff] = []
    for hook_name, new_hook in sorted(new_hooks.items()):
        old_hook = old_hooks.get(hook_name)
        if old_hook is None:
            diffs.append(
                HookDiff(
                    hook_name=hook_name,
                    delta="added",
                    line=new_hook.line,
                    file=new_hook.file,
                )
            )
        elif new_hook.command_sha256 != old_hook.command_sha256:
            diffs.append(
                HookDiff(
                    hook_name=hook_name,
                    delta="changed",
                    line=new_hook.line,
                    file=new_hook.file,
                )
            )
    return diffs


def diff_metadata(
    old_root: Path | None,
    old_meta: MetadataData,
    new_meta: MetadataData,
) -> list[MetadataDiff]:
    """Compare old vs new normalized maintainer and repository metadata."""
    if old_meta.missing or old_meta.malformed or new_meta.missing or new_meta.malformed:
        return []
    if old_root is None and old_meta.maintainers is None and old_meta.repository is None:
        return []

    diffs: list[MetadataDiff] = []
    if (
        old_meta.maintainers is not None
        and new_meta.maintainers is not None
        and old_meta.maintainers != new_meta.maintainers
    ):
        diffs.append(
            MetadataDiff(
                kind="maintainer_change",
                line=new_meta.maintainers_line,
                provenance_score=60,
                message="maintainer change",
            )
        )
    if (
        old_meta.repository is not None
        and new_meta.repository is not None
        and old_meta.repository != new_meta.repository
    ):
        diffs.append(
            MetadataDiff(
                kind="repo_change",
                line=new_meta.repository_line,
                provenance_score=20,
                message="repository change",
            )
        )
    return diffs


def _scopes_match(a: Finding, b: Finding) -> bool:
    if a.file != b.file:
        return False
    if a.enclosing_symbol == b.enclosing_symbol:
        return True
    return "<module>" in {a.enclosing_symbol, b.enclosing_symbol}


def diff_snapshots(
    *,
    old_root: Path | None,
    old_manifest: PackageManifestData,
    new_manifest: PackageManifestData,
    old_metadata: MetadataData,
    new_metadata: MetadataData,
    old_findings: list[Finding],
    new_findings: list[Finding],
) -> SnapshotDiffResult:
    """Compute stable identity diffs across hooks, metadata, and JS AST findings."""
    hook_diffs = diff_hooks(old_manifest, new_manifest)
    metadata_diffs = diff_metadata(old_root, old_metadata, new_metadata)
    unmatched = _unmatched_new_findings(old_findings, new_findings)

    capability_diffs: list[FindingDiff] = []
    new_encoded: list[FindingDiff] = []
    new_evals: list[FindingDiff] = []

    for finding in unmatched:
        diff_item = FindingDiff(finding=finding)
        if finding.kind == "capability":
            capability_diffs.append(diff_item)
        elif finding.target_category == "encoded_payload":
            new_encoded.append(diff_item)
        elif finding.target_category == "dynamic_eval":
            new_evals.append(diff_item)

    all_new_encoded = [f for f in new_findings if f.target_category == "encoded_payload"]
    all_new_evals = [f for f in new_findings if f.target_category == "dynamic_eval"]

    paired_eval_diffs: list[FindingDiff] = []
    for eval_diff in new_evals:
        ef = eval_diff.finding
        if ef.has_direct_encoded_arg or any(_scopes_match(ef, enc) for enc in all_new_encoded):
            paired_eval_diffs.append(eval_diff)

    paired_encoded_diffs: list[FindingDiff] = []
    unpaired_encoded_diffs: list[FindingDiff] = []
    for enc_diff in new_encoded:
        cf = enc_diff.finding
        if any(
            _scopes_match(cf, ev) or ev.has_direct_encoded_arg
            for ev in all_new_evals
            if ev.file == cf.file
        ):
            paired_encoded_diffs.append(enc_diff)
        else:
            unpaired_encoded_diffs.append(enc_diff)

    if paired_eval_diffs or paired_encoded_diffs:
        obfuscation_score = 100
    elif unpaired_encoded_diffs:
        obfuscation_score = 30
    else:
        obfuscation_score = 0

    return SnapshotDiffResult(
        hook_diffs=hook_diffs,
        metadata_diffs=metadata_diffs,
        capability_diffs=capability_diffs,
        encoded_diffs=unpaired_encoded_diffs,
        paired_eval_diffs=paired_eval_diffs if paired_eval_diffs else paired_encoded_diffs,
        obfuscation_score=obfuscation_score,
    )
