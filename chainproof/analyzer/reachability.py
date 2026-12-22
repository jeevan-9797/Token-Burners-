"""npm install trigger and one-hop static consumer reachability analyzer."""

from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

from chainproof.analyzer.diff import SnapshotDiffResult
from chainproof.analyzer.js_parser import (
    Finding,
    ParsedJsModule,
    SnapshotParseResult,
    parse_js_directory,
)
from chainproof.analyzer.manifest import PackageManifestData
from chainproof.schemas.models import Reachability


@dataclass(frozen=True)
class ReachabilityResult:
    """Computed reachability enum, R factor, partial coverage flag, and call traces."""

    reachability: Reachability
    score: int
    force_partial: bool = False
    call_traces: dict[tuple[str, str, int], str] = field(default_factory=dict)


def _split_package_specifier(specifier: str, target_package: str) -> tuple[bool, str]:
    """Return `(matches_target, subpath)` for an npm import/require specifier."""
    if specifier == target_package:
        return True, ""
    prefix = f"{target_package}/"
    if specifier.startswith(prefix):
        return True, specifier[len(prefix) :]
    return False, ""


def _resolve_relative_module(
    current_file: str, rel_spec: str, modules: dict[str, ParsedJsModule]
) -> str | None:
    if not rel_spec.startswith("."):
        return None
    base_dir = PurePosixPath(current_file).parent
    joined = PurePosixPath(base_dir, rel_spec)
    # Collapse '.' and '..' cleanly without touching filesystem.
    parts: list[str] = []
    for part in joined.parts:
        if part in {"", "."}:
            continue
        if part == "..":
            if not parts:
                return None
            parts.pop()
        else:
            parts.append(part)
    stem = "/".join(parts)
    candidates = [stem] if PurePosixPath(stem).suffix else []
    candidates.extend(
        [
            f"{stem}.js",
            f"{stem}.mjs",
            f"{stem}.cjs",
            f"{stem}.jsx",
            f"{stem}/index.js",
            f"{stem}/index.mjs",
            f"{stem}/index.cjs",
        ]
    )
    for candidate in candidates:
        if candidate in modules:
            return candidate
    return None


def _resolve_entry_modules(
    subpath: str,
    manifest: PackageManifestData,
    modules: dict[str, ParsedJsModule],
) -> list[str]:
    if not modules:
        return []
    if not subpath:
        matched = [f for f in manifest.entry_files if f in modules]
        if matched:
            return [matched[0]]
        return sorted(modules.keys())

    clean = subpath.lstrip("./")
    candidates = [clean] if PurePosixPath(clean).suffix else []
    candidates.extend(
        [
            f"{clean}.js",
            f"{clean}.mjs",
            f"{clean}.cjs",
            f"{clean}.jsx",
            f"{clean}/index.js",
            f"{clean}/index.mjs",
            f"{clean}/index.cjs",
        ]
    )
    matched = [cand for cand in candidates if cand in modules]
    return matched


def _target_label(finding: Finding) -> str:
    """Short human-readable capability label without secrets or raw code."""
    if finding.target_category == "network":
        return finding.target_id.split("@", 1)[0]
    if finding.target_category == "process_launch":
        return finding.target_id
    if finding.target_category == "file_write":
        return finding.target_id.split("@", 1)[0]
    if finding.target_category == "env_access":
        return "process.env"
    if finding.target_category == "credential_read":
        return "credential read"
    if finding.target_category == "dynamic_eval":
        return "dynamic-eval"
    if finding.target_category == "encoded_payload":
        return "encoded payload"
    return finding.target_category


def _reachable_module_symbols(
    mod: ParsedJsModule, start_symbol: str
) -> set[str]:
    """Return start_symbol plus symbols called within one hop inside the module."""
    reachable = {start_symbol}
    for call in mod.calls:
        if call.caller_symbol == start_symbol and call.callee_member is None:
            reachable.add(call.callee_base)
    return reachable


def _resolve_export_targets(
    entry_file: str,
    exported_name: str,
    modules: dict[str, ParsedJsModule],
    visited: set[tuple[str, str]] | None = None,
) -> list[tuple[str, str]]:
    """Resolve an exported symbol from entry_file to `(pkg_file, internal_symbol)` pairs."""
    if visited is None:
        visited = set()
    state = (entry_file, exported_name)
    if state in visited or entry_file not in modules:
        return []
    visited.add(state)

    mod = modules[entry_file]
    targets: list[tuple[str, str]] = []

    if exported_name == "*":
        for sym in mod.exports.values():
            for hop_sym in _reachable_module_symbols(mod, sym):
                targets.append((entry_file, hop_sym))
            for imp in mod.imports:
                if imp.local_name == sym:
                    sub = _resolve_relative_module(entry_file, imp.specifier, modules)
                    if sub is not None:
                        targets.extend(
                            _resolve_export_targets(sub, imp.imported_name, modules, visited)
                        )
    elif exported_name in mod.exports:
        sym = mod.exports[exported_name]
        for hop_sym in _reachable_module_symbols(mod, sym):
            targets.append((entry_file, hop_sym))
        for imp in mod.imports:
            if imp.local_name == sym:
                sub = _resolve_relative_module(entry_file, imp.specifier, modules)
                if sub is not None:
                    targets.extend(
                        _resolve_export_targets(sub, imp.imported_name, modules, visited)
                    )

    for exp_name, src_spec, src_name in mod.reexports:
        target_file = _resolve_relative_module(entry_file, src_spec, modules)
        if target_file is None:
            continue
        if exp_name is None:
            targets.extend(
                _resolve_export_targets(target_file, exported_name, modules, visited)
            )
        elif exported_name in {"*", exp_name}:
            targets.extend(_resolve_export_targets(target_file, src_name, modules, visited))

    return targets


def _imported_module_files(
    entry_file: str,
    modules: dict[str, ParsedJsModule],
    seen: set[str] | None = None,
) -> list[str]:
    """Return entry_file and locally re-exported/required package files loaded on import."""
    if seen is None:
        seen = set()
    if entry_file in seen or entry_file not in modules:
        return []
    seen.add(entry_file)
    result = [entry_file]
    mod = modules[entry_file]
    for _, src_spec, _ in mod.reexports:
        sub = _resolve_relative_module(entry_file, src_spec, modules)
        if sub is not None:
            result.extend(_imported_module_files(sub, modules, seen))
    for imp in mod.imports:
        sub = _resolve_relative_module(entry_file, imp.specifier, modules)
        if sub is not None:
            result.extend(_imported_module_files(sub, modules, seen))
    return result


def analyze_npm_reachability(
    *,
    package_name: str,
    new_manifest: PackageManifestData,
    new_js: SnapshotParseResult,
    diff: SnapshotDiffResult,
    app_root: Path | None,
) -> ReachabilityResult:
    """Determine npm reachability (`install`, `call`, `import`, `none`, `unknown`) and R."""
    if diff.hook_diffs:
        return ReachabilityResult(reachability=Reachability.INSTALL, score=100)

    new_code_findings = [
        d.finding
        for d in (*diff.capability_diffs, *diff.encoded_diffs, *diff.paired_eval_diffs)
    ]

    if not new_code_findings:
        if new_manifest.malformed or new_manifest.missing or new_js.parse_errors:
            return ReachabilityResult(
                reachability=Reachability.UNKNOWN, score=0, force_partial=True
            )
        return ReachabilityResult(reachability=Reachability.NONE, score=0)

    if app_root is None or not app_root.is_dir():
        return ReachabilityResult(
            reachability=Reachability.UNKNOWN, score=0, force_partial=True
        )

    consumer_js = parse_js_directory(app_root, skip_node_modules=True)
    consumer_has_eval = any(
        f.target_category == "dynamic_eval" for f in consumer_js.findings
    )
    has_unresolved_dynamic = (
        consumer_js.has_dynamic_import
        or consumer_has_eval
        or bool(consumer_js.parse_errors)
        or new_js.has_dynamic_import
        or bool(new_js.parse_errors)
    )

    # Index new findings by `(file, enclosing_symbol)`.
    findings_by_sym: dict[tuple[str, str], list[Finding]] = {}
    for finding in new_code_findings:
        findings_by_sym.setdefault((finding.file, finding.enclosing_symbol), []).append(finding)

    imported_package = False
    call_traces: dict[tuple[str, str, int], str] = {}

    for cmod in consumer_js.modules.values():
        local_bindings: dict[str, tuple[str, str]] = {}

        for imp in cmod.imports:
            matches, subpath = _split_package_specifier(imp.specifier, package_name)
            if not matches:
                continue
            imported_package = True
            if imp.local_name:
                local_bindings[imp.local_name] = (subpath, imp.imported_name)

            # Module top-level (`<module>`) findings execute immediately upon import/require.
            for entry_file in _resolve_entry_modules(subpath, new_manifest, new_js.modules):
                for loaded_file in _imported_module_files(entry_file, new_js.modules):
                    for finding in findings_by_sym.get((loaded_file, "<module>"), ()):
                        key = (finding.file, finding.enclosing_symbol, finding.line)
                        call_traces.setdefault(
                            key, f"{cmod.file} -> <module> -> {_target_label(finding)}"
                        )

        for dcall in cmod.direct_package_calls:
            matches, subpath = _split_package_specifier(dcall.specifier, package_name)
            if not matches:
                continue
            imported_package = True
            for entry_file in _resolve_entry_modules(subpath, new_manifest, new_js.modules):
                for pkg_file, sym in _resolve_export_targets(
                    entry_file, dcall.exported_name, new_js.modules
                ):
                    for finding in findings_by_sym.get((pkg_file, sym), ()):
                        key = (finding.file, finding.enclosing_symbol, finding.line)
                        call_traces.setdefault(
                            key,
                            f"{cmod.file} -> {dcall.exported_name} -> {_target_label(finding)}",
                        )

        for sym_call in cmod.calls:
            binding = local_bindings.get(sym_call.callee_base)
            if binding is None:
                continue
            subpath, imported_name = binding
            if imported_name == "*":
                exported_name = (
                    sym_call.callee_member.split(".", 1)[0]
                    if sym_call.callee_member
                    else "default"
                )
            elif sym_call.callee_member is None:
                exported_name = imported_name
            else:
                exported_name = sym_call.callee_member.split(".", 1)[0]

            for entry_file in _resolve_entry_modules(subpath, new_manifest, new_js.modules):
                for pkg_file, sym in _resolve_export_targets(
                    entry_file, exported_name, new_js.modules
                ):
                    for finding in findings_by_sym.get((pkg_file, sym), ()):
                        key = (finding.file, finding.enclosing_symbol, finding.line)
                        call_traces.setdefault(
                            key,
                            f"{cmod.file} -> {exported_name} -> {_target_label(finding)}",
                        )

    if call_traces:
        return ReachabilityResult(
            reachability=Reachability.CALL,
            score=100,
            force_partial=bool(consumer_js.parse_errors or new_js.parse_errors),
            call_traces=call_traces,
        )

    if has_unresolved_dynamic:
        return ReachabilityResult(
            reachability=Reachability.UNKNOWN, score=0, force_partial=True
        )

    if imported_package:
        return ReachabilityResult(reachability=Reachability.IMPORT, score=50)

    return ReachabilityResult(reachability=Reachability.NONE, score=0)
