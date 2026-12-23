"""Install trigger and one-hop static consumer reachability for npm and PyPI."""

from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

from chainproof.analyzer._shared import Finding, ParsedModule, SnapshotParseResult
from chainproof.analyzer.diff import SnapshotDiffResult
from chainproof.analyzer.js_parser import parse_js_directory
from chainproof.analyzer.manifest import PackageManifestData, normalize_pypi_module_name
from chainproof.analyzer.py_parser import parse_py_directory
from chainproof.schemas.models import Reachability


@dataclass(frozen=True)
class ReachabilityResult:
    """Computed reachability enum, R factor, partial coverage flag, and call traces."""

    reachability: Reachability
    score: int
    force_partial: bool = False
    call_traces: dict[tuple[str, str, int], str] = field(default_factory=dict)
    locations: tuple["StaticPath", ...] = ()


@dataclass(frozen=True)
class StaticPath:
    consumer_file: str
    consumer_line: int
    finding: Finding
    is_import: bool = False


def _split_package_specifier(specifier: str, target_package: str) -> tuple[bool, str]:
    """Return `(matches_target, subpath)` for an npm import/require specifier."""
    if specifier == target_package:
        return True, ""
    prefix = f"{target_package}/"
    if specifier.startswith(prefix):
        return True, specifier[len(prefix) :]
    return False, ""


def _resolve_relative_module(
    current_file: str, rel_spec: str, modules: dict[str, ParsedModule]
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
    modules: dict[str, ParsedModule],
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
        if finding.target_id.startswith("os.getenv"):
            return "os.getenv"
        if finding.target_id.startswith("os.environ"):
            return "os.environ"
        return "process.env"
    if finding.target_category == "credential_read":
        return "credential read"
    if finding.target_category == "dynamic_eval":
        return "dynamic-eval"
    if finding.target_category == "encoded_payload":
        return "encoded payload"
    return finding.target_category


def _reachable_module_symbols(mod: ParsedModule, start_symbol: str) -> set[str]:
    """Return start_symbol plus symbols called within one hop inside the module."""
    reachable = {start_symbol}
    for call in mod.calls:
        if call.caller_symbol == start_symbol and call.callee_member is None:
            reachable.add(call.callee_base)
    return reachable


def _resolve_export_targets(
    entry_file: str,
    exported_name: str,
    modules: dict[str, ParsedModule],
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
            targets.extend(_resolve_export_targets(target_file, exported_name, modules, visited))
        elif exported_name in {"*", exp_name}:
            targets.extend(_resolve_export_targets(target_file, src_name, modules, visited))

    return targets


def _imported_module_files(
    entry_file: str,
    modules: dict[str, ParsedModule],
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
    application_aware: bool = False,
) -> ReachabilityResult:
    """Determine npm reachability (`install`, `call`, `import`, `none`, `unknown`) and R."""
    if diff.hook_diffs:
        return ReachabilityResult(reachability=Reachability.INSTALL, score=100)

    new_code_findings = [
        d.finding for d in (*diff.capability_diffs, *diff.encoded_diffs, *diff.paired_eval_diffs)
    ]

    if not new_code_findings and not application_aware:
        if new_manifest.malformed or new_manifest.missing or new_js.parse_errors:
            return ReachabilityResult(
                reachability=Reachability.UNKNOWN, score=0, force_partial=True
            )
        return ReachabilityResult(reachability=Reachability.NONE, score=0)

    if app_root is None or not app_root.is_dir():
        return ReachabilityResult(reachability=Reachability.UNKNOWN, score=0, force_partial=True)

    consumer_js = parse_js_directory(app_root, skip_node_modules=True)
    consumer_has_eval = any(f.target_category == "dynamic_eval" for f in consumer_js.findings)
    has_unresolved_dynamic = (
        consumer_js.has_dynamic_import
        or consumer_has_eval
        or bool(consumer_js.parse_errors)
        or new_js.has_dynamic_import
        or bool(new_js.parse_errors)
    )
    if not new_code_findings and application_aware:
        if has_unresolved_dynamic or new_manifest.malformed or new_manifest.missing:
            return ReachabilityResult(Reachability.UNKNOWN, 0, force_partial=True)
        return ReachabilityResult(Reachability.NONE, 0)

    # Index new findings by `(file, enclosing_symbol)`.
    findings_by_sym: dict[tuple[str, str], list[Finding]] = {}
    for finding in new_code_findings:
        findings_by_sym.setdefault((finding.file, finding.enclosing_symbol), []).append(finding)

    imported_package = False
    call_traces: dict[tuple[str, str, int], str] = {}
    locations: dict[tuple[str, str, int], StaticPath] = {}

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
                        locations.setdefault(key, StaticPath(cmod.file, imp.line, finding, True))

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
                        locations[key] = StaticPath(cmod.file, dcall.line, finding)

        for sym_call in cmod.calls:
            binding = local_bindings.get(sym_call.callee_base)
            if binding is None:
                continue
            subpath, imported_name = binding
            if imported_name == "*":
                exported_name = (
                    sym_call.callee_member.split(".", 1)[0] if sym_call.callee_member else "default"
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
                        locations[key] = StaticPath(cmod.file, sym_call.line, finding)

    if call_traces:
        return ReachabilityResult(
            reachability=Reachability.CALL,
            score=100,
            force_partial=(
                has_unresolved_dynamic
                if application_aware
                else bool(consumer_js.parse_errors or new_js.parse_errors)
            ),
            call_traces=call_traces,
            locations=tuple(locations.values()),
        )

    if has_unresolved_dynamic:
        return ReachabilityResult(reachability=Reachability.UNKNOWN, score=0, force_partial=True)

    if imported_package:
        return ReachabilityResult(reachability=Reachability.IMPORT, score=50)

    return ReachabilityResult(reachability=Reachability.NONE, score=0)


def _split_py_specifier(specifier: str, norm_pkg: str) -> tuple[bool, str]:
    if specifier == norm_pkg:
        return True, ""
    prefix = f"{norm_pkg}."
    if specifier.startswith(prefix):
        return True, specifier[len(prefix) :]
    return False, ""


def _resolve_py_entry_modules(
    subpath: str,
    norm_pkg: str,
    modules: dict[str, ParsedModule],
) -> list[str]:
    if not modules:
        return []
    if not subpath:
        candidates = [
            f"{norm_pkg}/__init__.py",
            f"src/{norm_pkg}/__init__.py",
            f"{norm_pkg}.py",
            f"src/{norm_pkg}.py",
            "__init__.py",
        ]
        matched = [c for c in candidates if c in modules]
        if matched:
            return [matched[0]]
        return [f for f in sorted(modules) if f != "setup.py"]

    rel = "/".join(subpath.split("."))
    candidates = [
        f"{norm_pkg}/{rel}.py",
        f"src/{norm_pkg}/{rel}.py",
        f"{norm_pkg}/{rel}/__init__.py",
        f"src/{norm_pkg}/{rel}/__init__.py",
        f"{rel}.py",
        f"{rel}/__init__.py",
    ]
    return [c for c in candidates if c in modules]


def _resolve_py_spec_file(
    current_file: str,
    spec: str,
    norm_pkg: str,
    modules: dict[str, ParsedModule],
) -> str | None:
    if spec.startswith("."):
        dots = len(spec) - len(spec.lstrip("."))
        tail = spec.lstrip(".")
        base_dir = PurePosixPath(current_file).parent
        for _ in range(max(0, dots - 1)):
            if str(base_dir) in {"", "."}:
                return None
            base_dir = base_dir.parent
        rel_parts = tail.split(".") if tail else []
        stem_path = PurePosixPath(base_dir, *rel_parts)
        stem = "" if str(stem_path) == "." else stem_path.as_posix()
        candidates = [f"{stem}.py", f"{stem}/__init__.py"] if stem else ["__init__.py"]
        for cand in candidates:
            if cand in modules:
                return cand
        return None
    matches, sub = _split_py_specifier(spec, norm_pkg)
    if matches:
        resolved = _resolve_py_entry_modules(sub, norm_pkg, modules)
        return resolved[0] if resolved else None
    return None


def _resolve_py_export_targets(
    entry_file: str,
    exported_name: str,
    norm_pkg: str,
    modules: dict[str, ParsedModule],
    visited: set[tuple[str, str]] | None = None,
) -> list[tuple[str, str]]:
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
    elif exported_name in mod.exports:
        sym = mod.exports[exported_name]
        for hop_sym in _reachable_module_symbols(mod, sym):
            targets.append((entry_file, hop_sym))

    for exp_name, src_spec, src_name in mod.reexports:
        target_file = _resolve_py_spec_file(entry_file, src_spec, norm_pkg, modules)
        if exp_name is None:
            if target_file is not None:
                targets.extend(
                    _resolve_py_export_targets(
                        target_file, exported_name, norm_pkg, modules, visited
                    )
                )
        elif exported_name == "*" or exported_name == exp_name:
            if target_file is not None and src_spec.rstrip(".") != "":
                targets.extend(
                    _resolve_py_export_targets(target_file, src_name, norm_pkg, modules, visited)
                )
            if src_spec and all(ch == "." for ch in src_spec) and src_name != "*":
                sub_file = _resolve_py_spec_file(
                    entry_file, f"{src_spec}{src_name}", norm_pkg, modules
                )
                if sub_file is not None:
                    targets.extend(
                        _resolve_py_export_targets(sub_file, "*", norm_pkg, modules, visited)
                    )
        elif exported_name.startswith(f"{exp_name}."):
            tail = exported_name[len(exp_name) + 1 :]
            if src_spec and all(ch == "." for ch in src_spec) and src_name != "*":
                sub_file = _resolve_py_spec_file(
                    entry_file, f"{src_spec}{src_name}", norm_pkg, modules
                )
                if sub_file is not None:
                    targets.extend(
                        _resolve_py_export_targets(sub_file, tail, norm_pkg, modules, visited)
                    )

    return targets


def _imported_py_files(
    entry_file: str,
    norm_pkg: str,
    modules: dict[str, ParsedModule],
    seen: set[str] | None = None,
) -> list[str]:
    if seen is None:
        seen = set()
    if entry_file in seen or entry_file not in modules:
        return []
    seen.add(entry_file)
    result = [entry_file]
    mod = modules[entry_file]
    for _, src_spec, src_name in mod.reexports:
        sub = _resolve_py_spec_file(entry_file, src_spec, norm_pkg, modules)
        if sub is not None:
            result.extend(_imported_py_files(sub, norm_pkg, modules, seen))
        if src_spec and all(ch == "." for ch in src_spec) and src_name != "*":
            sub2 = _resolve_py_spec_file(entry_file, f"{src_spec}{src_name}", norm_pkg, modules)
            if sub2 is not None:
                result.extend(_imported_py_files(sub2, norm_pkg, modules, seen))
    for imp in mod.imports:
        sub = _resolve_py_spec_file(entry_file, imp.specifier, norm_pkg, modules)
        if sub is not None:
            result.extend(_imported_py_files(sub, norm_pkg, modules, seen))
    return result


def analyze_pypi_reachability(
    *,
    package_name: str,
    new_manifest: PackageManifestData,
    new_py: SnapshotParseResult,
    diff: SnapshotDiffResult,
    app_root: Path | None,
    application_aware: bool = False,
) -> ReachabilityResult:
    """Determine PyPI reachability (`install`, `call`, `import`, `none`, `unknown`) and R."""
    if diff.hook_diffs:
        return ReachabilityResult(reachability=Reachability.INSTALL, score=100)

    new_code_findings = [
        d.finding for d in (*diff.capability_diffs, *diff.encoded_diffs, *diff.paired_eval_diffs)
    ]

    if not new_code_findings and not application_aware:
        if new_manifest.malformed or new_py.parse_errors:
            return ReachabilityResult(
                reachability=Reachability.UNKNOWN, score=0, force_partial=True
            )
        return ReachabilityResult(reachability=Reachability.NONE, score=0)

    if app_root is None or not app_root.is_dir():
        return ReachabilityResult(reachability=Reachability.UNKNOWN, score=0, force_partial=True)

    consumer_py = parse_py_directory(app_root, skip_node_modules=True).parse_result
    consumer_has_eval = any(f.target_category == "dynamic_eval" for f in consumer_py.findings)
    pkg_has_eval = any(f.target_category == "dynamic_eval" for f in new_py.findings)
    has_unresolved_dynamic = (
        consumer_py.has_dynamic_import
        or consumer_has_eval
        or bool(consumer_py.parse_errors)
        or new_py.has_dynamic_import
        or pkg_has_eval
        or bool(new_py.parse_errors)
    )
    if not new_code_findings and application_aware:
        if has_unresolved_dynamic or new_manifest.malformed or new_manifest.missing:
            return ReachabilityResult(Reachability.UNKNOWN, 0, force_partial=True)
        return ReachabilityResult(Reachability.NONE, 0)

    norm_pkg = normalize_pypi_module_name(package_name)
    findings_by_sym: dict[tuple[str, str], list[Finding]] = {}
    for finding in new_code_findings:
        findings_by_sym.setdefault((finding.file, finding.enclosing_symbol), []).append(finding)

    imported_package = False
    call_traces: dict[tuple[str, str, int], str] = {}
    locations: dict[tuple[str, str, int], StaticPath] = {}

    for cmod in consumer_py.modules.values():
        local_bindings: dict[str, list[tuple[str, str, str]]] = defaultdict(list)

        for imp in cmod.imports:
            matches, subpath = _split_py_specifier(imp.specifier, norm_pkg)
            if not matches:
                continue
            imported_package = True
            if imp.local_name:
                local_bindings[imp.local_name].append((subpath, imp.imported_name, imp.specifier))

            for entry_file in _resolve_py_entry_modules(subpath, norm_pkg, new_py.modules):
                for loaded_file in _imported_py_files(entry_file, norm_pkg, new_py.modules):
                    for finding in findings_by_sym.get((loaded_file, "<module>"), ()):
                        key = (finding.file, finding.enclosing_symbol, finding.line)
                        mod_label = f"{norm_pkg}.{subpath}" if subpath else norm_pkg
                        call_traces.setdefault(
                            key,
                            f"{cmod.file} -> {mod_label}.<module> -> {_target_label(finding)}",
                        )
                        locations.setdefault(key, StaticPath(cmod.file, imp.line, finding, True))

        for sym_call in cmod.calls:
            bindings = local_bindings.get(sym_call.callee_base)
            if not bindings:
                continue
            for subpath, imported_name, orig_spec in bindings:
                candidates: list[tuple[str, str]] = []
                if imported_name == "*":
                    if (
                        subpath
                        and orig_spec == f"{norm_pkg}.{subpath}"
                        and sym_call.callee_member
                        and sym_call.callee_member.startswith(f"{subpath}.")
                    ):
                        candidates.append((subpath, sym_call.callee_member[len(subpath) + 1 :]))
                    elif sym_call.callee_member:
                        candidates.append((subpath, sym_call.callee_member))
                        if not subpath and "." in sym_call.callee_member:
                            sub_mod, rest = sym_call.callee_member.split(".", 1)
                            candidates.append((sub_mod, rest))
                    else:
                        candidates.append((subpath, "default"))
                elif sym_call.callee_member is None:
                    candidates.append((subpath, imported_name))
                else:
                    candidates.append((subpath, f"{imported_name}.{sym_call.callee_member}"))

                for res_sub, exported_name in candidates:
                    for entry_file in _resolve_py_entry_modules(res_sub, norm_pkg, new_py.modules):
                        for pkg_file, sym in _resolve_py_export_targets(
                            entry_file, exported_name, norm_pkg, new_py.modules
                        ):
                            for finding in findings_by_sym.get((pkg_file, sym), ()):
                                key = (finding.file, finding.enclosing_symbol, finding.line)
                                trace_sym = (
                                    f"{norm_pkg}.{res_sub}.{exported_name}"
                                    if res_sub
                                    else f"{norm_pkg}.{exported_name}"
                                )
                                call_traces.setdefault(
                                    key,
                                    f"{cmod.file} -> {trace_sym} -> {_target_label(finding)}",
                                )
                                locations[key] = StaticPath(cmod.file, sym_call.line, finding)

    if call_traces:
        return ReachabilityResult(
            reachability=Reachability.CALL,
            score=100,
            force_partial=(
                has_unresolved_dynamic
                if application_aware
                else bool(consumer_py.parse_errors or new_py.parse_errors)
            ),
            call_traces=call_traces,
            locations=tuple(locations.values()),
        )

    if has_unresolved_dynamic:
        return ReachabilityResult(reachability=Reachability.UNKNOWN, score=0, force_partial=True)

    if imported_package:
        return ReachabilityResult(reachability=Reachability.IMPORT, score=50)

    return ReachabilityResult(reachability=Reachability.NONE, score=0)
