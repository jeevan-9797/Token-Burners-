"""Install trigger and bounded multi-hop static reachability for npm and PyPI."""

from collections import defaultdict, deque
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath

from chainproof.analyzer._shared import (
    CoverageDiagnostic,
    Finding,
    ParsedModule,
    SnapshotParseResult,
)
from chainproof.analyzer.diff import SnapshotDiffResult
from chainproof.analyzer.js_parser import parse_js_directory
from chainproof.analyzer.manifest import (
    PackageManifestData,
    normalize_pypi_module_name,
    parse_package_json,
    parse_pyproject_manifest,
)
from chainproof.analyzer.py_parser import parse_py_directory
from chainproof.schemas.models import Reachability

MAX_GRAPH_HOPS: int = 16

_STANDARD_JS_ENTRIES: tuple[str, ...] = (
    "index.js",
    "index.mjs",
    "index.cjs",
    "src/index.js",
    "src/index.mjs",
    "src/index.cjs",
    "app.js",
    "src/app.js",
    "server.js",
    "src/server.js",
    "main.js",
    "src/main.js",
    "cli.js",
    "bin/cli.js",
)
_STANDARD_PY_ENTRIES: tuple[str, ...] = (
    "main.py",
    "app/main.py",
    "src/main.py",
    "app.py",
    "src/app.py",
    "server.py",
    "cli.py",
    "wsgi.py",
    "asgi.py",
    "manage.py",
    "run.py",
)
_UNSUPPORTED_JS_FILES: frozenset[str] = frozenset({".ts", ".tsx", ".node"})
_UNSUPPORTED_PY_FILES: frozenset[str] = frozenset({".pyc", ".pyd", ".so", ".dll"})


@dataclass(frozen=True)
class StaticPath:
    """Confirmed static consumer location linked to a package finding."""

    consumer_file: str
    consumer_line: int
    finding: Finding
    is_import: bool = False


@dataclass(frozen=True)
class ReachabilityResult:
    """Computed reachability enum, R factor, partial coverage flag, and call traces."""

    reachability: Reachability
    score: int
    force_partial: bool = False
    call_traces: dict[tuple[str, str, int], str] = field(default_factory=dict)
    locations: tuple[StaticPath, ...] = ()
    application_diagnostics: tuple[CoverageDiagnostic, ...] = ()
    consumer_supported: bool = True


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
    exports_map = dict(manifest.exports_map)
    clean = subpath.lstrip("./")
    if clean in exports_map:
        matched_exp = [t for t in exports_map[clean] if t in modules]
        if matched_exp:
            return matched_exp
    for exp_key, targets in manifest.exports_map:
        if "*" in exp_key:
            prefix, suffix = exp_key.split("*", 1)
            if clean.startswith(prefix) and clean.endswith(suffix):
                star_val = clean[len(prefix) : len(clean) - len(suffix) if suffix else None]
                matched_wild = [
                    t.replace("*", star_val) for t in targets if t.replace("*", star_val) in modules
                ]
                if matched_wild:
                    return matched_wild

    if not subpath:
        matched = [f for f in manifest.entry_files if f in modules]
        if matched:
            return [matched[0]]
        return sorted(modules.keys())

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
    return [cand for cand in candidates if cand in modules]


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


def _seed_js_export_nodes(
    entry_file: str,
    exported_name: str,
    modules: dict[str, ParsedModule],
    visited_exports: set[tuple[str, str]] | None = None,
) -> list[tuple[str, str]]:
    if visited_exports is None:
        visited_exports = set()
    state = (entry_file, exported_name)
    if state in visited_exports or entry_file not in modules:
        return []
    visited_exports.add(state)

    mod = modules[entry_file]
    seeds: list[tuple[str, str]] = []

    if exported_name == "*":
        for sym in mod.exports.values():
            seeds.append((entry_file, sym))
            for imp in mod.imports:
                if imp.local_name == sym:
                    sub = _resolve_relative_module(entry_file, imp.specifier, modules)
                    if sub is not None:
                        seeds.extend(
                            _seed_js_export_nodes(sub, imp.imported_name, modules, visited_exports)
                        )
    elif exported_name in mod.exports:
        sym = mod.exports[exported_name]
        seeds.append((entry_file, sym))
        for imp in mod.imports:
            if imp.local_name == sym:
                sub = _resolve_relative_module(entry_file, imp.specifier, modules)
                if sub is not None:
                    seeds.extend(
                        _seed_js_export_nodes(sub, imp.imported_name, modules, visited_exports)
                    )
    elif "." in exported_name:
        cls_name, meth_name = exported_name.split(".", 1)
        if cls_name in mod.exports:
            seeds.append((entry_file, f"{mod.exports[cls_name]}.{meth_name}"))
        seeds.append((entry_file, exported_name))

    for exp_name, src_spec, src_name in mod.reexports:
        target_file = _resolve_relative_module(entry_file, src_spec, modules)
        if target_file is None:
            continue
        if exp_name is None:
            seeds.extend(
                _seed_js_export_nodes(target_file, exported_name, modules, visited_exports)
            )
        elif exported_name in {"*", exp_name}:
            seeds.extend(_seed_js_export_nodes(target_file, src_name, modules, visited_exports))
        elif exported_name.startswith(f"{exp_name}.") and src_name == "*":
            tail = exported_name[len(exp_name) + 1 :]
            seeds.extend(_seed_js_export_nodes(target_file, tail, modules, visited_exports))

    return seeds


def _resolve_js_package_targets(
    entry_file: str,
    exported_name: str,
    modules: dict[str, ParsedModule],
) -> list[tuple[str, str]]:
    """Resolve exported JS symbol through multi-hop intra-package calls and re-exports."""
    visited: set[tuple[str, str]] = set()
    queue: deque[tuple[str, str, int]] = deque()
    for node in _seed_js_export_nodes(entry_file, exported_name, modules):
        if node not in visited:
            visited.add(node)
            queue.append((*node, 0))

    reached: list[tuple[str, str]] = []
    while queue:
        cur_file, cur_sym, depth = queue.popleft()
        reached.append((cur_file, cur_sym))
        if depth >= MAX_GRAPH_HOPS or cur_file not in modules:
            continue
        mod = modules[cur_file]

        imp_by_local = {imp.local_name: imp for imp in mod.imports if imp.local_name}
        for call in mod.calls:
            if call.caller_symbol != cur_sym:
                continue
            if call.callee_member is None:
                if call.callee_base in imp_by_local:
                    imp = imp_by_local[call.callee_base]
                    sub = _resolve_relative_module(cur_file, imp.specifier, modules)
                    if sub is not None:
                        for nxt in _seed_js_export_nodes(sub, imp.imported_name, modules):
                            if nxt not in visited:
                                visited.add(nxt)
                                queue.append((*nxt, depth + 1))
                else:
                    nxt = (cur_file, call.callee_base)
                    if nxt not in visited:
                        visited.add(nxt)
                        queue.append((*nxt, depth + 1))
            else:
                if call.callee_base in imp_by_local:
                    imp = imp_by_local[call.callee_base]
                    sub = _resolve_relative_module(cur_file, imp.specifier, modules)
                    if sub is not None:
                        target = (
                            call.callee_member.split(".", 1)[0]
                            if imp.imported_name == "*"
                            else f"{imp.imported_name}.{call.callee_member}"
                        )
                        for nxt in _seed_js_export_nodes(sub, target, modules):
                            if nxt not in visited:
                                visited.add(nxt)
                                queue.append((*nxt, depth + 1))
                elif call.callee_base == "this" and "." in cur_sym:
                    cls_prefix = cur_sym.split(".", 1)[0]
                    nxt = (cur_file, f"{cls_prefix}.{call.callee_member}")
                    if nxt not in visited:
                        visited.add(nxt)
                        queue.append((*nxt, depth + 1))
                else:
                    nxt = (cur_file, f"{call.callee_base}.{call.callee_member}")
                    if nxt not in visited:
                        visited.add(nxt)
                        queue.append((*nxt, depth + 1))

        for dcall in mod.direct_package_calls:
            if dcall.caller_symbol != cur_sym:
                continue
            sub = _resolve_relative_module(cur_file, dcall.specifier, modules)
            if sub is not None:
                for nxt in _seed_js_export_nodes(sub, dcall.exported_name, modules):
                    if nxt not in visited:
                        visited.add(nxt)
                        queue.append((*nxt, depth + 1))

    return reached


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


def _js_consumer_entry_nodes(
    app_root: Path,
    consumer_js: SnapshotParseResult,
) -> list[tuple[str, str]]:
    manifest = parse_package_json(app_root, required=False)
    explicit_entries: list[str] = []
    for cand in (*manifest.entry_files, *manifest.bin_entries, *manifest.script_files):
        if cand in consumer_js.modules and cand not in explicit_entries:
            explicit_entries.append(cand)
    standard_present = [f for f in _STANDARD_JS_ENTRIES if f in consumer_js.modules]

    imported_by_other: set[str] = set()
    for cfile, cmod in consumer_js.modules.items():
        for imp in cmod.imports:
            sub = _resolve_relative_module(cfile, imp.specifier, consumer_js.modules)
            if sub is not None and sub != cfile:
                imported_by_other.add(sub)
        for _, src_spec, _ in cmod.reexports:
            sub = _resolve_relative_module(cfile, src_spec, consumer_js.modules)
            if sub is not None and sub != cfile:
                imported_by_other.add(sub)

    all_modules = sorted(consumer_js.modules.keys())
    roots = list(dict.fromkeys([*explicit_entries, *standard_present, *all_modules]))

    nodes: list[tuple[str, str]] = []
    for cfile in roots:
        cmod = consumer_js.modules[cfile]
        seeds = set(cmod.entry_symbols) | {"<module>"}
        if cfile not in imported_by_other:
            seeds.update(cmod.top_level_symbols)
        for sym in sorted(seeds):
            nodes.append((cfile, sym))
    return nodes


def _format_consumer_prefix(chain: tuple[str, ...], consumer_file: str) -> str:
    if len(chain) <= 1:
        return consumer_file
    return " -> ".join(chain)


def _reachable_js_consumer_graph(
    app_root: Path,
    consumer_js: SnapshotParseResult,
) -> dict[tuple[str, str], tuple[str, ...]]:
    visited: dict[tuple[str, str], tuple[str, ...]] = {}
    queue: deque[tuple[str, str, int]] = deque()
    for file_name, sym in _js_consumer_entry_nodes(app_root, consumer_js):
        key = (file_name, sym)
        if key not in visited:
            label = file_name if sym == "<module>" else f"{file_name}:{sym}"
            visited[key] = (label,)
            queue.append((file_name, sym, 0))

    while queue:
        cur_file, cur_sym, depth = queue.popleft()
        chain = visited[(cur_file, cur_sym)]
        if depth >= MAX_GRAPH_HOPS or cur_file not in consumer_js.modules:
            continue
        cmod = consumer_js.modules[cur_file]

        if cur_sym == "<module>":
            for imp in cmod.imports:
                sub = _resolve_relative_module(cur_file, imp.specifier, consumer_js.modules)
                if sub is not None and (sub, "<module>") not in visited:
                    visited[(sub, "<module>")] = (*chain, sub)
                    queue.append((sub, "<module>", depth + 1))

        imp_by_local = {imp.local_name: imp for imp in cmod.imports if imp.local_name}
        for call in cmod.calls:
            if call.caller_symbol != cur_sym:
                continue
            if call.callee_member is None:
                if call.callee_base in imp_by_local:
                    imp = imp_by_local[call.callee_base]
                    sub = _resolve_relative_module(cur_file, imp.specifier, consumer_js.modules)
                    if sub is not None:
                        if (sub, "<module>") not in visited:
                            visited[(sub, "<module>")] = (*chain, sub)
                            queue.append((sub, "<module>", depth + 1))
                        for target_file, target_sym in _seed_js_export_nodes(
                            sub, imp.imported_name, consumer_js.modules
                        ):
                            nxt = (target_file, target_sym)
                            if nxt not in visited:
                                visited[nxt] = (*chain, f"{target_file}:{target_sym}")
                                queue.append((*nxt, depth + 1))
                else:
                    nxt = (cur_file, call.callee_base)
                    if nxt not in visited:
                        visited[nxt] = (*chain, call.callee_base)
                        queue.append((*nxt, depth + 1))
            elif call.callee_base in imp_by_local:
                imp = imp_by_local[call.callee_base]
                sub = _resolve_relative_module(cur_file, imp.specifier, consumer_js.modules)
                if sub is not None:
                    if (sub, "<module>") not in visited:
                        visited[(sub, "<module>")] = (*chain, sub)
                        queue.append((sub, "<module>", depth + 1))
                    target = (
                        call.callee_member.split(".", 1)[0]
                        if imp.imported_name == "*"
                        else f"{imp.imported_name}.{call.callee_member}"
                    )
                    for target_file, target_sym in _seed_js_export_nodes(
                        sub, target, consumer_js.modules
                    ):
                        nxt = (target_file, target_sym)
                        if nxt not in visited:
                            visited[nxt] = (*chain, f"{target_file}:{target_sym}")
                            queue.append((*nxt, depth + 1))
            elif call.callee_base == "this" and "." in cur_sym:
                cls_prefix = cur_sym.split(".", 1)[0]
                nxt = (cur_file, f"{cls_prefix}.{call.callee_member}")
                if nxt not in visited:
                    visited[nxt] = (*chain, call.callee_member)
                    queue.append((*nxt, depth + 1))

    return visited


def _filter_app_diagnostics(
    diagnostics: list[CoverageDiagnostic],
    *,
    unsupported_suffixes: frozenset[str],
) -> tuple[list[CoverageDiagnostic], bool]:
    filtered: list[CoverageDiagnostic] = []
    has_unsupported = False
    for diag in diagnostics:
        if diag.reason == "unsupported_syntax":
            suffix = PurePosixPath(diag.file).suffix.lower()
            if suffix in unsupported_suffixes:
                has_unsupported = True
                msg = (
                    "unsupported typescript syntax"
                    if suffix in {".ts", ".tsx"}
                    else "unsupported binary or native module"
                )
                filtered.append(CoverageDiagnostic(diag.file, diag.line, diag.reason, msg))
            continue
        filtered.append(diag)
    return filtered, has_unsupported


def _collect_pkg_diagnostics(parse_result: SnapshotParseResult) -> list[CoverageDiagnostic]:
    return [
        CoverageDiagnostic(d.file, d.line, d.reason, d.message)
        for d in parse_result.diagnostics
        if d.reason != "unsupported_syntax"
        or PurePosixPath(d.file).suffix.lower() in (_UNSUPPORTED_JS_FILES | _UNSUPPORTED_PY_FILES)
    ]


def _resolve_js_consumer_pkg_binding(
    start_file: str,
    member_name: str,
    modules: dict[str, ParsedModule],
    package_name: str,
    visited: set[tuple[str, str]] | None = None,
) -> list[tuple[str, str]]:
    """Follow consumer relative re-exports to external package `(subpath, exported_name)`."""
    if visited is None:
        visited = set()
    state = (start_file, member_name)
    if state in visited or start_file not in modules:
        return []
    visited.add(state)

    cmod = modules[start_file]
    hits: list[tuple[str, str]] = []
    for exp_name, src_spec, src_name in cmod.reexports:
        if exp_name is not None and member_name not in {"*", exp_name}:
            continue
        matches, subpath = _split_package_specifier(src_spec, package_name)
        if matches:
            target = member_name if src_name == "*" else src_name
            hits.append((subpath, target))
            continue
        sub = _resolve_relative_module(start_file, src_spec, modules)
        if sub is not None:
            next_name = member_name if src_name == "*" else src_name
            hits.extend(
                _resolve_js_consumer_pkg_binding(sub, next_name, modules, package_name, visited)
            )
    return hits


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
        app_diags: list[CoverageDiagnostic] = []
        force_partial = bool(new_js.parse_errors or new_manifest.malformed or new_manifest.missing)
        if application_aware:
            app_diags.extend(_collect_pkg_diagnostics(new_js))
            if app_root is not None and app_root.is_dir():
                consumer_js = parse_js_directory(app_root, skip_node_modules=True)
                c_diags, has_ts = _filter_app_diagnostics(
                    consumer_js.diagnostics, unsupported_suffixes=_UNSUPPORTED_JS_FILES
                )
                app_diags.extend(c_diags)
                if has_ts or consumer_js.parse_errors:
                    force_partial = True
        return ReachabilityResult(
            reachability=Reachability.INSTALL,
            score=100,
            force_partial=force_partial if application_aware else False,
            application_diagnostics=tuple(app_diags),
        )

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
        pkg_diags = _collect_pkg_diagnostics(new_js) if application_aware else []
        return ReachabilityResult(
            reachability=Reachability.UNKNOWN,
            score=0,
            force_partial=True,
            application_diagnostics=tuple(pkg_diags),
            consumer_supported=False,
        )

    consumer_js = parse_js_directory(app_root, skip_node_modules=True)
    c_diags, c_unsupported = _filter_app_diagnostics(
        consumer_js.diagnostics, unsupported_suffixes=_UNSUPPORTED_JS_FILES
    )
    consumer_supported = bool(consumer_js.modules) and not c_unsupported

    consumer_has_eval = any(f.target_category == "dynamic_eval" for f in consumer_js.findings)
    pkg_has_eval = any(f.target_category == "dynamic_eval" for f in new_js.findings)
    has_non_eval_parse_issue = (
        consumer_js.has_dynamic_import
        or bool(consumer_js.parse_errors)
        or new_js.has_dynamic_import
        or bool(new_js.parse_errors)
    )
    has_unresolved_dynamic = (
        has_non_eval_parse_issue
        or consumer_has_eval
        or (
            (consumer_js.has_dynamic_reflection or new_js.has_dynamic_reflection or c_unsupported)
            if application_aware
            else False
        )
        or (pkg_has_eval if not new_code_findings else False)
    )

    all_app_diags: list[CoverageDiagnostic] = []
    if application_aware:
        all_app_diags.extend(_collect_pkg_diagnostics(new_js))
        all_app_diags.extend(c_diags)
        if not consumer_js.modules and not c_unsupported:
            all_app_diags.append(
                CoverageDiagnostic(
                    file="package.json" if (app_root / "package.json").is_file() else "index.js",
                    line=None,
                    reason="unsupported_syntax",
                    message="no supported javascript modules in application snapshot",
                )
            )

    if not new_code_findings and application_aware:
        if (
            has_unresolved_dynamic
            or not consumer_supported
            or new_manifest.malformed
            or new_manifest.missing
        ):
            return ReachabilityResult(
                Reachability.UNKNOWN,
                0,
                force_partial=True,
                application_diagnostics=tuple(all_app_diags),
                consumer_supported=consumer_supported,
            )
        return ReachabilityResult(
            Reachability.NONE,
            0,
            application_diagnostics=tuple(all_app_diags),
            consumer_supported=consumer_supported,
        )

    findings_by_sym: dict[tuple[str, str], list[Finding]] = {}
    for finding in new_code_findings:
        findings_by_sym.setdefault((finding.file, finding.enclosing_symbol), []).append(finding)

    reachable_consumer = _reachable_js_consumer_graph(app_root, consumer_js)
    imported_package = False
    call_traces: dict[tuple[str, str, int], str] = {}
    locations: dict[tuple[str, str, int], StaticPath] = {}

    for cfile, cmod in sorted(consumer_js.modules.items()):
        local_bindings: dict[str, tuple[str, str]] = {}
        module_reachable = (cfile, "<module>") in reachable_consumer

        for imp in cmod.imports:
            matches, subpath = _split_package_specifier(imp.specifier, package_name)
            if not matches:
                continue
            if module_reachable:
                imported_package = True
            if imp.local_name:
                local_bindings[imp.local_name] = (subpath, imp.imported_name)

            if module_reachable:
                entry_prefix = _format_consumer_prefix(
                    reachable_consumer[(cfile, "<module>")], cmod.file
                )
                for entry_file in _resolve_entry_modules(subpath, new_manifest, new_js.modules):
                    for loaded_file in _imported_module_files(entry_file, new_js.modules):
                        for finding in findings_by_sym.get((loaded_file, "<module>"), ()):
                            key = (finding.file, finding.enclosing_symbol, finding.line)
                            call_traces.setdefault(
                                key, f"{entry_prefix} -> <module> -> {_target_label(finding)}"
                            )
                            locations.setdefault(
                                key, StaticPath(cmod.file, imp.line, finding, True)
                            )

        for dcall in cmod.direct_package_calls:
            matches, subpath = _split_package_specifier(dcall.specifier, package_name)
            if not matches:
                continue
            caller_key = (cfile, dcall.caller_symbol)
            if caller_key not in reachable_consumer:
                continue
            imported_package = True
            entry_prefix = _format_consumer_prefix(reachable_consumer[caller_key], cmod.file)
            for entry_file in _resolve_entry_modules(subpath, new_manifest, new_js.modules):
                for pkg_file, sym in _resolve_js_package_targets(
                    entry_file, dcall.exported_name, new_js.modules
                ):
                    for finding in findings_by_sym.get((pkg_file, sym), ()):
                        key = (finding.file, finding.enclosing_symbol, finding.line)
                        call_traces.setdefault(
                            key,
                            f"{entry_prefix} -> {dcall.exported_name} -> {_target_label(finding)}",
                        )
                        locations[key] = StaticPath(cmod.file, dcall.line, finding)

        for sym_call in cmod.calls:
            caller_key = (cfile, sym_call.caller_symbol)
            if caller_key not in reachable_consumer:
                continue
            call_targets: list[tuple[str, str]] = []
            binding = local_bindings.get(sym_call.callee_base)
            if binding is not None:
                imported_package = True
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
                    exported_name = f"{imported_name}.{sym_call.callee_member}"
                call_targets.append((subpath, exported_name))
            else:
                for imp in cmod.imports:
                    if imp.local_name != sym_call.callee_base:
                        continue
                    sub_cfile = _resolve_relative_module(cfile, imp.specifier, consumer_js.modules)
                    if sub_cfile is None:
                        continue
                    if imp.imported_name == "*":
                        mem = (
                            sym_call.callee_member.split(".", 1)[0]
                            if sym_call.callee_member
                            else "default"
                        )
                    elif sym_call.callee_member is None:
                        mem = imp.imported_name
                    else:
                        mem = f"{imp.imported_name}.{sym_call.callee_member}"
                    call_targets.extend(
                        _resolve_js_consumer_pkg_binding(
                            sub_cfile, mem, consumer_js.modules, package_name
                        )
                    )

            if not call_targets:
                continue

            entry_prefix = _format_consumer_prefix(reachable_consumer[caller_key], cmod.file)
            for subpath, exported_name in call_targets:
                for entry_file in _resolve_entry_modules(subpath, new_manifest, new_js.modules):
                    for pkg_file, sym in _resolve_js_package_targets(
                        entry_file, exported_name, new_js.modules
                    ):
                        for finding in findings_by_sym.get((pkg_file, sym), ()):
                            key = (finding.file, finding.enclosing_symbol, finding.line)
                            call_traces.setdefault(
                                key,
                                f"{entry_prefix} -> {exported_name} -> {_target_label(finding)}",
                            )
                            locations[key] = StaticPath(cmod.file, sym_call.line, finding)

    if call_traces:
        return ReachabilityResult(
            reachability=Reachability.CALL,
            score=100,
            force_partial=(
                (has_unresolved_dynamic or not consumer_supported)
                if application_aware
                else bool(consumer_js.parse_errors or new_js.parse_errors)
            ),
            call_traces=call_traces,
            locations=tuple(locations.values()),
            application_diagnostics=tuple(all_app_diags),
            consumer_supported=consumer_supported,
        )

    if has_unresolved_dynamic or (application_aware and not consumer_supported):
        return ReachabilityResult(
            reachability=Reachability.UNKNOWN,
            score=0,
            force_partial=True,
            application_diagnostics=tuple(all_app_diags),
            consumer_supported=consumer_supported,
        )

    if imported_package:
        return ReachabilityResult(
            reachability=Reachability.IMPORT,
            score=50,
            application_diagnostics=tuple(all_app_diags),
            consumer_supported=consumer_supported,
        )

    return ReachabilityResult(
        reachability=Reachability.NONE,
        score=0,
        application_diagnostics=tuple(all_app_diags),
        consumer_supported=consumer_supported,
    )


def _split_py_specifier(specifier: str, pkg_roots: list[str]) -> tuple[bool, str, str]:
    for root_mod in pkg_roots:
        if specifier == root_mod:
            return True, "", root_mod
        prefix = f"{root_mod}."
        if specifier.startswith(prefix):
            return True, specifier[len(prefix) :], root_mod
    return False, "", ""


def _resolve_py_entry_modules(
    subpath: str,
    pkg_roots: list[str],
    modules: dict[str, ParsedModule],
) -> list[str]:
    if not modules:
        return []
    if not subpath:
        candidates: list[str] = []
        for norm_pkg in pkg_roots:
            candidates.extend(
                [
                    f"{norm_pkg}/__init__.py",
                    f"src/{norm_pkg}/__init__.py",
                    f"{norm_pkg}.py",
                    f"src/{norm_pkg}.py",
                ]
            )
        candidates.append("__init__.py")
        matched = [c for c in candidates if c in modules]
        if matched:
            return [matched[0]]
        return [f for f in sorted(modules) if f != "setup.py"]

    rel = "/".join(subpath.split("."))
    candidates = []
    for norm_pkg in pkg_roots:
        candidates.extend(
            [
                f"{norm_pkg}/{rel}.py",
                f"src/{norm_pkg}/{rel}.py",
                f"{norm_pkg}/{rel}/__init__.py",
                f"src/{norm_pkg}/{rel}/__init__.py",
            ]
        )
    candidates.extend([f"{rel}.py", f"{rel}/__init__.py"])
    return [c for c in candidates if c in modules]


def _resolve_py_spec_file(
    current_file: str,
    spec: str,
    pkg_roots: list[str],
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
    matches, sub, _ = _split_py_specifier(spec, pkg_roots)
    if matches:
        resolved = _resolve_py_entry_modules(sub, pkg_roots, modules)
        return resolved[0] if resolved else None
    return None


def _seed_py_export_nodes(
    entry_file: str,
    exported_name: str,
    pkg_roots: list[str],
    modules: dict[str, ParsedModule],
    visited_exports: set[tuple[str, str]] | None = None,
) -> list[tuple[str, str]]:
    if visited_exports is None:
        visited_exports = set()
    state = (entry_file, exported_name)
    if state in visited_exports or entry_file not in modules:
        return []
    visited_exports.add(state)

    mod = modules[entry_file]
    seeds: list[tuple[str, str]] = []

    if exported_name == "*":
        for sym in mod.exports.values():
            seeds.append((entry_file, sym))
    elif exported_name in mod.exports:
        seeds.append((entry_file, mod.exports[exported_name]))

    for exp_name, src_spec, src_name in mod.reexports:
        target_file = _resolve_py_spec_file(entry_file, src_spec, pkg_roots, modules)
        if exp_name is None:
            if target_file is not None:
                seeds.extend(
                    _seed_py_export_nodes(
                        target_file, exported_name, pkg_roots, modules, visited_exports
                    )
                )
        elif exported_name in {"*", exp_name}:
            if target_file is not None and src_spec.rstrip(".") != "":
                seeds.extend(
                    _seed_py_export_nodes(
                        target_file, src_name, pkg_roots, modules, visited_exports
                    )
                )
            if src_spec and all(ch == "." for ch in src_spec) and src_name != "*":
                sub_file = _resolve_py_spec_file(
                    entry_file, f"{src_spec}{src_name}", pkg_roots, modules
                )
                if sub_file is not None:
                    seeds.extend(
                        _seed_py_export_nodes(sub_file, "*", pkg_roots, modules, visited_exports)
                    )
        elif exported_name.startswith(f"{exp_name}."):
            tail = exported_name[len(exp_name) + 1 :]
            if target_file is not None and src_spec.rstrip(".") != "":
                seeds.extend(
                    _seed_py_export_nodes(
                        target_file, f"{src_name}.{tail}", pkg_roots, modules, visited_exports
                    )
                )
            if src_spec and all(ch == "." for ch in src_spec) and src_name != "*":
                sub_file = _resolve_py_spec_file(
                    entry_file, f"{src_spec}{src_name}", pkg_roots, modules
                )
                if sub_file is not None:
                    seeds.extend(
                        _seed_py_export_nodes(sub_file, tail, pkg_roots, modules, visited_exports)
                    )

    return seeds


def _resolve_py_package_targets(
    entry_file: str,
    exported_name: str,
    pkg_roots: list[str],
    modules: dict[str, ParsedModule],
) -> list[tuple[str, str]]:
    """Resolve exported Python symbol through multi-hop intra-package calls and re-exports."""
    visited: set[tuple[str, str]] = set()
    queue: deque[tuple[str, str, int]] = deque()
    for node in _seed_py_export_nodes(entry_file, exported_name, pkg_roots, modules):
        if node not in visited:
            visited.add(node)
            queue.append((*node, 0))

    reached: list[tuple[str, str]] = []
    while queue:
        cur_file, cur_sym, depth = queue.popleft()
        reached.append((cur_file, cur_sym))
        if depth >= MAX_GRAPH_HOPS or cur_file not in modules:
            continue
        mod = modules[cur_file]

        imp_by_local = {imp.local_name: imp for imp in mod.imports if imp.local_name}
        for call in mod.calls:
            if call.caller_symbol != cur_sym:
                continue
            if call.callee_member is None:
                if call.callee_base in imp_by_local:
                    imp = imp_by_local[call.callee_base]
                    sub = _resolve_py_spec_file(cur_file, imp.specifier, pkg_roots, modules)
                    if sub is not None:
                        for nxt in _seed_py_export_nodes(
                            sub, imp.imported_name, pkg_roots, modules
                        ):
                            if nxt not in visited:
                                visited.add(nxt)
                                queue.append((*nxt, depth + 1))
                    elif imp.specifier.startswith(".") and imp.imported_name != "*":
                        sub2 = _resolve_py_spec_file(
                            cur_file, f"{imp.specifier}.{imp.imported_name}", pkg_roots, modules
                        )
                        if sub2 is not None:
                            for nxt in _seed_py_export_nodes(sub2, "*", pkg_roots, modules):
                                if nxt not in visited:
                                    visited.add(nxt)
                                    queue.append((*nxt, depth + 1))
                else:
                    nxt = (cur_file, call.callee_base)
                    if nxt not in visited:
                        visited.add(nxt)
                        queue.append((*nxt, depth + 1))
            else:
                if call.callee_base in imp_by_local:
                    imp = imp_by_local[call.callee_base]
                    sub = _resolve_py_spec_file(cur_file, imp.specifier, pkg_roots, modules)
                    if sub is not None:
                        if imp.imported_name == "*":
                            target = call.callee_member
                        else:
                            target = f"{imp.imported_name}.{call.callee_member}"
                        for nxt in _seed_py_export_nodes(sub, target, pkg_roots, modules):
                            if nxt not in visited:
                                visited.add(nxt)
                                queue.append((*nxt, depth + 1))
                    elif imp.specifier.startswith(".") and imp.imported_name != "*":
                        sub2 = _resolve_py_spec_file(
                            cur_file, f"{imp.specifier}.{imp.imported_name}", pkg_roots, modules
                        )
                        if sub2 is not None:
                            for nxt in _seed_py_export_nodes(
                                sub2, call.callee_member, pkg_roots, modules
                            ):
                                if nxt not in visited:
                                    visited.add(nxt)
                                    queue.append((*nxt, depth + 1))
                elif call.callee_base == "self" and "." in cur_sym:
                    cls_prefix = cur_sym.split(".", 1)[0]
                    nxt = (cur_file, f"{cls_prefix}.{call.callee_member}")
                    if nxt not in visited:
                        visited.add(nxt)
                        queue.append((*nxt, depth + 1))
                else:
                    nxt = (cur_file, f"{call.callee_base}.{call.callee_member}")
                    if nxt not in visited:
                        visited.add(nxt)
                        queue.append((*nxt, depth + 1))

    return reached


def _imported_py_files(
    entry_file: str,
    pkg_roots: list[str],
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
        sub = _resolve_py_spec_file(entry_file, src_spec, pkg_roots, modules)
        if sub is not None:
            result.extend(_imported_py_files(sub, pkg_roots, modules, seen))
        if src_spec and all(ch == "." for ch in src_spec) and src_name != "*":
            sub2 = _resolve_py_spec_file(entry_file, f"{src_spec}{src_name}", pkg_roots, modules)
            if sub2 is not None:
                result.extend(_imported_py_files(sub2, pkg_roots, modules, seen))
    for imp in mod.imports:
        sub = _resolve_py_spec_file(entry_file, imp.specifier, pkg_roots, modules)
        if sub is not None:
            result.extend(_imported_py_files(sub, pkg_roots, modules, seen))
    return result


def _resolve_consumer_py_file(
    current_file: str,
    spec: str,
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
        for cand in [f"{stem}.py", f"{stem}/__init__.py"] if stem else ["__init__.py"]:
            if cand in modules:
                return cand
        return None
    rel = "/".join(spec.split("."))
    cur_parent = PurePosixPath(current_file).parent.as_posix()
    candidates = [
        f"{rel}.py",
        f"{rel}/__init__.py",
        f"src/{rel}.py",
        f"src/{rel}/__init__.py",
    ]
    if cur_parent not in {"", "."}:
        candidates.extend([f"{cur_parent}/{rel}.py", f"{cur_parent}/{rel}/__init__.py"])
    for cand in candidates:
        if cand in modules:
            return cand
    return None


def _py_consumer_entry_nodes(
    app_root: Path,
    consumer_py: SnapshotParseResult,
) -> list[tuple[str, str]]:
    py_manifest = parse_pyproject_manifest(app_root, {})
    nodes: list[tuple[str, str]] = []
    explicit_files: list[str] = []
    for mod_dotted, func_name in py_manifest.py_script_entries:
        resolved = _resolve_consumer_py_file("", mod_dotted, consumer_py.modules)
        if resolved is not None:
            if resolved not in explicit_files:
                explicit_files.append(resolved)
            nodes.append((resolved, "<module>"))
            nodes.append((resolved, func_name))

    imported_by_other: set[str] = set()
    for cfile, cmod in consumer_py.modules.items():
        for imp in cmod.imports:
            sub = _resolve_consumer_py_file(cfile, imp.specifier, consumer_py.modules)
            if sub is None and imp.imported_name != "*":
                sub = _resolve_consumer_py_file(
                    cfile, f"{imp.specifier}.{imp.imported_name}", consumer_py.modules
                )
            if sub is not None and sub != cfile:
                imported_by_other.add(sub)
        for _, src_spec, src_name in cmod.reexports:
            sub = _resolve_consumer_py_file(cfile, src_spec, consumer_py.modules)
            if sub is None and src_name != "*":
                sub = _resolve_consumer_py_file(
                    cfile, f"{src_spec}.{src_name}", consumer_py.modules
                )
            if sub is not None and sub != cfile:
                imported_by_other.add(sub)

    standard_present = [f for f in _STANDARD_PY_ENTRIES if f in consumer_py.modules]
    all_modules = sorted(consumer_py.modules.keys())
    roots = list(dict.fromkeys([*explicit_files, *standard_present, *all_modules]))

    for cfile in roots:
        cmod = consumer_py.modules[cfile]
        seeds = set(cmod.entry_symbols) | {"<module>"}
        if cfile not in imported_by_other:
            seeds.update(cmod.top_level_symbols)
        for sym in sorted(seeds):
            pair = (cfile, sym)
            if pair not in nodes:
                nodes.append(pair)
    return nodes


def _reachable_py_consumer_graph(
    app_root: Path,
    consumer_py: SnapshotParseResult,
) -> dict[tuple[str, str], tuple[str, ...]]:
    visited: dict[tuple[str, str], tuple[str, ...]] = {}
    queue: deque[tuple[str, str, int]] = deque()
    for cfile, sym in _py_consumer_entry_nodes(app_root, consumer_py):
        key = (cfile, sym)
        if key not in visited:
            label = cfile if sym == "<module>" else f"{cfile}:{sym}"
            visited[key] = (label,)
            queue.append((cfile, sym, 0))

    while queue:
        cur_file, cur_sym, depth = queue.popleft()
        chain = visited[(cur_file, cur_sym)]
        if depth >= MAX_GRAPH_HOPS or cur_file not in consumer_py.modules:
            continue
        cmod = consumer_py.modules[cur_file]

        if cur_sym == "<module>":
            for imp in cmod.imports:
                sub = _resolve_consumer_py_file(cur_file, imp.specifier, consumer_py.modules)
                if sub is None and imp.imported_name != "*":
                    sub = _resolve_consumer_py_file(
                        cur_file, f"{imp.specifier}.{imp.imported_name}", consumer_py.modules
                    )
                if sub is not None:
                    if (sub, "<module>") not in visited:
                        visited[(sub, "<module>")] = (*chain, sub)
                        queue.append((sub, "<module>", depth + 1))
                    for esym in sorted(consumer_py.modules[sub].entry_symbols):
                        if esym != "<module>" and (sub, esym) not in visited:
                            visited[(sub, esym)] = (*chain, f"{sub}:{esym}")
                            queue.append((sub, esym, depth + 1))

        imp_by_local = {imp.local_name: imp for imp in cmod.imports if imp.local_name}
        for call in cmod.calls:
            if call.caller_symbol != cur_sym:
                continue
            if call.callee_member is None:
                if call.callee_base in imp_by_local:
                    imp = imp_by_local[call.callee_base]
                    sub = _resolve_consumer_py_file(cur_file, imp.specifier, consumer_py.modules)
                    if sub is not None:
                        if (sub, "<module>") not in visited:
                            visited[(sub, "<module>")] = (*chain, sub)
                            queue.append((sub, "<module>", depth + 1))
                        target_sym = imp.imported_name
                        nxt = (sub, target_sym)
                        if nxt not in visited:
                            visited[nxt] = (*chain, f"{sub}:{target_sym}")
                            queue.append((*nxt, depth + 1))
                else:
                    nxt = (cur_file, call.callee_base)
                    if nxt not in visited:
                        visited[nxt] = (*chain, call.callee_base)
                        queue.append((*nxt, depth + 1))
            elif call.callee_base in imp_by_local:
                imp = imp_by_local[call.callee_base]
                sub = _resolve_consumer_py_file(cur_file, imp.specifier, consumer_py.modules)
                if sub is not None:
                    if (sub, "<module>") not in visited:
                        visited[(sub, "<module>")] = (*chain, sub)
                        queue.append((sub, "<module>", depth + 1))
                    sym_cand = (
                        call.callee_member
                        if imp.imported_name == "*"
                        else f"{imp.imported_name}.{call.callee_member}"
                    )
                    nxt = (sub, sym_cand)
                    if nxt not in visited:
                        visited[nxt] = (*chain, f"{sub}:{sym_cand}")
                        queue.append((*nxt, depth + 1))
                elif imp.specifier and imp.imported_name != "*":
                    sub2 = _resolve_consumer_py_file(
                        cur_file, f"{imp.specifier}.{imp.imported_name}", consumer_py.modules
                    )
                    if sub2 is not None:
                        if (sub2, "<module>") not in visited:
                            visited[(sub2, "<module>")] = (*chain, sub2)
                            queue.append((sub2, "<module>", depth + 1))
                        nxt = (sub2, call.callee_member)
                        if nxt not in visited:
                            visited[nxt] = (*chain, f"{sub2}:{call.callee_member}")
                            queue.append((*nxt, depth + 1))
            elif call.callee_base == "self" and "." in cur_sym:
                cls_prefix = cur_sym.split(".", 1)[0]
                nxt = (cur_file, f"{cls_prefix}.{call.callee_member}")
                if nxt not in visited:
                    visited[nxt] = (*chain, call.callee_member)
                    queue.append((*nxt, depth + 1))

    return visited


def _resolve_py_consumer_pkg_binding(
    start_file: str,
    member_name: str,
    modules: dict[str, ParsedModule],
    pkg_roots: list[str],
    visited: set[tuple[str, str]] | None = None,
) -> list[tuple[str, str, str, str]]:
    """Follow consumer Python re-exports to `(subpath, exported_name, spec, root)`."""
    if visited is None:
        visited = set()
    state = (start_file, member_name)
    if state in visited or start_file not in modules:
        return []
    visited.add(state)

    cmod = modules[start_file]
    hits: list[tuple[str, str, str, str]] = []
    for exp_name, src_spec, src_name in cmod.reexports:
        if (
            exp_name is not None
            and member_name not in {"*", exp_name}
            and not member_name.startswith(f"{exp_name}.")
        ):
            continue
        matches, subpath, matched_root = _split_py_specifier(src_spec, pkg_roots)
        if matches:
            if exp_name is not None and member_name.startswith(f"{exp_name}."):
                tail = member_name[len(exp_name) + 1 :]
                target = f"{src_name}.{tail}" if src_name != "*" else tail
            else:
                target = member_name if src_name == "*" else src_name
            hits.append((subpath, target, src_spec, matched_root))
            continue
        sub = _resolve_consumer_py_file(start_file, src_spec, modules)
        if sub is not None:
            next_name = member_name if src_name == "*" else src_name
            hits.extend(
                _resolve_py_consumer_pkg_binding(sub, next_name, modules, pkg_roots, visited)
            )
    return hits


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
        app_diags: list[CoverageDiagnostic] = []
        force_partial = bool(new_py.parse_errors or new_manifest.malformed)
        if application_aware:
            app_diags.extend(_collect_pkg_diagnostics(new_py))
            if app_root is not None and app_root.is_dir():
                consumer_py = parse_py_directory(app_root, skip_node_modules=True).parse_result
                c_diags, has_bin = _filter_app_diagnostics(
                    consumer_py.diagnostics, unsupported_suffixes=_UNSUPPORTED_PY_FILES
                )
                app_diags.extend(c_diags)
                if has_bin or consumer_py.parse_errors:
                    force_partial = True
        return ReachabilityResult(
            reachability=Reachability.INSTALL,
            score=100,
            force_partial=force_partial if application_aware else False,
            application_diagnostics=tuple(app_diags),
        )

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
        pkg_diags = _collect_pkg_diagnostics(new_py) if application_aware else []
        return ReachabilityResult(
            reachability=Reachability.UNKNOWN,
            score=0,
            force_partial=True,
            application_diagnostics=tuple(pkg_diags),
            consumer_supported=False,
        )

    consumer_py = parse_py_directory(app_root, skip_node_modules=True).parse_result
    c_diags, c_unsupported = _filter_app_diagnostics(
        consumer_py.diagnostics, unsupported_suffixes=_UNSUPPORTED_PY_FILES
    )
    consumer_supported = bool(consumer_py.modules) and not c_unsupported

    consumer_has_eval = any(f.target_category == "dynamic_eval" for f in consumer_py.findings)
    pkg_has_eval = any(f.target_category == "dynamic_eval" for f in new_py.findings)
    has_non_eval_parse_issue = (
        consumer_py.has_dynamic_import
        or bool(consumer_py.parse_errors)
        or new_py.has_dynamic_import
        or bool(new_py.parse_errors)
    )
    has_unresolved_dynamic = (
        has_non_eval_parse_issue
        or consumer_has_eval
        or (
            (consumer_py.has_dynamic_reflection or new_py.has_dynamic_reflection or c_unsupported)
            if application_aware
            else False
        )
        or (pkg_has_eval if not new_code_findings else False)
    )

    all_app_diags: list[CoverageDiagnostic] = []
    if application_aware:
        all_app_diags.extend(_collect_pkg_diagnostics(new_py))
        all_app_diags.extend(c_diags)
        if not consumer_py.modules and not c_unsupported:
            all_app_diags.append(
                CoverageDiagnostic(
                    file=(
                        "pyproject.toml" if (app_root / "pyproject.toml").is_file() else "main.py"
                    ),
                    line=None,
                    reason="unsupported_syntax",
                    message="no supported python modules in application snapshot",
                )
            )

    if not new_code_findings and application_aware:
        if (
            has_unresolved_dynamic
            or not consumer_supported
            or new_manifest.malformed
            or new_manifest.missing
        ):
            return ReachabilityResult(
                Reachability.UNKNOWN,
                0,
                force_partial=True,
                application_diagnostics=tuple(all_app_diags),
                consumer_supported=consumer_supported,
            )
        return ReachabilityResult(
            Reachability.NONE,
            0,
            application_diagnostics=tuple(all_app_diags),
            consumer_supported=consumer_supported,
        )

    pkg_roots = list(
        dict.fromkeys(
            [normalize_pypi_module_name(package_name), *new_manifest.py_top_level_modules]
        )
    )
    findings_by_sym: dict[tuple[str, str], list[Finding]] = {}
    for finding in new_code_findings:
        findings_by_sym.setdefault((finding.file, finding.enclosing_symbol), []).append(finding)

    reachable_consumer = _reachable_py_consumer_graph(app_root, consumer_py)
    imported_package = False
    has_target_wildcard = False
    call_traces: dict[tuple[str, str, int], str] = {}
    locations: dict[tuple[str, str, int], StaticPath] = {}

    for cfile, cmod in sorted(consumer_py.modules.items()):
        local_bindings: dict[str, list[tuple[str, str, str, str]]] = defaultdict(list)
        wildcard_specs: list[tuple[str, str]] = []
        module_reachable = (cfile, "<module>") in reachable_consumer

        for imp in cmod.imports:
            matches, subpath, matched_root = _split_py_specifier(imp.specifier, pkg_roots)
            if not matches:
                continue
            if module_reachable:
                imported_package = True
            if imp.local_name:
                local_bindings[imp.local_name].append(
                    (subpath, imp.imported_name, imp.specifier, matched_root)
                )
            elif imp.imported_name == "*":
                wildcard_specs.append((subpath, matched_root))
                if application_aware:
                    has_target_wildcard = True

            if module_reachable:
                entry_prefix = _format_consumer_prefix(
                    reachable_consumer[(cfile, "<module>")], cmod.file
                )
                for entry_file in _resolve_py_entry_modules(subpath, pkg_roots, new_py.modules):
                    for loaded_file in _imported_py_files(entry_file, pkg_roots, new_py.modules):
                        for finding in findings_by_sym.get((loaded_file, "<module>"), ()):
                            key = (finding.file, finding.enclosing_symbol, finding.line)
                            mod_label = f"{matched_root}.{subpath}" if subpath else matched_root
                            target_lbl = _target_label(finding)
                            call_traces.setdefault(
                                key,
                                f"{entry_prefix} -> {mod_label}.<module> -> {target_lbl}",
                            )
                            locations.setdefault(
                                key, StaticPath(cmod.file, imp.line, finding, True)
                            )

        for sym_call in cmod.calls:
            caller_key = (cfile, sym_call.caller_symbol)
            if caller_key not in reachable_consumer:
                continue
            entry_prefix = _format_consumer_prefix(reachable_consumer[caller_key], cmod.file)
            bindings = local_bindings.get(sym_call.callee_base)
            if not bindings:
                for imp in cmod.imports:
                    if imp.local_name != sym_call.callee_base:
                        continue
                    sub_cfile = _resolve_consumer_py_file(cfile, imp.specifier, consumer_py.modules)
                    if sub_cfile is None and imp.imported_name != "*":
                        sub_cfile = _resolve_consumer_py_file(
                            cfile, f"{imp.specifier}.{imp.imported_name}", consumer_py.modules
                        )
                    if sub_cfile is None:
                        continue
                    if imp.imported_name == "*":
                        mem = sym_call.callee_member or "default"
                    elif sym_call.callee_member is None:
                        mem = imp.imported_name
                    else:
                        mem = f"{imp.imported_name}.{sym_call.callee_member}"
                    bindings = _resolve_py_consumer_pkg_binding(
                        sub_cfile, mem, consumer_py.modules, pkg_roots
                    )
                    if bindings:
                        imported_package = True
                        break
            if not bindings:
                if wildcard_specs:
                    for subpath, matched_root in wildcard_specs:
                        exported_name = (
                            sym_call.callee_base
                            if sym_call.callee_member is None
                            else f"{sym_call.callee_base}.{sym_call.callee_member}"
                        )
                        for entry_file in _resolve_py_entry_modules(
                            subpath, pkg_roots, new_py.modules
                        ):
                            for pkg_file, sym in _resolve_py_package_targets(
                                entry_file, exported_name, pkg_roots, new_py.modules
                            ):
                                for finding in findings_by_sym.get((pkg_file, sym), ()):
                                    key = (finding.file, finding.enclosing_symbol, finding.line)
                                    trace_sym = (
                                        f"{matched_root}.{subpath}.{exported_name}"
                                        if subpath
                                        else f"{matched_root}.{exported_name}"
                                    )
                                    target_lbl = _target_label(finding)
                                    call_traces.setdefault(
                                        key,
                                        f"{entry_prefix} -> {trace_sym} -> {target_lbl}",
                                    )
                                    locations[key] = StaticPath(cmod.file, sym_call.line, finding)
                continue

            imported_package = True
            for subpath, imported_name, orig_spec, matched_root in bindings:
                candidates: list[tuple[str, str]] = []
                if imported_name == "*":
                    if (
                        subpath
                        and orig_spec == f"{matched_root}.{subpath}"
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
                    for entry_file in _resolve_py_entry_modules(res_sub, pkg_roots, new_py.modules):
                        for pkg_file, sym in _resolve_py_package_targets(
                            entry_file, exported_name, pkg_roots, new_py.modules
                        ):
                            for finding in findings_by_sym.get((pkg_file, sym), ()):
                                key = (finding.file, finding.enclosing_symbol, finding.line)
                                trace_sym = (
                                    f"{matched_root}.{res_sub}.{exported_name}"
                                    if res_sub
                                    else f"{matched_root}.{exported_name}"
                                )
                                call_traces.setdefault(
                                    key,
                                    f"{entry_prefix} -> {trace_sym} -> {_target_label(finding)}",
                                )
                                locations[key] = StaticPath(cmod.file, sym_call.line, finding)

    if application_aware and has_target_wildcard:
        has_unresolved_dynamic = True

    if call_traces:
        return ReachabilityResult(
            reachability=Reachability.CALL,
            score=100,
            force_partial=(
                (has_unresolved_dynamic or not consumer_supported)
                if application_aware
                else bool(consumer_py.parse_errors or new_py.parse_errors)
            ),
            call_traces=call_traces,
            locations=tuple(locations.values()),
            application_diagnostics=tuple(all_app_diags),
            consumer_supported=consumer_supported,
        )

    if has_unresolved_dynamic or (application_aware and not consumer_supported):
        return ReachabilityResult(
            reachability=Reachability.UNKNOWN,
            score=0,
            force_partial=True,
            application_diagnostics=tuple(all_app_diags),
            consumer_supported=consumer_supported,
        )

    if imported_package:
        return ReachabilityResult(
            reachability=Reachability.IMPORT,
            score=50,
            application_diagnostics=tuple(all_app_diags),
            consumer_supported=consumer_supported,
        )

    return ReachabilityResult(
        reachability=Reachability.NONE,
        score=0,
        application_diagnostics=tuple(all_app_diags),
        consumer_supported=consumer_supported,
    )
