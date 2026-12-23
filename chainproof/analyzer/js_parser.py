"""Tree-sitter JavaScript static extractor for package and consumer AST analysis."""

from pathlib import Path

import tree_sitter
import tree_sitter_javascript

from chainproof.analyzer._shared import (
    DEFAULT_MAX_FILE_BYTES,
    DEFAULT_MAX_FILES_PER_SNAPSHOT,
    CoverageDiagnostic,
    DirectPackageCall,
    Finding,
    ImportBinding,
    ParsedModule,
    SnapshotParseResult,
    SymbolCall,
    collect_snapshot_text_files,
    diagnostic_from_parse_error,
)
from chainproof.analyzer._shared import is_long_encoded_literal as _is_long_encoded_literal
from chainproof.analyzer._shared import match_credential_token as _match_credential_token
from chainproof.analyzer._shared import sanitize_file_target as _sanitize_file_target
from chainproof.analyzer._shared import sanitize_url_target as _sanitize_url_target
from chainproof.analyzer._shared import short_hash as _short_hash
from chainproof.policy import Capability

JS_EXTENSIONS: frozenset[str] = frozenset({".js", ".mjs", ".cjs", ".jsx"})
ParsedJsModule = ParsedModule

_JS_LANGUAGE = tree_sitter.Language(tree_sitter_javascript.language())

_PROCESS_LAUNCH_METHODS: frozenset[str] = frozenset(
    {"exec", "execSync", "spawn", "spawnSync", "fork", "execFile", "execFileSync"}
)
_HTTP_METHODS: frozenset[str] = frozenset({"request", "get"})
_AXIOS_METHODS: frozenset[str] = frozenset(
    {"get", "post", "put", "delete", "patch", "head", "options", "request", "create"}
)
_GOT_METHODS: frozenset[str] = frozenset(
    {"get", "post", "put", "delete", "patch", "head", "stream", "extend"}
)
_NET_TLS_METHODS: frozenset[str] = frozenset({"connect", "createConnection"})
_FS_WRITE_METHODS: frozenset[str] = frozenset(
    {"writeFile", "writeFileSync", "appendFile", "appendFileSync", "createWriteStream"}
)
_FS_PROMISES_WRITE_METHODS: frozenset[str] = frozenset({"writeFile", "appendFile"})
_VM_EVAL_METHODS: frozenset[str] = frozenset(
    {"runInThisContext", "runInNewContext", "runInContext", "compileFunction"}
)

_BUILTIN_NETWORK_MODULES: frozenset[str] = frozenset({"http", "https", "net", "tls", "dgram"})
_THIRD_PARTY_NETWORK_MODULES: frozenset[str] = frozenset({"axios", "got", "node-fetch", "undici"})


def _make_parser() -> tree_sitter.Parser:
    return tree_sitter.Parser(_JS_LANGUAGE)


def _node_text(node: tree_sitter.Node | None, source: bytes) -> str:
    if node is None:
        return ""
    return source[node.start_byte : node.end_byte].decode("utf-8", errors="replace")


def _unwrap_parens(node: tree_sitter.Node | None) -> tree_sitter.Node | None:
    while node is not None and node.type == "parenthesized_expression":
        named = [c for c in node.named_children]
        node = named[0] if named else None
    return node


def _extract_string_literal(node: tree_sitter.Node | None, source: bytes) -> str | None:
    """Return unquoted text for static string or substitution-free template literals."""
    node = _unwrap_parens(node)
    if node is None:
        return None
    if node.type == "string":
        raw = _node_text(node, source)
        if len(raw) >= 2 and raw[0] == raw[-1] and raw[0] in {"'", '"'}:
            return raw[1:-1]
        return None
    if node.type == "template_string":
        if any(c.type == "template_substitution" for c in node.named_children):
            return None
        raw = _node_text(node, source)
        if len(raw) >= 2 and raw[0] == "`" and raw[-1] == "`":
            return raw[1:-1]
    return None


def _extract_static_fragments(node: tree_sitter.Node | None, source: bytes) -> list[str]:
    node = _unwrap_parens(node)
    if node is None:
        return []
    if node.type == "string":
        lit = _extract_string_literal(node, source)
        return [lit] if lit is not None else []
    if node.type == "template_string":
        parts = [
            _node_text(child, source)
            for child in node.named_children
            if child.type == "string_fragment"
        ]
        joined = "".join(parts)
        return [joined] if joined else parts
    return []


def _normalize_module_spec(spec: str) -> str:
    return spec.removeprefix("node:")


def _member_chain(node: tree_sitter.Node | None, source: bytes) -> list[str] | None:
    """Resolve `a.b.c` or `a['b'].c` into identifier segments when static."""
    node = _unwrap_parens(node)
    if node is None:
        return None
    if node.type == "identifier":
        return [_node_text(node, source)]
    if node.type == "this":
        return ["this"]
    if node.type == "member_expression":
        obj = _member_chain(node.child_by_field_name("object"), source)
        prop = node.child_by_field_name("property")
        if obj is not None and prop is not None:
            return [*obj, _node_text(prop, source)]
        return None
    if node.type == "subscript_expression":
        obj = _member_chain(node.child_by_field_name("object"), source)
        idx = _extract_string_literal(node.child_by_field_name("index"), source)
        if obj is not None and idx is not None:
            return [*obj, idx]
        return None
    return None


def _extract_require_spec(node: tree_sitter.Node | None, source: bytes) -> tuple[str | None, bool]:
    """Return `(specifier, is_dynamic)` if node is a `require(...)` call."""
    node = _unwrap_parens(node)
    if node is None or node.type != "call_expression":
        return None, False
    fn = _unwrap_parens(node.child_by_field_name("function"))
    if fn is None or fn.type != "identifier" or _node_text(fn, source) != "require":
        return None, False
    args = node.child_by_field_name("arguments")
    if args is None or not args.named_children:
        return None, True
    first = args.named_children[0]
    lit = _extract_string_literal(first, source)
    if lit is not None:
        return lit, False
    return None, True


def _extract_object_url_target(arg_node: tree_sitter.Node | None, source: bytes) -> str | None:
    arg_node = _unwrap_parens(arg_node)
    if arg_node is None:
        return None
    lit = _extract_string_literal(arg_node, source)
    if lit is not None:
        return _sanitize_url_target(lit)
    if arg_node.type == "object":
        host: str | None = None
        scheme = "http"
        for child in arg_node.named_children:
            if child.type != "pair":
                continue
            key_node = child.child_by_field_name("key")
            val_node = child.child_by_field_name("value")
            key = _extract_string_literal(key_node, source) or _node_text(key_node, source)
            val = _extract_string_literal(val_node, source)
            if not val:
                continue
            if key in {"url", "baseURL", "href"}:
                url_target = _sanitize_url_target(val)
                if url_target:
                    return url_target
            elif key in {"hostname", "host"}:
                host = val.strip().lower()
            elif key == "protocol":
                scheme = val.strip().rstrip(":").lower() or scheme
        if host:
            return f"{scheme}://{host}"
    return None


def _contains_encoded_arg(node: tree_sitter.Node | None, source: bytes) -> bool:
    if node is None:
        return False
    stack = [node]
    while stack:
        cur = stack.pop()
        if cur.type == "call_expression":
            chain = _member_chain(cur.child_by_field_name("function"), source)
            if chain == ["atob"]:
                return True
            if chain == ["Buffer", "from"]:
                args = cur.child_by_field_name("arguments")
                if args is not None and len(args.named_children) >= 2:
                    enc = _extract_string_literal(args.named_children[1], source)
                    if enc and enc.lower() in {"base64", "base64url", "hex"}:
                        return True
        if cur.type in {"string", "template_string"}:
            lit = _extract_string_literal(cur, source)
            if lit is not None and _is_long_encoded_literal(lit, _node_text(cur, source)):
                return True
        stack.extend(cur.named_children)
    return False


def _named_function_symbol(node: tree_sitter.Node, source: bytes, scope_stack: list[str]) -> str:
    parent = node.parent
    if node.type in {"function_declaration", "generator_function_declaration"}:
        name_node = node.child_by_field_name("name")
        if name_node is not None:
            return _node_text(name_node, source)
        if parent is not None and parent.type == "export_statement":
            return "default"
    if node.type == "method_definition":
        name_node = node.child_by_field_name("name")
        cls_name = scope_stack[-1] if scope_stack else ""
        method_name = _node_text(name_node, source) if name_node is not None else "<method>"
        return f"{cls_name}.{method_name}" if cls_name and cls_name != "<module>" else method_name
    if node.type in {"function_expression", "generator_function", "arrow_function"}:
        name_node = node.child_by_field_name("name")
        if name_node is not None:
            return _node_text(name_node, source)
        if parent is not None:
            if parent.type == "variable_declarator":
                var_name = parent.child_by_field_name("name")
                if var_name is not None and var_name.type == "identifier":
                    return _node_text(var_name, source)
            if parent.type == "pair":
                key_node = parent.child_by_field_name("key")
                if key_node is not None:
                    key_text = _extract_string_literal(key_node, source) or _node_text(
                        key_node, source
                    )
                    if key_text:
                        return key_text
            if parent.type == "assignment_expression":
                left = _member_chain(parent.child_by_field_name("left"), source)
                if left == ["module", "exports"]:
                    return "default"
                if left and len(left) >= 2 and left[0] in {"exports", "module"}:
                    return left[-1]
                if left:
                    return ".".join(left)
            if parent.type == "export_statement":
                return "default"
    return scope_stack[-1] if scope_stack else "<module>"


def parse_js_source(rel_file: str, source_bytes: bytes) -> ParsedJsModule:
    """Parse a single JavaScript/JSX source buffer using tree-sitter-javascript."""
    parser = _make_parser()
    tree = parser.parse(source_bytes)
    root = tree.root_node

    module = ParsedJsModule(file=rel_file, has_syntax_error=root.has_error)
    mod_aliases: dict[str, str] = {}
    sym_aliases: dict[str, tuple[str, str]] = {}
    prop_aliases: dict[str, tuple[str, str]] = {}
    var_chains: dict[str, tuple[str, ...]] = {}
    env_aliases: set[str] = set()
    scope_stack: list[str] = ["<module>"]
    handled_encoded_nodes: set[tuple[int, int]] = set()
    handled_env_nodes: set[tuple[int, int]] = set()

    def current_symbol() -> str:
        return scope_stack[-1]

    def expand_chain(chain: tuple[str, ...] | list[str]) -> tuple[str, ...]:
        parts = list(chain)
        seen: set[str] = set()
        for _ in range(8):
            if not parts or parts[0] in seen:
                break
            head = parts[0]
            alias = var_chains.get(head)
            if alias is None or alias == (head,):
                break
            seen.add(head)
            parts = [*alias, *parts[1:]]
        return tuple(parts)

    def add_diagnostic(node: tree_sitter.Node, reason: str, message: str) -> None:
        module.diagnostics.append(
            CoverageDiagnostic(
                file=rel_file,
                line=node.start_point[0] + 1,
                reason=reason,
                message=message,
            )
        )

    def add_finding(
        *,
        kind: str,
        node: tree_sitter.Node,
        category: str,
        target_id: str,
        severity: int,
        capability: str | None = None,
        has_direct_encoded_arg: bool = False,
    ) -> None:
        module.findings.append(
            Finding(
                kind=kind,
                file=rel_file,
                line=node.start_point[0] + 1,
                enclosing_symbol=current_symbol(),
                target_category=category,
                target_id=target_id,
                severity=severity,
                capability=capability,
                has_direct_encoded_arg=has_direct_encoded_arg,
            )
        )

    def bind_require_target(
        lhs: tree_sitter.Node | None, spec: str, line: int, is_import_ref: bool = True
    ) -> None:
        norm_spec = _normalize_module_spec(spec)
        if lhs is None:
            return
        if lhs.type == "identifier":
            local = _node_text(lhs, source_bytes)
            mod_aliases[local] = norm_spec
            if is_import_ref:
                module.imports.append(ImportBinding(spec, "*", local, line))
        elif lhs.type == "object_pattern":
            for item in lhs.named_children:
                if item.type == "shorthand_property_identifier_pattern":
                    ident = _node_text(item, source_bytes)
                    if norm_spec == "fs" and ident == "promises":
                        mod_aliases[ident] = "fs/promises"
                    else:
                        sym_aliases[ident] = (norm_spec, ident)
                    if is_import_ref:
                        module.imports.append(ImportBinding(spec, ident, ident, line))
                elif item.type == "pair_pattern":
                    key_node = item.child_by_field_name("key")
                    val_node = item.child_by_field_name("value")
                    key_name = _extract_string_literal(key_node, source_bytes) or _node_text(
                        key_node, source_bytes
                    )
                    if key_name and val_node is not None and val_node.type == "identifier":
                        local = _node_text(val_node, source_bytes)
                        if norm_spec == "fs" and key_name == "promises":
                            mod_aliases[local] = "fs/promises"
                        else:
                            sym_aliases[local] = (norm_spec, key_name)
                        if is_import_ref:
                            module.imports.append(ImportBinding(spec, key_name, local, line))

    def handle_import_statement(node: tree_sitter.Node) -> None:
        src_node = node.child_by_field_name("source")
        spec = _extract_string_literal(src_node, source_bytes)
        if spec is None:
            module.has_dynamic_import = True
            add_diagnostic(node, "dynamic_import", "dynamic import source expression")
            return
        norm_spec = _normalize_module_spec(spec)
        line = node.start_point[0] + 1
        clause = next((c for c in node.named_children if c.type == "import_clause"), None)
        if clause is None:
            module.imports.append(ImportBinding(spec, "*", None, line))
            return
        for child in clause.named_children:
            if child.type == "identifier":
                local = _node_text(child, source_bytes)
                sym_aliases[local] = (norm_spec, "default")
                mod_aliases[local] = norm_spec
                module.imports.append(ImportBinding(spec, "default", local, line))
            elif child.type == "namespace_import":
                ident = next((c for c in child.named_children if c.type == "identifier"), None)
                if ident is not None:
                    local = _node_text(ident, source_bytes)
                    mod_aliases[local] = norm_spec
                    module.imports.append(ImportBinding(spec, "*", local, line))
            elif child.type == "named_imports":
                for spec_node in child.named_children:
                    if spec_node.type != "import_specifier":
                        continue
                    name_node = spec_node.child_by_field_name("name")
                    alias_node = spec_node.child_by_field_name("alias")
                    orig = _node_text(name_node, source_bytes)
                    local = _node_text(alias_node, source_bytes) if alias_node else orig
                    if orig and local:
                        sym_aliases[local] = (norm_spec, orig)
                        module.imports.append(ImportBinding(spec, orig, local, line))

    def handle_export_statement(node: tree_sitter.Node) -> None:
        src_node = node.child_by_field_name("source")
        source_spec = _extract_string_literal(src_node, source_bytes) if src_node else None
        is_default = any(
            not c.is_named and _node_text(c, source_bytes) == "default" for c in node.children
        )
        if source_spec is not None:
            line = node.start_point[0] + 1
            export_clause = next(
                (c for c in node.named_children if c.type == "export_clause"), None
            )
            if export_clause is None:
                module.reexports.append((None, source_spec, "*"))
                module.imports.append(ImportBinding(source_spec, "*", None, line))
            else:
                for spec_node in export_clause.named_children:
                    if spec_node.type != "export_specifier":
                        continue
                    orig = _node_text(spec_node.child_by_field_name("name"), source_bytes)
                    alias_node = spec_node.child_by_field_name("alias")
                    exp_name = _node_text(alias_node, source_bytes) if alias_node else orig
                    if orig and exp_name:
                        module.reexports.append((exp_name, source_spec, orig))
                        module.imports.append(ImportBinding(source_spec, orig, exp_name, line))
            return

        for child in node.named_children:
            if child.type in {"function_declaration", "generator_function_declaration"}:
                name_node = child.child_by_field_name("name")
                fn_name = _node_text(name_node, source_bytes) if name_node else "default"
                exp_name = "default" if is_default else fn_name
                module.exports[exp_name] = "default" if is_default and not name_node else fn_name
            elif child.type == "class_declaration":
                name_node = child.child_by_field_name("name")
                if name_node is not None:
                    cls_name = _node_text(name_node, source_bytes)
                    module.exports["default" if is_default else cls_name] = cls_name
            elif child.type in {"lexical_declaration", "variable_declaration"}:
                for decl in child.named_children:
                    if decl.type == "variable_declarator":
                        lhs = decl.child_by_field_name("name")
                        rhs = _unwrap_parens(decl.child_by_field_name("value"))
                        if lhs is not None and lhs.type == "identifier":
                            exp_name = _node_text(lhs, source_bytes)
                            target = (
                                _node_text(rhs, source_bytes)
                                if rhs is not None and rhs.type == "identifier"
                                else exp_name
                            )
                            module.exports[exp_name] = target
            elif child.type == "export_clause":
                for spec_node in child.named_children:
                    if spec_node.type != "export_specifier":
                        continue
                    orig = _node_text(spec_node.child_by_field_name("name"), source_bytes)
                    alias_node = spec_node.child_by_field_name("alias")
                    exp_name = _node_text(alias_node, source_bytes) if alias_node else orig
                    if orig and exp_name:
                        module.exports[exp_name] = orig
            elif is_default:
                if child.type == "identifier":
                    module.exports["default"] = _node_text(child, source_bytes)
                else:
                    module.exports["default"] = "default"

    def handle_cjs_export_assignment(node: tree_sitter.Node) -> None:
        left_chain = _member_chain(node.child_by_field_name("left"), source_bytes)
        right = _unwrap_parens(node.child_by_field_name("right"))
        if not left_chain or right is None:
            return
        if left_chain == ["module", "exports"]:
            if right.type == "object":
                for pair in right.named_children:
                    if pair.type == "shorthand_property_identifier":
                        name = _node_text(pair, source_bytes)
                        module.exports[name] = name
                    elif pair.type == "method_definition":
                        name = _node_text(pair.child_by_field_name("name"), source_bytes)
                        if name:
                            module.exports[name] = name
                    elif pair.type == "pair":
                        k = _extract_string_literal(
                            pair.child_by_field_name("key"), source_bytes
                        ) or _node_text(pair.child_by_field_name("key"), source_bytes)
                        v = _unwrap_parens(pair.child_by_field_name("value"))
                        if k and v is not None:
                            target = _node_text(v, source_bytes) if v.type == "identifier" else k
                            module.exports[k] = target
            elif right.type == "identifier":
                module.exports["default"] = _node_text(right, source_bytes)
            else:
                module.exports["default"] = "default"
        elif (len(left_chain) == 2 and left_chain[0] == "exports") or (
            len(left_chain) == 3 and left_chain[:2] == ["module", "exports"]
        ):
            exp_name = left_chain[-1]
            target = _node_text(right, source_bytes) if right.type == "identifier" else exp_name
            module.exports[exp_name] = target

    def resolve_call_target(fn_node: tree_sitter.Node | None) -> tuple[str | None, str | None]:
        """Resolve a call target into `(canonical_module, method_name)` if recognized."""
        fn_node = _unwrap_parens(fn_node)
        if fn_node is None:
            return None, None
        if fn_node.type == "identifier":
            ident = _node_text(fn_node, source_bytes)
            if ident in sym_aliases:
                return sym_aliases[ident]
            if ident in mod_aliases:
                return mod_aliases[ident], None
            return None, ident
        if fn_node.type in {"member_expression", "subscript_expression"}:
            obj = _unwrap_parens(fn_node.child_by_field_name("object"))
            if fn_node.type == "member_expression":
                prop_name = _node_text(fn_node.child_by_field_name("property"), source_bytes)
            else:
                prop_name = _extract_string_literal(
                    fn_node.child_by_field_name("index"), source_bytes
                )
            if prop_name is None:
                return None, None
            req_spec, _ = _extract_require_spec(obj, source_bytes)
            if req_spec is not None:
                return _normalize_module_spec(req_spec), prop_name
            chain = _member_chain(obj, source_bytes)
            if chain:
                base = chain[0]
                if base in mod_aliases:
                    if len(chain) == 1:
                        return mod_aliases[base], prop_name
                    return mod_aliases[base], ".".join([*chain[1:], prop_name])
                if len(chain) == 1 and chain[0] in {"globalThis", "window", "self"}:
                    return None, prop_name
                if len(chain) == 1:
                    return base, prop_name
                return ".".join(chain), prop_name
        return None, None

    def inspect_call_or_new(node: tree_sitter.Node) -> None:
        is_new = node.type == "new_expression"
        target_node = (
            node.child_by_field_name("constructor")
            if is_new
            else node.child_by_field_name("function")
        )
        args_node = node.child_by_field_name("arguments")
        args = args_node.named_children if args_node is not None else []
        target_unwrapped = _unwrap_parens(target_node)

        # Track dynamic require/import and direct inline package calls.
        if not is_new and target_unwrapped is not None:
            if (
                target_unwrapped.type == "identifier"
                and _node_text(target_unwrapped, source_bytes) == "require"
            ):
                req_spec, is_dyn = _extract_require_spec(node, source_bytes)
                if is_dyn:
                    module.has_dynamic_import = True
                    add_diagnostic(node, "dynamic_import", "dynamic require expression")
                elif req_spec is not None:
                    parent = node.parent
                    if parent is not None and parent.type == "call_expression":
                        module.direct_package_calls.append(
                            DirectPackageCall(
                                req_spec,
                                "default",
                                node.start_point[0] + 1,
                                current_symbol(),
                            )
                        )
                    if parent is None or parent.type != "variable_declarator":
                        module.imports.append(
                            ImportBinding(req_spec, "*", None, node.start_point[0] + 1)
                        )
                return

            if target_unwrapped.type == "import":
                if not args or _extract_string_literal(args[0], source_bytes) is None:
                    module.has_dynamic_import = True
                    add_diagnostic(node, "dynamic_import", "dynamic import expression")
                else:
                    lit = _extract_string_literal(args[0], source_bytes)
                    if lit is not None:
                        parent = node.parent
                        grand = (
                            parent.parent
                            if parent and parent.type == "await_expression"
                            else parent
                        )
                        if grand is None or grand.type != "variable_declarator":
                            module.imports.append(
                                ImportBinding(lit, "*", None, node.start_point[0] + 1)
                            )
                return

            if target_unwrapped.type in {"member_expression", "subscript_expression"}:
                obj = _unwrap_parens(target_unwrapped.child_by_field_name("object"))
                req_spec, _ = _extract_require_spec(obj, source_bytes)
                if req_spec is not None:
                    prop = (
                        _node_text(target_unwrapped.child_by_field_name("property"), source_bytes)
                        if target_unwrapped.type == "member_expression"
                        else _extract_string_literal(
                            target_unwrapped.child_by_field_name("index"), source_bytes
                        )
                    )
                    if prop:
                        module.direct_package_calls.append(
                            DirectPackageCall(
                                req_spec,
                                prop,
                                node.start_point[0] + 1,
                                current_symbol(),
                            )
                        )
                    elif target_unwrapped.type == "subscript_expression":
                        module.has_dynamic_reflection = True
                        add_diagnostic(
                            node,
                            "reflection_or_dynamic_dispatch",
                            "computed property call on imported module",
                        )

        # Record consumer/intra-package symbol calls and dynamic reflection/dispatch.
        if target_unwrapped is not None:
            if not is_new and target_unwrapped.type == "identifier":
                callee_name = _node_text(target_unwrapped, source_bytes)
                expanded = expand_chain((callee_name,))
                if len(expanded) >= 2:
                    module.calls.append(
                        SymbolCall(
                            current_symbol(),
                            expanded[0],
                            ".".join(expanded[1:]),
                            node.start_point[0] + 1,
                        )
                    )
                elif callee_name in prop_aliases:
                    base, mem = prop_aliases[callee_name]
                    module.calls.append(
                        SymbolCall(current_symbol(), base, mem, node.start_point[0] + 1)
                    )
                else:
                    module.calls.append(
                        SymbolCall(current_symbol(), expanded[0], None, node.start_point[0] + 1)
                    )
            elif not is_new and target_unwrapped.type in {
                "member_expression",
                "subscript_expression",
            }:
                if (
                    target_unwrapped.type == "subscript_expression"
                    and _extract_string_literal(
                        target_unwrapped.child_by_field_name("index"), source_bytes
                    )
                    is None
                ):
                    module.has_dynamic_reflection = True
                    add_diagnostic(
                        node,
                        "reflection_or_dynamic_dispatch",
                        "computed dynamic property dispatch",
                    )
                chain = _member_chain(target_unwrapped, source_bytes)
                if chain and len(chain) >= 2:
                    if chain == ["Reflect", "apply"] or chain == ["Reflect", "construct"]:
                        module.has_dynamic_reflection = True
                        add_diagnostic(
                            node,
                            "reflection_or_dynamic_dispatch",
                            f"dynamic reflection call {'.'.join(chain)}",
                        )
                    expanded = expand_chain(chain)
                    module.calls.append(
                        SymbolCall(
                            current_symbol(),
                            expanded[0],
                            ".".join(expanded[1:]),
                            node.start_point[0] + 1,
                        )
                    )
                elif target_unwrapped.type == "member_expression":
                    obj = _unwrap_parens(target_unwrapped.child_by_field_name("object"))
                    prop_node = target_unwrapped.child_by_field_name("property")
                    prop = _node_text(prop_node, source_bytes)
                    if obj is not None and obj.type == "new_expression" and prop:
                        ctor_node = obj.child_by_field_name("constructor")
                        ctor_chain = _member_chain(ctor_node, source_bytes)
                        if ctor_chain:
                            expanded = expand_chain([*ctor_chain, prop])
                            module.calls.append(
                                SymbolCall(
                                    current_symbol(),
                                    expanded[0],
                                    ".".join(expanded[1:]),
                                    node.start_point[0] + 1,
                                )
                            )
            elif is_new:
                ctor_chain = _member_chain(target_unwrapped, source_bytes)
                if ctor_chain:
                    expanded = expand_chain(ctor_chain)
                    if len(expanded) >= 2:
                        module.calls.append(
                            SymbolCall(
                                current_symbol(),
                                expanded[0],
                                ".".join(expanded[1:]),
                                node.start_point[0] + 1,
                            )
                        )
                    else:
                        module.calls.append(
                            SymbolCall(current_symbol(), expanded[0], None, node.start_point[0] + 1)
                        )

        mod_name, method = resolve_call_target(target_node)

        # Dynamic evaluation (for O=100 pairing).
        if (
            (not is_new and mod_name is None and method == "eval")
            or (mod_name is None and method == "Function")
            or (mod_name == "vm" and method in _VM_EVAL_METHODS)
            or (is_new and mod_name == "vm" and method == "Script")
        ):
            eval_id = (
                f"vm.{method}"
                if mod_name == "vm"
                else ("new Function" if method == "Function" else "eval")
            )
            direct_enc = any(_contains_encoded_arg(arg, source_bytes) for arg in args)
            add_diagnostic(node, "dynamic_eval", f"dynamic code evaluation ({eval_id})")
            add_finding(
                kind="obfuscation",
                node=node,
                category="dynamic_eval",
                target_id=eval_id,
                severity=0,
                has_direct_encoded_arg=direct_enc,
            )
            return

        if mod_name == "Reflect" and method in {"apply", "construct", "get", "set"}:
            module.has_dynamic_reflection = True
            add_diagnostic(
                node,
                "reflection_or_dynamic_dispatch",
                f"dynamic reflection call Reflect.{method}",
            )

        # Encoded decode calls (Buffer.from(..., 'base64'|'hex'), atob(...)).
        if not is_new:
            chain = _member_chain(target_node, source_bytes)
            if chain == ["Buffer", "from"] and len(args) >= 2:
                enc = _extract_string_literal(args[1], source_bytes)
                if enc and enc.lower() in {"base64", "base64url", "hex"}:
                    arg_digest = _short_hash(_node_text(args[0], source_bytes))
                    handled_encoded_nodes.add((args[0].start_byte, args[0].end_byte))
                    add_finding(
                        kind="obfuscation",
                        node=node,
                        category="encoded_payload",
                        target_id=f"decode:Buffer.from:{enc.lower()}:{arg_digest}",
                        severity=30,
                    )
                    return
            if mod_name is None and method == "atob" and args:
                arg_digest = _short_hash(_node_text(args[0], source_bytes))
                handled_encoded_nodes.add((args[0].start_byte, args[0].end_byte))
                add_finding(
                    kind="obfuscation",
                    node=node,
                    category="encoded_payload",
                    target_id=f"decode:atob:{arg_digest}",
                    severity=30,
                )
                return

        # C=100: child_process launches.
        if mod_name == "child_process" and method in _PROCESS_LAUNCH_METHODS:
            add_finding(
                kind="capability",
                node=node,
                category="process_launch",
                target_id=f"child_process.{method}",
                severity=100,
                capability="NEW_PROCESS_LAUNCH",
            )
            return

        # C=60: Network calls.
        url_hint = _extract_object_url_target(args[0], source_bytes) if args else None
        if (mod_name is None and method == "fetch") or (
            mod_name in {"node-fetch", "undici"} and method in {None, "fetch", "request"}
        ):
            tid = f"fetch@{url_hint}" if url_hint else "fetch"
            add_finding(
                kind="capability",
                node=node,
                category="network",
                target_id=tid,
                severity=60,
                capability=Capability.NEW_NETWORK_ACCESS,
            )
            return

        if mod_name in {"http", "https"} and method in _HTTP_METHODS:
            tid = f"{mod_name}.{method}@{url_hint}" if url_hint else f"{mod_name}.{method}"
            add_finding(
                kind="capability",
                node=node,
                category="network",
                target_id=tid,
                severity=60,
                capability=Capability.NEW_NETWORK_ACCESS,
            )
            return

        if mod_name in {"net", "tls"} and method in _NET_TLS_METHODS:
            add_finding(
                kind="capability",
                node=node,
                category="network",
                target_id=f"{mod_name}.{method}",
                severity=60,
                capability=Capability.NEW_NETWORK_ACCESS,
            )
            return

        if mod_name == "dgram" and method == "createSocket":
            add_finding(
                kind="capability",
                node=node,
                category="network",
                target_id="dgram.createSocket",
                severity=60,
                capability=Capability.NEW_NETWORK_ACCESS,
            )
            return

        if (mod_name == "axios" and (method is None or method in _AXIOS_METHODS)) or (
            mod_name == "got" and (method is None or method in _GOT_METHODS)
        ):
            api = f"{mod_name}.{method}" if method else mod_name
            tid = f"{api}@{url_hint}" if url_hint else api
            add_finding(
                kind="capability",
                node=node,
                category="network",
                target_id=tid,
                severity=60,
                capability=Capability.NEW_NETWORK_ACCESS,
            )
            return

        if mod_name is None and method in {"XMLHttpRequest", "WebSocket"}:
            tid = f"{method}@{url_hint}" if url_hint else method
            add_finding(
                kind="capability",
                node=node,
                category="network",
                target_id=tid,
                severity=60,
                capability=Capability.NEW_NETWORK_ACCESS,
            )
            return

        # C=30: File writes.
        if mod_name == "fs" and method in _FS_WRITE_METHODS:
            target_lit = _extract_string_literal(args[0], source_bytes) if args else None
            tid = (
                f"fs.{method}@{_sanitize_file_target(target_lit)}"
                if target_lit is not None
                else f"fs.{method}"
            )
            add_finding(
                kind="capability",
                node=node,
                category="file_write",
                target_id=tid,
                severity=30,
                capability="NEW_FILE_WRITE",
            )
            return

        if (
            mod_name == "fs" and method and method.startswith("promises.")
        ) or mod_name == "fs/promises":
            sub_method = method.split(".", 1)[-1] if method else None
            if sub_method in _FS_PROMISES_WRITE_METHODS:
                target_lit = _extract_string_literal(args[0], source_bytes) if args else None
                tid = (
                    f"fs.promises.{sub_method}@{_sanitize_file_target(target_lit)}"
                    if target_lit is not None
                    else f"fs.promises.{sub_method}"
                )
                add_finding(
                    kind="capability",
                    node=node,
                    category="file_write",
                    target_id=tid,
                    severity=30,
                    capability="NEW_FILE_WRITE",
                )
                return

    def visit(node: tree_sitter.Node) -> None:
        pushed_scope = False
        if node.type in {
            "function_declaration",
            "generator_function_declaration",
            "function_expression",
            "generator_function",
            "arrow_function",
            "method_definition",
        }:
            sym = _named_function_symbol(node, source_bytes, scope_stack)
            if len(scope_stack) == 1 and sym != "<module>":
                module.top_level_symbols.add(sym)
            scope_stack.append(sym)
            pushed_scope = True
        elif node.type == "class_declaration":
            name_node = node.child_by_field_name("name")
            if name_node is not None:
                scope_stack.append(_node_text(name_node, source_bytes))
                pushed_scope = True

        try:
            if node.type == "import_statement":
                handle_import_statement(node)
            elif node.type == "export_statement":
                handle_export_statement(node)
            elif node.type == "assignment_expression":
                handle_cjs_export_assignment(node)
            elif node.type == "variable_declarator":
                lhs = node.child_by_field_name("name")
                rhs = _unwrap_parens(node.child_by_field_name("value"))
                if rhs is not None and rhs.type == "await_expression" and rhs.named_children:
                    await_inner = _unwrap_parens(rhs.named_children[0])
                    await_fn = (
                        _unwrap_parens(await_inner.child_by_field_name("function"))
                        if await_inner is not None
                        else None
                    )
                    if (
                        await_inner is not None
                        and await_inner.type == "call_expression"
                        and await_fn is not None
                        and await_fn.type == "import"
                    ):
                        args_node = await_inner.child_by_field_name("arguments")
                        args_list = args_node.named_children if args_node else []
                        lit = (
                            _extract_string_literal(args_list[0], source_bytes)
                            if args_list
                            else None
                        )
                        if lit is not None:
                            bind_require_target(lhs, lit, node.start_point[0] + 1)
                            return_early = True
                        else:
                            return_early = False
                    else:
                        return_early = False
                else:
                    return_early = False
                req_spec, _ = (
                    (None, False) if return_early else _extract_require_spec(rhs, source_bytes)
                )
                if req_spec is not None:
                    bind_require_target(lhs, req_spec, node.start_point[0] + 1)
                elif rhs is not None and rhs.type == "identifier":
                    rhs_name = _node_text(rhs, source_bytes)
                    if lhs is not None and lhs.type == "identifier":
                        local = _node_text(lhs, source_bytes)
                        if rhs_name in mod_aliases:
                            mod_aliases[local] = mod_aliases[rhs_name]
                        if rhs_name in sym_aliases:
                            sym_aliases[local] = sym_aliases[rhs_name]
                        var_chains[local] = expand_chain((rhs_name,))
                    elif lhs is not None and lhs.type == "object_pattern":
                        base_chain = expand_chain((rhs_name,))
                        for item in lhs.named_children:
                            if item.type == "shorthand_property_identifier_pattern":
                                ident = _node_text(item, source_bytes)
                                var_chains[ident] = (*base_chain, ident)
                            elif item.type == "pair_pattern":
                                k_node = item.child_by_field_name("key")
                                v_node = item.child_by_field_name("value")
                                k_name = _extract_string_literal(
                                    k_node, source_bytes
                                ) or _node_text(k_node, source_bytes)
                                if k_name and v_node is not None and v_node.type == "identifier":
                                    var_chains[_node_text(v_node, source_bytes)] = (
                                        *base_chain,
                                        k_name,
                                    )
                elif rhs is not None and rhs.type == "new_expression":
                    ctor_chain = _member_chain(rhs.child_by_field_name("constructor"), source_bytes)
                    if ctor_chain and lhs is not None and lhs.type == "identifier":
                        var_chains[_node_text(lhs, source_bytes)] = expand_chain(ctor_chain)
                elif rhs is not None and rhs.type in {"member_expression", "subscript_expression"}:
                    obj = _unwrap_parens(rhs.child_by_field_name("object"))
                    prop = (
                        _node_text(rhs.child_by_field_name("property"), source_bytes)
                        if rhs.type == "member_expression"
                        else _extract_string_literal(rhs.child_by_field_name("index"), source_bytes)
                    )
                    sub_spec, _ = _extract_require_spec(obj, source_bytes)
                    if sub_spec is not None and prop:
                        norm_sub = _normalize_module_spec(sub_spec)
                        if lhs is not None and lhs.type == "identifier":
                            local = _node_text(lhs, source_bytes)
                            if norm_sub == "fs" and prop == "promises":
                                mod_aliases[local] = "fs/promises"
                            else:
                                sym_aliases[local] = (norm_sub, prop)
                            module.imports.append(
                                ImportBinding(sub_spec, prop, local, node.start_point[0] + 1)
                            )
                    else:
                        rhs_chain = _member_chain(rhs, source_bytes)
                        if rhs_chain == ["process", "env"]:
                            handled_env_nodes.add((rhs.start_byte, rhs.end_byte))
                            if lhs is not None and lhs.type == "identifier":
                                env_aliases.add(_node_text(lhs, source_bytes))
                                add_finding(
                                    kind="capability",
                                    node=rhs,
                                    category="env_access",
                                    target_id="process.env",
                                    severity=60,
                                    capability=Capability.NEW_ENVIRONMENT_ACCESS,
                                )
                            elif lhs is not None and lhs.type == "object_pattern":
                                for item in lhs.named_children:
                                    k = None
                                    if item.type == "shorthand_property_identifier_pattern":
                                        k = _node_text(item, source_bytes)
                                    elif item.type == "pair_pattern":
                                        k = _extract_string_literal(
                                            item.child_by_field_name("key"), source_bytes
                                        ) or _node_text(
                                            item.child_by_field_name("key"), source_bytes
                                        )
                                    if k:
                                        add_finding(
                                            kind="capability",
                                            node=item,
                                            category="env_access",
                                            target_id=f"process.env.{k}",
                                            severity=60,
                                            capability=Capability.NEW_ENVIRONMENT_ACCESS,
                                        )
                        elif (
                            rhs_chain
                            and len(rhs_chain) >= 2
                            and lhs is not None
                            and lhs.type == "identifier"
                        ):
                            local = _node_text(lhs, source_bytes)
                            expanded = expand_chain(rhs_chain)
                            var_chains[local] = expanded
                            prop_aliases[local] = (expanded[0], ".".join(expanded[1:]))
                        elif (
                            rhs_chain
                            and len(rhs_chain) >= 2
                            and lhs is not None
                            and lhs.type == "object_pattern"
                        ):
                            base_chain = expand_chain(rhs_chain)
                            for item in lhs.named_children:
                                if item.type == "shorthand_property_identifier_pattern":
                                    ident = _node_text(item, source_bytes)
                                    var_chains[ident] = (*base_chain, ident)
                                elif item.type == "pair_pattern":
                                    k_node = item.child_by_field_name("key")
                                    v_node = item.child_by_field_name("value")
                                    k_name = _extract_string_literal(
                                        k_node, source_bytes
                                    ) or _node_text(k_node, source_bytes)
                                    if (
                                        k_name
                                        and v_node is not None
                                        and v_node.type == "identifier"
                                    ):
                                        v_ident = _node_text(v_node, source_bytes)
                                        var_chains[v_ident] = (*base_chain, k_name)
            elif node.type in {"call_expression", "new_expression"}:
                inspect_call_or_new(node)
            elif node.type in {"member_expression", "subscript_expression"}:
                chain = _member_chain(node, source_bytes)
                span = (node.start_byte, node.end_byte)
                if chain and span not in handled_env_nodes:
                    if (chain[0] == "process" and len(chain) >= 2 and chain[1] == "env") or (
                        chain[0] in env_aliases
                    ):
                        # Avoid double-counting `process.env` when `process.env.KEY` is outer node.
                        parent = node.parent
                        is_prefix_of_longer_env = (
                            chain == ["process", "env"]
                            and parent is not None
                            and parent.type in {"member_expression", "subscript_expression"}
                            and _unwrap_parens(parent.child_by_field_name("object")) == node
                        )
                        if not is_prefix_of_longer_env:
                            handled_env_nodes.add(span)
                            if chain[0] == "process" and len(chain) >= 3:
                                key_suffix = chain[2]
                            elif chain[0] in env_aliases and len(chain) >= 2:
                                key_suffix = chain[1]
                            else:
                                key_suffix = None
                            tid = f"process.env.{key_suffix}" if key_suffix else "process.env"
                            add_finding(
                                kind="capability",
                                node=node,
                                category="env_access",
                                target_id=tid,
                                severity=60,
                                capability=Capability.NEW_ENVIRONMENT_ACCESS,
                            )
            elif node.type in {"string", "template_string"}:
                span = (node.start_byte, node.end_byte)
                for fragment in _extract_static_fragments(node, source_bytes):
                    cred_tok = _match_credential_token(fragment)
                    if cred_tok is not None:
                        add_finding(
                            kind="capability",
                            node=node,
                            category="credential_read",
                            target_id=f"cred_path:{cred_tok}",
                            severity=100,
                            capability=Capability.NEW_CREDENTIAL_PATH_ACCESS,
                        )
                        break
                if span not in handled_encoded_nodes:
                    lit = _extract_string_literal(node, source_bytes)
                    if lit is not None and _is_long_encoded_literal(
                        lit, _node_text(node, source_bytes)
                    ):
                        add_finding(
                            kind="obfuscation",
                            node=node,
                            category="encoded_payload",
                            target_id=f"encoded_literal:{_short_hash(lit)}",
                            severity=30,
                        )

            for child in node.children:
                visit(child)
        finally:
            if pushed_scope:
                scope_stack.pop()

    visit(root)
    module.entry_symbols.add("<module>")
    module.entry_symbols.update(module.exports.values())
    return module


def parse_js_directory(
    root: Path | None,
    *,
    skip_node_modules: bool = True,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    max_files: int = DEFAULT_MAX_FILES_PER_SNAPSHOT,
) -> SnapshotParseResult:
    """Walk root safely and extract AST findings from all JS/JSX modules."""
    result = SnapshotParseResult()
    loaded, errors = collect_snapshot_text_files(
        root,
        JS_EXTENSIONS,
        skip_node_modules=skip_node_modules,
        file_kind_label="javascript",
        max_file_bytes=max_file_bytes,
        max_files=max_files,
    )
    result.parse_errors.extend(errors)
    for rel_path, err_line, err_msg in errors:
        result.diagnostics.append(diagnostic_from_parse_error(rel_path, err_line, err_msg))
    for rel_path, raw_bytes in loaded:
        result.files_scanned += 1
        parsed = parse_js_source(rel_path, raw_bytes)
        result.modules[rel_path] = parsed
        result.findings.extend(parsed.findings)
        result.diagnostics.extend(parsed.diagnostics)
        if parsed.has_dynamic_import:
            result.has_dynamic_import = True
        if parsed.has_dynamic_reflection:
            result.has_dynamic_reflection = True
        if parsed.has_syntax_error:
            result.parse_errors.append((rel_path, None, "malformed javascript syntax"))
            result.diagnostics.append(
                diagnostic_from_parse_error(rel_path, None, "malformed javascript syntax")
            )

    return result
