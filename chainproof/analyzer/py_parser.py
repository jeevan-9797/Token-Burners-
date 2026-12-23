"""Python stdlib ast static extractor for PyPI package and consumer analysis."""

import ast
import hashlib
from dataclasses import dataclass, field
from pathlib import Path

from chainproof.analyzer._shared import (
    DEFAULT_MAX_FILE_BYTES,
    DEFAULT_MAX_FILES_PER_SNAPSHOT,
    CoverageDiagnostic,
    Finding,
    ImportBinding,
    ParsedModule,
    SnapshotParseResult,
    SymbolCall,
    collect_snapshot_text_files,
    diagnostic_from_parse_error,
    is_long_encoded_literal,
    match_credential_token,
    sanitize_file_target,
    sanitize_url_target,
    short_hash,
)
from chainproof.analyzer.manifest import HookRecord
from chainproof.policy import Capability

PY_EXTENSIONS: frozenset[str] = frozenset({".py"})

_SUBPROCESS_METHODS: frozenset[str] = frozenset(
    {"run", "Popen", "call", "check_output", "check_call", "getoutput", "getstatusoutput"}
)
_OS_EXEC_PREFIXES: tuple[str, ...] = ("spawn", "exec")
_OS_DIRECT_LAUNCH: frozenset[str] = frozenset({"system", "popen"})

_REQUESTS_METHODS: frozenset[str] = frozenset(
    {"get", "post", "put", "delete", "patch", "head", "options", "request", "Session"}
)
_HTTPX_METHODS: frozenset[str] = frozenset(
    {"get", "post", "put", "delete", "patch", "head", "options", "request", "Client", "AsyncClient"}
)
_URLLIB_REQ_METHODS: frozenset[str] = frozenset(
    {"urlopen", "urlretrieve", "Request", "build_opener"}
)
_HTTP_CLIENT_TYPES: frozenset[str] = frozenset({"HTTPConnection", "HTTPSConnection"})
_SOCKET_METHODS: frozenset[str] = frozenset({"socket", "create_connection"})
_MAIL_FTP_CALLS: dict[str, frozenset[str]] = {
    "smtplib": frozenset({"SMTP", "SMTP_SSL"}),
    "ftplib": frozenset({"FTP", "FTP_TLS"}),
}

_WRITE_MODE_CHARS: frozenset[str] = frozenset({"w", "a", "x", "+"})
_SHUTIL_WRITE_METHODS: frozenset[str] = frozenset({"copy", "copy2", "copyfile", "move"})

_BASE64_DECODE_METHODS: frozenset[str] = frozenset(
    {"b64decode", "b85decode", "b32decode", "decodebytes", "urlsafe_b64decode"}
)
_DYNAMIC_EVAL_BUILTINS: frozenset[str] = frozenset({"eval", "exec", "compile", "__import__"})
_HOOK_CMDCLASS_KEYS: frozenset[str] = frozenset({"install", "develop", "egg_info"})


@dataclass
class PythonSnapshotResult:
    """Combined AST parse result and setup.py hook records for a Python tree."""

    parse_result: SnapshotParseResult = field(default_factory=SnapshotParseResult)
    hooks: dict[str, HookRecord] = field(default_factory=dict)


def _attr_chain(node: ast.AST | None) -> list[str] | None:
    if isinstance(node, ast.Name):
        return [node.id]
    if isinstance(node, ast.Attribute):
        base = _attr_chain(node.value)
        if base is not None:
            return [*base, node.attr]
    return None


def _const_str(node: ast.AST | None) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _const_str_or_bytes(node: ast.AST | None) -> str | None:
    if isinstance(node, ast.Constant):
        if isinstance(node.value, str):
            return node.value
        if isinstance(node.value, bytes):
            return node.value.decode("latin-1")
    return None


def _structural_hash(node: ast.AST) -> str:
    dumped = ast.dump(node, include_attributes=False)
    return hashlib.sha256(dumped.encode("utf-8")).hexdigest()


def _extract_path_texts(node: ast.AST | None, path_vars: dict[str, list[str]]) -> list[str]:
    if node is None:
        return []
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return [node.value]
    if isinstance(node, ast.Name):
        return list(path_vars.get(node.id, ()))
    if isinstance(node, ast.JoinedStr):
        fragments = [
            v.value for v in node.values if isinstance(v, ast.Constant) and isinstance(v.value, str)
        ]
        joined = "".join(fragments)
        return [joined] if joined else fragments
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div | ast.Add):
        left = _extract_path_texts(node.left, path_vars)
        right = _extract_path_texts(node.right, path_vars)
        sep = "/" if isinstance(node.op, ast.Div) else ""
        if left and right:
            return [f"{l_item}{sep}{r_item}" for l_item in left for r_item in right]
        return left or right
    if isinstance(node, ast.Call):
        chain = _attr_chain(node.func)
        if chain == ["Path", "home"] or (chain and chain[-1] == "home"):
            return ["~"]
        if chain in (
            ["Path"],
            ["os", "path", "expanduser"],
            ["expanduser"],
            ["os", "path", "abspath"],
            ["str"],
        ):
            if node.args:
                return _extract_path_texts(node.args[0], path_vars)
        if chain in (["os", "path", "join"], ["join"]):
            parts: list[str] = []
            for arg in node.args:
                extracted = _extract_path_texts(arg, path_vars)
                if extracted:
                    parts.append(extracted[0])
            return ["/".join(parts)] if parts else []
    return []


def _extract_open_mode(node: ast.Call) -> str | None:
    if len(node.args) >= 2:
        mode = _const_str(node.args[1])
        if mode is not None:
            return mode
    for kw in node.keywords:
        if kw.arg == "mode":
            return _const_str(kw.value)
    return None


def _is_write_mode(mode: str | None) -> bool:
    if mode is None:
        return False
    return any(ch in _WRITE_MODE_CHARS for ch in mode)


def _contains_encoded_expr(node: ast.AST | None) -> bool:
    if node is None:
        return False
    for child in ast.walk(node):
        if isinstance(child, ast.Call):
            chain = _attr_chain(child.func)
            if chain:
                if chain[-1] in _BASE64_DECODE_METHODS:
                    return True
                if chain[-2:] == ["bytes", "fromhex"] or chain[-2:] == ["bytearray", "fromhex"]:
                    return True
                if chain == ["codecs", "decode"] or chain == ["zlib", "decompress"]:
                    return True
        elif isinstance(child, ast.Constant) and isinstance(child.value, str | bytes):
            val = _const_str_or_bytes(child)
            if val is not None and is_long_encoded_literal(val):
                return True
    return False


def _extract_url_from_call(node: ast.Call) -> str | None:
    for arg in node.args[:1]:
        lit = _const_str(arg)
        if lit:
            sanitized = sanitize_url_target(lit)
            if sanitized:
                return sanitized
    for kw in node.keywords:
        if kw.arg in {"url", "host"}:
            lit = _const_str(kw.value)
            if lit:
                sanitized = sanitize_url_target(lit) or (
                    f"http://{lit.strip().lower()}" if kw.arg == "host" and lit.strip() else None
                )
                if sanitized:
                    return sanitized
    return None


class _PyModuleVisitor(ast.NodeVisitor):
    """Single-pass AST analyzer extracting capabilities, hooks, exports, and calls."""

    def __init__(self, rel_file: str) -> None:
        self.rel_file = rel_file
        self.is_setup_py = rel_file == "setup.py"
        self.module = ParsedModule(file=rel_file, entry_symbols={"<module>"})
        self.hooks: dict[str, HookRecord] = {}
        self.mod_aliases: dict[str, str] = {}
        self.sym_aliases: dict[str, tuple[str, str]] = {}
        self.var_chains: dict[str, tuple[str, ...]] = {}
        self.session_vars: dict[str, str] = {}
        self.instance_types: dict[str, tuple[str, str]] = {}
        self.path_vars: dict[str, list[str]] = {}
        self.top_defs: dict[str, ast.AST] = {}
        self.top_dicts: dict[str, ast.Dict] = {}
        self.scope_stack: list[str] = ["<module>"]
        self.class_stack: list[str] = []
        self.in_function = False
        self.handled_encoded_ids: set[int] = set()
        self.handled_environ_ids: set[int] = set()
        self.hooked_setup_lines: set[int] = set()

    def _expand_chain(self, chain: tuple[str, ...] | list[str]) -> tuple[str, ...]:
        parts = list(chain)
        seen: set[str] = set()
        for _ in range(8):
            if not parts or parts[0] in seen:
                break
            head = parts[0]
            alias = self.var_chains.get(head)
            if alias is None or alias == (head,):
                break
            seen.add(head)
            parts = [*alias, *parts[1:]]
        return tuple(parts)

    def _add_diagnostic(self, node: ast.AST, reason: str, message: str) -> None:
        line = getattr(node, "lineno", None)
        self.module.diagnostics.append(
            CoverageDiagnostic(
                file=self.rel_file,
                line=line if isinstance(line, int) and line >= 1 else None,
                reason=reason,
                message=message,
            )
        )

    def _current_symbol(self) -> str:
        return self.scope_stack[-1]

    def _add_finding(
        self,
        *,
        kind: str,
        node: ast.AST,
        category: str,
        target_id: str,
        severity: int,
        capability: str | None = None,
        has_direct_encoded_arg: bool = False,
    ) -> None:
        line = getattr(node, "lineno", 1) or 1
        if (
            self.is_setup_py
            and self._current_symbol() == "<module>"
            and category in {"process_launch", "network"}
        ):
            hook_key = f"setup.py:{category}:{target_id}"
            self.hooks[hook_key] = HookRecord(
                name=hook_key,
                line=line,
                command_sha256=_structural_hash(node),
                file="setup.py",
            )
            self.hooked_setup_lines.add(line)
            return

        self.module.findings.append(
            Finding(
                kind=kind,
                file=self.rel_file,
                line=line,
                enclosing_symbol=self._current_symbol(),
                target_category=category,
                target_id=target_id,
                severity=severity,
                capability=capability,
                has_direct_encoded_arg=has_direct_encoded_arg,
            )
        )

    def _resolve_call(self, func_node: ast.AST) -> tuple[str | None, str | None]:
        chain = _attr_chain(func_node)
        if not chain:
            return None, None
        head = chain[0]
        if len(chain) == 1:
            if head in self.sym_aliases:
                return self.sym_aliases[head]
            if head in self.mod_aliases:
                return self.mod_aliases[head], None
            return None, head

        if head in self.session_vars:
            return self.session_vars[head], ".".join(chain[1:])
        if head in self.mod_aliases:
            return self.mod_aliases[head], ".".join(chain[1:])
        if head in self.sym_aliases:
            base_mod, base_sym = self.sym_aliases[head]
            return f"{base_mod}.{base_sym}", ".".join(chain[1:])
        return chain[0], ".".join(chain[1:])

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            local = alias.asname or alias.name.split(".", 1)[0]
            self.mod_aliases[local] = alias.name if alias.asname else alias.name.split(".", 1)[0]
            if alias.asname is None and "." in alias.name:
                self.mod_aliases[alias.name] = alias.name
            self.module.imports.append(ImportBinding(alias.name, "*", local, node.lineno))
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        level = node.level or 0
        mod_name = node.module or ""
        spec = f"{'.' * level}{mod_name}"
        at_top = self._current_symbol() == "<module>"
        for alias in node.names:
            orig = alias.name
            local = alias.asname or orig
            if orig == "*":
                self.module.imports.append(ImportBinding(spec, "*", None, node.lineno))
                self._add_diagnostic(node, "wildcard_import", "unresolved wildcard import")
                if at_top and spec:
                    self.module.reexports.append((None, spec, "*"))
                continue
            self.sym_aliases[local] = (spec, orig)
            self.mod_aliases[local] = f"{spec}.{orig}" if spec else orig
            self.module.imports.append(ImportBinding(spec, orig, local, node.lineno))
            if at_top and spec:
                self.module.exports.setdefault(local, local)
                self.module.reexports.append((local, spec, orig))
        self.generic_visit(node)

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        if self._current_symbol() == "<module>":
            self.top_defs[node.name] = node
            self.module.exports[node.name] = node.name
        self.class_stack.append(node.name)
        self.scope_stack.append(node.name)
        try:
            self.generic_visit(node)
        finally:
            self.scope_stack.pop()
            self.class_stack.pop()

    def _visit_func(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        is_top_level = not self.in_function and not self.class_stack
        if is_top_level:
            self.top_defs[node.name] = node
            self.module.exports[node.name] = node.name
            self.module.top_level_symbols.add(node.name)
            if node.decorator_list or node.name in {
                "main",
                "handler",
                "lambda_handler",
                "run",
                "cli",
                "app",
                "serve",
                "entrypoint",
                "index",
            }:
                self.module.entry_symbols.add(node.name)
        elif self.class_stack and not self.in_function:
            cls_method = f"{self.class_stack[-1]}.{node.name}"
            self.module.exports[cls_method] = cls_method
            self.module.top_level_symbols.add(cls_method)

        # Keep outer enclosing function name for nested closures so export attribution stays intact.
        pushed = False
        if not self.in_function:
            sym = f"{self.class_stack[-1]}.{node.name}" if self.class_stack else node.name
            self.scope_stack.append(sym)
            pushed = True
        prev_in_fn = self.in_function
        self.in_function = True
        try:
            self.generic_visit(node)
        finally:
            self.in_function = prev_in_fn
            if pushed:
                self.scope_stack.pop()

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._visit_func(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._visit_func(node)

    def visit_Assign(self, node: ast.Assign) -> None:
        if self._current_symbol() == "<module>":
            for target in node.targets:
                if isinstance(target, ast.Name) and isinstance(node.value, ast.Dict):
                    self.top_dicts[target.id] = node.value
                if isinstance(target, ast.Name) and target.id == "__all__":
                    if isinstance(node.value, ast.List | ast.Tuple | ast.Set):
                        for elt in node.value.elts:
                            name = _const_str(elt)
                            if name:
                                self.module.exports.setdefault(name, name)

        if len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            var_name = node.targets[0].id
            extracted_paths = _extract_path_texts(node.value, self.path_vars)
            if extracted_paths:
                self.path_vars[var_name] = extracted_paths

            if isinstance(node.value, ast.Call):
                mod, meth = self._resolve_call(node.value.func)
                if (
                    (mod == "requests" and meth == "Session")
                    or (mod == "httpx" and meth in {"Client", "AsyncClient"})
                    or (mod == "urllib3" and meth == "PoolManager")
                    or (mod == "http.client" and meth in _HTTP_CLIENT_TYPES)
                    or (mod == "aiohttp" and meth == "ClientSession")
                ):
                    self.session_vars[var_name] = mod
                elif mod == "importlib" and meth == "import_module" and node.value.args:
                    spec = _const_str(node.value.args[0])
                    if spec is not None:
                        self.mod_aliases[var_name] = spec
                        self.module.imports.append(ImportBinding(spec, "*", var_name, node.lineno))
                else:
                    ctor_chain = _attr_chain(node.value.func)
                    if ctor_chain and ctor_chain[-1][0].isupper():
                        self.instance_types[var_name] = (
                            ctor_chain[0],
                            ".".join(ctor_chain[1:]),
                        )
            elif rhs_chain := _attr_chain(node.value):
                expanded = self._expand_chain(rhs_chain)
                if expanded and expanded != (var_name,):
                    self.var_chains[var_name] = expanded

        self.generic_visit(node)

    def _inspect_setup_cmdclass(self, node: ast.Call) -> None:
        if not self.is_setup_py:
            return
        chain = _attr_chain(node.func)
        if not chain or chain[-1] != "setup":
            return
        for kw in node.keywords:
            if kw.arg != "cmdclass":
                continue
            dict_node: ast.Dict | None = None
            if isinstance(kw.value, ast.Dict):
                dict_node = kw.value
            elif isinstance(kw.value, ast.Name) and kw.value.id in self.top_dicts:
                dict_node = self.top_dicts[kw.value.id]
            if dict_node is None:
                continue
            for key_node, val_node in zip(dict_node.keys, dict_node.values, strict=True):
                key = _const_str(key_node)
                if key not in _HOOK_CMDCLASS_KEYS:
                    continue
                target_ast: ast.AST = val_node
                if isinstance(val_node, ast.Name) and val_node.id in self.top_defs:
                    target_ast = self.top_defs[val_node.id]
                digest = hashlib.sha256(
                    f"{key}:{ast.dump(target_ast, include_attributes=False)}".encode()
                ).hexdigest()
                hook_name = f"setup.py:cmdclass.{key}"
                self.hooks[hook_name] = HookRecord(
                    name=hook_name,
                    line=getattr(key_node, "lineno", node.lineno),
                    command_sha256=digest,
                    file="setup.py",
                )

    def visit_Call(self, node: ast.Call) -> None:
        self._inspect_setup_cmdclass(node)

        # Record consumer/intra-module calls for reachability.
        chain = _attr_chain(node.func)
        if chain:
            expanded = self._expand_chain(chain)
            if len(expanded) == 1:
                self.module.calls.append(
                    SymbolCall(self._current_symbol(), expanded[0], None, node.lineno)
                )
            else:
                base = expanded[0]
                if len(chain) >= 2 and chain[0] in self.instance_types:
                    inst_base, inst_prefix = self.instance_types[chain[0]]
                    exp_inst = self._expand_chain((inst_base,))
                    member_tail = ".".join(chain[1:])
                    inst_parts = inst_prefix.split(".") if inst_prefix else []
                    parts = [*exp_inst[1:], *inst_parts, member_tail]
                    self.module.calls.append(
                        SymbolCall(
                            self._current_symbol(), exp_inst[0], ".".join(parts), node.lineno
                        )
                    )
                else:
                    self.module.calls.append(
                        SymbolCall(
                            self._current_symbol(), base, ".".join(expanded[1:]), node.lineno
                        )
                    )
        elif isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Call):
            ctor_chain = _attr_chain(node.func.value.func)
            if ctor_chain:
                expanded = self._expand_chain([*ctor_chain, node.func.attr])
                self.module.calls.append(
                    SymbolCall(
                        self._current_symbol(),
                        expanded[0],
                        ".".join(expanded[1:]) if len(expanded) > 1 else None,
                        node.lineno,
                    )
                )

        mod, meth = self._resolve_call(node.func)

        # Reflection / dynamic namespace dispatch.
        if mod is None and meth in {"getattr", "setattr", "delattr"}:
            self.module.has_dynamic_reflection = True
            self._add_diagnostic(
                node,
                "reflection_or_dynamic_dispatch",
                f"dynamic reflection builtin {meth}",
            )

        # Dynamic import / dynamic eval detection.
        if mod is None and meth in _DYNAMIC_EVAL_BUILTINS:
            if meth == "__import__":
                is_lit = bool(node.args and _const_str(node.args[0]) is not None)
                if not is_lit:
                    self.module.has_dynamic_import = True
                    self._add_diagnostic(node, "dynamic_import", "dynamic __import__ call")
                else:
                    lit = _const_str(node.args[0])
                    if lit is not None:
                        self.module.imports.append(ImportBinding(lit, "*", None, node.lineno))
            else:
                self._add_diagnostic(node, "dynamic_eval", f"dynamic evaluation builtin {meth}")
            direct_enc = any(_contains_encoded_expr(a) for a in node.args) or any(
                _contains_encoded_expr(kw.value) for kw in node.keywords
            )
            self._add_finding(
                kind="obfuscation",
                node=node,
                category="dynamic_eval",
                target_id=meth,
                severity=0,
                has_direct_encoded_arg=direct_enc,
            )
            self.generic_visit(node)
            return

        if mod == "importlib" and meth == "import_module":
            lit = _const_str(node.args[0]) if node.args else None
            if lit is None:
                self.module.has_dynamic_import = True
                self._add_diagnostic(node, "dynamic_import", "dynamic importlib.import_module call")
            else:
                self.module.imports.append(ImportBinding(lit, "*", None, node.lineno))
            self.generic_visit(node)
            return

        # Encoded payload decode calls (O=30).
        if (
            (mod == "base64" and meth in _BASE64_DECODE_METHODS)
            or (mod in {"bytes", "bytearray"} and meth == "fromhex")
            or (mod == "codecs" and meth == "decode")
            or (mod == "zlib" and meth == "decompress")
        ):
            api = f"{mod}.{meth}"
            arg_digest = short_hash(ast.dump(node.args[0])) if node.args else "empty"
            if node.args:
                self.handled_encoded_ids.add(id(node.args[0]))
            self._add_finding(
                kind="obfuscation",
                node=node,
                category="encoded_payload",
                target_id=f"decode:{api}:{arg_digest}",
                severity=30,
            )
            self.generic_visit(node)
            return

        # Process launch (C=100).
        if (mod == "subprocess" and meth in _SUBPROCESS_METHODS) or (
            mod == "os"
            and meth is not None
            and (meth in _OS_DIRECT_LAUNCH or meth.startswith(_OS_EXEC_PREFIXES))
        ):
            self._add_finding(
                kind="capability",
                node=node,
                category="process_launch",
                target_id=f"{mod}.{meth}",
                severity=100,
                capability="NEW_PROCESS_LAUNCH",
            )
            self.generic_visit(node)
            return

        # Credential-path reads & file writes via open/Path/os.open/shutil.
        func_attr = node.func.attr if isinstance(node.func, ast.Attribute) else None
        self_path_texts = (
            _extract_path_texts(node.func.value, self.path_vars)
            if isinstance(node.func, ast.Attribute)
            else []
        )
        is_path_read_or_open = func_attr in {"read_text", "read_bytes", "open"} and (
            bool(self_path_texts)
            or mod == "pathlib"
            or (chain is not None and chain[0] in self.path_vars)
        )
        if (
            (mod is None and meth == "open")
            or (mod == "io" and meth == "open")
            or (mod == "os" and meth == "open")
            or is_path_read_or_open
        ):
            if func_attr in {"read_text", "read_bytes", "open"} and self_path_texts:
                path_texts = self_path_texts
            elif node.args:
                path_texts = _extract_path_texts(node.args[0], self.path_vars)
            else:
                path_texts = []

            cred_tok: str | None = None
            for pt in path_texts:
                cred_tok = match_credential_token(pt, include_sensitive_names=True)
                if cred_tok is not None:
                    break
            mode = _extract_open_mode(node)
            is_read = not (
                mode is not None
                and any(c in {"w", "a", "x"} for c in mode)
                and "+" not in mode
                and "r" not in mode
            )
            if cred_tok is not None and is_read:
                self._add_finding(
                    kind="capability",
                    node=node,
                    category="credential_read",
                    target_id=f"cred_path:{cred_tok}",
                    severity=100,
                    capability=Capability.NEW_CREDENTIAL_PATH_ACCESS,
                )
            elif _is_write_mode(mode) and (meth == "open" or func_attr == "open"):
                raw_target = path_texts[0] if path_texts else None
                tid = (
                    f"open.write@{sanitize_file_target(raw_target)}"
                    if raw_target is not None
                    else "open.write"
                )
                self._add_finding(
                    kind="capability",
                    node=node,
                    category="file_write",
                    target_id=tid,
                    severity=30,
                    capability="NEW_FILE_WRITE",
                )
            self.generic_visit(node)
            return

        if func_attr in {"write_text", "write_bytes"} and (
            bool(self_path_texts)
            or mod == "pathlib"
            or (chain is not None and chain[0] in self.path_vars)
        ):
            raw_target = self_path_texts[0] if self_path_texts else None
            tid = (
                f"Path.{func_attr}@{sanitize_file_target(raw_target)}"
                if raw_target is not None
                else f"Path.{func_attr}"
            )
            self._add_finding(
                kind="capability",
                node=node,
                category="file_write",
                target_id=tid,
                severity=30,
                capability="NEW_FILE_WRITE",
            )
            self.generic_visit(node)
            return

        if (mod == "shutil" and meth in _SHUTIL_WRITE_METHODS) or (mod == "os" and meth == "write"):
            self._add_finding(
                kind="capability",
                node=node,
                category="file_write",
                target_id=f"{mod}.{meth}",
                severity=30,
                capability="NEW_FILE_WRITE",
            )
            self.generic_visit(node)
            return

        # Environment access (C=60).
        if mod == "os" and meth == "getenv":
            key = _const_str(node.args[0]) if node.args else None
            tid = f"os.getenv.{key}" if key else "os.getenv"
            self._add_finding(
                kind="capability",
                node=node,
                category="env_access",
                target_id=tid,
                severity=60,
                capability=Capability.NEW_ENVIRONMENT_ACCESS,
            )
            self.generic_visit(node)
            return

        if (
            mod == "os.environ"
            or (mod == "os" and meth is not None and meth.startswith("environ."))
        ) and isinstance(node.func, ast.Attribute):
            self.handled_environ_ids.add(id(node.func.value))
            key = _const_str(node.args[0]) if node.args else None
            tid = f"os.environ.{key}" if key else "os.environ"
            self._add_finding(
                kind="capability",
                node=node,
                category="env_access",
                target_id=tid,
                severity=60,
                capability=Capability.NEW_ENVIRONMENT_ACCESS,
            )
            self.generic_visit(node)
            return

        # Network access (C=60).
        url_hint = _extract_url_from_call(node)
        net_api: str | None = None
        if mod == "requests" and meth in _REQUESTS_METHODS:
            net_api = f"requests.{meth}"
        elif mod == "urllib.request" and meth in _URLLIB_REQ_METHODS:
            net_api = f"urllib.request.{meth}"
        elif mod == "urllib" and meth and meth.startswith("request."):
            sub = meth.split(".", 1)[1]
            if sub in _URLLIB_REQ_METHODS:
                net_api = f"urllib.request.{sub}"
        elif mod == "urllib3" and meth in {"PoolManager", "request"}:
            net_api = f"urllib3.{meth}"
        elif mod == "http.client" and meth in _HTTP_CLIENT_TYPES | {"request"}:
            net_api = f"http.client.{meth}"
        elif mod == "http" and meth and meth.startswith("client."):
            sub = meth.split(".", 1)[1]
            if sub in _HTTP_CLIENT_TYPES | {"request"}:
                net_api = f"http.client.{sub}"
        elif mod == "httpx" and meth in _HTTPX_METHODS:
            net_api = f"httpx.{meth}"
        elif mod == "aiohttp" and meth in {"ClientSession", "request", "get", "post"}:
            net_api = f"aiohttp.{meth}"
        elif mod == "socket" and meth in _SOCKET_METHODS:
            net_api = f"socket.{meth}"
        elif mod in _MAIL_FTP_CALLS and meth in _MAIL_FTP_CALLS[mod]:
            net_api = f"{mod}.{meth}"

        if net_api is not None:
            tid = f"{net_api}@{url_hint}" if url_hint else net_api
            self._add_finding(
                kind="capability",
                node=node,
                category="network",
                target_id=tid,
                severity=60,
                capability=Capability.NEW_NETWORK_ACCESS,
            )
            self.generic_visit(node)
            return

        self.generic_visit(node)

    def visit_Subscript(self, node: ast.Subscript) -> None:
        if isinstance(node.value, ast.Call):
            fn_chain = _attr_chain(node.value.func)
            if fn_chain in (["globals"], ["locals"]):
                self.module.has_dynamic_reflection = True
                self._add_diagnostic(
                    node,
                    "reflection_or_dynamic_dispatch",
                    f"dynamic {fn_chain[0]}() subscript dispatch",
                )
        chain = _attr_chain(node.value)
        if chain == ["os", "environ"] or (
            chain is not None and self.sym_aliases.get(chain[0]) == ("os", "environ")
        ):
            self.handled_environ_ids.add(id(node.value))
            key = _const_str(node.slice)
            tid = f"os.environ.{key}" if key else "os.environ"
            self._add_finding(
                kind="capability",
                node=node,
                category="env_access",
                target_id=tid,
                severity=60,
                capability=Capability.NEW_ENVIRONMENT_ACCESS,
            )
        self.generic_visit(node)

    def visit_Attribute(self, node: ast.Attribute) -> None:
        chain = _attr_chain(node)
        if chain == ["os", "environ"] and id(node) not in self.handled_environ_ids:
            self.handled_environ_ids.add(id(node))
            self._add_finding(
                kind="capability",
                node=node,
                category="env_access",
                target_id="os.environ",
                severity=60,
                capability=Capability.NEW_ENVIRONMENT_ACCESS,
            )
        self.generic_visit(node)

    def visit_Name(self, node: ast.Name) -> None:
        if (
            self.sym_aliases.get(node.id) == ("os", "environ")
            and id(node) not in self.handled_environ_ids
        ):
            self.handled_environ_ids.add(id(node))
            self._add_finding(
                kind="capability",
                node=node,
                category="env_access",
                target_id="os.environ",
                severity=60,
                capability=Capability.NEW_ENVIRONMENT_ACCESS,
            )

    def visit_Constant(self, node: ast.Constant) -> None:
        if isinstance(node.value, str | bytes):
            val = _const_str_or_bytes(node)
            if val is not None and id(node) not in self.handled_encoded_ids:
                if is_long_encoded_literal(val):
                    self._add_finding(
                        kind="obfuscation",
                        node=node,
                        category="encoded_payload",
                        target_id=f"encoded_literal:{short_hash(val)}",
                        severity=30,
                    )


def parse_py_source(
    rel_file: str, source_bytes: bytes
) -> tuple[ParsedModule, dict[str, HookRecord], tuple[int | None, str] | None]:
    """Parse a single Python source file strictly as inert text via ast.parse()."""
    text = source_bytes.decode("utf-8", errors="strict")
    try:
        tree = ast.parse(text, filename=rel_file, type_comments=False)
    except SyntaxError as exc:
        line = exc.lineno if exc.lineno is not None and exc.lineno >= 1 else None
        mod = ParsedModule(file=rel_file, has_syntax_error=True)
        return mod, {}, (line, "malformed python syntax")

    visitor = _PyModuleVisitor(rel_file)
    visitor.visit(tree)
    return visitor.module, visitor.hooks, None


def parse_py_directory(
    root: Path | None,
    *,
    skip_node_modules: bool = True,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    max_files: int = DEFAULT_MAX_FILES_PER_SNAPSHOT,
) -> PythonSnapshotResult:
    """Walk root safely and extract AST findings from all .py files."""
    out = PythonSnapshotResult()
    loaded, errors = collect_snapshot_text_files(
        root,
        PY_EXTENSIONS,
        skip_node_modules=skip_node_modules,
        file_kind_label="python",
        max_file_bytes=max_file_bytes,
        max_files=max_files,
    )
    out.parse_result.parse_errors.extend(errors)
    for rel_path, err_line, err_msg in errors:
        out.parse_result.diagnostics.append(
            diagnostic_from_parse_error(rel_path, err_line, err_msg)
        )

    for rel_path, raw_bytes in loaded:
        out.parse_result.files_scanned += 1
        parsed, hooks, syntax_err = parse_py_source(rel_path, raw_bytes)
        out.parse_result.modules[rel_path] = parsed
        out.parse_result.findings.extend(parsed.findings)
        out.parse_result.diagnostics.extend(parsed.diagnostics)
        out.hooks.update(hooks)
        if parsed.has_dynamic_import:
            out.parse_result.has_dynamic_import = True
        if parsed.has_dynamic_reflection:
            out.parse_result.has_dynamic_reflection = True
        if syntax_err is not None:
            err_line, err_msg = syntax_err
            out.parse_result.parse_errors.append((rel_path, err_line, err_msg))
            out.parse_result.diagnostics.append(
                diagnostic_from_parse_error(rel_path, err_line, err_msg)
            )

    return out
