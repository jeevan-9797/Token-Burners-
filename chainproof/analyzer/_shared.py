"""Shared AST finding, module graph, path safety, and sanitization helpers."""

import hashlib
import re
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

SKIP_DIRS: frozenset[str] = frozenset(
    {".git", "__pycache__", "node_modules", ".venv", "venv", ".pytest_cache"}
)
DEFAULT_MAX_FILE_BYTES: int = 1_048_576
DEFAULT_MAX_FILES_PER_SNAPSHOT: int = 500
SOURCE_EXTENSIONS = frozenset(
    {".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".py", ".pyc", ".pyd", ".so", ".dll", ".node"}
)

_CRED_PATH_RE = re.compile(
    r"(?:(?:^|[/\\~])(\.ssh|\.aws|\.npmrc|\.pypirc|\.netrc|\.kube|\.env(?:\.[A-Za-z0-9_-]+)?)"
    r"(?:$|[/\\]))|(/etc/passwd|/etc/shadow)(?:$|[/\\])"
)
_CRED_SENSITIVE_FILENAMES_RE = re.compile(r"(?:^|[/\\~])(id_rsa|id_ed25519|credentials)(?:$|[/\\])")
_BASE64_RE = re.compile(r"^[A-Za-z0-9+/=_-]{40,}$")
_HEX_RE = re.compile(r"^(?:0x)?[0-9a-fA-F]{32,}$")
_HEX_ESCAPE_RE = re.compile(r"(?:\\x[0-9a-fA-F]{2}|\\u[0-9a-fA-F]{4}|\\u\{[0-9a-fA-F]+\})")


@dataclass(frozen=True)
class Finding:
    """Normalized static capability or obfuscation observation in a source module."""

    kind: str
    file: str
    line: int
    enclosing_symbol: str
    target_category: str
    target_id: str
    severity: int
    capability: str | None = None
    has_direct_encoded_arg: bool = False


@dataclass(frozen=True)
class ImportBinding:
    """Static import or require reference inside a module."""

    specifier: str
    imported_name: str  # "*", "default", or named export
    local_name: str | None
    line: int


@dataclass(frozen=True)
class ReexportRef:
    """Re-export directive from another module specifier."""

    export_name: str | None  # None for wildcard re-export (`*`)
    source_specifier: str
    source_name: str  # "*" or original export name


@dataclass(frozen=True)
class SymbolCall:
    """Static call expression observed inside a module."""

    caller_symbol: str
    callee_base: str
    callee_member: str | None
    line: int


@dataclass(frozen=True)
class CoverageDiagnostic:
    """Structured static coverage diagnostic (file, line, reason code, message)."""

    file: str
    line: int | None
    reason: str
    message: str


@dataclass(frozen=True)
class DirectPackageCall:
    """Inline call directly on an imported expression (e.g. require('pkg').fn())."""

    specifier: str
    exported_name: str
    line: int
    caller_symbol: str = "<module>"


@dataclass
class ParsedModule:
    """Extracted static AST information for a JS or Python source file."""

    file: str
    findings: list[Finding] = field(default_factory=list)
    exports: dict[str, str] = field(default_factory=dict)
    reexports: list[ReexportRef] = field(default_factory=list)
    imports: list[ImportBinding] = field(default_factory=list)
    calls: list[SymbolCall] = field(default_factory=list)
    direct_package_calls: list[DirectPackageCall] = field(default_factory=list)
    entry_symbols: set[str] = field(default_factory=set)
    top_level_symbols: set[str] = field(default_factory=set)
    diagnostics: list[CoverageDiagnostic] = field(default_factory=list)
    has_syntax_error: bool = False
    has_dynamic_import: bool = False
    has_dynamic_reflection: bool = False


@dataclass
class SnapshotParseResult:
    """Aggregated parse output across all source files in a snapshot directory."""

    files_scanned: int = 0
    modules: dict[str, ParsedModule] = field(default_factory=dict)
    findings: list[Finding] = field(default_factory=list)
    parse_errors: list[tuple[str, int | None, str]] = field(default_factory=list)
    diagnostics: list[CoverageDiagnostic] = field(default_factory=list)
    has_dynamic_import: bool = False
    has_dynamic_reflection: bool = False


def diagnostic_from_parse_error(rel_path: str, line: int | None, msg: str) -> CoverageDiagnostic:
    """Classify a file-walker or syntax error into a structured CoverageDiagnostic."""
    if msg.startswith("snapshot truncated"):
        reason = "snapshot_truncated"
    elif msg.startswith("oversized "):
        reason = "file_skipped_size_limit"
    elif msg.startswith(("binary ", "non-utf8 ")):
        reason = "unsupported_binary_or_encoding"
    elif msg == "unsupported source file":
        reason = "unsupported_syntax"
    else:
        reason = "parse_error"
    return CoverageDiagnostic(file=rel_path, line=line, reason=reason, message=msg)


def short_hash(text: str) -> str:
    """Return a short deterministic SHA-256 hex prefix."""
    return hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()[:12]


def sanitize_url_target(raw_url: str) -> str | None:
    """Extract only scheme://host[:port] from a URL literal, stripping credentials/paths."""
    try:
        parsed = urlsplit(raw_url.strip())
    except ValueError:
        return None
    if parsed.scheme and parsed.hostname:
        port = f":{parsed.port}" if parsed.port else ""
        return f"{parsed.scheme.lower()}://{parsed.hostname.lower()}{port}"
    return None


def sanitize_file_target(raw_path: str) -> str:
    """Normalize a file write target without exposing absolute paths."""
    normalized = raw_path.strip().replace("\\", "/")
    if not normalized:
        return "empty"
    if (
        normalized.startswith("/")
        or ":" in normalized
        or ".." in normalized.split("/")
        or "/" in normalized
    ):
        return f"path_{short_hash(normalized)}"
    return normalized


def is_long_encoded_literal(raw_value: str, raw_source_text: str = "") -> bool:
    """Return True if a literal looks like an opaque base64/hex/escaped payload."""
    if raw_source_text and len(_HEX_ESCAPE_RE.findall(raw_source_text)) >= 8:
        return True
    candidate = raw_value.strip()
    if len(candidate) < 32 or any(ch.isspace() for ch in candidate):
        return False
    if "." in candidate or ":" in candidate or "://" in candidate:
        return False
    if _HEX_RE.match(candidate):
        body = candidate[2:] if candidate.lower().startswith("0x") else candidate
        return any(ch.isdigit() for ch in body) and any(ch.isalpha() for ch in body)
    if _BASE64_RE.match(candidate):
        has_upper = any(ch.isupper() for ch in candidate)
        has_lower = any(ch.islower() for ch in candidate)
        has_digit = any(ch.isdigit() for ch in candidate)
        has_b64_punct = any(ch in "+/=" for ch in candidate)
        if "-" in candidate or "_" in candidate:
            return has_upper and has_lower and has_digit
        return (has_upper + has_lower + has_digit + has_b64_punct) >= 2
    return False


def match_credential_token(text: str, *, include_sensitive_names: bool = False) -> str | None:
    """Match normalized credential path segments without exposing surrounding full paths."""
    match = _CRED_PATH_RE.search(text)
    if match:
        token = match.group(1) or match.group(2)
        if token and token.startswith(".env."):
            return ".env"
        return token
    if include_sensitive_names:
        name_match = _CRED_SENSITIVE_FILENAMES_RE.search(text)
        if name_match:
            return name_match.group(1)
    return None


def collect_snapshot_text_files(
    root: Path | None,
    extensions: frozenset[str],
    *,
    skip_node_modules: bool = True,
    file_kind_label: str = "source",
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    max_files: int = DEFAULT_MAX_FILES_PER_SNAPSHOT,
) -> tuple[list[tuple[str, bytes]], list[tuple[str, int | None, str]]]:
    """Safely walk root and read inert UTF-8 source files with size and count caps."""
    if root is None or not root.is_dir():
        return [], []

    resolved_root = root.resolve()
    candidates: list[tuple[str, Path]] = []
    errors: list[tuple[str, int | None, str]] = []

    def walk_dir(directory: Path) -> None:
        try:
            entries = sorted(directory.iterdir(), key=lambda p: p.name)
        except OSError:
            rel = (
                directory.resolve().relative_to(resolved_root).as_posix()
                if directory != resolved_root
                else "."
            )
            errors.append((rel if rel != "." else "metadata.json", None, "unreadable directory"))
            return
        for entry in entries:
            rel_path = entry.relative_to(resolved_root).as_posix()
            try:
                is_dir = entry.is_dir()
                if entry.is_symlink() or (is_dir and entry.resolve() != entry):
                    errors.append((rel_path, None, "linked snapshot entry skipped"))
                    continue
            except (OSError, RuntimeError):
                errors.append((rel_path, None, "unreadable snapshot entry skipped"))
                continue
            if is_dir:
                if entry.name in SKIP_DIRS and (entry.name != "node_modules" or skip_node_modules):
                    continue
                walk_dir(entry)
            elif entry.is_file():
                suffix = entry.suffix.lower()
                if suffix in extensions:
                    candidates.append((rel_path, entry))
                elif suffix in SOURCE_EXTENSIONS:
                    errors.append((rel_path, None, "unsupported source file"))

    walk_dir(resolved_root)
    candidates.sort(key=lambda item: item[0])
    if len(candidates) > max_files:
        overflow_path = candidates[max_files][0]
        candidates = candidates[:max_files]
        errors.append(
            (
                overflow_path,
                None,
                f"snapshot truncated at {max_files} {file_kind_label} files",
            )
        )

    loaded: list[tuple[str, bytes]] = []
    for rel_path, file_path in candidates:
        try:
            if file_path.stat().st_size > max_file_bytes:
                errors.append((rel_path, None, f"oversized {file_kind_label} file skipped"))
                continue
            raw_bytes = file_path.read_bytes()
        except OSError:
            errors.append((rel_path, None, f"unreadable {file_kind_label} file"))
            continue
        if len(raw_bytes) > max_file_bytes:
            errors.append((rel_path, None, f"oversized {file_kind_label} file skipped"))
            continue
        if b"\x00" in raw_bytes:
            errors.append((rel_path, None, f"binary {file_kind_label} file"))
            continue
        try:
            raw_bytes.decode("utf-8")
        except UnicodeDecodeError:
            errors.append((rel_path, None, f"non-utf8 {file_kind_label} file"))
            continue
        loaded.append((rel_path, raw_bytes))

    return loaded, errors
