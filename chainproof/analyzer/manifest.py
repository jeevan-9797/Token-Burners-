"""Line-aware JSON parsers for npm package.json and registry metadata.json."""

import hashlib
import json
import re
import tomllib
from bisect import bisect_right
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, get_args

from packaging.requirements import InvalidRequirement, Requirement

from chainproof.schemas.models import Ecosystem, NpmLifecycleHook

LIFECYCLE_HOOKS: tuple[str, ...] = get_args(NpmLifecycleHook)

_NUMBER_RE = re.compile(r"-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?")
_WS = frozenset(" \t\r\n")
_EMAIL_SUFFIX_RE = re.compile(r"^(.*?)\s*<([^>]+)>\s*$")


@dataclass(frozen=True)
class HookRecord:
    """Normalized install/lifecycle hook without storing raw command text."""

    name: str
    line: int
    command_sha256: str
    file: str = "package.json"


@dataclass(frozen=True)
class PackageManifestData:
    """Parsed manifest metadata needed for hook and entry-point analysis."""

    name: str | None = None
    hooks: dict[str, HookRecord] | None = None
    entry_files: tuple[str, ...] = ()
    manifest_file: str = "package.json"
    malformed: bool = False
    missing: bool = False
    error_line: int | None = None


@dataclass(frozen=True)
class MetadataData:
    """Normalized provenance fields and source lines from metadata.json or Mapping."""

    maintainers: tuple[str, ...] | None = None
    maintainers_line: int | None = None
    repository: str | None = None
    repository_line: int | None = None
    dev_only: bool | None = None
    malformed: bool = False
    missing: bool = False
    error_line: int | None = None

    @property
    def incomplete(self) -> bool:
        return (
            self.missing or self.malformed or (self.repository is None and self.maintainers is None)
        )


def _reject_non_standard_constant(token: str) -> Any:
    raise ValueError(f"Non-standard JSON constant: {token}")


def _build_newline_index(text: str) -> list[int]:
    return [idx for idx, ch in enumerate(text) if ch == "\n"]


def _line_at(newlines: list[int], offset: int) -> int:
    return bisect_right(newlines, offset) + 1


def _skip_ws(text: str, pos: int) -> int:
    length = len(text)
    while pos < length and text[pos] in _WS:
        pos += 1
    return pos


def parse_json_with_lines(text: str) -> tuple[Any, dict[tuple[str | int, ...], int]]:
    """Parse strict JSON and record 1-indexed line numbers for object keys and entries."""
    clean = text.removeprefix("\ufeff")
    parsed = json.loads(clean, parse_constant=_reject_non_standard_constant)
    newlines = _build_newline_index(clean)
    lines: dict[tuple[str | int, ...], int] = {}
    scanstring = json.decoder.scanstring

    def walk(pos: int, path: tuple[str | int, ...]) -> int:
        pos = _skip_ws(clean, pos)
        if pos >= len(clean):
            raise ValueError("Unexpected end of JSON")
        ch = clean[pos]
        if ch == "{":
            lines.setdefault(path, _line_at(newlines, pos))
            pos = _skip_ws(clean, pos + 1)
            if pos < len(clean) and clean[pos] == "}":
                return pos + 1
            while True:
                pos = _skip_ws(clean, pos)
                key_line = _line_at(newlines, pos)
                key, pos = scanstring(clean, pos + 1)
                pos = _skip_ws(clean, pos)
                if pos >= len(clean) or clean[pos] != ":":
                    raise ValueError("Expected ':' in JSON object")
                child_path = (*path, key)
                lines[child_path] = key_line
                pos = walk(pos + 1, child_path)
                pos = _skip_ws(clean, pos)
                if pos < len(clean) and clean[pos] == ",":
                    pos += 1
                    continue
                if pos < len(clean) and clean[pos] == "}":
                    return pos + 1
                raise ValueError("Expected ',' or '}' in JSON object")
        if ch == "[":
            lines.setdefault(path, _line_at(newlines, pos))
            pos = _skip_ws(clean, pos + 1)
            if pos < len(clean) and clean[pos] == "]":
                return pos + 1
            idx = 0
            while True:
                pos = walk(pos, (*path, idx))
                idx += 1
                pos = _skip_ws(clean, pos)
                if pos < len(clean) and clean[pos] == ",":
                    pos += 1
                    continue
                if pos < len(clean) and clean[pos] == "]":
                    return pos + 1
                raise ValueError("Expected ',' or ']' in JSON array")
        if ch == '"':
            _, end = scanstring(clean, pos + 1)
            return end
        if clean.startswith("true", pos):
            return pos + 4
        if clean.startswith("false", pos):
            return pos + 5
        if clean.startswith("null", pos):
            return pos + 4
        match = _NUMBER_RE.match(clean, pos)
        if match:
            return match.end()
        raise ValueError("Unexpected JSON token")

    walk(0, ())
    return parsed, lines


def hash_command(command: str) -> str:
    """Compute a SHA-256 digest of a whitespace-normalized hook command."""
    normalized = " ".join(command.split())
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()


def _safe_read_snapshot_file(root: Path, filename: str) -> tuple[str | None, bool]:
    """Read a regular file inside root without following symlinks outside root."""
    candidate = root / filename
    if not candidate.exists() and not candidate.is_symlink():
        return None, False
    try:
        resolved_root = root.resolve()
        resolved_file = candidate.resolve()
        if not resolved_file.is_relative_to(resolved_root) or not resolved_file.is_file():
            return None, True
        return resolved_file.read_text(encoding="utf-8"), False
    except (OSError, UnicodeDecodeError):
        return None, True


def _normalize_entry_subpath(raw_target: str) -> str | None:
    cleaned = raw_target.strip().lstrip("./").replace("\\", "/")
    if not cleaned or cleaned.startswith("/") or ".." in cleaned.split("/"):
        return None
    return cleaned


def _collect_exports_targets(value: Any, out: list[str]) -> None:
    if isinstance(value, str):
        norm = _normalize_entry_subpath(value)
        if norm is not None and norm not in out:
            out.append(norm)
    elif isinstance(value, Mapping):
        for nested in value.values():
            _collect_exports_targets(nested, out)
    elif isinstance(value, list):
        for nested in value:
            _collect_exports_targets(nested, out)


def parse_package_json(root: Path | None, *, required: bool) -> PackageManifestData:
    """Parse package.json in root, tracking hook lines and hashed commands."""
    if root is None:
        return PackageManifestData(hooks={}, missing=required)
    raw_text, io_error = _safe_read_snapshot_file(root, "package.json")
    if io_error:
        return PackageManifestData(hooks={}, malformed=True)
    if raw_text is None:
        return PackageManifestData(hooks={}, missing=required)

    try:
        data, lines = parse_json_with_lines(raw_text)
    except json.JSONDecodeError as exc:
        return PackageManifestData(hooks={}, malformed=True, error_line=max(1, exc.lineno))
    except ValueError:
        return PackageManifestData(hooks={}, malformed=True, error_line=1)

    if not isinstance(data, dict):
        return PackageManifestData(hooks={}, malformed=True, error_line=1)

    pkg_name = data.get("name")
    name = pkg_name.strip() if isinstance(pkg_name, str) and pkg_name.strip() else None

    hooks: dict[str, HookRecord] = {}
    scripts = data.get("scripts")
    malformed_scripts = False
    if scripts is not None:
        if not isinstance(scripts, dict):
            malformed_scripts = True
        else:
            for hook_name in LIFECYCLE_HOOKS:
                command = scripts.get(hook_name)
                if command is None:
                    continue
                if not isinstance(command, str):
                    malformed_scripts = True
                    continue
                line = lines.get(("scripts", hook_name), lines.get(("scripts",), 1))
                hooks[hook_name] = HookRecord(
                    name=hook_name,
                    line=line,
                    command_sha256=hash_command(command),
                )

    entry_files: list[str] = []
    for key in ("main", "module"):
        val = data.get(key)
        if isinstance(val, str):
            norm = _normalize_entry_subpath(val)
            if norm is not None and norm not in entry_files:
                entry_files.append(norm)
    if "exports" in data:
        _collect_exports_targets(data["exports"], entry_files)
    for fallback in ("index.js", "index.mjs", "index.cjs"):
        if fallback not in entry_files:
            entry_files.append(fallback)

    return PackageManifestData(
        name=name,
        hooks=hooks,
        entry_files=tuple(entry_files),
        malformed=malformed_scripts,
        error_line=lines.get(("scripts",)) if malformed_scripts else None,
    )


def _normalize_person_str(text: str) -> str:
    stripped = " ".join(text.split())
    match = _EMAIL_SUFFIX_RE.match(stripped)
    if match:
        name_part = match.group(1).strip()
        email_part = match.group(2).strip().lower()
        return f"{name_part}<{email_part}>" if name_part else f"<{email_part}>"
    return stripped


def _normalize_single_maintainer(item: Any) -> str | None:
    if isinstance(item, str):
        cleaned = _normalize_person_str(item)
        return cleaned or None
    if isinstance(item, Mapping):
        name = item.get("name")
        email = item.get("email")
        if isinstance(name, str) or isinstance(email, str):
            n_str = " ".join(str(name).split()) if isinstance(name, str) else ""
            e_str = str(email).strip().lower() if isinstance(email, str) else ""
            if n_str and e_str:
                return f"{n_str}<{e_str}>"
            if n_str:
                return n_str
            if e_str:
                return f"<{e_str}>"
        canonical = json.dumps(dict(item), sort_keys=True, separators=(",", ":"))
        return canonical
    return None


def normalize_maintainers(raw: Any) -> tuple[tuple[str, ...] | None, bool]:
    """Normalize maintainer/maintainers metadata into a sorted canonical tuple."""
    if raw is None:
        return None, False
    items = raw if isinstance(raw, list | tuple) else [raw]
    normalized: set[str] = set()
    for item in items:
        entry = _normalize_single_maintainer(item)
        if entry is None:
            return None, True
        normalized.add(entry)
    return tuple(sorted(normalized)), False


def normalize_repository(raw: Any) -> tuple[str | None, bool]:
    """Normalize a repository string or object into a canonical identifier."""
    if raw is None:
        return None, False
    if isinstance(raw, str):
        cleaned = raw.strip()
        if not cleaned:
            return None, False
        if cleaned.startswith("git+"):
            cleaned = cleaned[4:]
        cleaned = cleaned.rstrip("/")
        if cleaned.endswith(".git"):
            cleaned = cleaned[:-4]
        return cleaned, False
    if isinstance(raw, Mapping):
        url = raw.get("url")
        directory = raw.get("directory")
        if isinstance(url, str) and url.strip():
            base, _ = normalize_repository(url)
            if isinstance(directory, str) and directory.strip():
                return f"{base}#{directory.strip().strip('/')}", False
            return base, False
        return json.dumps(dict(raw), sort_keys=True, separators=(",", ":")), False
    return None, True


def _extract_dev_only_flag(mapping: Mapping[str, Any]) -> bool | None:
    for key in ("dev_only", "devOnly", "dev"):
        val = mapping.get(key)
        if isinstance(val, bool):
            return val
    for key in ("exposure", "dependency_group", "dependencyType", "scope"):
        val = mapping.get(key)
        if isinstance(val, str):
            lowered = val.strip().lower()
            if lowered in {"dev", "devonly", "devdependencies", "development"}:
                return True
            if lowered in {"prod", "production", "ci", "dependencies", "runtime"}:
                return False
    return None


def parse_metadata(
    root: Path | None,
    injected: Mapping[str, object] | None,
    *,
    required: bool,
) -> MetadataData:
    """Parse metadata.json and/or injected AnalysisMetadata into normalized fields."""
    file_data: dict[str, Any] | None = None
    lines: dict[tuple[str | int, ...], int] = {}
    if root is not None:
        raw_text, io_error = _safe_read_snapshot_file(root, "metadata.json")
        if io_error:
            return MetadataData(malformed=True)
        if raw_text is not None:
            try:
                parsed, lines = parse_json_with_lines(raw_text)
            except json.JSONDecodeError as exc:
                return MetadataData(malformed=True, error_line=max(1, exc.lineno))
            except ValueError:
                return MetadataData(malformed=True, error_line=1)
            if not isinstance(parsed, dict):
                return MetadataData(malformed=True, error_line=1)
            file_data = parsed

    if file_data is None and injected is None:
        return MetadataData(missing=required)

    merged: dict[str, Any] = {}
    if file_data is not None:
        merged.update(file_data)
    if injected is not None:
        merged.update(dict(injected))

    raw_maint: Any = None
    maint_line: int | None = None
    if "maintainers" in merged and merged["maintainers"] is not None:
        raw_maint = merged["maintainers"]
        maint_line = lines.get(("maintainers",))
    elif "maintainer" in merged and merged["maintainer"] is not None:
        raw_maint = merged["maintainer"]
        maint_line = lines.get(("maintainer",))

    maintainers, bad_maint = normalize_maintainers(raw_maint)

    raw_repo = merged.get("repository")
    repo_line = lines.get(("repository",)) if "repository" in merged else None
    repository, bad_repo = normalize_repository(raw_repo)

    if bad_maint or bad_repo:
        return MetadataData(
            maintainers=maintainers,
            maintainers_line=maint_line,
            repository=repository,
            repository_line=repo_line,
            dev_only=_extract_dev_only_flag(merged),
            malformed=True,
            error_line=maint_line if bad_maint else repo_line,
        )

    return MetadataData(
        maintainers=maintainers,
        maintainers_line=maint_line,
        repository=repository,
        repository_line=repo_line,
        dev_only=_extract_dev_only_flag(merged),
    )


def normalize_pypi_module_name(name: str) -> str:
    """Normalize a PyPI distribution name to its canonical import module identifier."""
    return re.sub(r"[-_.]+", "_", name.strip().lower())


def _canonical_pypi_dist(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name.strip().lower())


def _extract_toml_error_line(exc: tomllib.TOMLDecodeError) -> int | None:
    match = re.search(r"at line (\d+)", str(exc))
    if match:
        line = int(match.group(1))
        return line if line >= 1 else None
    return 1


def parse_pyproject_manifest(
    root: Path | None, hooks: dict[str, HookRecord]
) -> PackageManifestData:
    """Parse optional pyproject.toml for package name and TOML validity."""
    if root is None:
        return PackageManifestData(hooks=dict(hooks), manifest_file="pyproject.toml")

    raw_text, io_error = _safe_read_snapshot_file(root, "pyproject.toml")
    if io_error:
        return PackageManifestData(
            hooks=dict(hooks), manifest_file="pyproject.toml", malformed=True
        )
    if raw_text is None:
        return PackageManifestData(hooks=dict(hooks), manifest_file="pyproject.toml")

    try:
        data = tomllib.loads(raw_text.removeprefix("\ufeff"))
    except tomllib.TOMLDecodeError as exc:
        return PackageManifestData(
            hooks=dict(hooks),
            manifest_file="pyproject.toml",
            malformed=True,
            error_line=_extract_toml_error_line(exc),
        )

    pkg_name: str | None = None
    project = data.get("project")
    if isinstance(project, dict) and isinstance(project.get("name"), str):
        stripped = project["name"].strip()
        if stripped:
            pkg_name = stripped

    return PackageManifestData(
        name=pkg_name,
        hooks=dict(hooks),
        manifest_file="pyproject.toml",
    )


def _req_names_from_items(items: Any) -> set[str]:
    names: set[str] = set()
    if not isinstance(items, list):
        return names
    for item in items:
        if not isinstance(item, str):
            continue
        cleaned = item.strip()
        if not cleaned or cleaned.startswith("#"):
            continue
        try:
            req = Requirement(cleaned)
            names.add(_canonical_pypi_dist(req.name))
        except InvalidRequirement:
            token = re.split(r"[\s\[;@<>=!~]+", cleaned, maxsplit=1)[0]
            if token:
                names.add(_canonical_pypi_dist(token))
    return names


def _req_names_from_file(app_root: Path, filename: str) -> set[str]:
    text, err = _safe_read_snapshot_file(app_root, filename)
    if text is None or err:
        return set()
    lines = [line.split("#", 1)[0].strip() for line in text.removeprefix("\ufeff").splitlines()]
    return _req_names_from_items([line for line in lines if line and not line.startswith("-")])


def _detect_pypi_dev_only(package_name: str, app_root: Path) -> bool:
    target = _canonical_pypi_dist(package_name)
    pyproject_text, pyproject_err = _safe_read_snapshot_file(app_root, "pyproject.toml")
    if pyproject_text is not None and not pyproject_err:
        try:
            data = tomllib.loads(pyproject_text.removeprefix("\ufeff"))
        except tomllib.TOMLDecodeError:
            data = None
        if isinstance(data, dict):
            project = data.get("project")
            prod_names: set[str] = set()
            dev_names: set[str] = set()
            if isinstance(project, dict):
                prod_names.update(_req_names_from_items(project.get("dependencies")))
                opt = project.get("optional-dependencies")
                if isinstance(opt, dict):
                    for grp, items in opt.items():
                        grp_names = _req_names_from_items(items)
                        if str(grp).lower() in {"dev", "test", "tests", "lint", "docs", "typing"}:
                            dev_names.update(grp_names)
                        else:
                            prod_names.update(grp_names)
            dep_groups = data.get("dependency-groups")
            if isinstance(dep_groups, dict):
                for items in dep_groups.values():
                    dev_names.update(_req_names_from_items(items))
            if target in dev_names and target not in prod_names:
                return True

    req_prod = _req_names_from_file(app_root, "requirements.txt")
    req_dev = _req_names_from_file(app_root, "requirements-dev.txt") | _req_names_from_file(
        app_root, "dev-requirements.txt"
    )
    if target in req_dev and target not in req_prod:
        return True
    return False


def detect_dev_only_exposure(
    package_name: str,
    install_path: str | None,
    app_root: Path | None,
    new_metadata: MetadataData,
    *,
    ecosystem: Ecosystem = Ecosystem.NPM,
) -> bool:
    """Determine whether the analyzed dependency is dev-only rather than prod/CI exposed."""
    if new_metadata.dev_only is not None:
        return new_metadata.dev_only

    if app_root is None:
        return False

    if ecosystem == Ecosystem.PYPI:
        return _detect_pypi_dev_only(package_name, app_root)

    lock_text, lock_err = _safe_read_snapshot_file(app_root, "package-lock.json")
    if lock_text is not None and not lock_err:
        try:
            lock_data = json.loads(lock_text)
        except json.JSONDecodeError:
            lock_data = None
        if isinstance(lock_data, dict) and isinstance(lock_data.get("packages"), dict):
            packages = lock_data["packages"]
            if install_path and isinstance(packages.get(install_path), dict):
                entry = packages[install_path]
                if isinstance(entry.get("dev"), bool):
                    return entry["dev"]
            matching = [
                entry
                for loc, entry in packages.items()
                if isinstance(entry, dict)
                and (
                    entry.get("name") == package_name
                    or loc == f"node_modules/{package_name}"
                    or loc.endswith(f"/node_modules/{package_name}")
                )
            ]
            if matching:
                return all(entry.get("dev") is True for entry in matching)

    pkg_text, pkg_err = _safe_read_snapshot_file(app_root, "package.json")
    if pkg_text is not None and not pkg_err:
        try:
            pkg_data = json.loads(pkg_text)
        except json.JSONDecodeError:
            pkg_data = None
        if isinstance(pkg_data, dict):
            dev_deps = pkg_data.get("devDependencies")
            prod_maps = (
                pkg_data.get("dependencies"),
                pkg_data.get("optionalDependencies"),
                pkg_data.get("peerDependencies"),
            )
            in_dev = isinstance(dev_deps, dict) and package_name in dev_deps
            in_prod = any(isinstance(m, dict) and package_name in m for m in prod_maps)
            if in_dev and not in_prod:
                return True

    return False
