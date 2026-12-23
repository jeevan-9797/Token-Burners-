"""Bounded application intake and isolated registry scan orchestration."""

import json
import re
import stat
import tomllib
import zipfile
import zlib
from io import BytesIO
from pathlib import Path
from tempfile import TemporaryDirectory
from time import monotonic

from packaging.requirements import InvalidRequirement, Requirement
from packaging.utils import canonicalize_name
from packaging.version import Version

from chainproof.registry.client import exact_identity
from chainproof.registry.http import RegistryHTTP
from chainproof.registry.workflow import (
    APP_MANIFESTS,
    APP_SOURCE,
    RegistryComparison,
    RegistryWorkflow,
)
from chainproof.schemas.models import ApplicationSource, Ecosystem, ScanReport
from chainproof.services.scan import ScanError

ZIP_LIMIT = 2 * 1024 * 1024
EXPANDED_LIMIT = 4 * 1024 * 1024
MAX_ENTRIES = 1000
MAX_FILE = 1024 * 1024
EXCLUDED = {
    "node_modules",
    "venv",
    "virtualenv",
    "__pycache__",
    "vendor",
    "dist",
    "build",
    "secrets",
    "credentials",
}
SAFE_COMPONENT = re.compile(r"[A-Za-z0-9_.@+-]{1,100}")
DEVICE_NAME = re.compile(r"(?:CON|PRN|AUX|NUL|COM[0-9]|LPT[0-9])", re.IGNORECASE)
SECRET_NAME = re.compile(
    r"(?:^|[_.-])(?:secrets?|credentials?|passwords?|tokens?|private[_-]?key)(?:[_.-]|$)",
    re.IGNORECASE,
)


def _invalid_zip() -> ScanError:
    return ScanError("INVALID_APPLICATION_ZIP", "The application ZIP is invalid or unsafe.")


def _size_error() -> ScanError:
    return ScanError("APPLICATION_TOO_LARGE", "The application exceeds its snapshot limits.")


def extract_application(content: bytes, root: Path, *, commit: str | None = None) -> None:
    if len(content) > ZIP_LIMIT:
        raise _size_error()
    deadline = monotonic() + 4
    paths: dict[str, tuple[str, bool]] = {}
    members: set[str] = set()
    expanded = 0
    retained = 0
    archive_root = None
    try:
        with zipfile.ZipFile(BytesIO(content)) as archive:
            entries = archive.infolist()
            if len(entries) > MAX_ENTRIES:
                raise _size_error()
            for info in entries:
                if monotonic() > deadline:
                    raise ScanError("APPLICATION_TIMEOUT", "Application ZIP processing timed out.")
                directory = info.is_dir()
                path = info.orig_filename.removesuffix("/") if directory else info.orig_filename
                parts = path.split("/")
                if (
                    len(path) > 200
                    or len(parts) > 16
                    or any(
                        not SAFE_COMPONENT.fullmatch(part)
                        or part in {".", ".."}
                        or part.endswith(".")
                        or DEVICE_NAME.fullmatch(part.split(".", 1)[0])
                        for part in parts
                    )
                    or info.flag_bits & 1
                    or info.compress_type not in {zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED}
                    or (info.external_attr >> 16 & 0o170000)
                    not in {0, stat.S_IFDIR if directory else stat.S_IFREG}
                    or (directory and info.file_size)
                ):
                    raise _invalid_zip()
                expanded += info.file_size
                if expanded > EXPANDED_LIMIT:
                    raise _size_error()
                key = path.casefold()
                if key in members:
                    raise _invalid_zip()
                members.add(key)
                for index in range(1, len(parts) + 1):
                    prefix = "/".join(parts[:index])
                    entry = (prefix, directory or index < len(parts))
                    if paths.setdefault(prefix.casefold(), entry) != entry:
                        raise _invalid_zip()
                if commit is not None:
                    archive_root = archive_root or parts[0]
                    if (
                        not archive_root.endswith(f"-{commit}")
                        or parts[0] != archive_root
                        or (len(parts) == 1 and not directory)
                    ):
                        raise _invalid_zip()
                    parts = parts[1:]
                if directory or any(
                    part.startswith(".") or part.lower() in EXCLUDED or SECRET_NAME.search(part)
                    for part in parts
                ):
                    continue
                target = root.joinpath(*parts)
                if target.name not in APP_MANIFESTS and target.suffix not in APP_SOURCE:
                    continue
                if info.file_size > MAX_FILE:
                    raise _size_error()
                with archive.open(info) as source:
                    data = source.read(MAX_FILE + 1)
                if len(data) != info.file_size or b"\0" in data:
                    raise _invalid_zip()
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(data)
                retained += 1
    except (
        zipfile.BadZipFile,
        UnicodeError,
        ValueError,
        NotImplementedError,
        OSError,
        RuntimeError,
        EOFError,
        zlib.error,
    ):
        raise _invalid_zip() from None
    if not retained:
        raise _invalid_zip()


def _npm_pins(root: Path, package: str):
    for name in ("package-lock.json", "package.json"):
        path = root / name
        if not path.is_file():
            continue
        data = json.loads(path.read_text(encoding="utf-8-sig"))
        if not isinstance(data, dict):
            raise ValueError
        if name == "package-lock.json":
            if data.get("lockfileVersion") not in {2, 3}:
                continue
            packages = data.get("packages", {})
            if not isinstance(packages, dict):
                raise ValueError
            root_entry = packages.get("", {})
            if not isinstance(root_entry, dict):
                raise ValueError
            declared = any(
                isinstance(root_entry.get(category), dict) and package in root_entry[category]
                for category in ("dependencies", "devDependencies", "optionalDependencies")
            )
            entry = packages.get(f"node_modules/{package}", {})
            if not isinstance(entry, dict):
                raise ValueError
            if declared and entry.get("version") and not entry.get("link"):
                integrity = entry.get("integrity")
                if integrity is not None and not isinstance(integrity, str):
                    raise ValueError
                yield name, entry["version"], integrity
                return
        else:
            for category in ("dependencies", "devDependencies", "optionalDependencies"):
                versions = data.get(category, {})
                if isinstance(versions, dict) and package in versions:
                    yield name, versions[package], None


def _pypi_pins(root: Path, package: str):
    for name in ("requirements.txt", "pyproject.toml"):
        path = root / name
        if not path.is_file():
            continue
        text = path.read_text(encoding="utf-8-sig")
        requirements = (
            text.splitlines()
            if name == "requirements.txt"
            else tomllib.loads(text).get("project", {}).get("dependencies", [])
        )
        if not isinstance(requirements, list):
            raise ValueError
        for line in requirements:
            if not isinstance(line, str):
                raise ValueError
            try:
                requirement = Requirement(line.split(" #", 1)[0].strip())
            except InvalidRequirement:
                continue
            if canonicalize_name(requirement.name) != package:
                continue
            specifiers = list(requirement.specifier)
            if (
                requirement.marker is None
                and requirement.url is None
                and len(specifiers) == 1
                and specifiers[0].operator == "=="
            ):
                yield name, specifiers[0].version, None


def selected_manifest(root: Path, selection: RegistryComparison) -> tuple[str, str | None]:
    try:
        if selection.old is None:
            raise ValueError
        package, old = exact_identity(selection.ecosystem, selection.package, selection.old)
        pins = (
            _npm_pins(root, package)
            if selection.ecosystem == Ecosystem.NPM
            else _pypi_pins(root, package)
        )
        matching = []
        for manifest, raw, integrity in pins:
            if not isinstance(raw, str):
                raise ValueError
            _, version = exact_identity(selection.ecosystem, package, raw)
            if not (
                version == old
                if selection.ecosystem == Ecosystem.NPM
                else Version(version) == Version(old)
            ):
                raise ValueError
            matching.append((manifest, integrity))
        if matching:
            return matching[0]
    except (ValueError, ScanError, RecursionError):
        pass
    raise ScanError(
        "APPLICATION_VERSION_UNVERIFIED",
        "The selected old version could not be verified in a supported root manifest.",
    )


def scan_application(
    workflow: RegistryWorkflow,
    selection: RegistryComparison,
    content: bytes,
    *,
    commit: str | None = None,
) -> ScanReport:
    with TemporaryDirectory(prefix="chainproof-app-") as temporary:
        root = Path(temporary)
        extract_application(content, root, commit=commit)
        manifest, integrity = selected_manifest(root, selection)
        bundle = selection.bundle()
        if integrity is not None:
            old_manifest = json.loads(bundle.base_manifest)
            (entry,) = old_manifest["packages"].values()
            entry["integrity"] = integrity
            bundle.base_manifest = json.dumps(old_manifest)
        bundle = bundle.model_copy(
            update={
                "app_root": root,
                "application_source": ApplicationSource(
                    kind="github" if commit is not None else "zip", manifest=manifest, commit=commit
                ),
            }
        )
        return workflow.scan(bundle)


def github_archive(owner: str, repository: str, commit: str) -> bytes:
    # Arguments originate exclusively from the validated GitHubApplicationRequest.
    http = RegistryHTTP(timeout=6, retries=0)
    repo = f"https://api.github.com/repos/{owner}/{repository}"
    metadata_host = frozenset({"api.github.com"})
    try:
        with BytesIO() as sink:
            http.get(repo, metadata_host, sink, 128 * 1024, allow_redirects=False)
            metadata = json.loads(sink.getvalue())
            if not isinstance(metadata, dict) or metadata.get("private") is not False:
                raise ScanError("APPLICATION_REPOSITORY_NOT_FOUND", "Public repository not found.")
            http.get(
                f"{repo}/git/commits/{commit}",
                metadata_host,
                sink,
                128 * 1024,
                allow_redirects=False,
            )
            revision = json.loads(sink.getvalue())
            if not isinstance(revision, dict) or revision.get("sha") != commit:
                raise ScanError("APPLICATION_REPOSITORY_NOT_FOUND", "Exact commit not found.")
            http.get(
                f"https://codeload.github.com/{owner}/{repository}/zip/{commit}",
                frozenset({"codeload.github.com"}),
                sink,
                ZIP_LIMIT,
                allow_redirects=False,
            )
            return sink.getvalue()
    except (UnicodeError, ValueError, RecursionError):
        raise ScanError("APPLICATION_GITHUB_UNAVAILABLE", "Invalid GitHub response.") from None
    except ScanError as exc:
        if exc.code == "ARTIFACT_TOO_LARGE":
            raise _size_error() from None
        if exc.code == "PACKAGE_OR_VERSION_NOT_FOUND":
            raise ScanError(
                "APPLICATION_REPOSITORY_NOT_FOUND", "Public repository or exact commit not found."
            ) from None
        if exc.code in {"REGISTRY_TIMEOUT", "REGISTRY_RATE_LIMITED"}:
            raise
        if exc.code == "APPLICATION_REPOSITORY_NOT_FOUND":
            raise
        raise ScanError(
            "APPLICATION_GITHUB_UNAVAILABLE", "GitHub acquisition could not be completed."
        ) from None
