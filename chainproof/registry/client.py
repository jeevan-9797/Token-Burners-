"""Resolve official exact releases and verify downloaded artifact integrity."""

import base64
import binascii
import hashlib
import hmac
import io
import json
import re
from contextlib import nullcontext
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import quote

from packaging.utils import InvalidWheelFilename, canonicalize_name, parse_wheel_filename
from packaging.version import InvalidVersion, Version
from semver import Version as SemVer

from chainproof.registry.http import RegistryHTTP, approved_url
from chainproof.schemas.models import ArtifactRecord, Ecosystem
from chainproof.services.scan import ScanError, scan_stage

NPM_HOSTS = frozenset({"registry.npmjs.org"})
PYPI_HOSTS = frozenset({"pypi.org"})
PYPI_FILE_HOSTS = frozenset({"files.pythonhosted.org"})
NPM_NAME = re.compile(r"(?:@[a-z0-9][a-z0-9._~-]*/)?[a-z0-9][a-z0-9._~-]*")
PYPI_NAME = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?")
DIGEST_BYTES = {"sha1": 20, "sha256": 32, "sha384": 48, "sha512": 64}


def exact_identity(ecosystem: Ecosystem, package: str, version: str) -> tuple[str, str]:
    try:
        pattern = NPM_NAME if ecosystem == Ecosystem.NPM else PYPI_NAME
        if len(package) > 214 or len(version) > 128 or not pattern.fullmatch(package):
            raise ValueError
        if ecosystem == Ecosystem.NPM:
            return package, str(SemVer.parse(version))
        return canonicalize_name(package), str(Version(version))
    except (ValueError, InvalidVersion):
        raise ScanError(
            "INVALID_PACKAGE_VERSION", "A canonical package and exact version are required."
        ) from None


def _invalid() -> ScanError:
    return ScanError("INVALID_REGISTRY_METADATA", "Registry release metadata is invalid.")


def _object(value: object) -> dict:
    if not isinstance(value, dict):
        raise _invalid()
    return value


def _label(value: object) -> str | None:
    if isinstance(value, str) and 0 < len(value) <= 1024 and value.isprintable():
        return value.strip() or None
    return None


def _sri(value: object) -> dict[str, set[bytes]]:
    if not isinstance(value, str) or not value.strip() or len(value) > 4096:
        raise _invalid()
    result: dict[str, set[bytes]] = {}
    for token in value.split():
        algorithm, _, raw_digest = token.partition("-")
        if algorithm not in DIGEST_BYTES:
            continue
        try:
            digest = base64.b64decode(raw_digest, validate=True)
        except (ValueError, binascii.Error):
            raise _invalid() from None
        if len(digest) != DIGEST_BYTES[algorithm]:
            raise _invalid()
        result.setdefault(algorithm, set()).add(digest)
    if not result:
        raise _invalid()
    strongest = max(result, key=DIGEST_BYTES.__getitem__)
    return {strongest: result[strongest]}


def _hex_digest(value: object, algorithm: str) -> dict[str, set[bytes]]:
    length = DIGEST_BYTES[algorithm] * 2
    if not isinstance(value, str) or not re.fullmatch(rf"[0-9a-fA-F]{{{length}}}", value):
        raise _invalid()
    return {algorithm: {bytes.fromhex(value)}}


@dataclass(frozen=True)
class Release:
    ecosystem: Ecosystem
    name: str
    version: str
    url: str
    digest: dict[str, set[bytes]]
    provenance: dict[str, object]


def _unique_keys(items: list[tuple[str, object]]) -> dict:
    result = dict(items)
    if len(result) != len(items):
        raise _invalid()
    return result


class RegistryClient:
    def __init__(self, http: RegistryHTTP, max_bytes: int):
        self.http = http
        self.max_bytes = max_bytes

    def _json(self, url: str, hosts: frozenset[str]) -> dict:
        output = io.BytesIO()
        self.http.get(url, hosts, output, 2 * 1024 * 1024)
        try:
            return _object(json.loads(output.getvalue(), object_pairs_hook=_unique_keys))
        except (ValueError, RecursionError):
            raise _invalid() from None

    def release(self, ecosystem: Ecosystem, name: str, version: str) -> Release:
        name, version = exact_identity(ecosystem, name, version)
        if ecosystem == Ecosystem.NPM:
            return self._npm(name, version)
        return self._pypi(name, version)

    def _npm(self, name: str, version: str) -> Release:
        url = f"https://registry.npmjs.org/{quote(name, safe='@')}/{quote(version, safe='')}"
        data = self._json(url, NPM_HOSTS)
        if data.get("name") != name or data.get("version") != version:
            raise _invalid()
        dist = _object(data.get("dist"))
        artifact = dist.get("tarball")
        if not isinstance(artifact, str):
            raise _invalid()
        approved_url(artifact, NPM_HOSTS)
        digest = {}
        if "integrity" in dist:
            digest = _sri(dist["integrity"])
        elif "shasum" in dist:
            digest = _hex_digest(dist["shasum"], "sha1")
        repository = data.get("repository")
        if isinstance(repository, dict):
            repository = repository.get("url")
        maintainers = data.get("maintainers")
        labels: list[str] = []
        if isinstance(maintainers, list) and len(maintainers) <= 100:
            labels = [
                label
                for item in maintainers
                if isinstance(item, dict) and (label := _label(item.get("name"))) is not None
            ]
        provenance = {"repository": _label(repository), "maintainers": labels or None}
        return Release(Ecosystem.NPM, name, version, artifact, digest, provenance)

    def _pypi(self, name: str, version: str) -> Release:
        url = f"https://pypi.org/pypi/{quote(name, safe='')}/{quote(version, safe='')}/json"
        data = self._json(url, PYPI_HOSTS)
        info = _object(data.get("info"))
        actual_name, actual_version = info.get("name"), info.get("version")
        try:
            matches = (
                isinstance(actual_name, str)
                and canonicalize_name(actual_name) == name
                and isinstance(actual_version, str)
                and Version(actual_version) == Version(version)
            )
        except InvalidVersion:
            raise _invalid() from None
        if not matches or not isinstance(data.get("urls"), list):
            raise _invalid()
        candidates = []
        for item in data["urls"]:
            wheel = _object(item)
            if wheel.get("packagetype") != "bdist_wheel" or wheel.get("yanked"):
                continue
            filename = wheel.get("filename")
            if not isinstance(filename, str) or len(filename) > 255:
                raise _invalid()
            try:
                dist, wheel_version, _, tags = parse_wheel_filename(filename)
            except InvalidWheelFilename:
                raise _invalid() from None
            if dist != name or wheel_version != Version(version):
                raise _invalid()
            portable = any(tag.abi == "none" and tag.platform == "any" for tag in tags)
            candidates.append((not portable, filename, wheel))
        if not candidates:
            raise ScanError(
                "UNSUPPORTED_DISTRIBUTION", "The release has no supported non-yanked wheel."
            )
        _, _, chosen = min(candidates, key=lambda item: item[:2])
        artifact = chosen.get("url")
        if not isinstance(artifact, str):
            raise _invalid()
        approved_url(artifact, PYPI_FILE_HOSTS)
        digest = _hex_digest(_object(chosen.get("digests")).get("sha256"), "sha256")
        project_urls = info.get("project_urls")
        repo = None
        if isinstance(project_urls, dict):
            by_label = {key.lower(): value for key, value in project_urls.items()}
            repo = next(
                (
                    _label(by_label[key])
                    for key in ("repository", "source", "source code")
                    if _label(by_label.get(key))
                ),
                None,
            )
        provenance = {"repository": repo, "maintainer": _label(info.get("maintainer"))}
        return Release(Ecosystem.PYPI, name, version, artifact, digest, provenance)

    def acquire(
        self,
        release: Release,
        path: Path,
        lock_integrity: str | None = None,
        *,
        scan_id: str | None = None,
    ) -> ArtifactRecord:
        checks = {"registry": release.digest} if release.digest else {}
        if lock_integrity is not None:
            checks["lockfile"] = _sri(lock_integrity)
        if not checks:
            raise ScanError("MISSING_INTEGRITY", "No supported artifact digest is available.")
        hosts = NPM_HOSTS if release.ecosystem == Ecosystem.NPM else PYPI_FILE_HOSTS
        algorithms = {"sha256", *(algo for expected in checks.values() for algo in expected)}
        digests = {name: hashlib.new(name) for name in algorithms}
        download = path.open("x+b")
        try:
            with download as file:
                with scan_stage(scan_id, "registry_download") if scan_id else nullcontext():
                    host = self.http.get(release.url, hosts, file, self.max_bytes)
                file.seek(0)
                for chunk in iter(lambda: file.read(65536), b""):
                    for hasher in digests.values():
                        hasher.update(chunk)
            for expected in checks.values():
                if not all(
                    any(
                        hmac.compare_digest(digests[algorithm].digest(), candidate)
                        for candidate in alternatives
                    )
                    for algorithm, alternatives in expected.items()
                ):
                    raise ScanError(
                        "INTEGRITY_MISMATCH", "The artifact digest did not match metadata."
                    )
        except Exception:
            path.unlink(missing_ok=True)
            raise
        return ArtifactRecord(
            ecosystem=release.ecosystem,
            package=release.name,
            version=release.version,
            sha256=digests["sha256"].hexdigest(),
            integrity="verified",
            verified_against=list(checks),
            source=host,
        )
