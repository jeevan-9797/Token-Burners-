"""Compare dependency manifest text without resolving or installing packages."""

import json
import re
from dataclasses import dataclass, field
from typing import Literal

from packaging.requirements import InvalidRequirement, Requirement
from packaging.utils import canonicalize_name
from packaging.version import Version
from semver import Version as SemVer

from chainproof.schemas.models import Change, Coverage, DependencyChange, Ecosystem

ManifestSide = Literal["base", "head"]
PackageKey = tuple[str, str]
NPM_NAME = r"(?:@[a-zA-Z0-9_~.-]+/)?[a-zA-Z0-9_~.-]+"
NPM_LOCATION = re.compile(rf"(?:^|/)node_modules/(?P<name>{NPM_NAME})$")
REQUIREMENTS_COMMENT = re.compile(r"(?:^|\s+)#.*")


class ManifestError(ValueError):
    """The manifest does not conform to the expected input format."""


@dataclass(frozen=True)
class DeltaIssue:
    side: ManifestSide
    location: str
    code: str


@dataclass(frozen=True)
class DeltaResult:
    changes: tuple[DependencyChange, ...]
    issues: tuple[DeltaIssue, ...]

    @property
    def coverage(self) -> Coverage:
        return Coverage.PARTIAL if self.issues else Coverage.COMPLETE


@dataclass(frozen=True)
class _Pin:
    package: str
    raw_version: str
    version: Version | SemVer


@dataclass
class _Manifest:
    side: ManifestSide
    pins: dict[PackageKey, _Pin] = field(default_factory=dict)
    unresolved: set[PackageKey] = field(default_factory=set)
    issues: list[DeltaIssue] = field(default_factory=list)
    unknown_packages: bool = False

    def mark_unresolved(self, code: str, location: str, key: PackageKey | None = None) -> None:
        self.issues.append(DeltaIssue(self.side, location, code))
        if key is None:
            self.unknown_packages = True
        else:
            self.unresolved.add(key)


def _unique_json_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ManifestError("duplicate JSON object key")
        result[key] = value
    return result


def _reject_json_constant(value: str) -> None:
    raise ManifestError(f"invalid JSON constant {value}")


def _parse_npm(source: str, side: ManifestSide) -> _Manifest:
    manifest = _Manifest(side)
    try:
        root = json.loads(
            source.lstrip("\ufeff"),
            object_pairs_hook=_unique_json_keys,
            parse_constant=_reject_json_constant,
        )
    except (ValueError, RecursionError) as exc:
        raise ManifestError(f"{side} package-lock.json: invalid JSON ({exc})") from exc
    if not isinstance(root, dict) or type(root.get("lockfileVersion")) is not int:
        raise ManifestError(f"{side} package-lock.json: expected integer lockfileVersion")
    if root["lockfileVersion"] != 3:
        manifest.mark_unresolved("UNSUPPORTED_LOCKFILE_VERSION", "lockfileVersion")
        return manifest
    packages = root.get("packages")
    if not isinstance(packages, dict):
        raise ManifestError(f"{side} package-lock.json: expected packages object")
    for location, entry in sorted(packages.items()):
        if not isinstance(entry, dict):
            raise ManifestError(f"{side} package-lock.json: expected object at {location!r}")
        if not location:
            continue
        if "\\" in location or any(part in {"", ".", ".."} for part in location.split("/")):
            raise ManifestError(f"{side} package-lock.json: invalid path {location!r}")
        match = NPM_LOCATION.search(location)
        if not match:
            if "node_modules" in location.split("/"):
                raise ManifestError(f"{side} package-lock.json: invalid install path {location!r}")
            continue  # Workspace targets are represented by their install links.
        name = entry.get("name", match["name"])
        if not isinstance(name, str) or not re.fullmatch(NPM_NAME, name):
            raise ManifestError(f"{side} package-lock.json: invalid name at {location!r}")
        key = (name, location)
        link = entry.get("link", False)
        if not isinstance(link, bool):
            raise ManifestError(f"{side} package-lock.json: invalid link flag at {location!r}")
        if link:
            manifest.mark_unresolved("UNSUPPORTED_NPM_LINK", location, key)
            continue
        version = entry.get("version")
        if version is None:
            manifest.mark_unresolved("UNRESOLVED_NPM_VERSION", location, key)
            continue
        if not isinstance(version, str) or not version.strip():
            raise ManifestError(f"{side} package-lock.json: invalid version at {location!r}")
        try:
            parsed = SemVer.parse(version)
        except ValueError:
            manifest.mark_unresolved("UNRESOLVED_NPM_VERSION", location, key)
            continue
        manifest.pins[key] = _Pin(name, version, parsed)
    return manifest


def _parse_pypi(source: str, side: ManifestSide) -> _Manifest:
    manifest = _Manifest(side)
    continuation = False
    for number, raw_line in enumerate(source.removeprefix("\ufeff").splitlines(), start=1):
        location = f"line {number}"
        line = REQUIREMENTS_COMMENT.sub("", raw_line).strip()
        if not line:
            continue
        if continuation:
            continuation = line.endswith("\\")
            continue
        if line.endswith("\\"):
            manifest.mark_unresolved("UNSUPPORTED_REQUIREMENT_SYNTAX", location)
            continuation = True
            continue
        if re.search(r"\s+--", line) or line.startswith(("-", ".", "/", "~", "\\")):
            manifest.mark_unresolved("UNSUPPORTED_REQUIREMENT_SYNTAX", location)
            continue
        if re.match(r"^[^\s\[;@<>=!~]+[/\\]", line):
            manifest.mark_unresolved("UNSUPPORTED_REQUIREMENT_SYNTAX", location)
            continue
        try:
            requirement = Requirement(line)
        except InvalidRequirement as exc:
            raise ManifestError(f"{side} requirements.txt {location}: invalid requirement") from exc
        key = (canonicalize_name(requirement.name), "")
        if requirement.extras or requirement.marker is not None or requirement.url is not None:
            manifest.mark_unresolved("UNSUPPORTED_REQUIREMENT_SYNTAX", location, key)
            continue
        specifiers = list(requirement.specifier)
        if len(specifiers) != 1 or specifiers[0].operator != "==" or "*" in specifiers[0].version:
            manifest.mark_unresolved("UNRESOLVED_PYPI_VERSION", location, key)
            continue
        version = specifiers[0].version
        parsed = Version(version)
        previous = manifest.pins.get(key)
        if previous is not None and previous.version != parsed:
            raise ManifestError(
                f"{side} requirements.txt {location}: conflicting pins for {key[0]}"
            )
        pin = _Pin(requirement.name, version, parsed)
        if previous is None or (pin.package, pin.raw_version) < (
            previous.package,
            previous.raw_version,
        ):
            manifest.pins[key] = pin
    return manifest


def _compare(base: _Manifest, head: _Manifest, ecosystem: Ecosystem) -> DeltaResult:
    changes = []
    issues = [*base.issues, *head.issues]
    for key, new in sorted(head.pins.items()):
        name, path = key
        if key in base.unresolved or key in head.unresolved:
            continue
        old = base.pins.get(key)
        if old is None:
            if base.unknown_packages:
                continue
            change = Change.ADDED
        elif new.version == old.version:
            if ecosystem == Ecosystem.NPM and new.raw_version != old.raw_version:
                issues.append(DeltaIssue("head", path, "AMBIGUOUS_NPM_VERSION_CHANGE"))
            continue
        else:
            change = Change.UPGRADE if new.version > old.version else Change.DOWNGRADE
        changes.append(
            DependencyChange(
                package_id=f"{ecosystem.value}:{name}",
                package=new.package,
                ecosystem=ecosystem,
                install_path=path or None,
                old=old.raw_version if old else None,
                new=new.raw_version,
                change=change,
            )
        )
    return DeltaResult(tuple(changes), tuple(issues))


def compare_npm_lockfiles(base: str, head: str) -> DeltaResult:
    """Compare two npm package-lock.json v3 documents."""
    return _compare(_parse_npm(base, "base"), _parse_npm(head, "head"), Ecosystem.NPM)


def compare_pypi_requirements(base: str, head: str) -> DeltaResult:
    """Compare two exact-pin requirements.txt documents."""
    return _compare(_parse_pypi(base, "base"), _parse_pypi(head, "head"), Ecosystem.PYPI)
