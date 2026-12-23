"""Extract only regular archive members into a fresh, bounded workspace."""

import gzip
import shutil
import stat
import tarfile
import unicodedata
import zipfile
import zlib
from contextlib import nullcontext
from dataclasses import dataclass
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import BinaryIO

from chainproof.schemas.models import Ecosystem
from chainproof.services.scan import ScanError

DEVICES = {
    "con",
    "prn",
    "aux",
    "nul",
    "conin$",
    "conout$",
    *(f"{prefix}{suffix}" for prefix in ("com", "lpt") for suffix in "123456789¹²³"),
}


@dataclass(frozen=True)
class ArchiveLimits:
    total_bytes: int = 64 * 1024 * 1024
    file_bytes: int = 16 * 1024 * 1024
    members: int = 5000


def _bad() -> ScanError:
    return ScanError("UNSAFE_ARCHIVE", "The archive contains an unsafe or conflicting member.")


def _over() -> ScanError:
    return ScanError("ARCHIVE_LIMIT", "The archive exceeds extraction resource limits.")


def _segments(name: str, *, directory: bool) -> tuple[str, ...]:
    if directory:
        name = name.removesuffix("/")
    parts = tuple(name.split("/"))
    if (
        len(name) > 512
        or len(parts) > 32
        or any(
            part in {"", ".", ".."}
            or len(part) > 128
            or part.endswith((".", " "))
            or part.split(".", 1)[0].rstrip().casefold() in DEVICES
            or any(not ch.isprintable() or ch in '\\:<>|"?*' for ch in part)
            for part in parts
        )
    ):
        raise _bad()
    return parts


def _copy(source: BinaryIO, target: BinaryIO, maximum: int) -> int:
    total = 0
    while chunk := source.read(min(65536, maximum + 1 - total)):
        total += len(chunk)
        if total > maximum:
            raise _over()
        target.write(chunk)
    return total


class _Extraction:
    def __init__(self, root: Path, limits: ArchiveLimits, bundle: zipfile.ZipFile | None):
        self.root = root
        self.limits = limits
        self.bundle = bundle
        self.used = 0
        self.paths: dict[tuple[str, ...], tuple[tuple[str, ...], bool]] = {}
        self.explicit: set[tuple[str, ...]] = set()

    def register(self, parts: tuple[str, ...], *, directory: bool) -> Path:
        key = tuple(unicodedata.normalize("NFKC", segment).casefold() for segment in parts)
        if key in self.explicit:
            raise _bad()
        for length in range(1, len(key) + 1):
            parent = key[:length]
            expected = (parts[:length], length < len(key) or directory)
            if self.paths.setdefault(parent, expected) != expected:
                raise _bad()
        self.explicit.add(key)
        path = self.root.joinpath(*parts)
        if self.bundle is None:
            (path if directory else path.parent).mkdir(parents=True, exist_ok=True)
        return path

    def write(self, path: Path, source: BinaryIO, size: int) -> None:
        if size < 0 or size > self.limits.file_bytes or self.used + size > self.limits.total_bytes:
            raise _over()
        destination = (
            self.bundle.open(path.relative_to(self.root).as_posix(), "w")
            if self.bundle is not None
            else path.open("xb")
        )
        with destination as target:
            count = _copy(source, target, size)
        if count != size:
            raise ScanError("MALFORMED_ARCHIVE", "An archive member has an invalid size.")
        self.used += count


def _tar(archive: Path, staging: Path, extraction: _Extraction, package: str | None) -> None:
    tar_path = staging / "inflated.tar"
    # Bound the entire tar stream, including hidden PAX and long-name metadata.
    envelope = extraction.limits.total_bytes + extraction.limits.members * 2048 + 65536
    with gzip.open(archive, "rb") as source, tar_path.open("xb") as output:
        size = _copy(source, output, envelope)
    if size < 1024 or size % 512:
        raise ScanError("MALFORMED_ARCHIVE", "The tar stream is incomplete.")
    allowed_roots = {"package"}
    if package is not None:
        allowed_roots.add(package.rsplit("/", 1)[-1])
    archive_root = None
    with tarfile.open(tar_path, mode="r:") as tar:
        for index, member in enumerate(tar, start=1):
            if index > extraction.limits.members:
                raise _over()
            directory = member.isdir()
            if (
                (directory and member.size != 0)
                or (not directory and member.type not in {tarfile.REGTYPE, tarfile.AREGTYPE})
                or member.sparse is not None
                or any(key.startswith("GNU.sparse") for key in member.pax_headers)
            ):
                raise _bad()
            parts = _segments(member.name, directory=directory)
            if archive_root is None:
                archive_root = parts[0]
            if (
                parts[0] not in allowed_roots
                or parts[0] != archive_root
                or (len(parts) == 1 and not directory)
            ):
                raise _bad()
            path = extraction.register(parts[1:], directory=directory)
            if not directory:
                stream = tar.extractfile(member)
                if stream is None:
                    raise _bad()
                with stream:
                    extraction.write(path, stream, member.size)
        with tar_path.open("rb") as source:
            source.seek(tar.offset)
            if source.read(1024) != b"\0" * 1024:
                raise ScanError("MALFORMED_ARCHIVE", "The tar end marker is missing.")
            for padding in iter(lambda: source.read(65536), b""):
                if padding.strip(b"\0"):
                    raise ScanError(
                        "MALFORMED_ARCHIVE", "The tar stream has unexpected trailing data."
                    )


def _wheel(archive: Path, extraction: _Extraction) -> None:
    with zipfile.ZipFile(archive) as wheel:
        entries = wheel.infolist()
        if len(entries) > extraction.limits.members:
            raise _over()
        for member in entries:
            directory = member.is_dir()
            mode = stat.S_IFMT(member.external_attr >> 16)
            expected = stat.S_IFDIR if directory else stat.S_IFREG
            if (
                mode not in {0, expected}
                or member.external_attr & 0x400  # Windows reparse point.
                or member.flag_bits & 1
                or member.compress_type not in {zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED}
                or member.filename != member.orig_filename
                or (directory and member.file_size)
            ):
                raise _bad()
            parts = _segments(member.filename, directory=directory)
            path = extraction.register(parts, directory=directory)
            if not directory:
                with wheel.open(member) as source:
                    extraction.write(path, source, member.file_size)


def extract_artifact(
    archive: Path,
    destination: Path,
    ecosystem: Ecosystem,
    limits: ArchiveLimits,
    *,
    package: str | None = None,
    packed: bool = False,
) -> None:
    """Publish validated files as a directory or a stored ZIP for isolated analysis."""
    if destination.exists() or destination.is_symlink():
        raise _bad()
    try:
        with TemporaryDirectory(prefix="extract-", dir=destination.parent) as scratch:
            staging = Path(scratch)
            root = staging / "snapshot"
            bundle_path = staging / "snapshot.zip"
            if not packed:
                root.mkdir()
            target = zipfile.ZipFile(bundle_path, "x") if packed else nullcontext()
            with target as bundle:
                extraction = _Extraction(root, limits, bundle)
                if ecosystem == Ecosystem.NPM:
                    _tar(archive, staging, extraction, package)
                else:
                    _wheel(archive, extraction)
                if not any(not directory for _, directory in extraction.paths.values()):
                    raise ScanError("MALFORMED_ARCHIVE", "The archive contains no regular files.")
            shutil.move(bundle_path if packed else root, destination)
    except (OSError, ValueError, EOFError, tarfile.TarError, zipfile.BadZipFile, zlib.error) as exc:
        raise ScanError("MALFORMED_ARCHIVE", "The archive could not be extracted safely.") from exc
