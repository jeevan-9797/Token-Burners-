"""Trusted Sandbox entry point for static analysis of one bounded bundle."""

import os
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
from zipfile import ZipFile

from chainproof.registry.extraction import _segments
from chainproof.registry.isolation import OUTPUT_LIMIT
from chainproof.registry.worker import INPUT_LIMIT, analyze_inputs

BUNDLE_LIMIT = 8 * 1024 * 1024
MEMBER_LIMIT = 4000


def unpack(archive: Path, root: Path) -> None:
    if archive.stat().st_size > BUNDLE_LIMIT:
        raise ValueError("Analysis bundle exceeds its limit.")
    total = 0
    with ZipFile(archive) as bundle:
        if len(bundle.infolist()) > MEMBER_LIMIT:
            raise ValueError("Too many analysis inputs.")
        for member in bundle.infolist():
            parts = _segments(member.orig_filename, directory=False)
            if (
                member.is_dir()
                or member.compress_type != 0
                or member.external_attr >> 16 & 0o170000 not in {0, 0o100000}
                or parts[0] not in {"app", "new", "old"}
                or len(parts) < 2
            ):
                raise ValueError("Unexpected analysis input.")
            total += member.file_size
            if total > BUNDLE_LIMIT:
                raise ValueError("Analysis input exceeds its byte limit.")
            path = root.joinpath(*parts)
            path.parent.mkdir(exist_ok=True, parents=True)
            with path.open("xb") as file:
                file.write(bundle.read(member))


def main() -> int:
    import resource

    try:
        if os.geteuid() == 0 or len(sys.argv) != 3:
            raise ValueError("Invalid worker execution context.")
        resource.setrlimit(resource.RLIMIT_AS, (512 * 1024**2, 512 * 1024**2))
        resource.setrlimit(resource.RLIMIT_CPU, (10, 10))
        resource.setrlimit(resource.RLIMIT_NPROC, (64, 64))
        resource.setrlimit(resource.RLIMIT_FSIZE, (BUNDLE_LIMIT, BUNDLE_LIMIT))
        with Path(sys.argv[2]).open("rb") as metadata, TemporaryDirectory() as directory:
            root = Path(directory)
            unpack(Path(sys.argv[1]), root)
            # An empty snapshot or consumer tree is valid.
            for name in ("old", "new", "app"):
                (root / name).mkdir(exist_ok=True)
            payload = analyze_inputs(metadata.read(INPUT_LIMIT + 1), root).encode()
        if len(payload) > OUTPUT_LIMIT:
            return 1
        sys.stdout.buffer.write(payload)
    except Exception:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
