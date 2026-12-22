"""Load operator-prepared case descriptors and their local snapshots."""

from pathlib import Path

from pydantic import ValidationError

from chainproof.schemas.models import ScanRequest
from chainproof.services.scan import ScanBundle, ScanError


def _within(root: Path, path: Path) -> Path:
    try:
        resolved = (root / path).resolve()
    except (OSError, RuntimeError):
        raise ScanError("INVALID_BUNDLE", "A bundle path could not be resolved.") from None
    if not resolved.is_relative_to(root):
        raise ScanError("INVALID_BUNDLE", "Bundle paths must stay within the case directory.")
    return resolved


def resolve_bundle_paths(bundle: ScanBundle, directory: Path) -> ScanBundle:
    """Resolve portable paths relative to the case, including symlink containment."""
    root = directory.resolve()
    snapshots = tuple(
        snapshot.model_copy(update={"root": _within(root, snapshot.root)})
        for snapshot in bundle.snapshots
    )
    app_root = _within(root, bundle.app_root) if bundle.app_root is not None else None
    return bundle.model_copy(update={"snapshots": snapshots, "app_root": app_root})


class LocalCaseProvider:
    """Read <case directory>/<case ID>/bundle.json for HTTP scans."""

    def __init__(self, directory: Path) -> None:
        self.directory = directory.resolve()

    def __call__(self, case_id: str) -> ScanBundle | None:
        try:
            ScanRequest(case_id=case_id)
        except ValidationError:
            raise ScanError("UNKNOWN_CASE", "Unknown scan case.") from None
        directory = _within(self.directory, Path(case_id))
        descriptor = _within(directory, Path("bundle.json"))
        try:
            contents = descriptor.read_bytes()
        except FileNotFoundError:
            return None
        except OSError:
            raise ScanError(
                "CASE_PROVIDER_UNAVAILABLE", "The scan case could not be read."
            ) from None
        try:
            bundle = ScanBundle.model_validate_json(contents)
        except ValidationError:
            raise ScanError("INVALID_BUNDLE", "The scan case descriptor is invalid.") from None
        return resolve_bundle_paths(bundle, directory)
