"""Run the trusted ChainProof worker from a pinned snapshot with egress disabled."""

import io
import json
import logging
import os
import re
import stat
from collections.abc import Callable, Iterator
from pathlib import Path
from time import monotonic
from typing import BinaryIO
from zipfile import ZIP_STORED, ZipFile

from pydantic import ValidationError
from vercel.sandbox import NetworkPolicy, SandboxApiError, SandboxResources, SnapshotSource, sync

from chainproof.cloud.sandbox_worker import BUNDLE_LIMIT, MEMBER_LIMIT
from chainproof.registry.isolation import OUTPUT_LIMIT
from chainproof.registry.worker import INPUT_LIMIT
from chainproof.schemas.models import AnalyzerResult, is_artifact_relative_path
from chainproof.services.interfaces import AnalysisMetadata, ApplicationContext, ArtifactPair
from chainproof.services.scan import ScanError

logger = logging.getLogger(__name__)
PREPARATION_SECONDS = 30
SANDBOX_SESSION_SECONDS = 22


def _input_files(root: Path, deadline: float) -> Iterator[tuple[str, int, BinaryIO]]:
    # DirEntry reuses the metadata returned by the directory scan on Windows.
    # Avoid a separate lstat and a Path allocation for every registry member.
    pending = [(os.fspath(root), "")]
    while pending:
        directory, prefix = pending.pop()
        with os.scandir(directory) as entries:
            for entry in entries:
                if monotonic() >= deadline:
                    raise ScanError("ANALYSIS_TIMEOUT", "Preparing isolated analysis timed out.")
                relative = prefix + entry.name
                info = entry.stat(follow_symlinks=False)
                if getattr(
                    info, "st_file_attributes", 0
                ) & stat.FILE_ATTRIBUTE_REPARSE_POINT or not is_artifact_relative_path(relative):
                    raise ScanError("UNSAFE_ARCHIVE", "An analysis input has an unsafe path.")
                if stat.S_ISDIR(info.st_mode):
                    pending.append((entry.path, relative + "/"))
                elif stat.S_ISREG(info.st_mode):
                    with open(entry.path, "rb") as source:
                        yield relative, info.st_size, source
                else:
                    raise ScanError("UNSAFE_ARCHIVE", "An analysis input is not a regular file.")


def _packed_files(root: Path, deadline: float) -> Iterator[tuple[str, int, BinaryIO]]:
    if root.stat().st_size > BUNDLE_LIMIT:
        raise ScanError("ARCHIVE_LIMIT", "A packed snapshot exceeds the analysis bundle limit.")
    with ZipFile(root) as bundle:
        for member in bundle.infolist():
            if monotonic() >= deadline:
                raise ScanError("ANALYSIS_TIMEOUT", "Preparing isolated analysis timed out.")
            if member.compress_type != ZIP_STORED or not is_artifact_relative_path(
                member.orig_filename
            ):
                raise ScanError("UNSAFE_ARCHIVE", "A packed snapshot contains an unsafe input.")
            with bundle.open(member) as source:
                yield member.orig_filename, member.file_size, source


def pack_inputs(pair: ArtifactPair, app: ApplicationContext) -> bytes:
    output = io.BytesIO()
    count = 0
    deadline = monotonic() + PREPARATION_SECONDS
    with ZipFile(output, "w", ZIP_STORED) as archive:
        for name, root in (("old", pair.old_root), ("new", pair.new_root), ("app", app.root)):
            if root is None:
                continue
            inputs = _packed_files if pair.packed and name != "app" else _input_files
            for relative, size, source in inputs(root, deadline):
                count += 1
                if count > MEMBER_LIMIT or output.tell() + size > BUNDLE_LIMIT:
                    raise ScanError("ARCHIVE_LIMIT", "The isolated analysis bundle is too large.")
                data = source.read(size + 1)
                if len(data) != size:
                    raise ScanError(
                        "UNSAFE_ARCHIVE", "An analysis input changed during preparation."
                    )
                archive.writestr(f"{name}/{relative}", data)
    if monotonic() >= deadline:
        raise ScanError("ANALYSIS_TIMEOUT", "Preparing isolated analysis timed out.")
    if output.tell() > BUNDLE_LIMIT:
        raise ScanError("ARCHIVE_LIMIT", "The isolated analysis bundle is too large.")
    return output.getvalue()


class VercelSandboxAnalyzer:
    accepts_packed_snapshots = True

    def __init__(self, snapshot_id: str):
        if not re.fullmatch(r"snap_[A-Za-z0-9]+", snapshot_id):
            raise ValueError("A pinned, trusted Vercel Sandbox snapshot is required.")
        self.snapshot_id = snapshot_id

    def check_ready(self) -> None:
        # Creation is the provider readiness check. Avoid consuming a second
        # Sandbox allocation per scan and never substitute another executor.
        return

    def analyze(
        self, pair: ArtifactPair, app: ApplicationContext, metadata: AnalysisMetadata
    ) -> AnalyzerResult:
        return self.prepare(pair, app, metadata)()

    def prepare(
        self, pair: ArtifactPair, app: ApplicationContext, metadata: AnalysisMetadata
    ) -> Callable[[], AnalyzerResult]:
        payload = json.dumps(
            {
                "dependency": pair.dependency.model_dump(mode="json"),
                "has_old": pair.old_root is not None,
                "has_app": app.root is not None,
                "application_reachability": app.report_reachability,
                "old_metadata": metadata.old,
                "new_metadata": metadata.new,
            }
        ).encode()
        if len(payload) > INPUT_LIMIT:
            raise ScanError("INVALID_REGISTRY_METADATA", "Analyzer inputs exceed the input limit.")
        archive = pack_inputs(pair, app)
        return lambda: self._run(archive, payload)

    def _run(self, archive: bytes, payload: bytes) -> AnalyzerResult:
        try:
            with sync.create_sandbox(
                source=SnapshotSource(snapshot_id=self.snapshot_id),
                persistent=False,
                network_policy=NetworkPolicy.deny_all(),
                ports=[],
                env={},
                resources=SandboxResources(vcpus=1, memory=2048),
                execution_time_limit=SANDBOX_SESSION_SECONDS,
                region="iad1",
                failover_regions=[],
            ) as box:
                box.fs.write_bytes("chainproof-input.zip", archive, mode=0o600)
                box.fs.write_bytes("chainproof-request.json", payload, mode=0o600)
                result = box.run_command(
                    "/vercel/.venv/bin/python",
                    [
                        "-I",
                        "-B",
                        "-m",
                        "chainproof.cloud.sandbox_worker",
                        "chainproof-input.zip",
                        "chainproof-request.json",
                    ],
                    kill_after=12,
                    capture_output=True,
                    check=False,
                )
        except TimeoutError:
            raise ScanError("ANALYSIS_TIMEOUT", "The Sandbox analyzer timed out.") from None
        except Exception as exc:
            status = exc.status_code if isinstance(exc, SandboxApiError) else None
            logger.warning(
                "sandbox_request_failed",
                extra={"error_type": type(exc).__name__, "provider_status": status},
            )
            raise ScanError(
                "ANALYZER_UNAVAILABLE", "The Sandbox analyzer is unavailable."
            ) from None
        if result.returncode in {-9, -24, 124, 137, 152}:
            raise ScanError("ANALYSIS_TIMEOUT", "The Sandbox analyzer exceeded its limits.")
        if result.returncode or result.stdout is None or len(result.stdout) > OUTPUT_LIMIT:
            raise ScanError("ANALYZER_FAILED", "The Sandbox analyzer did not complete.")
        try:
            return AnalyzerResult.model_validate_json(result.stdout)
        except ValidationError:
            raise ScanError(
                "INVALID_ANALYZER_RESULT", "The worker returned invalid JSON."
            ) from None
