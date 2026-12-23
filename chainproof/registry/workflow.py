"""Acquire vetted artifact pairs on demand inside the existing scan pipeline."""

import json
import os
import stat
from contextlib import contextmanager
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import BoundedSemaphore
from typing import Annotated

from packaging.version import Version
from pydantic import StringConstraints, model_validator

from chainproof.config import Settings
from chainproof.registry.advisories import OSVClient
from chainproof.registry.client import RegistryClient, exact_identity
from chainproof.registry.extraction import ArchiveLimits, extract_artifact
from chainproof.registry.http import RegistryHTTP
from chainproof.registry.isolation import DockerAnalyzer
from chainproof.schemas.models import ContractModel, DependencyChange, Ecosystem, ScanReport
from chainproof.services.interfaces import IsolatedAnalyzer, ReportStore
from chainproof.services.scan import ScanBundle, ScanError, ScanService, SourceSnapshot, scan_stage

ManifestText = 2 * 1024 * 1024
PackageName = Annotated[str, StringConstraints(min_length=1, max_length=214)]
ExactVersion = Annotated[str, StringConstraints(min_length=1, max_length=128)]
APP_SOURCE = {".py", ".js", ".cjs", ".mjs", ".jsx", ".ts", ".tsx"}
APP_MANIFESTS = {"package.json", "package-lock.json", "pyproject.toml", "requirements.txt"}


class RegistryComparison(ContractModel):
    ecosystem: Ecosystem
    package: PackageName
    old: ExactVersion | None = None
    new: ExactVersion

    @model_validator(mode="after")
    def validate_versions(self) -> "RegistryComparison":
        try:
            _, new = exact_identity(self.ecosystem, self.package, self.new)
            if self.old is not None:
                _, old = exact_identity(self.ecosystem, self.package, self.old)
                if old == new or (
                    self.ecosystem == Ecosystem.PYPI and Version(old) == Version(new)
                ):
                    raise ValueError("old and new versions must differ")
        except ScanError as exc:
            raise ValueError(str(exc)) from None
        return self

    def bundle(self) -> ScanBundle:
        name, new = exact_identity(self.ecosystem, self.package, self.new)
        old = exact_identity(self.ecosystem, name, self.old)[1] if self.old is not None else None

        def manifest(version: str | None) -> str:
            if self.ecosystem == Ecosystem.PYPI:
                return f"{name}=={version}\n" if version is not None else ""
            packages = {f"node_modules/{name}": {"version": version}} if version is not None else {}
            return json.dumps({"lockfileVersion": 3, "packages": packages})

        return ScanBundle(
            case_id="registry",
            ecosystem=self.ecosystem,
            base_manifest=manifest(old),
            head_manifest=manifest(new),
        )


def _copy_consumer(source: Path, destination: Path) -> None:
    if not source.is_dir() or source.is_symlink():
        raise ScanError("INVALID_BUNDLE", "The consumer source directory is unavailable.")
    source = source.resolve()
    destination.mkdir()
    count = 0
    size = 0
    pending = [source]
    while pending:
        directory = pending.pop()
        with os.scandir(directory) as entries:
            for entry in entries:
                count += 1
                if count > 5000:
                    raise ScanError("SCAN_LIMIT", "The consumer source exceeds its file limit.")
                if entry.name.startswith(".") or entry.name in {
                    "node_modules",
                    "venv",
                    "__pycache__",
                }:
                    continue
                path = Path(entry.path)
                if entry.is_symlink() or path.resolve() != path:
                    continue
                if entry.is_dir(follow_symlinks=False):
                    pending.append(path)
                elif entry.is_file(follow_symlinks=False) and (
                    path.suffix in APP_SOURCE or entry.name in APP_MANIFESTS
                ):
                    target = destination / path.relative_to(source)
                    target.parent.mkdir(parents=True, exist_ok=True)
                    with path.open("rb") as file:
                        content = file.read(1024 * 1024 + 1)
                    size += len(content)
                    if len(content) > 1024 * 1024 or size > 8 * 1024 * 1024:
                        raise ScanError("SCAN_LIMIT", "The consumer source exceeds its byte limit.")
                    target.write_bytes(content)
                    target.chmod(stat.S_IRUSR | stat.S_IWUSR | stat.S_IRGRP | stat.S_IROTH)
    # The host parent is private. The container's unprivileged user can traverse only the mount.
    destination.chmod(0o755)
    for directory, subdirs, _ in os.walk(destination):
        for name in subdirs:
            (Path(directory) / name).chmod(0o755)


class RegistryWorkflow:
    def __init__(
        self,
        settings: Settings,
        store: ReportStore | None,
        *,
        client: RegistryClient | None = None,
        analyzer: IsolatedAnalyzer | None = None,
    ):
        self.client = (
            client
            if client is not None
            else RegistryClient(
                RegistryHTTP(settings.registry_timeout_seconds), settings.registry_artifact_bytes
            )
        )
        # Reserve time for the app upload, optional GitHub acquisition and isolated worker.
        self.application_client = (
            client
            if client is not None
            else RegistryClient(
                RegistryHTTP(min(settings.registry_timeout_seconds, 6), retries=0),
                settings.registry_artifact_bytes,
            )
        )
        self.analyzer = (
            analyzer
            if analyzer is not None
            else DockerAnalyzer(settings.registry_worker_image, settings.analysis_timeout_seconds)
        )
        self.service = ScanService(
            self.analyzer,
            store,
            analysis_timeout=settings.analysis_timeout_seconds + 10,
            advisory_lookup=OSVClient().lookup if settings.advisory_lookup_enabled else None,
        )
        self.limits = ArchiveLimits(total_bytes=settings.registry_extracted_bytes)
        self.max_dependencies = settings.registry_max_dependencies
        self.slots = BoundedSemaphore(settings.registry_concurrency)
        self.application_slots = BoundedSemaphore(settings.registry_concurrency)

    def close(self) -> None:
        self.service.close()

    @contextmanager
    def application_slot(self):
        if not self.application_slots.acquire(blocking=False):
            raise ScanError("REGISTRY_BUSY", "The application scan concurrency limit is reached.")
        try:
            yield
        finally:
            self.application_slots.release()

    def scan(self, bundle: ScanBundle) -> ScanReport:
        if self.service.store is None:
            raise ScanError(
                "STORE_UNAVAILABLE", "Registry scans require a configured report store."
            )
        if not self.slots.acquire(blocking=False):
            raise ScanError("REGISTRY_BUSY", "The registry scan concurrency limit is reached.")
        try:
            return self._scan(bundle)
        finally:
            self.slots.release()

    def _scan(self, bundle: ScanBundle) -> ScanReport:
        if any(
            len(text.encode("utf-8")) > ManifestText
            for text in (bundle.base_manifest, bundle.head_manifest)
        ):
            raise ScanError("SCAN_LIMIT", "A manifest exceeds the byte limit.")
        self.analyzer.check_ready()
        with TemporaryDirectory(prefix="chainproof-registry-") as temp:
            work = Path(temp)
            if bundle.app_root is not None:
                app = work / "app"
                _copy_consumer(bundle.app_root, app)
                bundle = bundle.model_copy(update={"app_root": app})

            client = (
                self.application_client if bundle.application_source is not None else self.client
            )

            @contextmanager
            def resolve(change: DependencyChange, scan_id: str):
                with TemporaryDirectory(prefix="dependency-", dir=work) as temporary:
                    folder = Path(temporary)
                    old = (
                        self._snapshot(
                            change,
                            change.old,
                            bundle.base_manifest,
                            folder / "old",
                            scan_id,
                            client=client,
                        )
                        if change.old is not None
                        else None
                    )
                    new = self._snapshot(
                        change,
                        change.new,
                        bundle.head_manifest,
                        folder / "new",
                        scan_id,
                        client=client,
                    )
                    yield old, new

            return self.service.scan_bundle(
                bundle, resolver=resolve, max_dependencies=self.max_dependencies
            )

    def _snapshot(
        self,
        change: DependencyChange,
        version: str,
        manifest: str,
        root: Path,
        scan_id: str,
        *,
        client: RegistryClient,
    ) -> SourceSnapshot:
        archive = root.with_suffix(".archive")
        integrity = None
        if change.ecosystem == Ecosystem.NPM:
            # The delta parser validated the v3 map and its install paths before this call.
            entry = json.loads(manifest)["packages"][change.install_path]
            integrity = entry.get("integrity")
            if "integrity" in entry and not isinstance(integrity, str):
                raise ScanError("INVALID_MANIFEST", "A lockfile integrity value is invalid.")
        with scan_stage(scan_id, "registry_metadata"):
            release = client.release(change.ecosystem, change.package, version)
        with scan_stage(scan_id, "registry_download_verify"):
            artifact = client.acquire(release, archive, integrity, scan_id=scan_id)
        packed = getattr(self.analyzer, "accepts_packed_snapshots", False) is True
        with scan_stage(scan_id, "extract"):
            extract_artifact(
                archive, root, change.ecosystem, self.limits, package=release.name, packed=packed
            )
            archive.unlink()
            if not packed:
                root.chmod(0o755)
                for directory, subdirs, files in os.walk(root):
                    for name in subdirs:
                        (Path(directory) / name).chmod(0o755)
                    for name in files:
                        (Path(directory) / name).chmod(0o644)
        return SourceSnapshot(
            package_id=change.package_id,
            install_path=change.install_path,
            version=version,
            root=root,
            packed=packed,
            artifact=artifact,
            metadata=release.provenance,
        )
