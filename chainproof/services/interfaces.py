from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol, runtime_checkable

from chainproof.schemas.models import AnalyzerResult, DependencyChange, ScanReport


@dataclass(frozen=True)
class ArtifactPair:
    """Dependency change with paths to extracted directories or validated ZIPs."""

    dependency: DependencyChange
    old_root: Path | None
    new_root: Path
    packed: bool = False


@dataclass(frozen=True)
class ApplicationContext:
    """Application tree used for reachability checks, when available."""

    root: Path | None = None
    report_reachability: bool = False


@dataclass(frozen=True)
class AnalysisMetadata:
    """Registry metadata for the old and new versions, when available."""

    old: Mapping[str, object] | None = None
    new: Mapping[str, object] | None = None
    registry_only: bool = False


class Analyzer(Protocol):
    def analyze(
        self, pair: ArtifactPair, app: ApplicationContext, metadata: AnalysisMetadata
    ) -> AnalyzerResult: ...


class IsolatedAnalyzer(Analyzer, Protocol):
    def check_ready(self) -> None:
        """Raise a typed error if the isolated runtime is unavailable."""
        ...


@runtime_checkable
class PreparedAnalyzer(Analyzer, Protocol):
    def prepare(
        self, pair: ArtifactPair, app: ApplicationContext, metadata: AnalysisMetadata
    ) -> Callable[[], AnalyzerResult]:
        """Capture inputs while the workspace is open."""
        ...


class ReportStore(Protocol):
    def save(self, report: ScanReport) -> None:
        """Atomically insert a new report. Raise on a duplicate scan ID."""
        ...

    def get(self, id: str) -> ScanReport | None: ...

    def list_recent(self, limit: int = 20) -> list[ScanReport]: ...
