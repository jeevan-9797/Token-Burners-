"""Coordinate scanning with injected analyzer and storage implementations."""

import logging
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor, wait
from contextlib import AbstractContextManager, ExitStack, contextmanager
from contextvars import copy_context
from functools import partial
from pathlib import Path
from threading import BoundedSemaphore
from time import perf_counter
from typing import Any
from uuid import uuid4

from pydantic import ValidationError

from chainproof.delta import ManifestError, compare_npm_lockfiles, compare_pypi_requirements
from chainproof.policy import aggregate_decision, build_dependency_report
from chainproof.schemas.models import (
    AdvisoryLookup,
    AnalyzerResult,
    ApplicationSource,
    ArtifactRecord,
    CaseId,
    ContractModel,
    Coverage,
    Decision,
    DependencyChange,
    DependencyExplanation,
    Ecosystem,
    NonEmpty,
    PackageId,
    ScanReport,
    is_artifact_relative_path,
)
from chainproof.services.interfaces import (
    AnalysisMetadata,
    Analyzer,
    ApplicationContext,
    ArtifactPair,
    PreparedAnalyzer,
    ReportStore,
)
from chainproof.services.standards import dependency_mappings

logger = logging.getLogger(__name__)
DECISION_GUIDANCE = {
    Decision.ALLOW: ("note", "Continue normal dependency review and monitoring."),
    Decision.WARN: ("warning", "Review evidence and coverage before approving the update."),
    Decision.BLOCK: ("error", "Hold the update and review the evidence with a maintainer."),
}


def _explanation_summary(analysis: AnalyzerResult) -> str:
    from chainproof.analyzer.explain import EvidenceRef, build_template_explanation

    refs = []
    for index, item in enumerate(analysis.evidence[:5], start=1):
        label = f"{item.path}:{item.line}" if item.line is not None else item.path
        if item.lifecycle_hook is not None:
            label = f"{label} ({item.lifecycle_hook})"
        refs.append(EvidenceRef(id=f"e{index}", path=item.path, line=item.line, label=label))
    return build_template_explanation(analysis, evidence_refs=refs).summary


class SourceSnapshot(ContractModel):
    package_id: PackageId
    install_path: NonEmpty | None = None
    version: NonEmpty
    root: Path
    packed: bool = False
    metadata: dict[str, Any] | None = None
    artifact: ArtifactRecord | None = None

    @property
    def key(self) -> tuple[str, str | None, str]:
        return self.package_id, self.install_path, self.version


class ScanBundle(ContractModel):
    case_id: CaseId
    ecosystem: Ecosystem
    base_manifest: str
    head_manifest: str
    snapshots: tuple[SourceSnapshot, ...] = ()
    app_root: Path | None = None
    application_source: ApplicationSource | None = None


class ScanError(Exception):
    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


CaseProvider = Callable[[str], ScanBundle | None]
SnapshotResolver = Callable[
    [DependencyChange, str], AbstractContextManager[tuple[SourceSnapshot | None, SourceSnapshot]]
]


@contextmanager
def scan_stage(scan_id: str, stage: str):
    started = perf_counter()
    outcome = "ok"
    try:
        yield
    except Exception:
        outcome = "error"
        raise
    finally:
        logger.info(
            "scan_stage",
            extra={
                "scan_id": scan_id,
                "stage": stage,
                "duration_ms": round((perf_counter() - started) * 1000, 2),
                "outcome": outcome,
            },
        )


class ScanService:
    def __init__(
        self,
        analyzer: Analyzer | None,
        store: ReportStore | None,
        *,
        cases: CaseProvider | None = None,
        synthetic: bool = False,
        analysis_timeout: float = 10,
        advisory_lookup: Callable[[DependencyChange], AdvisoryLookup] | None = None,
    ) -> None:
        self.analyzer = analyzer
        self.store = store
        self.cases = cases
        self.synthetic = synthetic
        self.analysis_timeout = analysis_timeout
        self.advisory_lookup = advisory_lookup
        self._executor = ThreadPoolExecutor(max_workers=4, thread_name_prefix="chainproof-analyzer")
        self._slots = BoundedSemaphore(4)

    def close(self) -> None:
        self._executor.shutdown(wait=False, cancel_futures=True)

    def scan_case(self, case_id: str) -> ScanReport:
        self._check_dependencies()
        if self.cases is None:
            raise ScanError("CASE_PROVIDER_UNAVAILABLE", "No scan case provider is configured.")
        bundle = self.cases(case_id)
        if bundle is None:
            raise ScanError("UNKNOWN_CASE", "Unknown scan case.")
        if bundle.case_id != case_id:
            raise ScanError("INVALID_BUNDLE", "The bundle ID does not match the requested case.")
        return self.scan_bundle(bundle)

    def _check_dependencies(self) -> None:
        if self.analyzer is None:
            raise ScanError("ANALYZER_UNAVAILABLE", "No analyzer is configured for this mode.")
        self._store()

    def _store(self) -> ReportStore:
        if self.store is None:
            raise ScanError("STORE_UNAVAILABLE", "No report store is configured.")
        return self.store

    def get(self, scan_id: str) -> ScanReport:
        store = self._store()
        try:
            report = store.get(scan_id)
        except Exception:
            raise ScanError(
                "STORE_UNAVAILABLE", "The report store could not read the scan."
            ) from None
        if report is None:
            raise ScanError("SCAN_NOT_FOUND", "Scan not found.")
        return report

    def list_recent(self, limit: int) -> list[ScanReport]:
        store = self._store()
        try:
            return store.list_recent(limit)
        except Exception:
            raise ScanError("STORE_UNAVAILABLE", "The report store could not list scans.") from None

    def scan_bundle(
        self,
        bundle: ScanBundle,
        *,
        resolver: SnapshotResolver | None = None,
        max_dependencies: int | None = None,
    ) -> ScanReport:
        scan_id = str(uuid4())
        self._check_dependencies()
        with scan_stage(scan_id, "validation"):
            try:
                bundle = ScanBundle.model_validate(bundle.model_dump())
            except ValidationError:
                raise ScanError("INVALID_BUNDLE", "The scan bundle is invalid.") from None
            snapshots = {snapshot.key: snapshot for snapshot in bundle.snapshots}
            if len(snapshots) != len(bundle.snapshots):
                raise ScanError("INVALID_BUNDLE", "The scan bundle has duplicate snapshots.")
            if bundle.app_root is not None and not bundle.app_root.is_dir():
                raise ScanError("INVALID_BUNDLE", "The application snapshot is unavailable.")

        with scan_stage(scan_id, "delta"):
            compare = (
                compare_npm_lockfiles
                if bundle.ecosystem == Ecosystem.NPM
                else compare_pypi_requirements
            )
            try:
                delta = compare(bundle.base_manifest, bundle.head_manifest)
            except ManifestError:
                raise ScanError("INVALID_MANIFEST", "A dependency manifest is malformed.") from None
            if max_dependencies is not None and len(delta.changes) > max_dependencies:
                raise ScanError("SCAN_LIMIT", "The scan exceeds the dependency change limit.")

        reports = []
        analyses = []
        app = ApplicationContext(
            root=bundle.app_root, report_reachability=bundle.application_source is not None
        )
        for change in delta.changes:
            with ExitStack() as resources:
                with scan_stage(scan_id, "resolve_snapshots"):
                    if resolver is None:
                        prefix = (change.package_id, change.install_path)
                        old = (
                            snapshots.get((*prefix, change.old)) if change.old is not None else None
                        )
                        new = snapshots.get((*prefix, change.new))
                    else:
                        old, new = resources.enter_context(resolver(change, scan_id))
                    if new is None or (change.old is not None and old is None):
                        raise ScanError(
                            "MISSING_SNAPSHOT", "A required dependency snapshot is missing."
                        )
                    valid = Path.is_file if new.packed else Path.is_dir
                    if (
                        (new.packed and resolver is None)
                        or not valid(new.root)
                        or (old is not None and (old.packed != new.packed or not valid(old.root)))
                    ):
                        raise ScanError(
                            "MISSING_SNAPSHOT", "A required dependency snapshot is unavailable."
                        )
                    pair = ArtifactPair(change, old.root if old else None, new.root, new.packed)
                    metadata = AnalysisMetadata(
                        old.metadata if old else None,
                        new.metadata,
                        registry_only=resolver is not None,
                    )

                with scan_stage(scan_id, "analyze"):
                    analysis = self._analyze(pair, app, metadata)

                with scan_stage(scan_id, "policy"):
                    report = build_dependency_report(change, analysis)
                    report.application_reachability = analysis.application_reachability
                    if resolver is not None:
                        report.new_capabilities = analysis.new_capabilities
                        report.artifacts = [
                            snapshot.artifact
                            for snapshot in (old, new)
                            if snapshot is not None and snapshot.artifact is not None
                        ]
                        report.severity, report.remediation = DECISION_GUIDANCE[report.decision]
                    reports.append(report)
                    analyses.append(analysis)

        with scan_stage(scan_id, "aggregate"):
            coverage = (
                Coverage.PARTIAL
                if delta.coverage == Coverage.PARTIAL
                or any(item.coverage == Coverage.PARTIAL for item in reports)
                else Coverage.COMPLETE
            )
            decision = aggregate_decision(reports, coverage=delta.coverage)
            report = ScanReport(
                schema_version="1.0",
                scan_id=scan_id,
                case_id=bundle.case_id,
                synthetic=self.synthetic,
                decision=decision,
                dependencies=reports,
                source_mode="registry" if resolver is not None else None,
                coverage=coverage if resolver is not None else None,
                application_source=bundle.application_source,
            )
        with scan_stage(scan_id, "explain"):
            _, action = DECISION_GUIDANCE[report.decision]
            for dependency_report, analysis in zip(report.dependencies, analyses, strict=True):
                dependency_report.explanation = DependencyExplanation(
                    summary=_explanation_summary(analysis), action=action, source="template"
                )
        if resolver is not None and self.advisory_lookup is not None:
            with scan_stage(scan_id, "advisory_lookup"):
                lookups = {}
                for dependency_report in reports:
                    change = dependency_report.dependency
                    key = (change.package_id, change.new)
                    if key not in lookups:
                        lookups[key] = self.advisory_lookup(change)
                    dependency_report.advisory_lookup = lookups[key]
        if not self.synthetic:
            for dependency_report in reports:
                dependency_report.security_mappings = dependency_mappings(dependency_report)
        with scan_stage(scan_id, "persist"):
            try:
                self._store().save(report)
            except Exception:
                raise ScanError(
                    "STORE_UNAVAILABLE", "The report store could not save the scan."
                ) from None
        logger.info(
            "scan_completed",
            extra={
                "scan_id": scan_id,
                "decision": report.decision,
                "synthetic": report.synthetic,
                "dependency_count": len(reports),
                "coverage": delta.coverage,
            },
        )
        return report

    def _analyze(
        self, pair: ArtifactPair, app: ApplicationContext, metadata: AnalysisMetadata
    ) -> AnalyzerResult:
        analyzer = self.analyzer
        if analyzer is None:
            raise ScanError("ANALYZER_UNAVAILABLE", "No analyzer is configured for this mode.")
        if not self._slots.acquire(blocking=False):
            raise ScanError("ANALYZER_UNAVAILABLE", "All analyzer workers are busy.")
        try:
            if isinstance(analyzer, PreparedAnalyzer):
                run = analyzer.prepare(pair, app, metadata)
            else:
                run = partial(analyzer.analyze, pair, app, metadata)
        except BaseException:
            self._slots.release()
            raise
        try:
            future = self._executor.submit(copy_context().run, run)
        except RuntimeError:
            self._slots.release()
            raise ScanError("ANALYZER_UNAVAILABLE", "The analyzer is shutting down.") from None
        future.add_done_callback(lambda _: self._slots.release())
        if not wait((future,), timeout=self.analysis_timeout).done:
            future.cancel()
            raise ScanError("ANALYSIS_TIMEOUT", "Dependency analysis timed out.")
        try:
            raw = future.result()
        except ScanError:
            raise
        except TimeoutError:
            raise ScanError("ANALYSIS_TIMEOUT", "Dependency analysis timed out.") from None
        except Exception:
            raise ScanError(
                "ANALYZER_FAILED", "The analyzer could not complete dependency analysis."
            ) from None
        try:
            data = raw.model_dump(warnings=False) if isinstance(raw, AnalyzerResult) else raw
            analysis = AnalyzerResult.model_validate(data)
        except ValidationError:
            raise ScanError(
                "INVALID_ANALYZER_RESULT", "The analyzer returned invalid data."
            ) from None
        if analysis.factors is None:
            raise ScanError("MISSING_RISK_FACTORS", "The analyzer did not supply risk factors.")
        if any(
            not is_artifact_relative_path(item.path)
            or item.message != item.message.strip()
            or not item.message.isprintable()
            for item in analysis.evidence
        ):
            raise ScanError("INVALID_ANALYZER_RESULT", "The analyzer returned invalid evidence.")
        analysis.evidence.sort(key=lambda item: (item.path, item.line or 0, item.message))
        if app.report_reachability:
            self._validate_application_analysis(analysis, app.root)
        else:
            analysis.application_reachability = None
        return analysis

    @staticmethod
    def _validate_application_analysis(analysis: AnalyzerResult, root: Path | None) -> None:
        application = analysis.application_reachability
        if application is None or root is None:
            raise ScanError(
                "APPLICATION_WORKER_UNAVAILABLE",
                "This analyzer worker does not support application-aware scans.",
            )
        if (
            (application.coverage == Coverage.PARTIAL and analysis.coverage != Coverage.PARTIAL)
            or (application.status == "install") != (analysis.reachability == "install")
            or (application.status == "confirmed_static" and analysis.reachability != "call")
        ):
            raise ScanError("INVALID_ANALYZER_RESULT", "Application reachability is inconsistent.")
        evidence = {(item.path, item.line) for item in analysis.evidence}
        line_counts: dict[str, int] = {}
        for path in application.paths:
            if path.consumer.path not in line_counts:
                source = root / path.consumer.path
                if not source.is_file() or not source.resolve().is_relative_to(root.resolve()):
                    raise ScanError("INVALID_ANALYZER_RESULT", "Invalid application location.")
                line_counts[path.consumer.path] = len(source.read_bytes().splitlines())
            if (
                path.consumer.line > line_counts[path.consumer.path]
                or (path.affected.path, path.affected.line) not in evidence
            ):
                raise ScanError("INVALID_ANALYZER_RESULT", "Invalid application call path.")
        for item in analysis.evidence:
            item.message = item.message.partition(" via ")[0]
