"""Opt-in synthetic inputs and a process-local report store for development."""

import json
from itertools import islice
from pathlib import Path
from threading import Lock

from chainproof.schemas.models import AnalyzerResult, Ecosystem, ScanReport
from chainproof.services.interfaces import AnalysisMetadata, ApplicationContext, ArtifactPair
from chainproof.services.scan import ScanBundle, ScanService, SourceSnapshot

DEMO_ROOT = Path(__file__).resolve().parent / "demo_cases"
DEMO_ECOSYSTEMS = {"clean": Ecosystem.NPM, "review": Ecosystem.PYPI, "hook": Ecosystem.NPM}


def demo_bundle(case_id: str) -> ScanBundle | None:
    ecosystem = DEMO_ECOSYSTEMS.get(case_id)
    if ecosystem is None:
        return None
    case_root = DEMO_ROOT / case_id
    install_path = "node_modules/demo-lib" if ecosystem == Ecosystem.NPM else None

    def manifest(version: str) -> str:
        if install_path is None:
            return f"demo-lib=={version}\n"
        return json.dumps({"lockfileVersion": 3, "packages": {install_path: {"version": version}}})

    return ScanBundle(
        case_id=case_id,
        ecosystem=ecosystem,
        base_manifest=manifest("1.0.0"),
        head_manifest=manifest("1.0.1"),
        app_root=case_root / "app" if case_id == "review" else None,
        snapshots=tuple(
            SourceSnapshot(
                package_id=f"{ecosystem.value}:demo-lib",
                install_path=install_path,
                version=version,
                root=case_root / side,
            )
            for side, version in (("base", "1.0.0"), ("head", "1.0.1"))
        ),
    )


class FixtureAnalyzer:
    """Return controlled observations from the packaged synthetic snapshots."""

    def analyze(
        self, pair: ArtifactPair, app: ApplicationContext, metadata: AnalysisMetadata
    ) -> AnalyzerResult:
        case_id = pair.new_root.parent.name
        bundle = demo_bundle(case_id)
        if bundle is None:
            raise ValueError("Unrecognized synthetic case")
        old, new = bundle.snapshots
        change = pair.dependency
        if (
            pair.old_root != old.root
            or pair.new_root != new.root
            or (change.package_id, change.install_path, change.old) != old.key
            or (change.package_id, change.install_path, change.new) != new.key
        ):
            raise ValueError("Unrecognized synthetic snapshots")
        return AnalyzerResult.model_validate_json((new.root / "analysis.json").read_bytes())


class InMemoryReportStore:
    """Temporary process-local storage. Reports disappear on restart."""

    def __init__(self) -> None:
        self._reports: dict[str, ScanReport] = {}
        self._lock = Lock()

    def save(self, report: ScanReport) -> None:
        with self._lock:
            if report.scan_id in self._reports:
                raise ValueError("The scan ID already exists.")
            self._reports[report.scan_id] = report.model_copy(deep=True)

    def get(self, id: str) -> ScanReport | None:
        with self._lock:
            report = self._reports.get(id)
            return report.model_copy(deep=True) if report is not None else None

    def list_recent(self, limit: int = 20) -> list[ScanReport]:
        with self._lock:
            return [
                self._reports[scan_id].model_copy(deep=True)
                for scan_id in islice(reversed(self._reports), limit)
            ]


def fixture_service(analysis_timeout: float) -> ScanService:
    return ScanService(
        FixtureAnalyzer(),
        InMemoryReportStore(),
        cases=demo_bundle,
        synthetic=True,
        analysis_timeout=analysis_timeout,
    )
