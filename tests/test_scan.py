import json
import threading
from pathlib import Path

import pytest

from chainproof.logging import configure_logging
from chainproof.schemas.models import AnalyzerResult, Coverage, Decision, RiskFactors
from chainproof.services.development import InMemoryReportStore, fixture_service
from chainproof.services.scan import ScanBundle, ScanError, ScanService, SourceSnapshot


class TestAnalyzer:
    __test__ = False

    def analyze(self, pair, app, metadata) -> AnalyzerResult:
        value = 100 if pair.dependency.package == "risky" else 0
        assert pair.old_root is None or pair.old_root.is_dir()
        assert pair.new_root.is_dir()
        return AnalyzerResult(
            coverage=Coverage.COMPLETE,
            reachability="none",
            new_capabilities=[],
            factors=RiskFactors(C=value, P=value, R=value, O=value, E=value),
            evidence=[
                {"path": "z.py", "line": None, "message": "second"},
                {"path": "a.py", "line": 2, "message": "first"},
            ],
        )


def multi_bundle(root: Path) -> ScanBundle:
    return ScanBundle(
        case_id="multiple",
        ecosystem="pypi",
        base_manifest="safe==1.0\n",
        head_manifest="safe==2.0\nrisky==1.0\n",
        snapshots=tuple(
            SourceSnapshot(package_id=f"pypi:{package}", version=version, root=root)
            for package, version in (("safe", "1.0"), ("safe", "2.0"), ("risky", "1.0"))
        ),
    )


@pytest.mark.parametrize(
    ("case_id", "score", "decision"),
    [
        ("clean", 0, Decision.ALLOW),
        ("review", 51, Decision.WARN),
        ("hook", 70, Decision.BLOCK),
    ],
)
def test_demo_scan_is_computed_and_saved(case_id, score, decision):
    service = fixture_service(1)
    try:
        report = service.scan_case(case_id)
        second = service.scan_case(case_id)
        assert report.synthetic is True
        assert report.decision == decision
        assert report.dependencies[0].score == score
        assert report == service.get(report.scan_id)
        assert second.scan_id != report.scan_id
        assert service.list_recent(1) == [second]
    finally:
        service.close()


@pytest.fixture
def store():
    return InMemoryReportStore()


@pytest.mark.parametrize(
    ("base", "head", "decision"),
    [
        ("safe==1.0\n", "safe==1.0\n", Decision.ALLOW),
        ("safe>=1.0\n", "safe==1.0\n", Decision.WARN),
    ],
)
def test_empty_delta_respects_coverage(base, head, decision, store):
    service = ScanService(TestAnalyzer(), store)
    try:
        report = service.scan_bundle(
            ScanBundle(
                case_id="empty",
                ecosystem="pypi",
                base_manifest=base,
                head_manifest=head,
            )
        )
        assert report.decision == decision
        assert report.dependencies == []
        assert report.synthetic is False
    finally:
        service.close()


def test_multiple_dependencies_and_mixed_decisions(tmp_path, store):
    service = ScanService(TestAnalyzer(), store)
    try:
        report = service.scan_bundle(multi_bundle(tmp_path))
        assert report.synthetic is False
        assert report.decision == Decision.BLOCK
        assert [item.decision for item in report.dependencies] == [Decision.BLOCK, Decision.ALLOW]
        assert [[e.path for e in item.evidence] for item in report.dependencies] == [
            ["a.py", "z.py"],
            ["a.py", "z.py"],
        ]
    finally:
        service.close()


@pytest.mark.parametrize(
    ("response", "code"),
    [
        ({"coverage": "invalid"}, "INVALID_ANALYZER_RESULT"),
        (
            {
                "coverage": "complete",
                "reachability": "none",
                "evidence": [],
                "new_capabilities": [],
            },
            "MISSING_RISK_FACTORS",
        ),
        (RuntimeError("private package contents"), "ANALYZER_FAILED"),
    ],
)
def test_analyzer_errors_do_not_save(response, code, tmp_path, store, capsys):
    class BrokenAnalyzer:
        def analyze(self, pair, app, metadata):
            if isinstance(response, Exception):
                raise response
            return response

    service = ScanService(BrokenAnalyzer(), store)
    configure_logging("INFO")
    try:
        with pytest.raises(ScanError) as exc:
            service.scan_bundle(multi_bundle(tmp_path))
        assert exc.value.code == code
        assert store.list_recent() == []
        logged = capsys.readouterr().err
        assert "private package contents" not in logged
        events = [json.loads(line) for line in logged.splitlines()]
        assert events[-1]["stage"] == "analyze"
        assert events[-1]["outcome"] == "error"
        assert events[-1]["duration_ms"] >= 0
        assert len({event["scan_id"] for event in events}) == 1
    finally:
        service.close()


def test_timeout_does_not_save(tmp_path, store):
    release = threading.Event()

    class SlowAnalyzer(TestAnalyzer):
        def analyze(self, pair, app, metadata):
            release.wait(5)
            return super().analyze(pair, app, metadata)

    service = ScanService(SlowAnalyzer(), store, analysis_timeout=0.01)
    try:
        with pytest.raises(ScanError) as exc:
            service.scan_bundle(multi_bundle(tmp_path))
        assert exc.value.code == "ANALYSIS_TIMEOUT"
        assert store.list_recent() == []
    finally:
        release.set()
        service.close()


def test_database_failure_is_reported(tmp_path):
    class FailingStore(InMemoryReportStore):
        def save(self, report):
            raise OSError("database credential")

    store = FailingStore()
    service = ScanService(TestAnalyzer(), store)
    try:
        with pytest.raises(ScanError) as exc:
            service.scan_bundle(multi_bundle(tmp_path))
        assert exc.value.code == "STORE_UNAVAILABLE"
        assert "credential" not in str(exc.value)
        assert store.list_recent() == []
    finally:
        service.close()


@pytest.mark.parametrize(
    ("update", "code"),
    [
        ({"snapshots": ()}, "MISSING_SNAPSHOT"),
        ({"head_manifest": "risky=="}, "INVALID_MANIFEST"),
    ],
)
def test_invalid_bundle_or_manifest(update, code, tmp_path, store):
    service = ScanService(TestAnalyzer(), store)
    try:
        with pytest.raises(ScanError) as exc:
            service.scan_bundle(multi_bundle(tmp_path).model_copy(update=update))
        assert exc.value.code == code
        assert store.list_recent() == []
    finally:
        service.close()
