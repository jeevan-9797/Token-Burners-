"""Compose the real scan service from configuration or injected adapters."""

import logging
import sqlite3

from chainproof.config import Settings
from chainproof.services.development import demo_bundle
from chainproof.services.interfaces import Analyzer, ReportStore
from chainproof.services.local_cases import LocalCaseProvider
from chainproof.services.scan import CaseProvider, ScanBundle, ScanService
from chainproof.services.sqlite_store import SQLiteReportStore

logger = logging.getLogger(__name__)


def configured_store(settings: Settings) -> ReportStore | None:
    if settings.report_store == "sqlite" and settings.report_db_path is not None:
        try:
            return SQLiteReportStore(settings.report_db_path)
        except (OSError, ValueError, sqlite3.Error):
            logger.error("report_store_initialization_failed")
    return None


def _configured_cases(settings: Settings) -> CaseProvider | None:
    local = LocalCaseProvider(settings.case_dir) if settings.case_dir is not None else None
    if not settings.demo_cases_enabled:
        return local
    if local is None:
        return demo_bundle

    def resolve(case_id: str) -> ScanBundle | None:
        bundle = local(case_id)
        return bundle if bundle is not None else demo_bundle(case_id)

    return resolve


def real_service(
    settings: Settings,
    *,
    analyzer: Analyzer | None = None,
    store: ReportStore | None = None,
    cases: CaseProvider | None = None,
) -> ScanService:
    if analyzer is None and settings.analyzer == "static":
        try:
            from chainproof.analyzer import ChainProofAnalyzer
        except ImportError:
            logger.error("analyzer_initialization_failed")
        else:
            analyzer = ChainProofAnalyzer()
    if store is None:
        store = configured_store(settings)
    if cases is None:
        cases = _configured_cases(settings)
    return ScanService(
        analyzer, store, cases=cases, analysis_timeout=settings.analysis_timeout_seconds
    )
