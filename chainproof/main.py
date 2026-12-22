import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from chainproof.api import health_router, scans_router
from chainproof.config import Settings
from chainproof.errors import register_error_handlers
from chainproof.logging import configure_logging
from chainproof.services.development import fixture_service
from chainproof.services.interfaces import Analyzer, ReportStore
from chainproof.services.scan import CaseProvider, ScanService
from chainproof.services.sqlite_store import SQLiteReportStore

logger = logging.getLogger(__name__)


def create_app(
    settings: Settings | None = None,
    *,
    analyzer: Analyzer | None = None,
    store: ReportStore | None = None,
    cases: CaseProvider | None = None,
) -> FastAPI:
    resolved_settings = settings if settings is not None else Settings()
    timeout = resolved_settings.analysis_timeout_seconds
    if resolved_settings.scan_mode == "fixture":
        if analyzer is not None or store is not None or cases is not None:
            raise ValueError("Use real mode to inject scan adapters.")
        service = fixture_service(timeout)
    else:
        if store is None and resolved_settings.report_db_path is not None:
            store = SQLiteReportStore(resolved_settings.report_db_path)
        service = ScanService(analyzer, store, cases=cases, analysis_timeout=timeout)

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        configure_logging(resolved_settings.log_level)
        context = {
            "environment": resolved_settings.environment,
            "scan_mode": resolved_settings.scan_mode,
        }
        logger.info("startup", extra=context)
        try:
            yield
        finally:
            service.close()
            logger.info("shutdown", extra=context)

    app = FastAPI(
        title="ChainProof",
        version="0.1.0",
        description="Dependency scan reports. Fixture-mode reports are labeled synthetic.",
        lifespan=lifespan,
    )
    app.state.settings = resolved_settings
    app.state.scan_service = service
    register_error_handlers(app)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=resolved_settings.cors_origins,
        allow_methods=["GET", "POST"],
        allow_headers=["Content-Type"],
    )
    app.include_router(health_router)
    app.include_router(scans_router)
    return app


app = create_app()