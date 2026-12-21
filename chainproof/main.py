import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI

from chainproof.api import health_router, scans_router
from chainproof.config import Settings
from chainproof.errors import register_error_handlers
from chainproof.logging import configure_logging

logger = logging.getLogger(__name__)


def create_app(settings: Settings | None = None) -> FastAPI:
    resolved_settings = settings if settings is not None else Settings()

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        configure_logging(resolved_settings.log_level)
        context = {"environment": resolved_settings.environment}
        logger.info("startup", extra=context)
        try:
            yield
        finally:
            logger.info("shutdown", extra=context)

    app = FastAPI(
        title="ChainProof",
        version="0.1.0",
        description="Phase 1 contracts. Live scan operations return HTTP 501.",
        lifespan=lifespan,
    )
    app.state.settings = resolved_settings
    register_error_handlers(app)
    app.include_router(health_router)
    app.include_router(scans_router)
    return app


app = create_app()
