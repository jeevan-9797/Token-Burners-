"""Cloud FastAPI entry point. Configuration fails closed without cloud adapters."""

from collections.abc import Callable
from uuid import UUID

from fastapi import FastAPI, Request
from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict
from starlette.concurrency import run_in_threadpool
from starlette.middleware.base import RequestResponseEndpoint
from starlette.middleware.cors import CORSMiddleware
from starlette.responses import Response
from vercel.headers import HeadersContext

from chainproof.application_api import ZIP_PATH
from chainproof.cloud.auth import SupabaseAuth
from chainproof.cloud.sandbox import VercelSandboxAnalyzer
from chainproof.cloud.store import PostgresReportStore, current_owner
from chainproof.config import Settings
from chainproof.errors import SCAN_ERROR_STATUSES, error_response
from chainproof.main import create_app
from chainproof.schemas.models import ErrorResponse
from chainproof.services.interfaces import IsolatedAnalyzer
from chainproof.services.scan import ScanError


class CloudSettings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="CHAINPROOF_CLOUD_")

    project_ref: str
    publishable_key: SecretStr
    database_url: SecretStr
    sandbox_snapshot_id: str
    allowed_origins: list[str] = Field(default_factory=list)


def secured_app(
    store: PostgresReportStore,
    authenticate: Callable[[str | None], UUID],
    sandbox: IsolatedAnalyzer,
    origins: list[str],
) -> FastAPI:
    app = create_app(
        Settings(
            _env_file=None,
            environment="production",
            scan_mode="real",
            analyzer="static",
            report_store="disabled",
            case_dir=None,
            demo_cases_enabled=True,
            registry_enabled=True,
            advisory_lookup_enabled=True,
            registry_max_dependencies=1,
            registry_timeout_seconds=6,
            registry_artifact_bytes=8 * 1024 * 1024,
            registry_extracted_bytes=8 * 1024 * 1024,
            analysis_timeout_seconds=42,
        ),
        store=store,
        registry_analyzer=sandbox,
    )
    app.state.reserve_scan = store.reserve_scan

    @app.middleware("http")
    async def authenticate_scan(request: Request, call_next: RequestResponseEndpoint) -> Response:
        if not request.url.path.startswith("/v1/"):
            return await call_next(request)
        try:
            owner = await run_in_threadpool(authenticate, request.headers.get("Authorization"))
        except ScanError as exc:
            return error_response(
                SCAN_ERROR_STATUSES[exc.code],
                ErrorResponse(code=exc.code, message=str(exc)),
                headers={"Cache-Control": "no-store"},
            )
        if (
            request.method == "POST"
            and request.url.path != ZIP_PATH
            and len(await request.body()) > 4096
        ):
            return error_response(
                413,
                ErrorResponse(code="BODY_TOO_LARGE", message="Scan request exceeds 4 KiB."),
                headers={"Cache-Control": "no-store"},
            )
        token = current_owner.set(owner)
        try:
            oidc_token = request.headers.get("x-vercel-oidc-token")
            with HeadersContext({"x-vercel-oidc-token": oidc_token} if oidc_token else None).use():
                response = await call_next(request)
            response.headers["Cache-Control"] = "no-store"
            return response
        finally:
            current_owner.reset(token)

    if origins:
        app.add_middleware(
            CORSMiddleware,
            allow_origins=origins,
            allow_methods=["GET", "POST"],
            allow_headers=["Authorization", "Content-Type"],
        )
    return app


def create_cloud_app(config: CloudSettings | None = None) -> FastAPI:
    if config is None:
        config = CloudSettings()
    if any(
        not origin.startswith("https://")
        or not origin[8:]
        or any(char in origin[8:] for char in ("*", "/", "@", "?", "#"))
        for origin in config.allowed_origins
    ):
        raise ValueError("Cloud CORS requires explicit HTTPS origins.")
    return secured_app(
        PostgresReportStore(config.database_url.get_secret_value()),
        SupabaseAuth(config.project_ref, config.publishable_key.get_secret_value()),
        VercelSandboxAnalyzer(config.sandbox_snapshot_id),
        config.allowed_origins,
    )
