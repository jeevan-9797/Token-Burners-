import logging

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, Response
from starlette.exceptions import HTTPException
from starlette.middleware.base import RequestResponseEndpoint

from chainproof.schemas.models import ErrorDetail, ErrorResponse
from chainproof.services.scan import ScanError
from chainproof.services.standards import integrity_failure_mapping

logger = logging.getLogger(__name__)


SCAN_ERROR_STATUSES = {
    "SCAN_NOT_FOUND": 404,
    "AUTH_REQUIRED": 401,
    "AUTH_UNAVAILABLE": 503,
    "SCAN_QUOTA": 429,
    "UNKNOWN_CASE": 422,
    "INVALID_BUNDLE": 422,
    "INVALID_MANIFEST": 422,
    "MISSING_SNAPSHOT": 422,
    "ANALYZER_UNAVAILABLE": 503,
    "STORE_UNAVAILABLE": 503,
    "CASE_PROVIDER_UNAVAILABLE": 503,
    "ANALYSIS_TIMEOUT": 504,
    "INVALID_PACKAGE_VERSION": 422,
    "UNSUPPORTED_DISTRIBUTION": 422,
    "SCAN_LIMIT": 422,
    "PACKAGE_OR_VERSION_NOT_FOUND": 404,
    "REGISTRY_BUSY": 429,
    "REGISTRY_RATE_LIMITED": 429,
    "REGISTRY_TIMEOUT": 504,
    "REGISTRY_DISABLED": 503,
    "APPLICATION_DISABLED": 503,
    "INVALID_APPLICATION_ZIP": 422,
    "APPLICATION_VERSION_UNVERIFIED": 422,
    "APPLICATION_TOO_LARGE": 413,
    "APPLICATION_CONTENT_TYPE": 415,
    "APPLICATION_TIMEOUT": 504,
    "APPLICATION_WORKER_UNAVAILABLE": 503,
    "APPLICATION_REPOSITORY_NOT_FOUND": 404,
    "APPLICATION_GITHUB_UNAVAILABLE": 502,
    "DOCKER_UNAVAILABLE": 503,
    "REGISTRY_UNAVAILABLE": 502,
    "INVALID_REGISTRY_METADATA": 502,
    "UNSAFE_REGISTRY_URL": 502,
    "MISSING_INTEGRITY": 502,
    "INTEGRITY_MISMATCH": 502,
    "ARTIFACT_TOO_LARGE": 502,
    "ARCHIVE_LIMIT": 502,
    "UNSAFE_ARCHIVE": 502,
    "MALFORMED_ARCHIVE": 502,
}


def error_response(
    status_code: int, error: ErrorResponse, headers: dict[str, str] | None = None
) -> JSONResponse:
    return JSONResponse(
        status_code=status_code, content=error.model_dump(mode="json"), headers=headers
    )


def register_error_handlers(app: FastAPI) -> None:
    @app.exception_handler(ScanError)
    async def handle_scan_error(_request: Request, exc: ScanError) -> JSONResponse:
        error = ErrorResponse(code=exc.code, message=str(exc))
        if exc.code == "INTEGRITY_MISMATCH":
            error.security_mappings = [integrity_failure_mapping()]
        return error_response(SCAN_ERROR_STATUSES.get(exc.code, 500), error)

    @app.exception_handler(HTTPException)
    async def handle_http_error(_request: Request, exc: HTTPException) -> JSONResponse:
        error = ErrorResponse(
            code=f"HTTP_{exc.status_code}",
            message=str(exc.detail),
        )
        return error_response(exc.status_code, error, exc.headers)

    @app.exception_handler(RequestValidationError)
    async def handle_validation_error(
        _request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        details = [
            ErrorDetail(location=list(error["loc"]), message=error["msg"]) for error in exc.errors()
        ]
        return error_response(
            422,
            ErrorResponse(
                code="VALIDATION_ERROR", message="Request validation failed.", details=details
            ),
        )

    @app.middleware("http")
    async def handle_unexpected_error(
        request: Request, call_next: RequestResponseEndpoint
    ) -> Response:
        try:
            return await call_next(request)
        except Exception:
            logger.error("request_failed", extra={"method": request.method, "status_code": 500})
            return error_response(
                500, ErrorResponse(code="INTERNAL_ERROR", message="An unexpected error occurred.")
            )
