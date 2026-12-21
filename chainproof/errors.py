import logging

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, Response
from starlette.exceptions import HTTPException
from starlette.middleware.base import RequestResponseEndpoint

from chainproof.schemas.models import ErrorDetail, ErrorResponse
from chainproof.services.scan import ScanError

logger = logging.getLogger(__name__)


SCAN_ERROR_STATUSES = {
    "SCAN_NOT_FOUND": 404,
    "UNKNOWN_CASE": 422,
    "INVALID_BUNDLE": 422,
    "INVALID_MANIFEST": 422,
    "MISSING_SNAPSHOT": 422,
    "ANALYZER_UNAVAILABLE": 503,
    "STORE_UNAVAILABLE": 503,
    "CASE_PROVIDER_UNAVAILABLE": 503,
    "ANALYSIS_TIMEOUT": 504,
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
        return error_response(
            SCAN_ERROR_STATUSES.get(exc.code, 500), ErrorResponse(code=exc.code, message=str(exc))
        )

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
