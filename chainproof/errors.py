import logging

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException

from chainproof.schemas.models import ErrorDetail, ErrorResponse

logger = logging.getLogger(__name__)


class ApiError(HTTPException):
    def __init__(self, status_code: int, code: str, message: str) -> None:
        super().__init__(status_code=status_code, detail=message)
        self.code = code


def error_response(
    status_code: int, error: ErrorResponse, headers: dict[str, str] | None = None
) -> JSONResponse:
    return JSONResponse(
        status_code=status_code, content=error.model_dump(mode="json"), headers=headers
    )


def register_error_handlers(app: FastAPI) -> None:
    @app.exception_handler(HTTPException)
    async def handle_http_error(_request: Request, exc: HTTPException) -> JSONResponse:
        error = ErrorResponse(
            code=exc.code if isinstance(exc, ApiError) else f"HTTP_{exc.status_code}",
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

    @app.exception_handler(Exception)
    async def handle_unexpected_error(request: Request, exc: Exception) -> JSONResponse:
        logger.error(
            "request_failed",
            extra={"method": request.method, "status_code": 500},
            exc_info=exc,
        )
        return error_response(
            500, ErrorResponse(code="INTERNAL_ERROR", message="An unexpected error occurred.")
        )
