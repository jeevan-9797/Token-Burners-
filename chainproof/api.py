from typing import Annotated, NoReturn

from fastapi import APIRouter, Path, Query
from fastapi.responses import Response

from chainproof.errors import ApiError
from chainproof.schemas.models import ErrorResponse, HealthResponse, ScanReport, ScanRequest

health_router = APIRouter(tags=["health"])
scans_router = APIRouter(
    prefix="/v1/scans",
    tags=["scans"],
    responses={
        422: {"model": ErrorResponse, "description": "Request validation failed"},
        500: {"model": ErrorResponse, "description": "Unexpected server error"},
        501: {"model": ErrorResponse, "description": "Live scan operations are pending"},
    },
)
NOT_FOUND = {404: {"model": ErrorResponse, "description": "Scan not found"}}
ScanId = Annotated[str, Path(min_length=1)]


@health_router.get("/health", response_model=HealthResponse)
async def health() -> HealthResponse:
    return HealthResponse(status="ok")


def scan_unavailable() -> NoReturn:
    raise ApiError(501, "NOT_IMPLEMENTED", "Live scan operations are unavailable in Phase 1.")


@scans_router.post("", status_code=201, response_model=ScanReport)
async def create_scan(_request: ScanRequest) -> ScanReport:
    scan_unavailable()


@scans_router.get("", response_model=list[ScanReport])
async def list_scans(limit: Annotated[int, Query(ge=1, le=100)] = 20) -> list[ScanReport]:
    scan_unavailable()


@scans_router.get("/{id}", response_model=ScanReport, responses=NOT_FOUND)
async def get_scan(id: ScanId) -> ScanReport:
    scan_unavailable()


@scans_router.get("/{id}/report.json", response_model=ScanReport, responses=NOT_FOUND)
async def get_json_report(id: ScanId) -> ScanReport:
    scan_unavailable()


@scans_router.get(
    "/{id}/report.sarif",
    response_class=Response,
    responses={
        **NOT_FOUND,
        200: {"content": {"application/sarif+json": {"schema": {"type": "object"}}}},
    },
)
async def get_sarif_report(id: ScanId) -> Response:
    scan_unavailable()


@scans_router.get(
    "/{id}/comment.md",
    response_class=Response,
    responses={
        **NOT_FOUND,
        200: {"content": {"text/markdown": {"schema": {"type": "string"}}}},
    },
)
async def get_markdown_comment(id: ScanId) -> Response:
    scan_unavailable()
