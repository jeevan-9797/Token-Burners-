from typing import Annotated

from fastapi import APIRouter, Depends, Path, Query, Request
from fastapi.responses import JSONResponse, Response

from chainproof.exports import markdown_comment, sarif_report
from chainproof.schemas.models import ErrorResponse, HealthResponse, ScanReport, ScanRequest
from chainproof.services.scan import ScanService

health_router = APIRouter(tags=["health"])
scans_router = APIRouter(
    prefix="/v1/scans",
    tags=["scans"],
    responses={
        422: {"model": ErrorResponse, "description": "Request validation failed"},
        500: {"model": ErrorResponse, "description": "Unexpected server error"},
        503: {"model": ErrorResponse, "description": "A required service is unavailable"},
    },
)
NOT_FOUND = {404: {"model": ErrorResponse, "description": "Scan not found"}}
ScanId = Annotated[str, Path(min_length=1)]


def get_scan_service(request: Request) -> ScanService:
    return request.app.state.scan_service


Service = Annotated[ScanService, Depends(get_scan_service)]


@health_router.get("/health", response_model=HealthResponse)
async def health() -> HealthResponse:
    return HealthResponse(status="ok")


@scans_router.post(
    "",
    status_code=201,
    response_model=ScanReport,
    responses={504: {"model": ErrorResponse, "description": "Analyzer deadline exceeded"}},
)
def create_scan(request: ScanRequest, service: Service) -> ScanReport:
    return service.scan_case(request.case_id)


@scans_router.get("", response_model=list[ScanReport])
def list_scans(
    service: Service, limit: Annotated[int, Query(ge=1, le=100)] = 20
) -> list[ScanReport]:
    return service.list_recent(limit)


@scans_router.get("/{id}", response_model=ScanReport, responses=NOT_FOUND)
def get_scan(id: ScanId, service: Service) -> ScanReport:
    return service.get(id)


@scans_router.get("/{id}/report.json", response_model=ScanReport, responses=NOT_FOUND)
def get_json_report(id: ScanId, service: Service, response: Response) -> ScanReport:
    response.headers["Content-Disposition"] = 'attachment; filename="report.json"'
    return service.get(id)


@scans_router.get(
    "/{id}/report.sarif",
    response_class=Response,
    responses={
        **NOT_FOUND,
        200: {"content": {"application/sarif+json": {"schema": {"type": "object"}}}},
    },
)
def get_sarif_report(id: ScanId, service: Service) -> Response:
    return JSONResponse(
        sarif_report(service.get(id)),
        media_type="application/sarif+json",
        headers={"Content-Disposition": 'attachment; filename="report.sarif"'},
    )


@scans_router.get(
    "/{id}/comment.md",
    response_class=Response,
    responses={
        **NOT_FOUND,
        200: {"content": {"text/markdown": {"schema": {"type": "string"}}}},
    },
)
def get_markdown_comment(id: ScanId, service: Service) -> Response:
    return Response(
        markdown_comment(service.get(id)),
        media_type="text/markdown",
        headers={"Content-Disposition": 'attachment; filename="comment.md"'},
    )
