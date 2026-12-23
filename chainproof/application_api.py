"""Phase 11 application scan HTTP contracts."""

from typing import Annotated

from fastapi import APIRouter, Query, Request
from pydantic import StringConstraints

from chainproof.registry.workflow import ExactVersion, RegistryComparison
from chainproof.schemas.models import ErrorResponse, ScanReport
from chainproof.services.scan import ScanError

ZIP_LIMIT = 2 * 1024 * 1024
ZIP_PATH = "/v1/application-scans/zip"


class ApplicationSelection(RegistryComparison):
    old: ExactVersion


class GitHubApplicationRequest(ApplicationSelection):
    owner: Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9][A-Za-z0-9-]{0,38}$")]
    repository: Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9_-][A-Za-z0-9_.-]{0,99}$")]
    commit: Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{40}$")]


router = APIRouter(
    tags=["application scans"],
    responses={
        code: {"model": ErrorResponse, "description": description}
        for code, description in (
            (401, "Authentication required"),
            (404, "Public repository, commit or registry release not found"),
            (413, "Application input exceeds its limits"),
            (415, "ZIP content type required"),
            (422, "Invalid input or selected installed version could not be verified"),
            (429, "Scan quota or concurrency limit reached"),
            (502, "Upstream acquisition or verification failed"),
            (503, "Isolated analysis unavailable"),
            (504, "Acquisition or analysis deadline exceeded"),
        )
    },
)


@router.post(
    ZIP_PATH,
    status_code=201,
    response_model=ScanReport,
    openapi_extra={
        "requestBody": {
            "required": True,
            "content": {"application/zip": {"schema": {"type": "string", "format": "binary"}}},
        }
    },
)
async def scan_zip(selection: Annotated[ApplicationSelection, Query()], request: Request):
    raise ScanError("APPLICATION_DISABLED", "Application scans are not available.")


@router.post("/v1/application-scans/github", status_code=201, response_model=ScanReport)
def scan_github(selection: GitHubApplicationRequest, request: Request):
    raise ScanError("APPLICATION_DISABLED", "Application scans are not available.")
