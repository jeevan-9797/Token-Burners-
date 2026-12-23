"""Phase 11 application scan HTTP contracts."""

from contextlib import nullcontext
from typing import Annotated

import anyio
from fastapi import APIRouter, Query, Request
from fastapi.concurrency import contextmanager_in_threadpool, run_in_threadpool
from pydantic import StringConstraints

from chainproof.application import ZIP_LIMIT, github_archive, scan_application
from chainproof.registry.workflow import ExactVersion, RegistryComparison
from chainproof.schemas.models import ErrorResponse, ScanReport
from chainproof.services.scan import ScanError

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
async def scan_zip(
    selection: Annotated[ApplicationSelection, Query()], request: Request
) -> ScanReport:
    workflow = request.app.state.registry_workflow
    if workflow is None:
        raise ScanError("APPLICATION_DISABLED", "Application scans are not available.")
    if (
        request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
        != "application/zip"
        or request.headers.get("content-encoding", "identity").lower() != "identity"
    ):
        raise ScanError("APPLICATION_CONTENT_TYPE", "Send unencoded application/zip.")
    length = request.headers.get("content-length")
    if length is not None and (
        not length.isascii()
        or not length.isdecimal()
        or len(length) > 10
        or int(length) > ZIP_LIMIT
    ):
        raise ScanError("APPLICATION_TOO_LARGE", "The ZIP exceeds its compressed byte limit.")
    with workflow.application_slot():
        reserve = getattr(request.app.state, "reserve_scan", nullcontext)
        async with contextmanager_in_threadpool(reserve()):
            content = bytearray()
            try:
                with anyio.fail_after(8):
                    async for chunk in request.stream():
                        if len(content) + len(chunk) > ZIP_LIMIT:
                            raise ScanError(
                                "APPLICATION_TOO_LARGE",
                                "The ZIP exceeds its compressed byte limit.",
                            )
                        content.extend(chunk)
            except TimeoutError:
                raise ScanError("APPLICATION_TIMEOUT", "The ZIP upload timed out.") from None
            return await run_in_threadpool(scan_application, workflow, selection, bytes(content))


@router.post("/v1/application-scans/github", status_code=201, response_model=ScanReport)
def scan_github(selection: GitHubApplicationRequest, request: Request) -> ScanReport:
    workflow = request.app.state.registry_workflow
    if workflow is None:
        raise ScanError("APPLICATION_DISABLED", "Application scans are not available.")
    with workflow.application_slot(), getattr(request.app.state, "reserve_scan", nullcontext)():
        content = github_archive(selection.owner, selection.repository, selection.commit)
        return scan_application(workflow, selection, content, commit=selection.commit)
