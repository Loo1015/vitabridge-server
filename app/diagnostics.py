from __future__ import annotations

from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field, StringConstraints, ValidationError
from sqlalchemy.dialects.sqlite import insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.security import now_ms
from app.db.models import DiagnosticReport
from app.request_body import read_bounded_body
from app.state import AppRuntime, client_ip, get_db_session, get_runtime

router = APIRouter(prefix="/v1/diagnostics", tags=["diagnostics"])
MAX_REPORT_BYTES = 32 * 1024
REPORT_TTL_MS = 30 * 86_400_000
Category = Literal["pairing", "connection", "sync", "feature", "other"]
ReportLabel = Annotated[str, StringConstraints(strip_whitespace=True, max_length=120)]


class DiagnosticEvent(BaseModel):
    model_config = ConfigDict(extra="forbid")

    stage: Literal["scan", "pair", "connection", "sync", "driver"]
    outcome: Literal["started", "success", "failed", "observed"]
    elapsed_ms: int = Field(strict=True, ge=0, le=86_400_000)


class DiagnosticReportRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    report_id: UUID
    model: ReportLabel
    firmware: ReportLabel
    app_version: ReportLabel
    android_version: ReportLabel
    category: Category
    description: str = Field(max_length=4000)
    contact_email: str | None = Field(
        default=None, max_length=254, pattern=r"^[^\s@<>]+@[^\s@<>]+\.[^\s@<>]+$"
    )
    events: list[DiagnosticEvent] = Field(max_length=100)


class DiagnosticReportResponse(BaseModel):
    report_id: UUID


@router.post(
    "/reports",
    response_model=DiagnosticReportResponse,
    description="Submit an account-free diagnostic report over HTTPS. Retained for 30 days.",
    responses={
        413: {"description": "Request body exceeds 32 KiB"},
        415: {"description": "Expected uncompressed application/json"},
        422: {"description": "Invalid diagnostic report"},
        429: {"description": "Too many requests"},
    },
)
async def submit_report(
    request: Request,
    runtime: AppRuntime = Depends(get_runtime),
    session: AsyncSession = Depends(get_db_session),
) -> DiagnosticReportResponse:
    if not (
        runtime.diagnostic_ip_limiter.allow(client_ip(request, runtime.settings))
        and runtime.diagnostic_total_limiter.allow("all")
    ):
        raise HTTPException(429, "Too many diagnostic requests.", headers={"Retry-After": "60"})

    content_type = request.headers.get("content-type", "").partition(";")[0].strip().lower()
    encoding = request.headers.get("content-encoding", "identity").strip().lower()
    if content_type != "application/json" or encoding != "identity":
        raise HTTPException(415, "Expected uncompressed application/json.")

    raw = await read_bounded_body(request, MAX_REPORT_BYTES)
    try:
        report = DiagnosticReportRequest.model_validate_json(raw)
    except ValidationError:
        # Unknown keys and invalid values can contain private data.
        raise HTTPException(422, "Invalid diagnostic report.") from None

    ts = now_ms()
    report_id = str(report.report_id)
    row = insert(DiagnosticReport).values(
        report_id=report_id,
        model=report.model,
        firmware=report.firmware,
        app_version=report.app_version,
        category=report.category,
        payload_json=runtime.cipher.encode(
            report.model_dump(
                mode="json", include={"android_version", "description", "contact_email", "events"}
            ),
            f"diagnostics:{report_id}",
        ),
        received_at=ts,
        expires_at=ts + REPORT_TTL_MS,
    )
    # An unexpired UUID retains the original report and expiry even under concurrent retries.
    await session.execute(
        row.on_conflict_do_update(
            index_elements=[DiagnosticReport.report_id],
            set_={
                column.name: row.excluded[column.name]
                for column in DiagnosticReport.__table__.columns
                if not column.primary_key
            },
            where=DiagnosticReport.expires_at < ts,
        )
    )
    await session.commit()
    return DiagnosticReportResponse(report_id=report.report_id)
