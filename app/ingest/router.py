from __future__ import annotations

import json
import zlib

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import ValidationError
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.security import SyncPrincipal
from app.ingest.processor import process_ingest
from app.ingest.schemas import IngestRequest, IngestResponse
from app.request_body import read_bounded_body
from app.state import AppRuntime, get_db_session, get_runtime, require_sync_principal

router = APIRouter(prefix="/v1", tags=["ingest"])


def _decompress_gzip_bounded(raw: bytes, max_bytes: int) -> bytes:
    """Decompresses gzip payload with strict output byte cap (anti zip-bomb)."""
    decompressor = zlib.decompressobj(wbits=16 + zlib.MAX_WBITS)
    try:
        out = decompressor.decompress(raw, max_length=max_bytes + 1)
        if len(out) > max_bytes or decompressor.unconsumed_tail:
            raise HTTPException(
                status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                detail={
                    "code": "payload_too_large",
                    "detail": f"Decompressed body exceeds maximum size of {max_bytes} bytes.",
                    "max_bytes": max_bytes,
                },
            )
        tail = decompressor.flush()
        if len(out) + len(tail) > max_bytes:
            raise HTTPException(
                status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                detail={
                    "code": "payload_too_large",
                    "detail": f"Decompressed body exceeds maximum size of {max_bytes} bytes.",
                    "max_bytes": max_bytes,
                },
            )
        return out + tail
    except HTTPException:
        raise
    except zlib.error as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={"code": "invalid_gzip", "detail": "Invalid gzip request body."},
        ) from exc


@router.post("/ingest", response_model=IngestResponse)
async def ingest_batch(
    request: Request,
    principal: SyncPrincipal = Depends(require_sync_principal),
    runtime: AppRuntime = Depends(get_runtime),
    session: AsyncSession = Depends(get_db_session),
) -> IngestResponse:
    if runtime.is_maintenance_mode():
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail={
                "code": "cloud_maintenance",
                "detail": runtime.maintenance_message()
                or "Cloud sync is temporarily under maintenance. Local app features remain unaffected.",
                "retry_after": 1800,
            },
            headers={"Retry-After": "1800"},
        )
    if runtime.ingest_account_limiter is not None and not runtime.ingest_account_limiter.allow(
        principal.account_id
    ):
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail={
                "code": "ingest_rate_limited",
                "detail": "Hourly sync rate limit reached for this account. Please retry later.",
                "retry_after": 600,
            },
            headers={"Retry-After": "600"},
        )

    max_bytes = runtime.settings.max_ingest_bytes
    raw = await read_bounded_body(request, max_bytes)
    encoding = (request.headers.get("content-encoding") or "").strip().lower()
    if encoding == "gzip":
        raw = _decompress_gzip_bounded(raw, max_bytes)
    elif encoding not in ("", "identity"):
        raise HTTPException(
            status_code=status.HTTP_415_UNSUPPORTED_MEDIA_TYPE,
            detail={"code": "unsupported_encoding", "detail": "Only gzip or identity supported."},
        )

    def _reject_non_finite(token: str) -> None:
        raise ValueError(f"Non-finite JSON constant not allowed: {token}")

    try:
        parsed_json = json.loads(raw.decode("utf-8"), parse_constant=_reject_non_finite)
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError) as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={"code": "invalid_json", "detail": "Malformed UTF-8 JSON body."},
        ) from exc

    try:
        body = IngestRequest.model_validate(parsed_json)
    except ValidationError as exc:
        # Expose only field paths + types — NEVER echo raw user input values into responses/logs.
        safe_errors = [
            {"loc": list(err.get("loc", ())), "msg": err.get("msg", "invalid")}
            for err in exc.errors()[:10]
        ]
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail={"code": "validation_error", "errors": safe_errors},
        ) from exc

    return await process_ingest(
        session=session,
        settings=runtime.settings,
        cipher=runtime.cipher,
        account_id=principal.account_id,
        body=body,
    )
