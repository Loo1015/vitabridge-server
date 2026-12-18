from __future__ import annotations

import logging
import re
from urllib.parse import quote

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import RedirectResponse
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.security import now_ms
from app.db.models import AppDownload
from app.state import AppRuntime, get_db_session, get_runtime

LOG = logging.getLogger("vitabridge.downloads")

router = APIRouter(prefix="/v1/app", tags=["app-downloads"])

_TAG_PATTERN = re.compile(
    r"^v\d+\.\d+\.\d+(?:-[0-9A-Za-z]+(?:[.-][0-9A-Za-z]+)*)?$"
)
_SAFE_VALUE_PATTERN = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_CHANNEL_PATTERN = re.compile(r"^[A-Za-z0-9._-]{1,32}$")


def _clean_channel(raw: str | None) -> str:
    value = (raw or "").strip()
    if value and _CHANNEL_PATTERN.fullmatch(value):
        return value.lower()
    return "link"


def _clean_client_version(raw: str | None) -> str | None:
    value = (raw or "").strip()
    if value and _SAFE_VALUE_PATTERN.fullmatch(value):
        return value
    return None


@router.get("/download/{tag}/{filename}")
async def download_release(
    tag: str,
    filename: str,
    channel: str | None = Query(default=None, max_length=32),
    from_version: str | None = Query(default=None, alias="from", max_length=64),
    session: AsyncSession = Depends(get_db_session),
    runtime: AppRuntime = Depends(get_runtime),
):
    """Records an APK download and redirects to the public R2 mirror.

    Only the exact release asset names for the tag are redirectable. Checksum files are
    redirected but not counted as app downloads, and no IP/User-Agent is persisted.
    """
    if not _TAG_PATTERN.fullmatch(tag):
        raise HTTPException(status_code=404, detail="Not found")
    apk_name = f"VitaBridge-{tag}-release.apk"
    if filename not in {apk_name, f"{apk_name}.sha256"}:
        raise HTTPException(status_code=404, detail="Not found")

    if filename == apk_name:
        try:
            session.add(
                AppDownload(
                    tag=tag,
                    filename=filename,
                    channel=_clean_channel(channel),
                    client_version=_clean_client_version(from_version),
                    downloaded_at=now_ms(),
                )
            )
            await session.commit()
        except SQLAlchemyError:
            await session.rollback()
            LOG.warning("Failed to record app download for %s", tag)

    base = runtime.settings.app_download_redirect_base_url.rstrip("/")
    target = f"{base}/{quote(tag, safe='')}/{quote(filename, safe='')}"
    return RedirectResponse(
        target,
        status_code=302,
        headers={
            "Cache-Control": "no-store",
            "Referrer-Policy": "no-referrer",
        },
    )
