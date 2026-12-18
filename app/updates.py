from __future__ import annotations

import asyncio
import hashlib
import html
import json
import logging
import re
import time
import xml.etree.ElementTree as ET
from typing import Any

import httpx
from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, Field

from app.state import AppRuntime, get_runtime

LOG = logging.getLogger("vitabridge.updates")

router = APIRouter(prefix="/v1/app", tags=["app-updates"])

ATOM_NS = {"atom": "http://www.w3.org/2005/Atom"}
_TAG_RE = re.compile(r"<[^>]+>")


class AppReleaseAsset(BaseModel):
    name: str
    browser_download_url: str
    size: int = 0
    download_count: int = 0


class AppReleaseItem(BaseModel):
    tag_name: str
    name: str
    body: str = ""
    html_url: str
    prerelease: bool = False
    draft: bool = False
    published_at: str | None = None
    assets: list[AppReleaseAsset] = Field(default_factory=list)


class _ReleasesCache:
    def __init__(self) -> None:
        self.lock = asyncio.Lock()
        self.items: list[dict[str, Any]] | None = None
        self.fetched_monotonic: float = 0.0
        self.upstream_etag: str | None = None
        self.response_etag: str | None = None


_CACHE = _ReleasesCache()


def _sanitize_github_items(raw_items: Any) -> list[dict[str, Any]]:
    if not isinstance(raw_items, list):
        return []
    out: list[dict[str, Any]] = []
    for item in raw_items[:10]:
        if not isinstance(item, dict) or item.get("draft"):
            continue
        tag = str(item.get("tag_name") or "").strip()
        if not tag:
            continue
        assets_out: list[dict[str, Any]] = []
        for asset in item.get("assets") or []:
            if not isinstance(asset, dict):
                continue
            name = str(asset.get("name") or "").strip()
            dl_url = str(asset.get("browser_download_url") or "").strip()
            if name and dl_url.startswith("https://"):
                assets_out.append(
                    {
                        "name": name,
                        "browser_download_url": dl_url,
                        "size": int(asset.get("size") or 0),
                        "download_count": int(asset.get("download_count") or 0),
                    }
                )
        out.append(
            {
                "tag_name": tag,
                "name": str(item.get("name") or tag).strip() or tag,
                "body": str(item.get("body") or ""),
                "html_url": str(item.get("html_url") or "").strip(),
                "prerelease": bool(item.get("prerelease", False)),
                "draft": False,
                "published_at": item.get("published_at"),
                "assets": assets_out,
            }
        )
    return out


def parse_github_releases_atom(xml_text: str, repo: str) -> list[dict[str, Any]]:
    """Parses GitHub's rate-limit-free `releases.atom` feed into GitHub Releases JSON shape."""
    root = ET.fromstring(xml_text)
    out: list[dict[str, Any]] = []
    for entry in root.findall("atom:entry", ATOM_NS)[:10]:
        link_el = entry.find("atom:link", ATOM_NS)
        href = (link_el.attrib.get("href") or "").strip() if link_el is not None else ""
        tag = ""
        if "/releases/tag/" in href:
            tag = href.rsplit("/releases/tag/", 1)[-1].strip()
        if not tag:
            id_text = (entry.findtext("atom:id", "", ATOM_NS) or "").strip()
            if "/" in id_text:
                tag = id_text.rsplit("/", 1)[-1].strip()
        if not tag:
            continue
        title = (entry.findtext("atom:title", "", ATOM_NS) or "").strip() or tag
        updated = (entry.findtext("atom:updated", "", ATOM_NS) or "").strip() or None
        raw_html = entry.findtext("atom:content", "", ATOM_NS) or ""
        plain_body = html.unescape(_TAG_RE.sub("\n", raw_html))
        plain_body = re.sub(r"\n{3,}", "\n\n", plain_body).strip()
        apk_name = f"VitaBridge-{tag}-release.apk"
        dl_base = f"https://github.com/{repo}/releases/download/{tag}"
        out.append(
            {
                "tag_name": tag,
                "name": title,
                "body": plain_body[:6000],
                "html_url": href or f"https://github.com/{repo}/releases/tag/{tag}",
                "prerelease": "-" in tag,
                "draft": False,
                "published_at": updated,
                "assets": [
                    {
                        "name": apk_name,
                        "browser_download_url": f"{dl_base}/{apk_name}",
                        "size": 0,
                        "download_count": 0,
                    },
                    {
                        "name": f"{apk_name}.sha256",
                        "browser_download_url": f"{dl_base}/{apk_name}.sha256",
                        "size": 0,
                        "download_count": 0,
                    },
                ],
            }
        )
    return out


async def _fetch_upstream_releases(runtime: AppRuntime) -> list[dict[str, Any]] | None:
    repo = runtime.settings.github_releases_repo
    api_url = f"https://api.github.com/repos/{repo}/releases?per_page=10"
    atom_url = f"https://github.com/{repo}/releases.atom"
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "VitaBridge-Server/0.1.0",
    }
    token = runtime.settings.github_token.get_secret_value()
    if token:
        headers["Authorization"] = f"Bearer {token}"
    if _CACHE.upstream_etag and _CACHE.items is not None:
        headers["If-None-Match"] = _CACHE.upstream_etag

    async with httpx.AsyncClient(timeout=10.0, follow_redirects=True) as client:
        try:
            resp = await client.get(api_url, headers=headers)
            if resp.status_code == 304 and _CACHE.items is not None:
                return _CACHE.items
            if 200 <= resp.status_code < 300:
                parsed = _sanitize_github_items(resp.json())
                etag = resp.headers.get("ETag")
                if etag:
                    _CACHE.upstream_etag = etag
                return parsed
            LOG.warning("GitHub Releases API returned HTTP %d; falling back to releases.atom", resp.status_code)
        except Exception as exc:
            LOG.warning("GitHub Releases API request failed (%s); falling back to releases.atom", exc.__class__.__name__)

        try:
            atom_resp = await client.get(atom_url, headers={"User-Agent": "VitaBridge-Server/0.1.0"})
            if 200 <= atom_resp.status_code < 300 and atom_resp.text.strip():
                return parse_github_releases_atom(atom_resp.text, repo)
        except Exception as exc:
            LOG.warning("GitHub releases.atom fallback failed (%s)", exc.__class__.__name__)
    return None


@router.get("/releases", response_model=list[AppReleaseItem])
async def list_app_releases(
    request: Request,
    response: Response,
    runtime: AppRuntime = Depends(get_runtime),
):
    ttl = runtime.settings.app_releases_cache_ttl_seconds
    now = time.monotonic()
    items = _CACHE.items
    if items is None or (now - _CACHE.fetched_monotonic) >= ttl:
        async with _CACHE.lock:
            now = time.monotonic()
            items = _CACHE.items
            if items is None or (now - _CACHE.fetched_monotonic) >= ttl:
                fetched = await _fetch_upstream_releases(runtime)
                if fetched is not None:
                    _CACHE.items = fetched
                    _CACHE.fetched_monotonic = now
                    digest = hashlib.sha256(
                        json.dumps(fetched, sort_keys=True, separators=(",", ":")).encode("utf-8")
                    ).hexdigest()[:16]
                    _CACHE.response_etag = f'W/"{digest}"'
                    items = fetched
                elif items is not None:
                    # Serve stale cache on transient upstream failure instead of breaking clients.
                    _CACHE.fetched_monotonic = now - ttl + 60.0

    if items is None:
        raise HTTPException(
            status_code=502,
            detail={"code": "releases_unavailable", "detail": "Unable to fetch release metadata."},
        )

    etag = _CACHE.response_etag
    if etag:
        response.headers["ETag"] = etag
        if request.headers.get("if-none-match") == etag:
            return Response(
                status_code=304,
                headers={"ETag": etag, "Cache-Control": "public, max-age=300"},
            )
    response.headers["Cache-Control"] = "public, max-age=300"
    return items


async def github_direct_download_counts(runtime: AppRuntime) -> dict[str, int]:
    """Returns {tag: direct GitHub APK asset download count} for the maintainer dashboard."""
    items = _CACHE.items
    if items is None:
        try:
            items = await _fetch_upstream_releases(runtime)
        except Exception as exc:  # pragma: no cover - defensive network guard
            LOG.warning("Unable to fetch GitHub release download counts (%s)", exc.__class__.__name__)
            return {}
        if items is not None:
            _CACHE.items = items
            _CACHE.fetched_monotonic = time.monotonic()
    counts: dict[str, int] = {}
    for item in items or []:
        tag = str(item.get("tag_name") or "").strip()
        if not tag:
            continue
        total = 0
        for asset in item.get("assets") or []:
            if not isinstance(asset, dict):
                continue
            name = str(asset.get("name") or "").lower()
            if name.endswith(".apk"):
                total += int(asset.get("download_count") or 0)
        counts[tag] = total
    return counts
