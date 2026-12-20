from __future__ import annotations

import asyncio
import logging
import time
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx

from app.auth.security import now_ms
from app.state import AppRuntime

LOG = logging.getLogger("vitabridge.web_analytics")

CF_GRAPHQL_URL = "https://api.cloudflare.com/client/v4/graphql"

_TRAFFIC_QUERY = """
query WebAnalyticsDashboard(
  $accountTag: String!
  $siteTag: String!
  $start: Time!
  $end: Time!
) {
  viewer {
    accounts(filter: { accountTag: $accountTag }) {
      totals: rumPageloadEventsAdaptiveGroups(
        limit: 1
        filter: { siteTag: $siteTag, datetime_geq: $start, datetime_leq: $end }
      ) {
        count
        sum { visits }
      }
      daily: rumPageloadEventsAdaptiveGroups(
        limit: 40
        filter: { siteTag: $siteTag, datetime_geq: $start, datetime_leq: $end }
        orderBy: [date_DESC]
      ) {
        count
        sum { visits }
        dimensions { date }
      }
      paths: rumPageloadEventsAdaptiveGroups(
        limit: 20
        filter: { siteTag: $siteTag, datetime_geq: $start, datetime_leq: $end }
        orderBy: [count_DESC]
      ) {
        count
        sum { visits }
        dimensions { requestPath }
      }
      referrers: rumPageloadEventsAdaptiveGroups(
        limit: 15
        filter: { siteTag: $siteTag, datetime_geq: $start, datetime_leq: $end }
        orderBy: [count_DESC]
      ) {
        count
        sum { visits }
        dimensions { refererHost }
      }
    }
  }
}
"""


@dataclass(frozen=True)
class TrafficDay:
    date: str
    page_views: int
    visits: int


@dataclass(frozen=True)
class TrafficRow:
    label: str
    page_views: int
    visits: int


@dataclass(frozen=True)
class TrafficSnapshot:
    days: int
    start_iso: str
    end_iso: str
    fetched_at_ms: int
    total_page_views: int
    total_visits: int
    daily: tuple[TrafficDay, ...]
    top_paths: tuple[TrafficRow, ...]
    top_referrers: tuple[TrafficRow, ...]
    stale: bool = False
    error: str | None = None


class _CacheEntry:
    __slots__ = ("snapshot", "fetched_monotonic")

    def __init__(self, snapshot: TrafficSnapshot, fetched_monotonic: float) -> None:
        self.snapshot = snapshot
        self.fetched_monotonic = fetched_monotonic


_LOCK = asyncio.Lock()
_CACHE: dict[tuple[str, str, int], _CacheEntry] = {}


def reset_traffic_cache() -> None:
    _CACHE.clear()


def is_web_analytics_configured(runtime: AppRuntime) -> bool:
    cfg = runtime.settings
    return bool(
        cfg.cf_analytics_api_token.get_secret_value().strip()
        and cfg.cf_account_id
        and cfg.cf_web_analytics_site_tag
    )


def _int_val(raw: Any) -> int:
    try:
        return int(raw or 0)
    except (TypeError, ValueError):
        return 0


def _visits(group: dict[str, Any]) -> int:
    s = group.get("sum")
    if isinstance(s, dict):
        return _int_val(s.get("visits"))
    return 0


def _parse_graphql_response(
    payload: dict[str, Any],
    *,
    days: int,
    start_iso: str,
    end_iso: str,
) -> TrafficSnapshot:
    errors = payload.get("errors")
    if errors:
        raise ValueError("Cloudflare GraphQL returned errors")

    accounts = ((payload.get("data") or {}).get("viewer") or {}).get("accounts") or []
    if not accounts or not isinstance(accounts[0], dict):
        return TrafficSnapshot(
            days=days,
            start_iso=start_iso,
            end_iso=end_iso,
            fetched_at_ms=now_ms(),
            total_page_views=0,
            total_visits=0,
            daily=(),
            top_paths=(),
            top_referrers=(),
        )
    account = accounts[0]

    totals = account.get("totals") or []
    total_pv = sum(_int_val(item.get("count")) for item in totals if isinstance(item, dict))
    total_visits = sum(_visits(item) for item in totals if isinstance(item, dict))

    daily_rows: list[TrafficDay] = []
    for item in account.get("daily") or []:
        if not isinstance(item, dict):
            continue
        dims = item.get("dimensions") or {}
        date_str = str(dims.get("date") or "").strip()
        if not date_str:
            continue
        daily_rows.append(
            TrafficDay(
                date=date_str,
                page_views=_int_val(item.get("count")),
                visits=_visits(item),
            )
        )
    daily_rows.sort(key=lambda row: row.date, reverse=True)

    path_rows: list[TrafficRow] = []
    for item in account.get("paths") or []:
        if not isinstance(item, dict):
            continue
        dims = item.get("dimensions") or {}
        path_str = str(dims.get("requestPath") or "").strip() or "/"
        path_rows.append(
            TrafficRow(
                label=path_str,
                page_views=_int_val(item.get("count")),
                visits=_visits(item),
            )
        )

    ref_rows: list[TrafficRow] = []
    for item in account.get("referrers") or []:
        if not isinstance(item, dict):
            continue
        dims = item.get("dimensions") or {}
        host = str(dims.get("refererHost") or "").strip() or "(direct)"
        ref_rows.append(
            TrafficRow(
                label=host,
                page_views=_int_val(item.get("count")),
                visits=_visits(item),
            )
        )

    return TrafficSnapshot(
        days=days,
        start_iso=start_iso,
        end_iso=end_iso,
        fetched_at_ms=now_ms(),
        total_page_views=total_pv,
        total_visits=total_visits,
        daily=tuple(daily_rows),
        top_paths=tuple(path_rows),
        top_referrers=tuple(ref_rows),
    )


async def _fetch_cloudflare_traffic(runtime: AppRuntime, days: int) -> TrafficSnapshot:
    cfg = runtime.settings
    token = cfg.cf_analytics_api_token.get_secret_value().strip()
    now_dt = datetime.now(UTC).replace(microsecond=0)
    start_dt = now_dt - timedelta(days=days)
    start_iso = start_dt.isoformat().replace("+00:00", "Z")
    end_iso = now_dt.isoformat().replace("+00:00", "Z")

    body = {
        "query": _TRAFFIC_QUERY,
        "variables": {
            "accountTag": cfg.cf_account_id,
            "siteTag": cfg.cf_web_analytics_site_tag,
            "start": start_iso,
            "end": end_iso,
        },
    }
    headers = {
        "Authorization": f"Bearer {token}",
        "Content-Type": "application/json",
    }
    async with httpx.AsyncClient(timeout=10.0) as client:
        resp = await client.post(CF_GRAPHQL_URL, json=body, headers=headers)
        if resp.status_code < 200 or resp.status_code >= 300:
            raise RuntimeError(f"Cloudflare GraphQL returned HTTP {resp.status_code}")
        data = resp.json()
    if not isinstance(data, dict):
        raise ValueError("Unexpected Cloudflare GraphQL response")
    return _parse_graphql_response(data, days=days, start_iso=start_iso, end_iso=end_iso)


async def get_web_traffic_snapshot(
    runtime: AppRuntime,
    *,
    days: int = 7,
) -> TrafficSnapshot | None:
    """Returns a cached Cloudflare Web Analytics snapshot, or None if not configured."""
    if not is_web_analytics_configured(runtime):
        return None
    normalized_days = 30 if days == 30 else 7
    cfg = runtime.settings
    ttl = cfg.cf_analytics_cache_ttl_seconds
    key = (cfg.cf_account_id, cfg.cf_web_analytics_site_tag, normalized_days)
    now = time.monotonic()

    entry = _CACHE.get(key)
    if entry is not None and (now - entry.fetched_monotonic) < ttl:
        return entry.snapshot

    async with _LOCK:
        now = time.monotonic()
        entry = _CACHE.get(key)
        if entry is not None and (now - entry.fetched_monotonic) < ttl:
            return entry.snapshot
        try:
            fresh = await _fetch_cloudflare_traffic(runtime, normalized_days)
        except Exception as exc:
            LOG.warning("Failed to fetch Cloudflare Web Analytics (%s)", type(exc).__name__)
            if entry is not None:
                # Back off for 60s before retrying while serving stale cached numbers.
                _CACHE[key] = _CacheEntry(entry.snapshot, now - ttl + 60.0)
                return replace(entry.snapshot, stale=True, error="Cloudflare API unavailable; showing cached data.")
            return TrafficSnapshot(
                days=normalized_days,
                start_iso="",
                end_iso="",
                fetched_at_ms=now_ms(),
                total_page_views=0,
                total_visits=0,
                daily=(),
                top_paths=(),
                top_referrers=(),
                stale=True,
                error="Cloudflare API unavailable.",
            )
        _CACHE[key] = _CacheEntry(fresh, now)
        return fresh
