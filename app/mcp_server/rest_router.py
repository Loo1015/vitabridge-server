from __future__ import annotations

import json
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from fastapi.responses import JSONResponse, PlainTextResponse
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.security import ReadPrincipal
from app.crypto import PayloadCipher
from app.mcp_server import queries
from app.mcp_server.demo_data import DEMO_PROJECT_LINKS, attach_demo_meta
from app.state import AppRuntime, get_read_query_context, get_runtime, require_read_principal

router = APIRouter(prefix="/v1/health", tags=["health-read"])


def _handle_value_error(exc: ValueError) -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_400_BAD_REQUEST,
        detail={"code": "invalid_query", "detail": str(exc)},
    )


@router.get("/guide", response_model=None)
async def health_api_guide(
    request: Request,
    format: Literal["markdown", "json"] = Query(default="markdown"),
    runtime: AppRuntime = Depends(get_runtime),
):
    """Public self-describing guide so AI assistants without MCP can call read-only REST APIs."""
    base = runtime.settings.public_base_url or str(request.base_url).rstrip("/")
    retention = runtime.settings.retention_days
    backfill_days = runtime.settings.backfill_retention_days
    endpoints = [
        {
            "method": "GET",
            "path": "/v1/health/overview",
            "mcp_tool": "get_health_overview",
            "params": "days=7, start_date=YYYY-MM-DD, end_date=YYYY-MM-DD, granularity=auto|day|week|month",
            "summary": "Rolling overview of steps, calories, HR, HRV, SpO2, stress, sleep, weight/body fat, and workouts.",
        },
        {
            "method": "GET",
            "path": "/v1/health/sleep",
            "mcp_tool": "get_sleep_analysis",
            "params": "days=14, start_date, end_date, include_naps=true, include_stages=false, granularity=auto|day|week|month",
            "summary": "Sleep sessions with stage durations (deep/light/REM/awake), awake count, naps, sleep HR stats, and optional stage timeline (`include_stages=true`).",
        },
        {
            "method": "GET",
            "path": "/v1/health/body-composition",
            "mcp_tool": "get_body_composition",
            "params": "days=30, start_date, end_date, granularity=auto|day|week|month",
            "summary": "Weigh-ins including calibrated/stabilized body fat %, lean mass, BMI, BMR, and range deltas.",
        },
        {
            "method": "GET",
            "path": "/v1/health/workouts",
            "mcp_tool": "get_workouts",
            "params": "days=14, start_date, end_date, category, limit=50, granularity=auto|day|week|month",
            "summary": "Exercise sessions (duration, kcal, HR, Z1-Z5 zones, distance/pace, coordinate-free km_splits, structured strength_exercises with drop-set parts, segments, optional notes, and opt-in simplified route_points).",
        },
        {
            "method": "GET",
            "path": "/v1/health/workouts/{record_key}/series",
            "mcp_tool": "get_workout_series",
            "params": "record_key (path, e.g. local:summary:99 or hc:uuid), max_points=360 (1..3600)",
            "summary": "On-demand high-frequency per-workout curves (t_sec, hr, pace_sec_per_km, altitude_m, cadence_spm) from the rolling 30-day live cache.",
        },
        {
            "method": "GET",
            "path": "/v1/health/intraday",
            "mcp_tool": "get_intraday_series",
            "params": "date=YYYY-MM-DD (default today), metric=hr|steps|stress|spo2 (default hr), resolution=1h|15m|5m|1m (default 15m)",
            "summary": "On-demand single-day intraday curve (bucketed avg/min/max or step sums; compact [minute_offset, value] pairs skipping nulls at 1m) from the rolling 30-day live cache.",
        },
        {
            "method": "GET",
            "path": "/v1/health/vitals",
            "mcp_tool": "get_vitals",
            "params": "metric=<name> (required), days=30, start_date, end_date, granularity=auto|day|week|month",
            "summary": "Single metric trend: steps, distance, active_kcal, total_kcal, active_minutes, resting_hr, avg_hr, hrv, spo2, stress, hydration, blood_pressure, blood_glucose, body_temperature, skin_temperature, respiratory_rate, vo2_max.",
        },
        {
            "method": "GET",
            "path": "/v1/health/events",
            "mcp_tool": "get_recent_events",
            "params": "cursor=<int>, since=<ISO-8601>, types=scale_weighed,morning_wakeup, limit=20",
            "summary": "Live event cursor feed (no backfill noise). Returns last 24h when cursor is omitted or expired.",
        },
        {
            "method": "GET",
            "path": "/v1/health/devices",
            "mcp_tool": "get_devices_status",
            "params": "(none)",
            "summary": "Latest paired wearable/scale snapshot (battery %, type, connection state; truncated address hash only).",
        },
    ]
    dashboard_endpoints = [
        {
            "method": "GET",
            "path": "/v1/dashboard/snapshot",
            "scope": "read-only (vb_mcp_xxx or account JWT)",
            "params": "days, start_date, end_date, intraday_date, intraday_metric=hr|steps|stress|spo2, intraday_resolution=1h|15m|5m|1m, include_sleep_stages=true",
            "summary": "Single-roundtrip aggregated Web Dashboard snapshot (account quota, layout state, pins, overview, sleep, body composition, workouts, intraday, devices, events).",
        },
        {
            "method": "GET",
            "path": "/v1/dashboard/intraday",
            "scope": "read-only (vb_mcp_xxx or account JWT)",
            "params": "date=YYYY-MM-DD, metric=hr|steps|stress|spo2, resolution=1h|15m|5m|1m",
            "summary": "Lightweight single-day intraday curve query for the Web Dashboard without reloading the full snapshot.",
        },
        {
            "method": "GET",
            "path": "/v1/dashboard/workouts/{record_key}/series",
            "scope": "read-only (vb_mcp_xxx or account JWT)",
            "params": "record_key (path), max_points=360",
            "summary": "Lightweight high-frequency per-workout curve query for both account JWT and vb_mcp_xxx dashboard sessions.",
        },
        {
            "method": "PATCH",
            "path": "/v1/dashboard/state",
            "scope": "dashboard-write (account JWT or vb_mcp_xxx with can_write_dashboard=true)",
            "params": "JSON body: title, default_days, focus_metric, intraday_metric, intraday_resolution, visible_widgets, widget_order, targets, banner",
            "summary": "Programmatically customize Web Dashboard layout, visible widgets, active range, focus metric, targets, or top status banner.",
        },
        {
            "method": "POST",
            "path": "/v1/dashboard/pins",
            "scope": "dashboard-write (account JWT or vb_mcp_xxx with can_write_dashboard=true)",
            "params": "JSON body: id (optional idempotent slug), title, body, tone=info|good|warn|accent, metric, value_label, source_label, ttl_hours",
            "summary": "Pin or update an AI insight / recovery card at the top of the user's Web Dashboard.",
        },
        {
            "method": "DELETE",
            "path": "/v1/dashboard/pins/{pin_id}",
            "scope": "dashboard-write (account JWT or vb_mcp_xxx with can_write_dashboard=true)",
            "params": "pin_id (path)",
            "summary": "Unpin a specific card from the Web Dashboard.",
        },
    ]
    demo_token = runtime.settings.demo_mcp_token
    if format == "json":
        body: dict[str, object] = {
            "service": "vitabridge-server",
            "version": "0.1.0",
            "auth": {
                "type": "bearer",
                "header": "Authorization: Bearer vb_mcp_<token>",
                "scope": "read-only (optional opt-in can_write_dashboard for /v1/dashboard/*)",
            },
            "mcp_endpoint": f"{base}/mcp",
            "rest_base_url": f"{base}/v1/health",
            "dashboard_base_url": f"{base}/v1/dashboard",
            "openapi_url": f"{base}/openapi.json",
            "cache_policy": {
                "live_retention_days": retention,
                "backfill_retention_days": backfill_days,
                "auto_granularity": {
                    "1_to_90_days": "day",
                    "91_to_365_days": "week",
                    "over_365_days": "month",
                },
                "privacy": (
                    "Identity/comms PII and real Bluetooth MAC addresses are never stored. "
                    "Free-text workout notes and simplified GPS route_points (<=300 pts, "
                    "200m endpoint privacy trim) are opt-in and off by default. High-resolution "
                    "intraday and workout curves are cached only inside the rolling live window."
                ),
            },
            "endpoints": endpoints,
            "dashboard_endpoints": dashboard_endpoints,
        }
        if demo_token:
            body["demo"] = {
                "enabled": True,
                "token": demo_token,
                "header": f"Authorization: Bearer {demo_token}",
                "mcp_url": f"{base}/mcp",
                "rest_base_url": f"{base}/v1/health",
                "dashboard_base_url": f"{base}/v1/dashboard",
                "scope": "strictly read-only synthetic sample data (refreshed daily in UTC)",
                "rate_limits": {
                    "per_ip_per_minute": runtime.settings.demo_rate_limit_per_minute,
                    "global_per_minute": runtime.settings.demo_global_rate_limit_per_minute,
                },
                "mcp_client_config": {
                    "mcpServers": {
                        "vitabridge-demo": {
                            "type": "http",
                            "url": f"{base}/mcp",
                            "headers": {
                                "Authorization": f"Bearer {demo_token}",
                            },
                        }
                    }
                },
                "project_links": dict(DEMO_PROJECT_LINKS),
            }
        return JSONResponse(body)

    lines = [
        "# VitaBridge Read-Only Health API & MCP Guide",
        "",
        f"- **Remote MCP (Streamable HTTP)**: `{base}/mcp`",
        f"- **REST Base URL**: `{base}/v1/health`",
        f"- **Dashboard Control Base URL**: `{base}/v1/dashboard`",
        "- **Authentication**: `Authorization: Bearer vb_mcp_<your-read-only-token>` (health data is strictly read-only; optionally enable `can_write_dashboard` on a key to let an AI agent pin insight cards or update `/v1/dashboard/*` layout without touching health records).",
        f"- **Cache Policy**: Rolling `{retention}`-day live hot cache; on-demand historical backfills stay cached for `{backfill_days}` days. Phone local DB is the sole source of truth.",
        "- **Auto Downsampling (`granularity=auto`)**: `<=90d` -> `day`, `91-365d` -> `week`, `>365d` -> `month`.",
        "- **Always check `meta.truncated`, `meta.available_from`, `meta.cursor_expired`, and `meta.hint`** before concluding data is missing.",
        "- **Privacy**: Keep the user's token in a secure local store / `.env`. Do not dump raw health records into conversational memory.",
        "",
        "## Endpoints",
        "",
    ]
    for ep in endpoints:
        lines.append(
            f"- `{ep['method']} {ep['path']}` (MCP: `{ep['mcp_tool']}`) — {ep['summary']} Params: `{ep['params']}`"
        )
    lines.extend(["", "## Programmable Dashboard Control API (Optional)", ""])
    for dep in dashboard_endpoints:
        lines.append(
            f"- `{dep['method']} {dep['path']}` (`{dep['scope']}`) — {dep['summary']} Params: `{dep['params']}`"
        )
    lines.extend(
        [
            "",
            "## Quick Connectivity Check",
            "```bash",
            f'curl -sS -H "Authorization: Bearer $VITABRIDGE_MCP_TOKEN" "{base}/v1/health/overview?days=7"',
            "```",
            "",
            "## Event Polling (for morning wakeup / weigh-in check-ins)",
            "Save `next_cursor` returned by `GET /v1/health/events` and pass `?cursor=<next_cursor>` on the next run. If `events` is empty, exit silently without wasting LLM tokens.",
        ]
    )
    if demo_token:
        demo_cfg = json.dumps(
            {
                "mcpServers": {
                    "vitabridge-demo": {
                        "type": "http",
                        "url": f"{base}/mcp",
                        "headers": {"Authorization": f"Bearer {demo_token}"},
                    }
                }
            },
            indent=2,
        )
        lines.extend(
            [
                "",
                "## Public Read-Only Demo Key",
                "",
                "Try all 9 MCP tools, `/v1/health/*` REST routes, and read-only `/v1/dashboard/*` views with synthetic 30-day sample data (refreshed daily in UTC):",
                f"- **Demo Bearer Token**: `{demo_token}`",
                f"- **MCP Endpoint**: `{base}/mcp`",
                f"- **Website**: {DEMO_PROJECT_LINKS['website']}",
                f"- **GitHub**: {DEMO_PROJECT_LINKS['github']}",
                "",
                "```json",
                demo_cfg,
                "```",
                "",
                "```bash",
                f'curl -sS -H "Authorization: Bearer {demo_token}" "{base}/v1/health/overview?days=7"',
                "```",
            ]
        )
    return PlainTextResponse("\n".join(lines), media_type="text/markdown; charset=utf-8")


@router.get("/overview")
async def rest_overview(
    days: int = Query(default=7, ge=1, le=3650),
    start_date: str | None = Query(default=None),
    end_date: str | None = Query(default=None),
    granularity: queries.Granularity = Query(default="auto"),
    principal: ReadPrincipal = Depends(require_read_principal),
    runtime: AppRuntime = Depends(get_runtime),
    ctx: tuple[AsyncSession, PayloadCipher] = Depends(get_read_query_context),
) -> dict:
    session, cipher = ctx
    try:
        result = await queries.get_health_overview(
            session=session,
            settings=runtime.settings,
            cipher=cipher,
            account_id=principal.account_id,
            days=days,
            start_date=start_date,
            end_date=end_date,
            granularity=granularity,
        )
        return attach_demo_meta(result, principal.is_demo)
    except ValueError as exc:
        raise _handle_value_error(exc) from exc


@router.get("/sleep")
async def rest_sleep(
    days: int = Query(default=14, ge=1, le=3650),
    start_date: str | None = Query(default=None),
    end_date: str | None = Query(default=None),
    include_naps: bool = Query(default=True),
    include_stages: bool = Query(default=False),
    granularity: queries.Granularity = Query(default="auto"),
    principal: ReadPrincipal = Depends(require_read_principal),
    runtime: AppRuntime = Depends(get_runtime),
    ctx: tuple[AsyncSession, PayloadCipher] = Depends(get_read_query_context),
) -> dict:
    session, cipher = ctx
    try:
        result = await queries.get_sleep_analysis(
            session=session,
            settings=runtime.settings,
            cipher=cipher,
            account_id=principal.account_id,
            days=days,
            start_date=start_date,
            end_date=end_date,
            include_naps=include_naps,
            include_stages=include_stages,
            granularity=granularity,
        )
        return attach_demo_meta(result, principal.is_demo)
    except ValueError as exc:
        raise _handle_value_error(exc) from exc


@router.get("/body-composition")
async def rest_body_composition(
    days: int = Query(default=30, ge=1, le=3650),
    start_date: str | None = Query(default=None),
    end_date: str | None = Query(default=None),
    granularity: queries.Granularity = Query(default="auto"),
    principal: ReadPrincipal = Depends(require_read_principal),
    runtime: AppRuntime = Depends(get_runtime),
    ctx: tuple[AsyncSession, PayloadCipher] = Depends(get_read_query_context),
) -> dict:
    session, cipher = ctx
    try:
        result = await queries.get_body_composition(
            session=session,
            settings=runtime.settings,
            cipher=cipher,
            account_id=principal.account_id,
            days=days,
            start_date=start_date,
            end_date=end_date,
            granularity=granularity,
        )
        return attach_demo_meta(result, principal.is_demo)
    except ValueError as exc:
        raise _handle_value_error(exc) from exc


@router.get("/workouts")
async def rest_workouts(
    days: int = Query(default=14, ge=1, le=3650),
    start_date: str | None = Query(default=None),
    end_date: str | None = Query(default=None),
    category: str | None = Query(default=None, max_length=64),
    limit: int = Query(default=50, ge=1, le=200),
    granularity: queries.Granularity = Query(default="auto"),
    principal: ReadPrincipal = Depends(require_read_principal),
    runtime: AppRuntime = Depends(get_runtime),
    ctx: tuple[AsyncSession, PayloadCipher] = Depends(get_read_query_context),
) -> dict:
    session, cipher = ctx
    try:
        result = await queries.get_workouts(
            session=session,
            settings=runtime.settings,
            cipher=cipher,
            account_id=principal.account_id,
            days=days,
            start_date=start_date,
            end_date=end_date,
            category=category,
            limit=limit,
            granularity=granularity,
        )
        return attach_demo_meta(result, principal.is_demo)
    except ValueError as exc:
        raise _handle_value_error(exc) from exc


@router.get("/workouts/{record_key:path}/series")
async def rest_workout_series(
    record_key: str,
    max_points: int = Query(default=360, ge=1, le=3600),
    principal: ReadPrincipal = Depends(require_read_principal),
    runtime: AppRuntime = Depends(get_runtime),
    ctx: tuple[AsyncSession, PayloadCipher] = Depends(get_read_query_context),
) -> dict:
    session, cipher = ctx
    try:
        result = await queries.get_workout_series(
            session=session,
            settings=runtime.settings,
            cipher=cipher,
            account_id=principal.account_id,
            record_key=record_key,
            max_points=max_points,
        )
        return attach_demo_meta(result, principal.is_demo)
    except ValueError as exc:
        raise _handle_value_error(exc) from exc


@router.get("/intraday")
async def rest_intraday(
    date: str | None = Query(default=None, description="Local calendar date (YYYY-MM-DD)"),
    metric: queries.IntradayMetric = Query(default="hr"),
    resolution: queries.IntradayResolution = Query(default="15m"),
    principal: ReadPrincipal = Depends(require_read_principal),
    runtime: AppRuntime = Depends(get_runtime),
    ctx: tuple[AsyncSession, PayloadCipher] = Depends(get_read_query_context),
) -> dict:
    session, cipher = ctx
    try:
        result = await queries.get_intraday_series(
            session=session,
            settings=runtime.settings,
            cipher=cipher,
            account_id=principal.account_id,
            date_str=date,
            metric=metric,
            resolution=resolution,
        )
        return attach_demo_meta(result, principal.is_demo)
    except ValueError as exc:
        raise _handle_value_error(exc) from exc


@router.get("/vitals")
async def rest_vitals(
    metric: str = Query(min_length=1, max_length=48),
    days: int = Query(default=30, ge=1, le=3650),
    start_date: str | None = Query(default=None),
    end_date: str | None = Query(default=None),
    granularity: queries.Granularity = Query(default="auto"),
    principal: ReadPrincipal = Depends(require_read_principal),
    runtime: AppRuntime = Depends(get_runtime),
    ctx: tuple[AsyncSession, PayloadCipher] = Depends(get_read_query_context),
) -> dict:
    session, cipher = ctx
    try:
        result = await queries.get_vitals(
            session=session,
            settings=runtime.settings,
            cipher=cipher,
            account_id=principal.account_id,
            metric=metric,
            days=days,
            start_date=start_date,
            end_date=end_date,
            granularity=granularity,
        )
        return attach_demo_meta(result, principal.is_demo)
    except ValueError as exc:
        raise _handle_value_error(exc) from exc


@router.get("/events")
async def rest_events(
    cursor: int | None = Query(default=None, ge=0),
    since: str | None = Query(default=None, max_length=64),
    types: str | None = Query(default=None, max_length=256),
    limit: int = Query(default=20, ge=1, le=100),
    principal: ReadPrincipal = Depends(require_read_principal),
    runtime: AppRuntime = Depends(get_runtime),
    ctx: tuple[AsyncSession, PayloadCipher] = Depends(get_read_query_context),
) -> dict:
    session, cipher = ctx
    type_list = [t.strip() for t in types.split(",") if t.strip()] if types else None
    try:
        result = await queries.get_recent_events(
            session=session,
            settings=runtime.settings,
            cipher=cipher,
            account_id=principal.account_id,
            cursor=cursor,
            since=since,
            event_types=type_list,
            limit=limit,
        )
        return attach_demo_meta(result, principal.is_demo)
    except ValueError as exc:
        raise _handle_value_error(exc) from exc


@router.get("/devices")
async def rest_devices(
    principal: ReadPrincipal = Depends(require_read_principal),
    runtime: AppRuntime = Depends(get_runtime),
    ctx: tuple[AsyncSession, PayloadCipher] = Depends(get_read_query_context),
) -> dict:
    session, cipher = ctx
    result = await queries.get_devices_status(
        session=session,
        settings=runtime.settings,
        cipher=cipher,
        account_id=principal.account_id,
    )
    return attach_demo_meta(result, principal.is_demo)
