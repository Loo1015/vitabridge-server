from __future__ import annotations

from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from fastapi.responses import JSONResponse, PlainTextResponse
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.security import ReadPrincipal
from app.mcp_server import queries
from app.state import AppRuntime, get_db_session, get_runtime, require_read_principal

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
            "params": "days=14, start_date, end_date, include_naps=true, granularity=auto|day|week|month",
            "summary": "Sleep sessions with stage durations (deep/light/REM/awake), awake count, naps, and sleep HR stats.",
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
            "summary": "Exercise sessions (duration, kcal, HR, Z1-Z5 zones, distance/pace, segments, optional notes — never GPS routes).",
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
    if format == "json":
        return JSONResponse(
            {
                "service": "vitabridge-server",
                "version": "0.1.0",
                "auth": {
                    "type": "bearer",
                    "header": "Authorization: Bearer vb_mcp_<token>",
                    "scope": "read-only",
                },
                "mcp_endpoint": f"{base}/mcp",
                "rest_base_url": f"{base}/v1/health",
                "openapi_url": f"{base}/openapi.json",
                "cache_policy": {
                    "live_retention_days": retention,
                    "backfill_retention_days": backfill_days,
                    "auto_granularity": {
                        "1_to_90_days": "day",
                        "91_to_365_days": "week",
                        "over_365_days": "month",
                    },
                    "privacy": "GPS routes, raw minute/second sensor arrays, and real Bluetooth MAC addresses are never stored.",
                },
                "endpoints": endpoints,
            }
        )

    lines = [
        "# VitaBridge Read-Only Health API & MCP Guide",
        "",
        f"- **Remote MCP (Streamable HTTP)**: `{base}/mcp`",
        f"- **REST Base URL**: `{base}/v1/health`",
        "- **Authentication**: `Authorization: Bearer vb_mcp_<your-read-only-token>` (read-only; never share mobile sync JWTs).",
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
    return PlainTextResponse("\n".join(lines), media_type="text/markdown; charset=utf-8")


@router.get("/overview")
async def rest_overview(
    days: int = Query(default=7, ge=1, le=3650),
    start_date: str | None = Query(default=None),
    end_date: str | None = Query(default=None),
    granularity: queries.Granularity = Query(default="auto"),
    principal: ReadPrincipal = Depends(require_read_principal),
    runtime: AppRuntime = Depends(get_runtime),
    session: AsyncSession = Depends(get_db_session),
) -> dict:
    try:
        return await queries.get_health_overview(
            session=session,
            settings=runtime.settings,
            cipher=runtime.cipher,
            account_id=principal.account_id,
            days=days,
            start_date=start_date,
            end_date=end_date,
            granularity=granularity,
        )
    except ValueError as exc:
        raise _handle_value_error(exc) from exc


@router.get("/sleep")
async def rest_sleep(
    days: int = Query(default=14, ge=1, le=3650),
    start_date: str | None = Query(default=None),
    end_date: str | None = Query(default=None),
    include_naps: bool = Query(default=True),
    granularity: queries.Granularity = Query(default="auto"),
    principal: ReadPrincipal = Depends(require_read_principal),
    runtime: AppRuntime = Depends(get_runtime),
    session: AsyncSession = Depends(get_db_session),
) -> dict:
    try:
        return await queries.get_sleep_analysis(
            session=session,
            settings=runtime.settings,
            cipher=runtime.cipher,
            account_id=principal.account_id,
            days=days,
            start_date=start_date,
            end_date=end_date,
            include_naps=include_naps,
            granularity=granularity,
        )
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
    session: AsyncSession = Depends(get_db_session),
) -> dict:
    try:
        return await queries.get_body_composition(
            session=session,
            settings=runtime.settings,
            cipher=runtime.cipher,
            account_id=principal.account_id,
            days=days,
            start_date=start_date,
            end_date=end_date,
            granularity=granularity,
        )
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
    session: AsyncSession = Depends(get_db_session),
) -> dict:
    try:
        return await queries.get_workouts(
            session=session,
            settings=runtime.settings,
            cipher=runtime.cipher,
            account_id=principal.account_id,
            days=days,
            start_date=start_date,
            end_date=end_date,
            category=category,
            limit=limit,
            granularity=granularity,
        )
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
    session: AsyncSession = Depends(get_db_session),
) -> dict:
    try:
        return await queries.get_vitals(
            session=session,
            settings=runtime.settings,
            cipher=runtime.cipher,
            account_id=principal.account_id,
            metric=metric,
            days=days,
            start_date=start_date,
            end_date=end_date,
            granularity=granularity,
        )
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
    session: AsyncSession = Depends(get_db_session),
) -> dict:
    type_list = [t.strip() for t in types.split(",") if t.strip()] if types else None
    try:
        return await queries.get_recent_events(
            session=session,
            settings=runtime.settings,
            cipher=runtime.cipher,
            account_id=principal.account_id,
            cursor=cursor,
            since=since,
            event_types=type_list,
            limit=limit,
        )
    except ValueError as exc:
        raise _handle_value_error(exc) from exc


@router.get("/devices")
async def rest_devices(
    principal: ReadPrincipal = Depends(require_read_principal),
    runtime: AppRuntime = Depends(get_runtime),
    session: AsyncSession = Depends(get_db_session),
) -> dict:
    return await queries.get_devices_status(
        session=session,
        settings=runtime.settings,
        cipher=runtime.cipher,
        account_id=principal.account_id,
    )
