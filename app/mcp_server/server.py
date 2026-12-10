from __future__ import annotations

import contextvars
import json
from typing import Any
from urllib.parse import parse_qs

from mcp.server.mcpserver import MCPServer
from mcp.server.transport_security import TransportSecuritySettings
from mcp.types import ToolAnnotations
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Receive, Scope, Send

from app.auth.security import MCP_TOKEN_PREFIX, ReadPrincipal, extract_bearer_token
from app.mcp_server import queries
from app.state import AppRuntime, resolve_read_token

_current_principal: contextvars.ContextVar[ReadPrincipal | None] = contextvars.ContextVar(
    "vitabridge_mcp_principal", default=None
)


def _require_context_principal() -> ReadPrincipal:
    principal = _current_principal.get()
    if principal is None:
        raise PermissionError("Unauthorized MCP invocation.")
    return principal


def _to_json_text(data: dict[str, Any]) -> str:
    return json.dumps(data, ensure_ascii=False, separators=(",", ":"), allow_nan=False)


def build_mcp_server(runtime: AppRuntime) -> MCPServer:
    """Builds a stateless, strictly read-only MCPServer (mcp SDK v2.x) sharing `queries.py`."""
    mcp = MCPServer(
        name="vitabridge-health",
        title="VitaBridge Health Data (Read-Only)",
        description=(
            "Read-only personal health hot-cache from VitaBridge. Always check `meta.truncated`, "
            "`meta.available_from`, `meta.cursor_expired`, and `meta.hint` before concluding data "
            "is missing."
        ),
        version="0.1.0",
    )

    @mcp.tool(
        name="get_health_overview",
        description=(
            "Get a daily/weekly/monthly health overview (steps, distance, calories, active "
            "minutes, resting/avg/min/max HR, HRV, SpO2, stress, sleep, weight/body fat, and "
            "workout counts). Uses granularity='auto' by default (<=90d day, 91-365d week, "
            ">365d month)."
        ),
        annotations=ToolAnnotations(
            readOnlyHint=True,
            destructiveHint=False,
            idempotentHint=True,
            openWorldHint=False,
        ),
    )
    async def get_health_overview(
        days: int = 7,
        start_date: str | None = None,
        end_date: str | None = None,
        granularity: queries.Granularity = "auto",
    ) -> str:
        principal = _require_context_principal()
        async with runtime.db.session_factory() as session:
            result = await queries.get_health_overview(
                session=session,
                settings=runtime.settings,
                cipher=runtime.cipher,
                account_id=principal.account_id,
                days=days,
                start_date=start_date,
                end_date=end_date,
                granularity=granularity,
            )
        return _to_json_text(result)

    @mcp.tool(
        name="get_sleep_analysis",
        description=(
            "Get sleep sessions or rolled-up sleep trends including deep/light/REM/awake minutes, "
            "awake count, naps (is_nap), sleep score, and sleep heart-rate statistics. Pass "
            "`include_stages=true` only when you need the per-night stage timeline array."
        ),
        annotations=ToolAnnotations(
            readOnlyHint=True,
            destructiveHint=False,
            idempotentHint=True,
            openWorldHint=False,
        ),
    )
    async def get_sleep_analysis(
        days: int = 14,
        start_date: str | None = None,
        end_date: str | None = None,
        include_naps: bool = True,
        include_stages: bool = False,
        granularity: queries.Granularity = "auto",
    ) -> str:
        principal = _require_context_principal()
        async with runtime.db.session_factory() as session:
            result = await queries.get_sleep_analysis(
                session=session,
                settings=runtime.settings,
                cipher=runtime.cipher,
                account_id=principal.account_id,
                days=days,
                start_date=start_date,
                end_date=end_date,
                include_naps=include_naps,
                include_stages=include_stages,
                granularity=granularity,
            )
        return _to_json_text(result)

    @mcp.tool(
        name="get_body_composition",
        description=(
            "Get smart-scale body composition measurements and trends: weight_kg, BMI, calibrated "
            "and stabilized body_fat_percent, lean_body_mass_kg, muscle/water/bone mass, BMR, and "
            "period deltas."
        ),
        annotations=ToolAnnotations(
            readOnlyHint=True,
            destructiveHint=False,
            idempotentHint=True,
            openWorldHint=False,
        ),
    )
    async def get_body_composition(
        days: int = 30,
        start_date: str | None = None,
        end_date: str | None = None,
        granularity: queries.Granularity = "auto",
    ) -> str:
        principal = _require_context_principal()
        async with runtime.db.session_factory() as session:
            result = await queries.get_body_composition(
                session=session,
                settings=runtime.settings,
                cipher=runtime.cipher,
                account_id=principal.account_id,
                days=days,
                start_date=start_date,
                end_date=end_date,
                granularity=granularity,
            )
        return _to_json_text(result)

    @mcp.tool(
        name="get_workouts",
        description=(
            "Get exercise sessions (or weekly/monthly workout rollups for >90 day spans) "
            "including category, duration, calories, HR stats, Z1-Z5 HR zone minutes, distance/"
            "pace, coordinate-free km_splits, structured strength_exercises (with drop-set parts), "
            "segments, optional notes, and opt-in simplified route_points (<=300 pts)."
        ),
        annotations=ToolAnnotations(
            readOnlyHint=True,
            destructiveHint=False,
            idempotentHint=True,
            openWorldHint=False,
        ),
    )
    async def get_workouts(
        days: int = 14,
        start_date: str | None = None,
        end_date: str | None = None,
        category: str | None = None,
        limit: int = 50,
        granularity: queries.Granularity = "auto",
    ) -> str:
        principal = _require_context_principal()
        async with runtime.db.session_factory() as session:
            result = await queries.get_workouts(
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
        return _to_json_text(result)

    @mcp.tool(
        name="get_vitals",
        description=(
            "Get a single metric series (steps, distance, active_kcal, total_kcal, active_minutes, "
            "resting_hr, avg_hr, hrv, spo2, stress, hydration, blood_pressure, blood_glucose, "
            "body_temperature, skin_temperature, respiratory_rate, vo2_max) with auto downsampling."
        ),
        annotations=ToolAnnotations(
            readOnlyHint=True,
            destructiveHint=False,
            idempotentHint=True,
            openWorldHint=False,
        ),
    )
    async def get_vitals(
        metric: str,
        days: int = 30,
        start_date: str | None = None,
        end_date: str | None = None,
        granularity: queries.Granularity = "auto",
    ) -> str:
        principal = _require_context_principal()
        async with runtime.db.session_factory() as session:
            result = await queries.get_vitals(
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
        return _to_json_text(result)

    @mcp.tool(
        name="get_recent_events",
        description=(
            "Poll live events (scale_weighed, morning_wakeup, device_synced, test_ping) using "
            "`cursor` and `next_cursor`. Backfill records never create events. When `cursor` is "
            "omitted or expired, returns only events from the last 24 hours."
        ),
        annotations=ToolAnnotations(
            readOnlyHint=True,
            destructiveHint=False,
            idempotentHint=True,
            openWorldHint=False,
        ),
    )
    async def get_recent_events(
        cursor: int | None = None,
        since: str | None = None,
        types: str | None = None,
        limit: int = 20,
    ) -> str:
        principal = _require_context_principal()
        type_list = [t.strip() for t in types.split(",") if t.strip()] if types else None
        async with runtime.db.session_factory() as session:
            result = await queries.get_recent_events(
                session=session,
                settings=runtime.settings,
                cipher=runtime.cipher,
                account_id=principal.account_id,
                cursor=cursor,
                since=since,
                event_types=type_list,
                limit=limit,
            )
        return _to_json_text(result)

    @mcp.tool(
        name="get_devices_status",
        description=(
            "Get latest paired wearable and smart-scale status snapshots (name, type, battery %, "
            "state). Contains only truncated address hashes, never raw Bluetooth MAC addresses."
        ),
        annotations=ToolAnnotations(
            readOnlyHint=True,
            destructiveHint=False,
            idempotentHint=True,
            openWorldHint=False,
        ),
    )
    async def get_devices_status() -> str:
        principal = _require_context_principal()
        async with runtime.db.session_factory() as session:
            result = await queries.get_devices_status(
                session=session,
                settings=runtime.settings,
                cipher=runtime.cipher,
                account_id=principal.account_id,
            )
        return _to_json_text(result)

    @mcp.tool(
        name="get_intraday_series",
        description=(
            "Get on-demand single-day intraday curve (`hr`, `steps`, `stress`, or `spo2`) from "
            "the rolling 30-day live hot cache. Defaults to `resolution='15m'` (bucketed avg/min/"
            "max or step sums); pass `resolution='1m'` for compact `[minute_offset, value]` pairs "
            "skipping nulls."
        ),
        annotations=ToolAnnotations(
            readOnlyHint=True,
            destructiveHint=False,
            idempotentHint=True,
            openWorldHint=False,
        ),
    )
    async def get_intraday_series(
        date: str | None = None,
        metric: queries.IntradayMetric = "hr",
        resolution: queries.IntradayResolution = "15m",
    ) -> str:
        principal = _require_context_principal()
        async with runtime.db.session_factory() as session:
            result = await queries.get_intraday_series(
                session=session,
                settings=runtime.settings,
                cipher=runtime.cipher,
                account_id=principal.account_id,
                date_str=date,
                metric=metric,
                resolution=resolution,
            )
        return _to_json_text(result)

    @mcp.tool(
        name="get_workout_series",
        description=(
            "Get on-demand high-frequency per-workout curves (`t_sec`, `hr`, `pace_sec_per_km`, "
            "`altitude_m`, `cadence_spm`) for a specific `record_key` returned by `get_workouts` "
            "(available for the rolling 30-day live cache). Defaults to `max_points=360` "
            "(up to 3600 for full resolution)."
        ),
        annotations=ToolAnnotations(
            readOnlyHint=True,
            destructiveHint=False,
            idempotentHint=True,
            openWorldHint=False,
        ),
    )
    async def get_workout_series(
        record_key: str,
        max_points: int = 360,
    ) -> str:
        principal = _require_context_principal()
        async with runtime.db.session_factory() as session:
            result = await queries.get_workout_series(
                session=session,
                settings=runtime.settings,
                cipher=runtime.cipher,
                account_id=principal.account_id,
                record_key=record_key,
                max_points=max_points,
            )
        return _to_json_text(result)

    return mcp


class McpBearerAuthMiddleware:
    """ASGI wrapper guarding the mounted Streamable HTTP `/mcp` app with `vb_mcp_xxx`."""

    def __init__(self, app: ASGIApp, runtime: AppRuntime) -> None:
        self._app = app
        self._runtime = runtime

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self._app(scope, receive, send)
            return

        headers = {k.decode("latin1").lower(): v.decode("latin1") for k, v in scope.get("headers", [])}
        raw_token = extract_bearer_token(headers.get("authorization"))
        if raw_token is None and self._runtime.settings.allow_query_token:
            qs = parse_qs(scope.get("query_string", b"").decode("latin1"))
            cand = (qs.get("token") or [""])[0].strip()
            if cand:
                raw_token = cand

        if not raw_token:
            resp = JSONResponse(
                {"code": "missing_token", "detail": "Missing Authorization: Bearer vb_mcp_xxx."},
                status_code=401,
            )
            await resp(scope, receive, send)
            return

        if not raw_token.startswith(MCP_TOKEN_PREFIX):
            resp = JSONResponse(
                {
                    "code": "wrong_token_scope",
                    "detail": "MCP endpoint requires a read-only vb_mcp_xxx token.",
                },
                status_code=403,
            )
            await resp(scope, receive, send)
            return

        async with self._runtime.db.session_factory() as session:
            principal = await resolve_read_token(raw_token, session)

        if principal is None:
            resp = JSONResponse(
                {"code": "invalid_mcp_token", "detail": "Read-only token is invalid or revoked."},
                status_code=401,
            )
            await resp(scope, receive, send)
            return

        token_ctx = _current_principal.set(principal)
        try:
            await self._app(scope, receive, send)
        finally:
            _current_principal.reset(token_ctx)


def build_mcp_asgi_app(mcp: MCPServer, runtime: AppRuntime) -> ASGIApp:
    allowed_hosts = runtime.settings.parsed_mcp_allowed_hosts()
    transport_security = (
        TransportSecuritySettings(enable_dns_rebinding_protection=True, allowed_hosts=allowed_hosts)
        if allowed_hosts
        else TransportSecuritySettings(enable_dns_rebinding_protection=False)
    )
    # beta.1 strictly uses stateless JSON responses (no long-lived SSE / WebSocket streams).
    inner = mcp.streamable_http_app(
        streamable_http_path="/",
        json_response=True,
        stateless_http=True,
        transport_security=transport_security,
    )
    return McpBearerAuthMiddleware(inner, runtime)
