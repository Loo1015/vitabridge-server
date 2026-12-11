from __future__ import annotations

import secrets
from datetime import UTC, datetime, timedelta
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, status
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import delete, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.security import DashboardPrincipal, mask_email, now_ms
from app.crypto import PayloadCipher, dashboard_aad, email_aad
from app.db.models import Account, DashboardState, HealthRecord, McpToken
from app.mcp_server import queries
from app.mcp_server.demo_data import attach_demo_meta
from app.state import (
    AppRuntime,
    get_dashboard_read_context,
    get_db_session,
    get_runtime,
    require_dashboard_read_principal,
    require_dashboard_write_principal,
)

router = APIRouter(prefix="/v1/dashboard", tags=["dashboard"])

ALLOWED_WIDGETS: tuple[str, ...] = (
    "overview",
    "intraday",
    "sleep",
    "body",
    "workouts",
    "devices",
    "events",
)
ALLOWED_FOCUS_METRICS: frozenset[str] = frozenset(
    {
        "steps",
        "resting_hr",
        "hrv",
        "sleep",
        "weight",
        "body_fat",
        "spo2",
        "stress",
        "active_kcal",
    }
)
DashboardTone = Literal["info", "good", "warn", "accent"]
MAX_DASHBOARD_PINS = 20


def _iso_utc(epoch_ms: int | None) -> str | None:
    if epoch_ms is None:
        return None
    return datetime.fromtimestamp(epoch_ms / 1000.0, tz=UTC).isoformat()


def _parse_iso_ms(value: str | None) -> int | None:
    if not value or not isinstance(value, str):
        return None
    text = value.strip()
    if not text:
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return int(dt.timestamp() * 1000)


class DashboardTargets(BaseModel):
    daily_steps: int = Field(default=8000, ge=500, le=100_000)
    sleep_minutes: int = Field(default=450, ge=120, le=960)
    weight_kg: float | None = Field(default=None, ge=20.0, le=350.0)
    body_fat_percent: float | None = Field(default=None, ge=2.0, le=75.0)
    resting_hr_max: int | None = Field(default=None, ge=30, le=140)


class DashboardBanner(BaseModel):
    title: str = Field(default="", max_length=120)
    body: str = Field(default="", max_length=600)
    tone: DashboardTone = "info"
    updated_by: str = Field(default="", max_length=80)

    @field_validator("title", "body", "updated_by")
    @classmethod
    def clean_str(cls, v: str) -> str:
        return (v or "").strip()


class DashboardPinItem(BaseModel):
    id: str = Field(min_length=1, max_length=64)
    title: str = Field(min_length=1, max_length=120)
    body: str = Field(default="", max_length=1000)
    tone: DashboardTone = "info"
    metric: str | None = Field(default=None, max_length=48)
    value_label: str | None = Field(default=None, max_length=64)
    source_label: str = Field(default="AI Agent", max_length=64)
    created_at: str
    expires_at: str | None = None


class DashboardPinUpsertRequest(BaseModel):
    id: str | None = Field(
        default=None,
        max_length=64,
        description="Optional stable pin ID (e.g. 'morning-brief') for idempotent agent upserts.",
    )
    title: str = Field(min_length=1, max_length=120)
    body: str = Field(default="", max_length=1000)
    tone: DashboardTone = "info"
    metric: str | None = Field(default=None, max_length=48)
    value_label: str | None = Field(default=None, max_length=64)
    source_label: str = Field(default="AI Agent", max_length=64)
    ttl_hours: int | None = Field(default=None, ge=1, le=720)

    @field_validator("id")
    @classmethod
    def clean_id(cls, v: str | None) -> str | None:
        if v is None:
            return None
        cleaned = "".join(ch for ch in v.strip() if ch.isalnum() or ch in ("-", "_", ":"))[:64]
        return cleaned or None

    @field_validator("title", "body", "source_label")
    @classmethod
    def clean_text(cls, v: str) -> str:
        return (v or "").strip()


class DashboardStatePatchRequest(BaseModel):
    title: str | None = Field(default=None, max_length=80)
    default_days: int | None = Field(default=None, ge=1, le=365)
    focus_metric: str | None = Field(default=None, max_length=32)
    intraday_metric: queries.IntradayMetric | None = None
    intraday_resolution: queries.IntradayResolution | None = None
    visible_widgets: list[str] | None = None
    widget_order: list[str] | None = None
    targets: DashboardTargets | None = None
    banner: DashboardBanner | None = None
    clear_banner: bool = False

    @field_validator("focus_metric")
    @classmethod
    def validate_focus(cls, v: str | None) -> str | None:
        if v is None:
            return None
        cleaned = v.strip().lower()
        if cleaned not in ALLOWED_FOCUS_METRICS:
            allowed = ", ".join(sorted(ALLOWED_FOCUS_METRICS))
            raise ValueError(f"Unsupported focus_metric '{v}'. Allowed: {allowed}")
        return cleaned

    @field_validator("visible_widgets")
    @classmethod
    def validate_visible_widgets(cls, v: list[str] | None) -> list[str] | None:
        if v is None:
            return None
        out: list[str] = []
        for raw in v:
            key = (raw or "").strip().lower()
            if key not in ALLOWED_WIDGETS:
                raise ValueError(f"Unsupported widget '{raw}'. Allowed: {', '.join(ALLOWED_WIDGETS)}")
            if key not in out:
                out.append(key)
        if not out:
            raise ValueError("visible_widgets must keep at least one widget visible.")
        return out

    @field_validator("widget_order")
    @classmethod
    def validate_widget_order(cls, v: list[str] | None) -> list[str] | None:
        if v is None:
            return None
        out: list[str] = []
        for raw in v:
            key = (raw or "").strip().lower()
            if key not in ALLOWED_WIDGETS:
                raise ValueError(f"Unsupported widget '{raw}'. Allowed: {', '.join(ALLOWED_WIDGETS)}")
            if key not in out:
                out.append(key)
        for missing in ALLOWED_WIDGETS:
            if missing not in out:
                out.append(missing)
        return out


class DashboardStateResponse(BaseModel):
    account_id: str
    auth_kind: str
    can_edit: bool
    title: str
    default_days: int
    focus_metric: str
    intraday_metric: queries.IntradayMetric
    intraday_resolution: queries.IntradayResolution
    visible_widgets: list[str]
    widget_order: list[str]
    targets: DashboardTargets
    banner: DashboardBanner | None = None
    pins: list[DashboardPinItem] = Field(default_factory=list)
    updated_at: str | None = None
    is_demo: bool = False


class DashboardAccountSummary(BaseModel):
    account_id: str
    email_masked: str | None = None
    auth_mode: str = "anonymous"
    auth_kind: str
    can_edit: bool
    timezone: str = "UTC"
    encryption_enabled: bool
    retention_days: int
    backfill_retention_days: int
    active_record_count: int
    max_records_per_account: int
    storage_bytes_used: int
    max_storage_bytes_per_account: int
    available_from: str | None = None
    available_to: str | None = None
    active_token_count: int = 0
    is_demo: bool = False


class DashboardSnapshotResponse(BaseModel):
    account: DashboardAccountSummary
    state: DashboardStateResponse
    overview: dict[str, Any]
    sleep: dict[str, Any]
    body_composition: dict[str, Any]
    workouts: dict[str, Any]
    intraday: dict[str, Any]
    devices: dict[str, Any]
    events: dict[str, Any]


def _default_state_dict() -> dict[str, Any]:
    return {
        "title": "VitaBridge Health Console",
        "default_days": 14,
        "focus_metric": "steps",
        "intraday_metric": "hr",
        "intraday_resolution": "15m",
        "visible_widgets": list(ALLOWED_WIDGETS),
        "widget_order": list(ALLOWED_WIDGETS),
        "targets": DashboardTargets().model_dump(),
        "banner": None,
        "pins": [],
    }


def _normalize_stored_state(raw: dict[str, Any], ts_ms: int) -> dict[str, Any]:
    base = _default_state_dict()
    title = str(raw.get("title") or base["title"]).strip()[:80] or base["title"]
    raw_days = raw.get("default_days")
    default_days = (
        max(1, min(int(raw_days), 365))
        if isinstance(raw_days, int) and not isinstance(raw_days, bool)
        else 14
    )
    focus = str(raw.get("focus_metric") or "steps").strip().lower()
    if focus not in ALLOWED_FOCUS_METRICS:
        focus = "steps"
    intr_metric = str(raw.get("intraday_metric") or "hr").strip().lower()
    if intr_metric not in ("hr", "steps", "stress", "spo2"):
        intr_metric = "hr"
    intr_res = str(raw.get("intraday_resolution") or "15m").strip().lower()
    if intr_res not in ("1h", "15m", "5m", "1m"):
        intr_res = "15m"

    vis_raw = raw.get("visible_widgets")
    vis: list[str] = []
    if isinstance(vis_raw, list):
        for item in vis_raw:
            k = str(item or "").strip().lower()
            if k in ALLOWED_WIDGETS and k not in vis:
                vis.append(k)
    if not vis:
        vis = list(ALLOWED_WIDGETS)

    ord_raw = raw.get("widget_order")
    order: list[str] = []
    if isinstance(ord_raw, list):
        for item in ord_raw:
            k = str(item or "").strip().lower()
            if k in ALLOWED_WIDGETS and k not in order:
                order.append(k)
    for k in ALLOWED_WIDGETS:
        if k not in order:
            order.append(k)

    targets_raw = raw.get("targets")
    try:
        targets = (
            DashboardTargets.model_validate(targets_raw).model_dump()
            if isinstance(targets_raw, dict)
            else base["targets"]
        )
    except Exception:
        targets = base["targets"]

    banner_raw = raw.get("banner")
    banner: dict[str, Any] | None = None
    if isinstance(banner_raw, dict) and (banner_raw.get("title") or banner_raw.get("body")):
        try:
            banner = DashboardBanner.model_validate(banner_raw).model_dump()
        except Exception:
            banner = None

    pins_out: list[dict[str, Any]] = []
    pins_raw = raw.get("pins")
    if isinstance(pins_raw, list):
        for p in pins_raw:
            if not isinstance(p, dict):
                continue
            exp_ms = _parse_iso_ms(p.get("expires_at"))
            if exp_ms is not None and exp_ms <= ts_ms:
                continue
            try:
                valid_pin = DashboardPinItem.model_validate(p).model_dump()
                pins_out.append(valid_pin)
            except Exception:
                continue
    pins_out = pins_out[:MAX_DASHBOARD_PINS]

    return {
        "title": title,
        "default_days": default_days,
        "focus_metric": focus,
        "intraday_metric": intr_metric,
        "intraday_resolution": intr_res,
        "visible_widgets": vis,
        "widget_order": order,
        "targets": targets,
        "banner": banner,
        "pins": pins_out,
    }


async def _load_state(
    session: AsyncSession,
    cipher: PayloadCipher,
    account_id: str,
    ts_ms: int,
) -> tuple[dict[str, Any], int | None]:
    row = await session.get(DashboardState, account_id)
    if row is None:
        return _default_state_dict(), None
    decoded = cipher.decode(row.payload_json, dashboard_aad(account_id))
    return _normalize_stored_state(decoded, ts_ms), row.updated_at


async def _save_state(
    session: AsyncSession,
    runtime: AppRuntime,
    account_id: str,
    state_dict: dict[str, Any],
    ts_ms: int,
) -> DashboardState:
    encoded = runtime.cipher.encode(state_dict, dashboard_aad(account_id))
    row = await session.get(DashboardState, account_id)
    if row is None:
        row = DashboardState(account_id=account_id, updated_at=ts_ms, payload_json=encoded)
        session.add(row)
    else:
        row.updated_at = ts_ms
        row.payload_json = encoded
    await session.commit()
    return row


def _to_state_response(
    principal: DashboardPrincipal,
    state_dict: dict[str, Any],
    updated_ms: int | None,
) -> DashboardStateResponse:
    return DashboardStateResponse(
        account_id=principal.account_id,
        auth_kind=principal.auth_kind,
        can_edit=principal.can_edit,
        title=state_dict["title"],
        default_days=state_dict["default_days"],
        focus_metric=state_dict["focus_metric"],
        intraday_metric=state_dict["intraday_metric"],
        intraday_resolution=state_dict["intraday_resolution"],
        visible_widgets=state_dict["visible_widgets"],
        widget_order=state_dict["widget_order"],
        targets=DashboardTargets.model_validate(state_dict["targets"]),
        banner=DashboardBanner.model_validate(state_dict["banner"])
        if state_dict.get("banner")
        else None,
        pins=[DashboardPinItem.model_validate(p) for p in state_dict.get("pins", [])],
        updated_at=_iso_utc(updated_ms),
        is_demo=principal.is_demo,
    )


def _decode_masked_email(runtime: AppRuntime, account: Account | None) -> str | None:
    if account is None or not account.email_encrypted:
        return None
    payload = runtime.cipher.decode(account.email_encrypted, email_aad(account.id))
    raw_email = payload.get("email")
    if isinstance(raw_email, str) and "@" in raw_email:
        return mask_email(raw_email)
    return None


@router.get("/state", response_model=DashboardStateResponse)
async def get_dashboard_state(
    principal: DashboardPrincipal = Depends(require_dashboard_read_principal),
    ctx: tuple[AsyncSession, PayloadCipher] = Depends(get_dashboard_read_context),
) -> DashboardStateResponse:
    session, cipher = ctx
    ts = now_ms()
    state_dict, updated_ms = await _load_state(session, cipher, principal.account_id, ts)
    return _to_state_response(principal, state_dict, updated_ms)


async def _apply_state_patch(
    body: DashboardStatePatchRequest,
    principal: DashboardPrincipal,
    runtime: AppRuntime,
    session: AsyncSession,
) -> DashboardStateResponse:
    ts = now_ms()
    state_dict, _ = await _load_state(session, runtime.cipher, principal.account_id, ts)
    if body.title is not None:
        cleaned_title = body.title.strip()[:80]
        state_dict["title"] = cleaned_title or "VitaBridge Health Console"
    if body.default_days is not None:
        state_dict["default_days"] = body.default_days
    if body.focus_metric is not None:
        state_dict["focus_metric"] = body.focus_metric
    if body.intraday_metric is not None:
        state_dict["intraday_metric"] = body.intraday_metric
    if body.intraday_resolution is not None:
        state_dict["intraday_resolution"] = body.intraday_resolution
    if body.visible_widgets is not None:
        state_dict["visible_widgets"] = body.visible_widgets
    if body.widget_order is not None:
        state_dict["widget_order"] = body.widget_order
    if body.targets is not None:
        state_dict["targets"] = body.targets.model_dump()
    if body.clear_banner:
        state_dict["banner"] = None
    elif body.banner is not None:
        if not body.banner.title and not body.banner.body:
            state_dict["banner"] = None
        else:
            banner_data = body.banner.model_dump()
            if not banner_data["updated_by"]:
                banner_data["updated_by"] = (
                    f"Key {principal.token_prefix}"
                    if principal.token_prefix
                    else "Account Owner"
                )
            state_dict["banner"] = banner_data

    normalized = _normalize_stored_state(state_dict, ts)
    row = await _save_state(session, runtime, principal.account_id, normalized, ts)
    return _to_state_response(principal, normalized, row.updated_at)


@router.put("/state", response_model=DashboardStateResponse)
async def put_dashboard_state(
    body: DashboardStatePatchRequest,
    principal: DashboardPrincipal = Depends(require_dashboard_write_principal),
    runtime: AppRuntime = Depends(get_runtime),
    session: AsyncSession = Depends(get_db_session),
) -> DashboardStateResponse:
    """Updates Web/API Dashboard layout, focus metric, targets, or banner."""
    return await _apply_state_patch(body, principal, runtime, session)


@router.patch("/state", response_model=DashboardStateResponse)
async def patch_dashboard_state(
    body: DashboardStatePatchRequest,
    principal: DashboardPrincipal = Depends(require_dashboard_write_principal),
    runtime: AppRuntime = Depends(get_runtime),
    session: AsyncSession = Depends(get_db_session),
) -> DashboardStateResponse:
    """Partially updates Web/API Dashboard layout, focus metric, targets, or banner."""
    return await _apply_state_patch(body, principal, runtime, session)


@router.delete("/state", response_model=DashboardStateResponse)
async def reset_dashboard_state(
    principal: DashboardPrincipal = Depends(require_dashboard_write_principal),
    session: AsyncSession = Depends(get_db_session),
) -> DashboardStateResponse:
    """Resets Dashboard configuration and clears all AI-pinned insight cards."""
    await session.execute(
        delete(DashboardState).where(DashboardState.account_id == principal.account_id)
    )
    await session.commit()
    return _to_state_response(principal, _default_state_dict(), None)


@router.post("/pins", response_model=DashboardStateResponse, status_code=status.HTTP_201_CREATED)
async def upsert_dashboard_pin(
    body: DashboardPinUpsertRequest,
    principal: DashboardPrincipal = Depends(require_dashboard_write_principal),
    runtime: AppRuntime = Depends(get_runtime),
    session: AsyncSession = Depends(get_db_session),
) -> DashboardStateResponse:
    """Pushes or updates an AI/API insight card pinned to the top of the user's Dashboard."""
    ts = now_ms()
    state_dict, _ = await _load_state(session, runtime.cipher, principal.account_id, ts)
    pin_id = body.id or f"pin_{secrets.token_hex(6)}"
    now_dt = datetime.fromtimestamp(ts / 1000.0, tz=UTC)
    expires_iso = (
        (now_dt + timedelta(hours=body.ttl_hours)).isoformat()
        if body.ttl_hours is not None
        else None
    )
    source_label = body.source_label or (
        f"API {principal.token_prefix}" if principal.token_prefix else "Dashboard"
    )
    new_pin = DashboardPinItem(
        id=pin_id,
        title=body.title,
        body=body.body,
        tone=body.tone,
        metric=body.metric.strip()[:48] if body.metric and body.metric.strip() else None,
        value_label=body.value_label.strip()[:64]
        if body.value_label and body.value_label.strip()
        else None,
        source_label=source_label[:64],
        created_at=now_dt.isoformat(),
        expires_at=expires_iso,
    ).model_dump()

    existing_pins = [
        p for p in state_dict.get("pins", []) if isinstance(p, dict) and p.get("id") != pin_id
    ]
    state_dict["pins"] = [new_pin, *existing_pins][:MAX_DASHBOARD_PINS]
    normalized = _normalize_stored_state(state_dict, ts)
    row = await _save_state(session, runtime, principal.account_id, normalized, ts)
    return _to_state_response(principal, normalized, row.updated_at)


@router.delete("/pins/{pin_id}", response_model=DashboardStateResponse)
async def delete_dashboard_pin(
    pin_id: str,
    principal: DashboardPrincipal = Depends(require_dashboard_write_principal),
    runtime: AppRuntime = Depends(get_runtime),
    session: AsyncSession = Depends(get_db_session),
) -> DashboardStateResponse:
    ts = now_ms()
    state_dict, _ = await _load_state(session, runtime.cipher, principal.account_id, ts)
    before = len(state_dict.get("pins", []))
    state_dict["pins"] = [
        p for p in state_dict.get("pins", []) if isinstance(p, dict) and p.get("id") != pin_id
    ]
    if len(state_dict["pins"]) == before:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={"code": "pin_not_found", "detail": f"Dashboard pin '{pin_id}' not found."},
        )
    normalized = _normalize_stored_state(state_dict, ts)
    row = await _save_state(session, runtime, principal.account_id, normalized, ts)
    return _to_state_response(principal, normalized, row.updated_at)


@router.delete("/pins", response_model=DashboardStateResponse)
async def clear_dashboard_pins(
    principal: DashboardPrincipal = Depends(require_dashboard_write_principal),
    runtime: AppRuntime = Depends(get_runtime),
    session: AsyncSession = Depends(get_db_session),
) -> DashboardStateResponse:
    ts = now_ms()
    state_dict, _ = await _load_state(session, runtime.cipher, principal.account_id, ts)
    state_dict["pins"] = []
    normalized = _normalize_stored_state(state_dict, ts)
    row = await _save_state(session, runtime, principal.account_id, normalized, ts)
    return _to_state_response(principal, normalized, row.updated_at)


@router.get("/snapshot", response_model=DashboardSnapshotResponse)
async def get_dashboard_snapshot(
    days: int | None = Query(default=None, ge=1, le=3650),
    start_date: str | None = Query(default=None),
    end_date: str | None = Query(default=None),
    intraday_date: str | None = Query(default=None),
    intraday_metric: queries.IntradayMetric | None = Query(default=None),
    intraday_resolution: queries.IntradayResolution | None = Query(default=None),
    include_sleep_stages: bool = Query(default=True),
    principal: DashboardPrincipal = Depends(require_dashboard_read_principal),
    runtime: AppRuntime = Depends(get_runtime),
    ctx: tuple[AsyncSession, PayloadCipher] = Depends(get_dashboard_read_context),
) -> DashboardSnapshotResponse:
    """Single-roundtrip aggregated snapshot for the Web Dashboard (supports account JWT or vb_mcp_xxx)."""
    session, cipher = ctx
    ts = now_ms()
    account = await session.get(Account, principal.account_id)
    if account is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={"code": "account_not_found", "detail": "Account no longer exists."},
        )

    state_dict, updated_ms = await _load_state(session, cipher, principal.account_id, ts)
    effective_days = days if days is not None else int(state_dict["default_days"])
    eff_intr_metric: queries.IntradayMetric = (
        intraday_metric if intraday_metric is not None else state_dict["intraday_metric"]
    )
    eff_intr_res: queries.IntradayResolution = (
        intraday_resolution
        if intraday_resolution is not None
        else state_dict["intraday_resolution"]
    )

    bounds = (
        await session.execute(
            select(
                func.count(HealthRecord.record_key),
                func.coalesce(func.sum(func.length(HealthRecord.payload_json)), 0),
                func.min(HealthRecord.local_date),
                func.max(HealthRecord.local_date),
            ).where(
                HealthRecord.account_id == principal.account_id,
                HealthRecord.expires_at >= ts,
            )
        )
    ).one()
    active_records = int(bounds[0] or 0)
    storage_bytes = int(bounds[1] or 0)
    avail_from: str | None = bounds[2]
    avail_to: str | None = bounds[3]

    if principal.is_demo:
        active_tokens = 1
    else:
        active_tokens = int(
            (
                await session.scalar(
                    select(func.count(McpToken.id)).where(
                        McpToken.account_id == principal.account_id,
                        McpToken.revoked_at.is_(None),
                    )
                )
            )
            or 0
        )

    resolved_intr_date = intraday_date or end_date or avail_to

    try:
        overview = await queries.get_health_overview(
            session=session,
            settings=runtime.settings,
            cipher=cipher,
            account_id=principal.account_id,
            days=effective_days,
            start_date=start_date,
            end_date=end_date,
            clock_ms=ts,
        )
        sleep = await queries.get_sleep_analysis(
            session=session,
            settings=runtime.settings,
            cipher=cipher,
            account_id=principal.account_id,
            days=effective_days,
            start_date=start_date,
            end_date=end_date,
            include_naps=True,
            include_stages=include_sleep_stages and effective_days <= 31,
            clock_ms=ts,
        )
        body_comp = await queries.get_body_composition(
            session=session,
            settings=runtime.settings,
            cipher=cipher,
            account_id=principal.account_id,
            days=max(effective_days, 30) if not start_date else effective_days,
            start_date=start_date,
            end_date=end_date,
            clock_ms=ts,
        )
        workouts = await queries.get_workouts(
            session=session,
            settings=runtime.settings,
            cipher=cipher,
            account_id=principal.account_id,
            days=effective_days,
            start_date=start_date,
            end_date=end_date,
            limit=30,
            clock_ms=ts,
        )
        intraday = await queries.get_intraday_series(
            session=session,
            settings=runtime.settings,
            cipher=cipher,
            account_id=principal.account_id,
            date_str=resolved_intr_date,
            metric=eff_intr_metric,
            resolution=eff_intr_res,
            clock_ms=ts,
        )
        devices = await queries.get_devices_status(
            session=session,
            settings=runtime.settings,
            cipher=cipher,
            account_id=principal.account_id,
            clock_ms=ts,
        )
        events = await queries.get_recent_events(
            session=session,
            settings=runtime.settings,
            cipher=cipher,
            account_id=principal.account_id,
            limit=20,
            clock_ms=ts,
        )
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={"code": "invalid_query", "detail": str(exc)},
        ) from exc

    for section in (overview, sleep, body_comp, workouts, intraday, devices, events):
        attach_demo_meta(section, principal.is_demo)

    account_summary = DashboardAccountSummary(
        account_id=principal.account_id,
        email_masked=None if principal.is_demo else _decode_masked_email(runtime, account),
        auth_mode="demo" if principal.is_demo else ("email" if account.email_hash else "anonymous"),
        auth_kind=principal.auth_kind,
        can_edit=principal.can_edit,
        timezone=account.timezone,
        encryption_enabled=cipher.enabled,
        retention_days=runtime.settings.retention_days,
        backfill_retention_days=runtime.settings.backfill_retention_days,
        active_record_count=active_records,
        max_records_per_account=runtime.settings.max_records_per_account,
        storage_bytes_used=storage_bytes,
        max_storage_bytes_per_account=runtime.settings.max_storage_bytes_per_account,
        available_from=avail_from,
        available_to=avail_to,
        active_token_count=active_tokens,
        is_demo=principal.is_demo,
    )
    return DashboardSnapshotResponse(
        account=account_summary,
        state=_to_state_response(principal, state_dict, updated_ms),
        overview=overview,
        sleep=sleep,
        body_composition=body_comp,
        workouts=workouts,
        intraday=intraday,
        devices=devices,
        events=events,
    )


@router.get("/intraday")
async def get_dashboard_intraday(
    date: str | None = Query(default=None),
    metric: queries.IntradayMetric = Query(default="hr"),
    resolution: queries.IntradayResolution = Query(default="15m"),
    principal: DashboardPrincipal = Depends(require_dashboard_read_principal),
    runtime: AppRuntime = Depends(get_runtime),
    ctx: tuple[AsyncSession, PayloadCipher] = Depends(get_dashboard_read_context),
) -> dict[str, Any]:
    """Lightweight single-day intraday curve endpoint for account JWT or vb_mcp_xxx dashboard sessions."""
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
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={"code": "invalid_query", "detail": str(exc)},
        ) from exc


@router.get("/workouts/{record_key:path}/series")
async def get_dashboard_workout_series(
    record_key: str,
    max_points: int = Query(default=360, ge=10, le=3600),
    principal: DashboardPrincipal = Depends(require_dashboard_read_principal),
    runtime: AppRuntime = Depends(get_runtime),
    ctx: tuple[AsyncSession, PayloadCipher] = Depends(get_dashboard_read_context),
) -> dict[str, Any]:
    """Lightweight per-workout high-frequency curve endpoint for account JWT or vb_mcp_xxx dashboard sessions."""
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
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={"code": "invalid_query", "detail": str(exc)},
        ) from exc
