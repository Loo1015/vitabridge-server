from __future__ import annotations

from datetime import UTC, datetime
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import delete, func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.security import (
    SyncPrincipal,
    constant_time_equals,
    create_access_token,
    generate_account_id,
    generate_mcp_token,
    generate_recovery_code,
    generate_refresh_token,
    hash_recovery_code,
    now_ms,
    sha256_hex,
    verify_recovery_code,
)
from app.db.models import (
    Account,
    Delivery,
    DeviceSnapshot,
    HealthEvent,
    HealthRecord,
    McpToken,
    RefreshToken,
)
from app.state import (
    AppRuntime,
    enforce_auth_rate_limit,
    get_db_session,
    get_runtime,
    require_sync_principal,
)

router = APIRouter(prefix="/v1", tags=["auth-and-account"])

MS_PER_DAY = 86_400_000


def _iso_utc(epoch_ms: int | None) -> str | None:
    if epoch_ms is None:
        return None
    return datetime.fromtimestamp(epoch_ms / 1000.0, tz=UTC).isoformat()


def _base_url(request: Request, runtime: AppRuntime) -> str:
    configured = runtime.settings.public_base_url
    if configured and "127.0.0.1" not in configured and "localhost" not in configured:
        return configured
    return configured or str(request.base_url).rstrip("/")


def _validate_tz(value: str) -> str:
    cleaned = (value or "UTC").strip()
    if not cleaned:
        return "UTC"
    try:
        ZoneInfo(cleaned)
        return cleaned
    except ZoneInfoNotFoundError:
        return "UTC"


class RegisterRequest(BaseModel):
    timezone: str = Field(default="UTC", max_length=64)
    device_label: str = Field(default="Android", max_length=120)
    invite_code: str | None = Field(default=None, max_length=128)

    @field_validator("device_label")
    @classmethod
    def clean_label(cls, v: str) -> str:
        return v.strip() or "Android"


class RegisterResponse(BaseModel):
    account_id: str
    recovery_code: str
    access_token: str
    access_expires_in: int
    refresh_token: str
    mcp_token: str
    mcp_token_prefix: str
    mcp_url: str
    rest_base_url: str
    rest_guide_url: str
    retention_days: int
    backfill_retention_days: int
    encryption_enabled: bool


class LoginRequest(BaseModel):
    account_id: str = Field(min_length=4, max_length=64)
    recovery_code: str = Field(min_length=8, max_length=256)
    device_label: str = Field(default="Android", max_length=120)

    @field_validator("account_id", "recovery_code")
    @classmethod
    def strip_value(cls, v: str) -> str:
        return v.strip()


class LoginResponse(BaseModel):
    account_id: str
    access_token: str
    access_expires_in: int
    refresh_token: str
    mcp_token_prefix: str | None
    mcp_url: str
    rest_base_url: str
    rest_guide_url: str
    retention_days: int
    backfill_retention_days: int
    encryption_enabled: bool


class RefreshRequest(BaseModel):
    refresh_token: str = Field(min_length=12, max_length=256)


class RefreshResponse(BaseModel):
    account_id: str
    access_token: str
    access_expires_in: int
    refresh_token: str


class LogoutRequest(BaseModel):
    refresh_token: str | None = Field(default=None, max_length=256)


class StatusResponse(BaseModel):
    status: str = "ok"


class ClearAccountDataResponse(BaseModel):
    status: str = "ok"
    deleted_records: int
    deleted_events: int
    deleted_devices: int


class DeleteAccountResponse(BaseModel):
    status: str = "ok"
    deleted: bool = True


class McpCredentialsResponse(BaseModel):
    account_id: str
    mcp_url: str
    rest_base_url: str
    rest_guide_url: str
    mcp_token_prefix: str | None
    last_used_at: str | None
    retention_days: int
    backfill_retention_days: int
    encryption_enabled: bool
    active_record_count: int
    max_records_per_account: int
    available_from: str | None
    available_to: str | None


class RotateMcpResponse(BaseModel):
    mcp_token: str
    mcp_token_prefix: str
    mcp_url: str
    rest_base_url: str
    rest_guide_url: str


@router.post(
    "/auth/register",
    response_model=RegisterResponse,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(enforce_auth_rate_limit)],
)
async def register_anonymous_account(
    body: RegisterRequest,
    request: Request,
    runtime: AppRuntime = Depends(get_runtime),
    session: AsyncSession = Depends(get_db_session),
) -> RegisterResponse:
    required_invite = runtime.settings.invite_code
    if required_invite:
        supplied = (body.invite_code or "").strip()
        if not supplied or not constant_time_equals(supplied, required_invite):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail={"code": "invalid_invite_code", "detail": "Invalid or missing invite code."},
            )

    ts = now_ms()
    account_id = generate_account_id()
    recovery_code = generate_recovery_code()
    refresh_raw = generate_refresh_token()
    mcp_raw, mcp_prefix = generate_mcp_token()

    account = Account(
        id=account_id,
        recovery_hash=hash_recovery_code(recovery_code),
        timezone=_validate_tz(body.timezone),
        events_purged_before_id=0,
        created_at=ts,
        updated_at=ts,
    )
    refresh_row = RefreshToken(
        account_id=account_id,
        token_hash=sha256_hex(refresh_raw),
        device_label=body.device_label[:120],
        expires_at=ts + runtime.settings.refresh_token_expire_days * MS_PER_DAY,
        revoked_at=None,
        created_at=ts,
    )
    mcp_row = McpToken(
        account_id=account_id,
        token_prefix=mcp_prefix,
        token_hash=sha256_hex(mcp_raw),
        last_used_at=None,
        revoked_at=None,
        created_at=ts,
    )

    session.add_all([account, refresh_row, mcp_row])
    await session.commit()

    access_token, access_ttl = create_access_token(
        account_id,
        runtime.settings.jwt_secret,
        runtime.settings.access_token_expire_minutes,
    )
    base = _base_url(request, runtime)
    return RegisterResponse(
        account_id=account_id,
        recovery_code=recovery_code,
        access_token=access_token,
        access_expires_in=access_ttl,
        refresh_token=refresh_raw,
        mcp_token=mcp_raw,
        mcp_token_prefix=mcp_prefix,
        mcp_url=f"{base}/mcp",
        rest_base_url=f"{base}/v1/health",
        rest_guide_url=f"{base}/v1/health/guide",
        retention_days=runtime.settings.retention_days,
        backfill_retention_days=runtime.settings.backfill_retention_days,
        encryption_enabled=runtime.cipher.enabled,
    )


@router.post(
    "/auth/login",
    response_model=LoginResponse,
    dependencies=[Depends(enforce_auth_rate_limit)],
)
async def login_with_recovery_code(
    body: LoginRequest,
    request: Request,
    runtime: AppRuntime = Depends(get_runtime),
    session: AsyncSession = Depends(get_db_session),
) -> LoginResponse:
    account = await session.get(Account, body.account_id)
    if account is None or not verify_recovery_code(account.recovery_hash, body.recovery_code):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={
                "code": "invalid_credentials",
                "detail": "Account ID or recovery code is invalid.",
            },
        )

    ts = now_ms()
    refresh_raw = generate_refresh_token()
    session.add(
        RefreshToken(
            account_id=account.id,
            token_hash=sha256_hex(refresh_raw),
            device_label=(body.device_label.strip() or "Android")[:120],
            expires_at=ts + runtime.settings.refresh_token_expire_days * MS_PER_DAY,
            revoked_at=None,
            created_at=ts,
        )
    )
    active_mcp_prefix = await session.scalar(
        select(McpToken.token_prefix)
        .where(McpToken.account_id == account.id, McpToken.revoked_at.is_(None))
        .order_by(McpToken.id.desc())
        .limit(1)
    )
    await session.commit()

    access_token, access_ttl = create_access_token(
        account.id,
        runtime.settings.jwt_secret,
        runtime.settings.access_token_expire_minutes,
    )
    base = _base_url(request, runtime)
    return LoginResponse(
        account_id=account.id,
        access_token=access_token,
        access_expires_in=access_ttl,
        refresh_token=refresh_raw,
        mcp_token_prefix=active_mcp_prefix,
        mcp_url=f"{base}/mcp",
        rest_base_url=f"{base}/v1/health",
        rest_guide_url=f"{base}/v1/health/guide",
        retention_days=runtime.settings.retention_days,
        backfill_retention_days=runtime.settings.backfill_retention_days,
        encryption_enabled=runtime.cipher.enabled,
    )


@router.post(
    "/auth/refresh",
    response_model=RefreshResponse,
    dependencies=[Depends(enforce_auth_rate_limit)],
)
async def refresh_access_token(
    body: RefreshRequest,
    runtime: AppRuntime = Depends(get_runtime),
    session: AsyncSession = Depends(get_db_session),
) -> RefreshResponse:
    ts = now_ms()
    token_hash = sha256_hex(body.refresh_token.strip())
    existing = await session.scalar(
        select(RefreshToken).where(RefreshToken.token_hash == token_hash)
    )
    if existing is None or existing.revoked_at is not None or existing.expires_at <= ts:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={
                "code": "invalid_refresh_token",
                "detail": "Refresh token is invalid, revoked, or expired.",
            },
        )

    # Rolling refresh token rotation inside one transaction.
    new_refresh = generate_refresh_token()
    existing.revoked_at = ts
    session.add(
        RefreshToken(
            account_id=existing.account_id,
            token_hash=sha256_hex(new_refresh),
            device_label=existing.device_label,
            expires_at=ts + runtime.settings.refresh_token_expire_days * MS_PER_DAY,
            revoked_at=None,
            created_at=ts,
        )
    )
    await session.commit()

    access_token, access_ttl = create_access_token(
        existing.account_id,
        runtime.settings.jwt_secret,
        runtime.settings.access_token_expire_minutes,
    )
    return RefreshResponse(
        account_id=existing.account_id,
        access_token=access_token,
        access_expires_in=access_ttl,
        refresh_token=new_refresh,
    )


@router.post("/auth/logout", response_model=StatusResponse)
async def logout(
    body: LogoutRequest | None = None,
    principal: SyncPrincipal = Depends(require_sync_principal),
    session: AsyncSession = Depends(get_db_session),
) -> StatusResponse:
    ts = now_ms()
    if body and body.refresh_token and body.refresh_token.strip():
        await session.execute(
            update(RefreshToken)
            .where(
                RefreshToken.account_id == principal.account_id,
                RefreshToken.token_hash == sha256_hex(body.refresh_token.strip()),
                RefreshToken.revoked_at.is_(None),
            )
            .values(revoked_at=ts)
        )
    else:
        await session.execute(
            update(RefreshToken)
            .where(
                RefreshToken.account_id == principal.account_id,
                RefreshToken.revoked_at.is_(None),
            )
            .values(revoked_at=ts)
        )
    await session.commit()
    return StatusResponse(status="ok")


@router.get("/mcp/credentials", response_model=McpCredentialsResponse)
async def get_mcp_credentials(
    request: Request,
    principal: SyncPrincipal = Depends(require_sync_principal),
    runtime: AppRuntime = Depends(get_runtime),
    session: AsyncSession = Depends(get_db_session),
) -> McpCredentialsResponse:
    ts = now_ms()
    mcp_row = await session.scalar(
        select(McpToken)
        .where(McpToken.account_id == principal.account_id, McpToken.revoked_at.is_(None))
        .order_by(McpToken.id.desc())
        .limit(1)
    )
    bounds = (
        await session.execute(
            select(
                func.count(HealthRecord.record_key),
                func.min(HealthRecord.local_date),
                func.max(HealthRecord.local_date),
            ).where(
                HealthRecord.account_id == principal.account_id,
                HealthRecord.expires_at >= ts,
            )
        )
    ).one()

    base = _base_url(request, runtime)
    return McpCredentialsResponse(
        account_id=principal.account_id,
        mcp_url=f"{base}/mcp",
        rest_base_url=f"{base}/v1/health",
        rest_guide_url=f"{base}/v1/health/guide",
        mcp_token_prefix=mcp_row.token_prefix if mcp_row else None,
        last_used_at=_iso_utc(mcp_row.last_used_at) if mcp_row else None,
        retention_days=runtime.settings.retention_days,
        backfill_retention_days=runtime.settings.backfill_retention_days,
        encryption_enabled=runtime.cipher.enabled,
        active_record_count=int(bounds[0] or 0),
        max_records_per_account=runtime.settings.max_records_per_account,
        available_from=bounds[1],
        available_to=bounds[2],
    )


@router.post("/mcp/credentials/rotate", response_model=RotateMcpResponse)
async def rotate_mcp_credentials(
    request: Request,
    principal: SyncPrincipal = Depends(require_sync_principal),
    runtime: AppRuntime = Depends(get_runtime),
    session: AsyncSession = Depends(get_db_session),
) -> RotateMcpResponse:
    ts = now_ms()
    new_raw, new_prefix = generate_mcp_token()
    await session.execute(
        update(McpToken)
        .where(McpToken.account_id == principal.account_id, McpToken.revoked_at.is_(None))
        .values(revoked_at=ts)
    )
    session.add(
        McpToken(
            account_id=principal.account_id,
            token_prefix=new_prefix,
            token_hash=sha256_hex(new_raw),
            last_used_at=None,
            revoked_at=None,
            created_at=ts,
        )
    )
    await session.commit()

    base = _base_url(request, runtime)
    return RotateMcpResponse(
        mcp_token=new_raw,
        mcp_token_prefix=new_prefix,
        mcp_url=f"{base}/mcp",
        rest_base_url=f"{base}/v1/health",
        rest_guide_url=f"{base}/v1/health/guide",
    )


@router.delete("/account/data", response_model=ClearAccountDataResponse)
async def clear_account_data(
    principal: SyncPrincipal = Depends(require_sync_principal),
    session: AsyncSession = Depends(get_db_session),
) -> ClearAccountDataResponse:
    """Deletes all cached health records, events, device snapshots, and delivery receipts."""
    rec_res = await session.execute(
        delete(HealthRecord).where(HealthRecord.account_id == principal.account_id)
    )
    evt_res = await session.execute(
        delete(HealthEvent).where(HealthEvent.account_id == principal.account_id)
    )
    dev_res = await session.execute(
        delete(DeviceSnapshot).where(DeviceSnapshot.account_id == principal.account_id)
    )
    await session.execute(delete(Delivery).where(Delivery.account_id == principal.account_id))
    await session.execute(
        update(Account)
        .where(Account.id == principal.account_id)
        .values(events_purged_before_id=0, updated_at=now_ms())
    )
    await session.commit()
    return ClearAccountDataResponse(
        status="ok",
        deleted_records=int(rec_res.rowcount or 0),
        deleted_events=int(evt_res.rowcount or 0),
        deleted_devices=int(dev_res.rowcount or 0),
    )


@router.delete("/account", response_model=DeleteAccountResponse)
async def delete_account(
    principal: SyncPrincipal = Depends(require_sync_principal),
    session: AsyncSession = Depends(get_db_session),
) -> DeleteAccountResponse:
    """Physically deletes the account and cascade-deletes all associated data and tokens."""
    # Delete child tables explicitly as well so behavior stays identical across SQL backends.
    for model in (HealthRecord, HealthEvent, DeviceSnapshot, Delivery, McpToken, RefreshToken):
        await session.execute(delete(model).where(model.account_id == principal.account_id))
    await session.execute(delete(Account).where(Account.id == principal.account_id))
    await session.commit()
    return DeleteAccountResponse(status="ok", deleted=True)
