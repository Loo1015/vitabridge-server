from __future__ import annotations

from datetime import UTC, datetime
from typing import Literal
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import delete, func, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.mailer import MailDeliveryError
from app.auth.security import (
    OTP_CODE_LENGTH,
    SyncPrincipal,
    compute_email_hash,
    constant_time_equals,
    create_access_token,
    generate_account_id,
    generate_mcp_token,
    generate_otp_code,
    generate_recovery_code,
    generate_refresh_token,
    hash_otp_code,
    hash_password,
    hash_recovery_code,
    ip_subnet_key,
    is_email_domain_blocked,
    mask_email,
    normalize_and_validate_email,
    now_ms,
    sha256_hex,
    verify_password,
    verify_recovery_code,
)
from app.crypto import email_aad
from app.db.models import (
    Account,
    DashboardState,
    Delivery,
    DeviceSnapshot,
    EmailDailyQuota,
    EmailVerificationCode,
    HealthEvent,
    HealthRecord,
    McpToken,
    RefreshToken,
    WaitlistEntry,
)
from app.state import (
    AppRuntime,
    client_ip,
    enforce_auth_rate_limit,
    get_db_session,
    get_runtime,
    require_sync_principal,
)

router = APIRouter(prefix="/v1", tags=["auth-and-account"])

MS_PER_DAY = 86_400_000
MS_PER_HOUR = 3_600_000
MS_PER_MINUTE = 60_000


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


class AuthCapabilitiesResponse(BaseModel):
    email_enabled: bool
    anonymous_enabled: bool
    invite_code_required: bool
    password_min_length: int = 8
    code_length: int = OTP_CODE_LENGTH
    code_ttl_seconds: int = 600
    resend_cooldown_seconds: int = 60
    registration_open: bool = True
    registration_full: bool = False
    waitlist_enabled: bool = True
    maintenance_mode: bool = False
    maintenance_message: str = ""


class WaitlistJoinRequest(BaseModel):
    email: str = Field(min_length=3, max_length=254)
    locale: str = Field(default="zh", max_length=16)

    @field_validator("email")
    @classmethod
    def clean_email(cls, v: str) -> str:
        return normalize_and_validate_email(v)

    @field_validator("locale")
    @classmethod
    def clean_locale(cls, v: str) -> str:
        return (v or "zh").strip()[:16] or "zh"


class WaitlistJoinResponse(BaseModel):
    status: Literal["ok"] = "ok"
    already_registered: bool = False


class SendEmailCodeRequest(BaseModel):
    email: str = Field(min_length=3, max_length=254)
    purpose: Literal["register", "reset_password"]
    invite_code: str | None = Field(default=None, max_length=128)
    locale: str = Field(default="zh", max_length=16)

    @field_validator("email")
    @classmethod
    def clean_email(cls, v: str) -> str:
        return normalize_and_validate_email(v)

    @field_validator("locale")
    @classmethod
    def clean_locale(cls, v: str) -> str:
        return (v or "zh").strip()[:16] or "zh"


class SendEmailCodeResponse(BaseModel):
    status: str = "ok"
    expires_in: int
    cooldown_seconds: int


class EmailRegisterRequest(BaseModel):
    email: str = Field(min_length=3, max_length=254)
    code: str = Field(min_length=OTP_CODE_LENGTH, max_length=OTP_CODE_LENGTH)
    password: str = Field(min_length=8, max_length=128)
    timezone: str = Field(default="UTC", max_length=64)
    device_label: str = Field(default="Android", max_length=120)
    invite_code: str | None = Field(default=None, max_length=128)

    @field_validator("email")
    @classmethod
    def clean_email(cls, v: str) -> str:
        return normalize_and_validate_email(v)

    @field_validator("code")
    @classmethod
    def clean_code(cls, v: str) -> str:
        cleaned = v.strip()
        if len(cleaned) != OTP_CODE_LENGTH or not cleaned.isdigit():
            raise ValueError(f"Verification code must be {OTP_CODE_LENGTH} digits.")
        return cleaned

    @field_validator("device_label")
    @classmethod
    def clean_label(cls, v: str) -> str:
        return v.strip() or "Android"


class EmailRegisterResponse(BaseModel):
    account_id: str
    email_masked: str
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


class EmailLoginRequest(BaseModel):
    email: str = Field(min_length=3, max_length=254)
    password: str = Field(min_length=1, max_length=128)
    device_label: str = Field(default="Android", max_length=120)

    @field_validator("email")
    @classmethod
    def clean_email(cls, v: str) -> str:
        return normalize_and_validate_email(v)

    @field_validator("device_label")
    @classmethod
    def clean_label(cls, v: str) -> str:
        return v.strip() or "Android"


class EmailLoginResponse(BaseModel):
    account_id: str
    email_masked: str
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


class EmailResetPasswordRequest(BaseModel):
    email: str = Field(min_length=3, max_length=254)
    code: str = Field(min_length=OTP_CODE_LENGTH, max_length=OTP_CODE_LENGTH)
    new_password: str = Field(min_length=8, max_length=128)

    @field_validator("email")
    @classmethod
    def clean_email(cls, v: str) -> str:
        return normalize_and_validate_email(v)

    @field_validator("code")
    @classmethod
    def clean_code(cls, v: str) -> str:
        cleaned = v.strip()
        if len(cleaned) != OTP_CODE_LENGTH or not cleaned.isdigit():
            raise ValueError(f"Verification code must be {OTP_CODE_LENGTH} digits.")
        return cleaned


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
    email_masked: str | None = None
    auth_mode: str = "anonymous"
    active_token_count: int = 0


class RotateMcpResponse(BaseModel):
    mcp_token: str
    mcp_token_prefix: str
    mcp_url: str
    rest_base_url: str
    rest_guide_url: str


class McpTokenItem(BaseModel):
    id: int
    label: str
    token_prefix: str
    created_at: str
    last_used_at: str | None
    can_write_dashboard: bool = False


class McpTokenListResponse(BaseModel):
    tokens: list[McpTokenItem]
    active_count: int
    max_tokens: int
    mcp_url: str
    rest_base_url: str
    rest_guide_url: str


class CreateMcpTokenRequest(BaseModel):
    label: str = Field(default="Agent", max_length=80)
    can_write_dashboard: bool = False

    @field_validator("label")
    @classmethod
    def clean_label(cls, v: str) -> str:
        cleaned = " ".join((v or "").split()).strip()
        return (cleaned or "Agent")[:80]


class UpdateMcpTokenRequest(BaseModel):
    label: str | None = Field(default=None, max_length=80)
    can_write_dashboard: bool | None = None

    @field_validator("label")
    @classmethod
    def clean_optional_label(cls, v: str | None) -> str | None:
        if v is None:
            return None
        cleaned = " ".join(v.split()).strip()
        return (cleaned or "Agent")[:80]


class CreateMcpTokenResponse(BaseModel):
    id: int
    label: str
    mcp_token: str
    mcp_token_prefix: str
    created_at: str
    mcp_url: str
    rest_base_url: str
    rest_guide_url: str
    can_write_dashboard: bool = False


class RevokeMcpTokenResponse(BaseModel):
    status: str = "ok"
    revoked_id: int


def _require_email_auth_enabled(runtime: AppRuntime) -> None:
    if not runtime.settings.auth_allow_email:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={
                "code": "email_auth_disabled",
                "detail": "Email authentication is disabled on this server.",
            },
        )


def _require_anonymous_auth_enabled(runtime: AppRuntime) -> None:
    if not runtime.settings.auth_allow_anonymous:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={
                "code": "anonymous_auth_disabled",
                "detail": "Anonymous accounts are disabled on this server. Please use email sign-up.",
            },
        )


def _require_valid_invite(runtime: AppRuntime, supplied_invite: str | None) -> None:
    required_invite = runtime.settings.invite_code
    if required_invite:
        supplied = (supplied_invite or "").strip()
        if not supplied or not constant_time_equals(supplied, required_invite):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail={"code": "invalid_invite_code", "detail": "Invalid or missing invite code."},
            )


def _require_password_policy(runtime: AppRuntime, password: str) -> None:
    min_len = runtime.settings.password_min_length
    if len(password) < min_len or len(password) > 128:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={
                "code": "weak_password",
                "detail": f"Password must be between {min_len} and 128 characters.",
            },
        )


def _require_allowed_email_domain(runtime: AppRuntime, normalized_email: str) -> None:
    blocked = runtime.settings.parsed_blocked_email_domains()
    if is_email_domain_blocked(normalized_email, blocked):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={
                "code": "email_domain_blocked",
                "detail": "Registration with this email domain is not allowed on this server.",
            },
        )


async def _is_registration_full(session: AsyncSession, runtime: AppRuntime) -> bool:
    max_total = runtime.effective_max_total_accounts()
    if max_total > 0:
        total = int((await session.scalar(select(func.count(Account.id)))) or 0)
        if total >= max_total:
            return True
    max_daily = runtime.effective_max_daily_new_accounts()
    if max_daily > 0:
        now = datetime.now(tz=UTC)
        day_start_ms = int(
            datetime(now.year, now.month, now.day, tzinfo=UTC).timestamp() * 1000
        )
        today_count = int(
            (
                await session.scalar(
                    select(func.count(Account.id)).where(Account.created_at >= day_start_ms)
                )
            )
            or 0
        )
        if today_count >= max_daily:
            return True
    return False


async def _require_account_capacity(session: AsyncSession, runtime: AppRuntime) -> None:
    if runtime.is_maintenance_mode():
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail={
                "code": "cloud_maintenance",
                "detail": runtime.maintenance_message()
                or "Cloud sync is temporarily under maintenance. Local app features remain unaffected.",
            },
        )
    if await _is_registration_full(session, runtime):
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail={
                "code": "registration_capacity_reached",
                "detail": "This server has reached its temporary account capacity. Please join the waitlist or self-host.",
            },
        )


async def _reserve_daily_email_slot(session: AsyncSession, limit: int, ts: int) -> str | None:
    """Atomically reserves one UTC-day outbound OTP slot without holding a write lock over SMTP."""
    if limit <= 0:
        return None
    day_utc = datetime.fromtimestamp(ts / 1000.0, tz=UTC).strftime("%Y-%m-%d")
    exists = await session.scalar(
        select(EmailDailyQuota.day_utc).where(EmailDailyQuota.day_utc == day_utc)
    )
    if exists is None:
        try:
            session.add(EmailDailyQuota(day_utc=day_utc, sent_count=0, updated_at=ts))
            await session.commit()
        except IntegrityError:
            await session.rollback()
    res = await session.execute(
        update(EmailDailyQuota)
        .where(EmailDailyQuota.day_utc == day_utc, EmailDailyQuota.sent_count < limit)
        .values(sent_count=EmailDailyQuota.sent_count + 1, updated_at=ts)
    )
    await session.commit()
    if int(res.rowcount or 0) == 0:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail={
                "code": "mail_daily_quota_reached",
                "detail": "Daily verification email limit reached; please try again tomorrow (UTC).",
            },
        )
    return day_utc


async def _refund_daily_email_slot(session: AsyncSession, day_utc: str | None, ts: int) -> None:
    if not day_utc:
        return
    await session.execute(
        update(EmailDailyQuota)
        .where(EmailDailyQuota.day_utc == day_utc, EmailDailyQuota.sent_count > 0)
        .values(sent_count=EmailDailyQuota.sent_count - 1, updated_at=ts)
    )
    await session.commit()


def _decode_masked_email(runtime: AppRuntime, account: Account) -> str | None:
    if not account.email_encrypted:
        return None
    payload = runtime.cipher.decode(account.email_encrypted, email_aad(account.id))
    raw_email = payload.get("email")
    if isinstance(raw_email, str) and "@" in raw_email:
        return mask_email(raw_email)
    return None


async def _verify_and_consume_otp(
    *,
    session: AsyncSession,
    runtime: AppRuntime,
    email_hash: str,
    purpose: str,
    candidate_code: str,
    ts: int,
) -> EmailVerificationCode:
    row = await session.scalar(
        select(EmailVerificationCode)
        .where(
            EmailVerificationCode.email_hash == email_hash,
            EmailVerificationCode.purpose == purpose,
            EmailVerificationCode.used_at.is_(None),
        )
        .order_by(EmailVerificationCode.id.desc())
        .limit(1)
    )
    if row is None or row.expires_at <= ts:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={
                "code": "invalid_or_expired_code",
                "detail": "Verification code is invalid or expired.",
            },
        )
    if row.attempts >= runtime.settings.email_code_max_attempts:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={
                "code": "code_too_many_attempts",
                "detail": "Too many incorrect attempts. Please request a new code.",
            },
        )
    expected = hash_otp_code(
        email_hash=email_hash,
        purpose=purpose,
        code=candidate_code,
        jwt_secret=runtime.settings.jwt_secret,
        explicit_secret=runtime.settings.email_hash_secret,
    )
    if not constant_time_equals(row.code_hash, expected):
        row.attempts += 1
        await session.commit()
        if row.attempts >= runtime.settings.email_code_max_attempts:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail={
                    "code": "code_too_many_attempts",
                    "detail": "Too many incorrect attempts. Please request a new code.",
                },
            )
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={
                "code": "invalid_or_expired_code",
                "detail": "Verification code is invalid or expired.",
            },
        )
    await session.execute(
        update(EmailVerificationCode)
        .where(
            EmailVerificationCode.email_hash == email_hash,
            EmailVerificationCode.purpose == purpose,
            EmailVerificationCode.used_at.is_(None),
        )
        .values(used_at=ts)
    )
    return row


@router.get("/auth/capabilities", response_model=AuthCapabilitiesResponse)
async def get_auth_capabilities(
    runtime: AppRuntime = Depends(get_runtime),
    session: AsyncSession = Depends(get_db_session),
) -> AuthCapabilitiesResponse:
    cfg = runtime.settings
    maintenance = runtime.is_maintenance_mode()
    full = False if maintenance else await _is_registration_full(session, runtime)
    return AuthCapabilitiesResponse(
        email_enabled=cfg.auth_allow_email,
        anonymous_enabled=cfg.auth_allow_anonymous,
        invite_code_required=bool(cfg.invite_code),
        password_min_length=cfg.password_min_length,
        code_length=OTP_CODE_LENGTH,
        code_ttl_seconds=cfg.email_code_ttl_minutes * 60,
        resend_cooldown_seconds=cfg.email_code_cooldown_seconds,
        registration_open=not maintenance and not full,
        registration_full=full,
        waitlist_enabled=cfg.waitlist_enabled,
        maintenance_mode=maintenance,
        maintenance_message=runtime.maintenance_message() if maintenance else "",
    )


@router.post(
    "/auth/waitlist",
    response_model=WaitlistJoinResponse,
    dependencies=[Depends(enforce_auth_rate_limit)],
)
async def join_waitlist(
    body: WaitlistJoinRequest,
    runtime: AppRuntime = Depends(get_runtime),
    session: AsyncSession = Depends(get_db_session),
) -> WaitlistJoinResponse:
    cfg = runtime.settings
    if not cfg.waitlist_enabled:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={"code": "waitlist_disabled", "detail": "Waitlist is disabled on this server."},
        )
    _require_allowed_email_domain(runtime, body.email)
    email_hash = compute_email_hash(body.email, cfg.jwt_secret, cfg.email_hash_secret)
    ts = now_ms()
    async with session.begin():
        existing = await session.scalar(
            select(WaitlistEntry.id).where(WaitlistEntry.email_hash == email_hash)
        )
        if existing is not None:
            return WaitlistJoinResponse(already_registered=True)
        enc_email = (
            runtime.cipher.encrypt_text(body.email, aad=email_aad(f"waitlist:{email_hash}"))
            if runtime.cipher.enabled
            else body.email
        )
        session.add(
            WaitlistEntry(
                email_hash=email_hash,
                email_encrypted=enc_email,
                locale=body.locale,
                created_at=ts,
            )
        )
    return WaitlistJoinResponse(already_registered=False)


@router.post(
    "/auth/email/send-code",
    response_model=SendEmailCodeResponse,
    dependencies=[Depends(enforce_auth_rate_limit)],
)
async def send_email_verification_code(
    body: SendEmailCodeRequest,
    request: Request,
    runtime: AppRuntime = Depends(get_runtime),
    session: AsyncSession = Depends(get_db_session),
) -> SendEmailCodeResponse:
    _require_email_auth_enabled(runtime)
    cfg = runtime.settings
    if body.purpose == "register":
        _require_valid_invite(runtime, body.invite_code)
        _require_allowed_email_domain(runtime, body.email)
        await _require_account_capacity(session, runtime)

    ip = client_ip(request, cfg)
    if not runtime.email_ip_limiter.allow(ip) or not runtime.email_subnet_limiter.allow(
        ip_subnet_key(ip)
    ):
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail={
                "code": "rate_limited",
                "detail": "Too many verification emails requested from this network; retry later.",
            },
        )

    ts = now_ms()
    email_hash = compute_email_hash(body.email, cfg.jwt_secret, cfg.email_hash_secret)

    existing_account_id = await session.scalar(
        select(Account.id).where(Account.email_hash == email_hash)
    )
    if body.purpose == "register" and existing_account_id is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={
                "code": "email_already_registered",
                "detail": "This email is already registered. Please sign in or reset your password.",
            },
        )

    # Check per-email cooldown & hourly quota before querying/sending.
    latest_created = await session.scalar(
        select(func.max(EmailVerificationCode.created_at)).where(
            EmailVerificationCode.email_hash == email_hash,
            EmailVerificationCode.purpose == body.purpose,
        )
    )
    cooldown_ms = cfg.email_code_cooldown_seconds * 1000
    if latest_created is not None and ts - latest_created < cooldown_ms:
        retry_after = max(1, int((cooldown_ms - (ts - latest_created) + 999) // 1000))
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail={
                "code": "code_cooldown",
                "detail": f"Please wait {retry_after} seconds before requesting another code.",
                "retry_after": retry_after,
            },
        )

    hourly_count = await session.scalar(
        select(func.count(EmailVerificationCode.id)).where(
            EmailVerificationCode.email_hash == email_hash,
            EmailVerificationCode.created_at >= ts - MS_PER_HOUR,
        )
    )
    if int(hourly_count or 0) >= cfg.email_code_max_per_hour:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail={
                "code": "rate_limited",
                "detail": "Too many verification codes sent to this email; retry later.",
            },
        )

    ttl_seconds = cfg.email_code_ttl_minutes * 60
    if body.purpose == "reset_password" and existing_account_id is None:
        # Silent 200 to prevent probing whether arbitrary emails have accounts.
        return SendEmailCodeResponse(
            status="ok",
            expires_in=ttl_seconds,
            cooldown_seconds=cfg.email_code_cooldown_seconds,
        )

    code = generate_otp_code()
    code_hash = hash_otp_code(
        email_hash=email_hash,
        purpose=body.purpose,
        code=code,
        jwt_secret=cfg.jwt_secret,
        explicit_secret=cfg.email_hash_secret,
    )

    reserved_day = await _reserve_daily_email_slot(
        session=session,
        limit=cfg.email_code_global_max_per_day,
        ts=ts,
    )
    try:
        await runtime.mailer.send_verification_code(
            to_email=body.email,
            code=code,
            purpose=body.purpose,
            ttl_minutes=cfg.email_code_ttl_minutes,
            locale=body.locale,
        )
    except MailDeliveryError as exc:
        await _refund_daily_email_slot(session=session, day_utc=reserved_day, ts=now_ms())
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail={
                "code": "mail_delivery_failed",
                "detail": "Failed to send verification email. Please check server mail configuration or retry later.",
            },
        ) from exc

    # Invalidate older active codes for this (email, purpose) once the new email is dispatched.
    await session.execute(
        update(EmailVerificationCode)
        .where(
            EmailVerificationCode.email_hash == email_hash,
            EmailVerificationCode.purpose == body.purpose,
            EmailVerificationCode.used_at.is_(None),
        )
        .values(used_at=ts)
    )
    session.add(
        EmailVerificationCode(
            email_hash=email_hash,
            purpose=body.purpose,
            code_hash=code_hash,
            attempts=0,
            expires_at=ts + cfg.email_code_ttl_minutes * MS_PER_MINUTE,
            used_at=None,
            created_at=ts,
        )
    )
    await session.commit()
    return SendEmailCodeResponse(
        status="ok",
        expires_in=ttl_seconds,
        cooldown_seconds=cfg.email_code_cooldown_seconds,
    )


@router.post(
    "/auth/email/register",
    response_model=EmailRegisterResponse,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(enforce_auth_rate_limit)],
)
async def register_with_email(
    body: EmailRegisterRequest,
    request: Request,
    runtime: AppRuntime = Depends(get_runtime),
    session: AsyncSession = Depends(get_db_session),
) -> EmailRegisterResponse:
    _require_email_auth_enabled(runtime)
    _require_valid_invite(runtime, body.invite_code)
    _require_allowed_email_domain(runtime, body.email)
    _require_password_policy(runtime, body.password)
    await _require_account_capacity(session, runtime)

    cfg = runtime.settings
    ts = now_ms()
    email_hash = compute_email_hash(body.email, cfg.jwt_secret, cfg.email_hash_secret)

    existing = await session.scalar(select(Account.id).where(Account.email_hash == email_hash))
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={
                "code": "email_already_registered",
                "detail": "This email is already registered. Please sign in or reset your password.",
            },
        )

    await _verify_and_consume_otp(
        session=session,
        runtime=runtime,
        email_hash=email_hash,
        purpose="register",
        candidate_code=body.code,
        ts=ts,
    )

    account_id = generate_account_id()
    refresh_raw = generate_refresh_token()
    mcp_raw, mcp_prefix = generate_mcp_token()
    encrypted_email = runtime.cipher.encode({"email": body.email}, email_aad(account_id))

    account = Account(
        id=account_id,
        recovery_hash="",
        email_hash=email_hash,
        email_encrypted=encrypted_email,
        password_hash=hash_password(body.password),
        timezone=_validate_tz(body.timezone),
        events_purged_before_id=0,
        created_at=ts,
        updated_at=ts,
    )
    refresh_row = RefreshToken(
        account_id=account_id,
        token_hash=sha256_hex(refresh_raw),
        device_label=body.device_label[:120],
        expires_at=ts + cfg.refresh_token_expire_days * MS_PER_DAY,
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
    try:
        await session.commit()
    except IntegrityError as exc:
        await session.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={
                "code": "email_already_registered",
                "detail": "This email is already registered. Please sign in or reset your password.",
            },
        ) from exc

    access_token, access_ttl = create_access_token(
        account_id, cfg.jwt_secret, cfg.access_token_expire_minutes
    )
    base = _base_url(request, runtime)
    return EmailRegisterResponse(
        account_id=account_id,
        email_masked=mask_email(body.email),
        access_token=access_token,
        access_expires_in=access_ttl,
        refresh_token=refresh_raw,
        mcp_token=mcp_raw,
        mcp_token_prefix=mcp_prefix,
        mcp_url=f"{base}/mcp",
        rest_base_url=f"{base}/v1/health",
        rest_guide_url=f"{base}/v1/health/guide",
        retention_days=cfg.retention_days,
        backfill_retention_days=cfg.backfill_retention_days,
        encryption_enabled=runtime.cipher.enabled,
    )


@router.post(
    "/auth/email/login",
    response_model=EmailLoginResponse,
    dependencies=[Depends(enforce_auth_rate_limit)],
)
async def login_with_email(
    body: EmailLoginRequest,
    request: Request,
    runtime: AppRuntime = Depends(get_runtime),
    session: AsyncSession = Depends(get_db_session),
) -> EmailLoginResponse:
    _require_email_auth_enabled(runtime)
    cfg = runtime.settings
    email_hash = compute_email_hash(body.email, cfg.jwt_secret, cfg.email_hash_secret)
    account = await session.scalar(select(Account).where(Account.email_hash == email_hash))
    pw_hash = account.password_hash if account is not None else None
    if not verify_password(pw_hash, body.password) or account is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={
                "code": "invalid_credentials",
                "detail": "Email or password is invalid.",
            },
        )

    ts = now_ms()
    refresh_raw = generate_refresh_token()
    session.add(
        RefreshToken(
            account_id=account.id,
            token_hash=sha256_hex(refresh_raw),
            device_label=(body.device_label.strip() or "Android")[:120],
            expires_at=ts + cfg.refresh_token_expire_days * MS_PER_DAY,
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
        account.id, cfg.jwt_secret, cfg.access_token_expire_minutes
    )
    base = _base_url(request, runtime)
    return EmailLoginResponse(
        account_id=account.id,
        email_masked=_decode_masked_email(runtime, account) or mask_email(body.email),
        access_token=access_token,
        access_expires_in=access_ttl,
        refresh_token=refresh_raw,
        mcp_token_prefix=active_mcp_prefix,
        mcp_url=f"{base}/mcp",
        rest_base_url=f"{base}/v1/health",
        rest_guide_url=f"{base}/v1/health/guide",
        retention_days=cfg.retention_days,
        backfill_retention_days=cfg.backfill_retention_days,
        encryption_enabled=runtime.cipher.enabled,
    )


@router.post(
    "/auth/email/reset-password",
    response_model=StatusResponse,
    dependencies=[Depends(enforce_auth_rate_limit)],
)
async def reset_password_with_email(
    body: EmailResetPasswordRequest,
    runtime: AppRuntime = Depends(get_runtime),
    session: AsyncSession = Depends(get_db_session),
) -> StatusResponse:
    _require_email_auth_enabled(runtime)
    _require_password_policy(runtime, body.new_password)
    cfg = runtime.settings
    ts = now_ms()
    email_hash = compute_email_hash(body.email, cfg.jwt_secret, cfg.email_hash_secret)

    await _verify_and_consume_otp(
        session=session,
        runtime=runtime,
        email_hash=email_hash,
        purpose="reset_password",
        candidate_code=body.code,
        ts=ts,
    )
    account = await session.scalar(select(Account).where(Account.email_hash == email_hash))
    if account is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={
                "code": "invalid_or_expired_code",
                "detail": "Verification code is invalid or expired.",
            },
        )
    account.password_hash = hash_password(body.new_password)
    account.updated_at = ts
    # Revoke all existing refresh tokens so compromised sessions must re-authenticate.
    await session.execute(
        update(RefreshToken)
        .where(RefreshToken.account_id == account.id, RefreshToken.revoked_at.is_(None))
        .values(revoked_at=ts)
    )
    await session.commit()
    return StatusResponse(status="ok")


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
    _require_anonymous_auth_enabled(runtime)
    _require_valid_invite(runtime, body.invite_code)
    await _require_account_capacity(session, runtime)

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
    _require_anonymous_auth_enabled(runtime)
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
    account = await session.get(Account, principal.account_id)
    email_masked = _decode_masked_email(runtime, account) if account is not None else None
    auth_mode = "email" if (account is not None and account.email_hash) else "anonymous"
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

    active_token_count = int(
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
        email_masked=email_masked,
        auth_mode=auth_mode,
        active_token_count=active_token_count,
    )


@router.get("/mcp/tokens", response_model=McpTokenListResponse)
async def list_mcp_tokens(
    request: Request,
    principal: SyncPrincipal = Depends(require_sync_principal),
    runtime: AppRuntime = Depends(get_runtime),
    session: AsyncSession = Depends(get_db_session),
) -> McpTokenListResponse:
    """Lists active read-only API keys (prefixes & metadata only; plaintext is never stored)."""
    rows = (
        await session.scalars(
            select(McpToken)
            .where(McpToken.account_id == principal.account_id, McpToken.revoked_at.is_(None))
            .order_by(McpToken.id.desc())
        )
    ).all()
    base = _base_url(request, runtime)
    items = [
        McpTokenItem(
            id=row.id,
            label=row.label or "Default",
            token_prefix=row.token_prefix,
            created_at=_iso_utc(row.created_at) or "",
            last_used_at=_iso_utc(row.last_used_at),
            can_write_dashboard=bool(getattr(row, "can_write_dashboard", 0)),
        )
        for row in rows
    ]
    return McpTokenListResponse(
        tokens=items,
        active_count=len(items),
        max_tokens=runtime.settings.max_mcp_tokens_per_account,
        mcp_url=f"{base}/mcp",
        rest_base_url=f"{base}/v1/health",
        rest_guide_url=f"{base}/v1/health/guide",
    )


@router.post(
    "/mcp/tokens",
    response_model=CreateMcpTokenResponse,
    status_code=status.HTTP_201_CREATED,
)
async def create_mcp_token(
    request: Request,
    body: CreateMcpTokenRequest | None = None,
    principal: SyncPrincipal = Depends(require_sync_principal),
    runtime: AppRuntime = Depends(get_runtime),
    session: AsyncSession = Depends(get_db_session),
) -> CreateMcpTokenResponse:
    """Issues an additional API key without revoking existing keys."""
    max_tokens = runtime.settings.max_mcp_tokens_per_account
    active_count = int(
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
    if active_count >= max_tokens:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={
                "code": "mcp_token_limit_reached",
                "detail": f"Active API key limit ({max_tokens}) reached. Revoke an unused key first.",
            },
        )
    ts = now_ms()
    label = body.label if body is not None else "Agent"
    can_write_dash = bool(body.can_write_dashboard) if body is not None else False
    new_raw, new_prefix = generate_mcp_token()
    row = McpToken(
        account_id=principal.account_id,
        label=label,
        token_prefix=new_prefix,
        token_hash=sha256_hex(new_raw),
        can_write_dashboard=1 if can_write_dash else 0,
        last_used_at=None,
        revoked_at=None,
        created_at=ts,
    )
    session.add(row)
    await session.commit()
    await session.refresh(row)

    base = _base_url(request, runtime)
    return CreateMcpTokenResponse(
        id=row.id,
        label=row.label,
        mcp_token=new_raw,
        mcp_token_prefix=new_prefix,
        created_at=_iso_utc(row.created_at) or "",
        mcp_url=f"{base}/mcp",
        rest_base_url=f"{base}/v1/health",
        rest_guide_url=f"{base}/v1/health/guide",
        can_write_dashboard=bool(row.can_write_dashboard),
    )


@router.patch("/mcp/tokens/{token_id}", response_model=McpTokenItem)
async def update_mcp_token(
    token_id: int,
    body: UpdateMcpTokenRequest,
    principal: SyncPrincipal = Depends(require_sync_principal),
    session: AsyncSession = Depends(get_db_session),
) -> McpTokenItem:
    """Updates an existing active API key's label or opt-in dashboard control permission."""
    row = await session.scalar(
        select(McpToken).where(
            McpToken.id == token_id,
            McpToken.account_id == principal.account_id,
            McpToken.revoked_at.is_(None),
        )
    )
    if row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={
                "code": "mcp_token_not_found",
                "detail": "API key not found or already revoked.",
            },
        )
    if body.label is not None:
        row.label = body.label
    if body.can_write_dashboard is not None:
        row.can_write_dashboard = 1 if body.can_write_dashboard else 0
    await session.commit()
    await session.refresh(row)
    return McpTokenItem(
        id=row.id,
        label=row.label or "Default",
        token_prefix=row.token_prefix,
        created_at=_iso_utc(row.created_at) or "",
        last_used_at=_iso_utc(row.last_used_at),
        can_write_dashboard=bool(row.can_write_dashboard),
    )


@router.delete("/mcp/tokens/{token_id}", response_model=RevokeMcpTokenResponse)
async def revoke_mcp_token(
    token_id: int,
    principal: SyncPrincipal = Depends(require_sync_principal),
    session: AsyncSession = Depends(get_db_session),
) -> RevokeMcpTokenResponse:
    """Revokes a single read-only API key owned by the authenticated account."""
    ts = now_ms()
    res = await session.execute(
        update(McpToken)
        .where(
            McpToken.id == token_id,
            McpToken.account_id == principal.account_id,
            McpToken.revoked_at.is_(None),
        )
        .values(revoked_at=ts)
    )
    await session.commit()
    if int(res.rowcount or 0) == 0:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail={
                "code": "mcp_token_not_found",
                "detail": "API key not found or already revoked.",
            },
        )
    return RevokeMcpTokenResponse(status="ok", revoked_id=token_id)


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
    """Deletes all cached health records, events, device snapshots, dashboard pins, and delivery receipts."""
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
        delete(DashboardState).where(DashboardState.account_id == principal.account_id)
    )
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
    account = await session.get(Account, principal.account_id)
    if account is not None and account.email_hash:
        await session.execute(
            delete(EmailVerificationCode).where(
                EmailVerificationCode.email_hash == account.email_hash
            )
        )
    # Delete child tables explicitly as well so behavior stays identical across SQL backends.
    for model in (
        HealthRecord,
        HealthEvent,
        DeviceSnapshot,
        Delivery,
        DashboardState,
        McpToken,
        RefreshToken,
    ):
        await session.execute(delete(model).where(model.account_id == principal.account_id))
    await session.execute(delete(Account).where(Account.id == principal.account_id))
    await session.commit()
    return DeleteAccountResponse(status="ok", deleted=True)
