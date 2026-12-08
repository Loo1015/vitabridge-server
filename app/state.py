from __future__ import annotations

from dataclasses import dataclass

from fastapi import Depends, HTTPException, Request, status
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.mailer import Mailer
from app.auth.security import (
    MCP_TOKEN_PREFIX,
    ReadPrincipal,
    SlidingWindowRateLimiter,
    SyncPrincipal,
    decode_sync_access_token,
    extract_bearer_token,
    now_ms,
    sha256_hex,
)
from app.config import Settings
from app.crypto import PayloadCipher
from app.db.models import Account, McpToken
from app.db.session import Database


@dataclass
class AppRuntime:
    settings: Settings
    db: Database
    cipher: PayloadCipher
    auth_limiter: SlidingWindowRateLimiter
    mailer: Mailer
    email_ip_limiter: SlidingWindowRateLimiter
    email_subnet_limiter: SlidingWindowRateLimiter
    diagnostic_ip_limiter: SlidingWindowRateLimiter
    diagnostic_total_limiter: SlidingWindowRateLimiter
    ingest_account_limiter: SlidingWindowRateLimiter | None = None
    maintenance_mode_override: bool | None = None
    maintenance_message_override: str | None = None
    max_total_accounts_override: int | None = None
    max_daily_new_accounts_override: int | None = None

    def is_maintenance_mode(self) -> bool:
        if self.maintenance_mode_override is not None:
            return self.maintenance_mode_override
        return self.settings.cloud_maintenance_mode

    def maintenance_message(self) -> str:
        if self.maintenance_message_override is not None:
            return self.maintenance_message_override.strip()
        return self.settings.cloud_maintenance_message.strip()

    def effective_max_total_accounts(self) -> int:
        if self.max_total_accounts_override is not None:
            return max(0, self.max_total_accounts_override)
        return self.settings.max_total_accounts

    def effective_max_daily_new_accounts(self) -> int:
        if self.max_daily_new_accounts_override is not None:
            return max(0, self.max_daily_new_accounts_override)
        return self.settings.max_daily_new_accounts


def get_runtime(request: Request) -> AppRuntime:
    return request.app.state.runtime


async def get_db_session(runtime: AppRuntime = Depends(get_runtime)):
    async with runtime.db.session_factory() as session:
        yield session


def client_ip(request: Request, settings: Settings) -> str:
    if settings.trust_proxy_headers:
        # Prefer X-Real-IP, which single-hop reverse proxies (Nginx/Caddy) overwrite
        # unconditionally with the TCP peer address ($remote_addr), preventing spoofing.
        real_ip = request.headers.get("x-real-ip")
        if real_ip and real_ip.strip():
            return real_ip.strip()
        forwarded = request.headers.get("x-forwarded-for")
        if forwarded:
            # Take the rightmost hop appended by our trusted reverse proxy (never leftmost,
            # which an attacker can forge to bypass per-IP rate limits).
            last = forwarded.rsplit(",", 1)[-1].strip()
            if last:
                return last
    return request.client.host if request.client else "unknown"


def enforce_auth_rate_limit(request: Request, runtime: AppRuntime = Depends(get_runtime)) -> None:
    ip = client_ip(request, runtime.settings)
    if not runtime.auth_limiter.allow(ip):
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail={"code": "rate_limited", "detail": "Too many requests; please retry shortly."},
        )


async def require_sync_principal(
    request: Request,
    runtime: AppRuntime = Depends(get_runtime),
) -> SyncPrincipal:
    """Strictly requires a mobile sync JWT access_token (`scope=sync`).

    Uses its own short-lived session so route handlers keep a pristine AsyncSession for
    single-transaction batch writes. Rejects read-only `vb_mcp_xxx` tokens with 403.
    """
    token = extract_bearer_token(request.headers.get("authorization"))
    if not token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={"code": "missing_token", "detail": "Missing Authorization: Bearer token."},
        )
    if token.startswith(MCP_TOKEN_PREFIX):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={
                "code": "read_only_token",
                "detail": "Read-only MCP token cannot access write or account endpoints.",
            },
        )
    principal = decode_sync_access_token(token, runtime.settings.jwt_secret)
    if principal is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={"code": "invalid_token", "detail": "Access token is invalid or expired."},
        )
    async with runtime.db.session_factory() as auth_session:
        exists = await auth_session.scalar(
            select(Account.id).where(Account.id == principal.account_id)
        )
    if exists is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={"code": "account_not_found", "detail": "Account no longer exists."},
        )
    return principal


async def resolve_read_token(
    raw_token: str,
    session: AsyncSession,
    *,
    touch_last_used: bool = True,
) -> ReadPrincipal | None:
    if not raw_token or not raw_token.startswith(MCP_TOKEN_PREFIX):
        return None
    token_hash = sha256_hex(raw_token)
    row = await session.scalar(
        select(McpToken).where(
            McpToken.token_hash == token_hash,
            McpToken.revoked_at.is_(None),
        )
    )
    if row is None:
        return None
    if touch_last_used:
        ts = now_ms()
        # Avoid thrashing SQLite writes on rapid bursts; update at most once per minute.
        if row.last_used_at is None or ts - row.last_used_at >= 60_000:
            await session.execute(
                update(McpToken).where(McpToken.id == row.id).values(last_used_at=ts)
            )
            await session.commit()
    return ReadPrincipal(
        account_id=row.account_id,
        token_id=row.id,
        token_prefix=row.token_prefix,
    )


async def require_read_principal(
    request: Request,
    runtime: AppRuntime = Depends(get_runtime),
) -> ReadPrincipal:
    """Strictly requires a read-only `vb_mcp_xxx` token.

    Prefers `Authorization: Bearer vb_mcp_xxx`. Rejects mobile sync JWTs with 403 so
    sync credentials are never mistakenly shared with external assistants.
    """
    raw_token = extract_bearer_token(request.headers.get("authorization"))
    if raw_token is None and runtime.settings.allow_query_token:
        q = request.query_params.get("token")
        if q and q.strip():
            raw_token = q.strip()
    if not raw_token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={"code": "missing_token", "detail": "Missing read-only Bearer vb_mcp_xxx token."},
        )
    if not raw_token.startswith(MCP_TOKEN_PREFIX):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={
                "code": "wrong_token_scope",
                "detail": "Health read endpoints require a read-only vb_mcp_xxx token.",
            },
        )
    async with runtime.db.session_factory() as auth_session:
        principal = await resolve_read_token(raw_token, auth_session)
    if principal is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={"code": "invalid_mcp_token", "detail": "Read-only token is invalid or revoked."},
        )
    return principal
