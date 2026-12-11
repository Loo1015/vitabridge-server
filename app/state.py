from __future__ import annotations

from collections.abc import AsyncIterator, Mapping, Sequence
from contextlib import asynccontextmanager
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from fastapi import Depends, HTTPException, Request, status
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.mailer import Mailer
from app.auth.security import (
    DEMO_ACCOUNT_ID,
    DEMO_MCP_TOKEN_PREFIX,
    MCP_TOKEN_PREFIX,
    DashboardPrincipal,
    ReadPrincipal,
    SlidingWindowRateLimiter,
    SyncPrincipal,
    constant_time_equals,
    decode_sync_access_token,
    extract_bearer_token,
    now_ms,
    sha256_hex,
)
from app.config import Settings
from app.crypto import PayloadCipher
from app.db.models import Account, McpToken
from app.db.session import Database

if TYPE_CHECKING:
    from app.mcp_server.demo_data import DemoRuntime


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
    dashboard_account_limiter: SlidingWindowRateLimiter | None = None
    demo: DemoRuntime | None = None
    demo_ip_limiter: SlidingWindowRateLimiter | None = None
    demo_global_limiter: SlidingWindowRateLimiter | None = None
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


def extract_client_ip(
    xff_headers: Sequence[str],
    real_ip: str | None,
    peer_host: str | None,
    settings: Settings,
) -> str:
    if settings.trust_proxy_headers:
        combined = ",".join(val for val in xff_headers if val)
        if combined:
            # Prefer the rightmost non-empty hop appended/overwritten by the trusted edge or
            # reverse proxy (Nginx, Caddy, Cloudflare Tunnel, Tailscale Funnel). Never take
            # the leftmost hop, and do not prefer X-Real-IP because Caddy/Tailscale leave
            # inbound X-Real-IP intact unless explicitly overwritten.
            for part in reversed(combined.split(",")):
                candidate = part.strip()
                if candidate:
                    return candidate
        if real_ip and real_ip.strip():
            return real_ip.strip()
    return peer_host if peer_host else "unknown"


def client_ip(request: Request, settings: Settings) -> str:
    getlist = getattr(request.headers, "getlist", None)
    if callable(getlist):
        xff_headers = list(getlist("x-forwarded-for"))
    else:
        raw_xff = request.headers.get("x-forwarded-for")
        xff_headers = [raw_xff] if raw_xff else []
    real_ip = request.headers.get("x-real-ip")
    peer_host = request.client.host if request.client else None
    return extract_client_ip(xff_headers, real_ip, peer_host, settings)


def client_ip_from_scope(scope: Mapping[str, Any], settings: Settings) -> str:
    xff_headers: list[str] = []
    real_ip: str | None = None
    for raw_k, raw_v in scope.get("headers", []):
        key = raw_k.decode("latin1").lower()
        if key == "x-forwarded-for":
            xff_headers.append(raw_v.decode("latin1"))
        elif key == "x-real-ip":
            real_ip = raw_v.decode("latin1")
    client = scope.get("client")
    peer_host = client[0] if isinstance(client, (tuple, list)) and client else None
    return extract_client_ip(xff_headers, real_ip, peer_host, settings)


def enforce_demo_rate_limit(ip: str, runtime: AppRuntime) -> bool:
    """Enforces per-IP limit BEFORE global limit so one abusive IP cannot starve others."""
    if runtime.demo_ip_limiter is not None and not runtime.demo_ip_limiter.allow(ip):
        return False
    if runtime.demo_global_limiter is not None and not runtime.demo_global_limiter.allow("global"):
        return False
    return True


async def resolve_mcp_read_principal(
    raw_token: str,
    ip: str,
    runtime: AppRuntime,
) -> ReadPrincipal:
    """Validates `vb_mcp_xxx` tokens, short-circuiting `vb_mcp_demo_` before touching vitabridge.db."""
    if raw_token.startswith(DEMO_MCP_TOKEN_PREFIX):
        configured = runtime.settings.demo_mcp_token
        if not configured or not constant_time_equals(raw_token, configured):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail={
                    "code": "invalid_mcp_token",
                    "detail": "Read-only token is invalid or revoked.",
                },
            )
        if not enforce_demo_rate_limit(ip, runtime):
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail={
                    "code": "demo_rate_limited",
                    "detail": "Public demo rate limit exceeded; please retry shortly.",
                },
                headers={"Retry-After": "60"},
            )
        return ReadPrincipal(
            account_id=DEMO_ACCOUNT_ID,
            token_id=0,
            token_prefix=DEMO_MCP_TOKEN_PREFIX,
            can_write_dashboard=False,
            is_demo=True,
        )

    async with runtime.db.session_factory() as auth_session:
        principal = await resolve_read_token(raw_token, auth_session)
    if principal is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={"code": "invalid_mcp_token", "detail": "Read-only token is invalid or revoked."},
        )
    return principal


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
        can_write_dashboard=bool(getattr(row, "can_write_dashboard", 0)),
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
    return await resolve_mcp_read_principal(raw_token, client_ip(request, runtime.settings), runtime)


def _enforce_dashboard_rate_limit(account_id: str, runtime: AppRuntime) -> None:
    limiter = runtime.dashboard_account_limiter
    if limiter is not None and not limiter.allow(account_id):
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail={
                "code": "rate_limited",
                "detail": "Dashboard API rate limit exceeded; please retry shortly.",
            },
            headers={"Retry-After": "60"},
        )


async def require_dashboard_read_principal(
    request: Request,
    runtime: AppRuntime = Depends(get_runtime),
) -> DashboardPrincipal:
    """Authenticates `/v1/dashboard/*` reads via account JWT (`access_token`) or `vb_mcp_xxx`."""
    raw_token = extract_bearer_token(request.headers.get("authorization"))
    if raw_token is None and runtime.settings.allow_query_token:
        q = request.query_params.get("token")
        if q and q.strip():
            raw_token = q.strip()
    if not raw_token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={
                "code": "missing_token",
                "detail": "Missing Authorization: Bearer token (account JWT or vb_mcp_xxx).",
            },
        )
    if raw_token.startswith(MCP_TOKEN_PREFIX):
        read_p = await resolve_mcp_read_principal(
            raw_token, client_ip(request, runtime.settings), runtime
        )
        if read_p.is_demo:
            return DashboardPrincipal(
                account_id=read_p.account_id,
                auth_kind="mcp_token",
                can_edit=False,
                token_prefix=read_p.token_prefix,
                is_demo=True,
            )
        _enforce_dashboard_rate_limit(read_p.account_id, runtime)
        return DashboardPrincipal(
            account_id=read_p.account_id,
            auth_kind="mcp_token",
            can_edit=read_p.can_write_dashboard,
            token_prefix=read_p.token_prefix,
            is_demo=False,
        )

    sync_p = decode_sync_access_token(raw_token, runtime.settings.jwt_secret)
    if sync_p is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={"code": "invalid_token", "detail": "Access token is invalid or expired."},
        )
    async with runtime.db.session_factory() as auth_session:
        exists = await auth_session.scalar(
            select(Account.id).where(Account.id == sync_p.account_id)
        )
    if exists is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={"code": "account_not_found", "detail": "Account no longer exists."},
        )
    _enforce_dashboard_rate_limit(sync_p.account_id, runtime)
    return DashboardPrincipal(
        account_id=sync_p.account_id,
        auth_kind="sync_jwt",
        can_edit=True,
        token_prefix=None,
    )


async def require_dashboard_write_principal(
    principal: DashboardPrincipal = Depends(require_dashboard_read_principal),
) -> DashboardPrincipal:
    """Requires either an account JWT (`access_token`) or a `vb_mcp_xxx` key with `can_write_dashboard=True`."""
    if principal.is_demo:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={
                "code": "demo_read_only",
                "detail": (
                    "Public demo key is strictly read-only. Pair or self-host VitaBridge "
                    "to customize dashboard state or pin insights."
                ),
            },
        )
    if not principal.can_edit:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={
                "code": "dashboard_write_forbidden",
                "detail": (
                    "This API key is strictly read-only. Issue or enable a key with "
                    "`can_write_dashboard=true` (or sign in with your account) to modify dashboard state."
                ),
            },
        )
    return principal


@asynccontextmanager
async def open_query_context(
    runtime: AppRuntime,
    principal: ReadPrincipal | DashboardPrincipal,
) -> AsyncIterator[tuple[AsyncSession, PayloadCipher]]:
    """Single source of truth routing demo reads to DemoRuntime and real reads to runtime.db."""
    if principal.is_demo:
        if runtime.demo is None:
            raise RuntimeError("Demo runtime is not initialized.")
        async with runtime.demo.session() as demo_session:
            yield demo_session, runtime.demo.cipher
        return
    async with runtime.db.session_factory() as prod_session:
        yield prod_session, runtime.cipher


async def get_read_query_context(
    principal: ReadPrincipal = Depends(require_read_principal),
    runtime: AppRuntime = Depends(get_runtime),
) -> AsyncIterator[tuple[AsyncSession, PayloadCipher]]:
    async with open_query_context(runtime, principal) as ctx:
        yield ctx


async def get_dashboard_read_context(
    principal: DashboardPrincipal = Depends(require_dashboard_read_principal),
    runtime: AppRuntime = Depends(get_runtime),
) -> AsyncIterator[tuple[AsyncSession, PayloadCipher]]:
    async with open_query_context(runtime, principal) as ctx:
        yield ctx
