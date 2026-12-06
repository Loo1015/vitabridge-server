from __future__ import annotations

import hashlib
import hmac
import secrets
import time
from collections import defaultdict, deque
from dataclasses import dataclass

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError

SCOPE_SYNC = "sync"
MCP_TOKEN_PREFIX = "vb_mcp_"
REFRESH_TOKEN_PREFIX = "vbref_"
RECOVERY_CODE_PREFIX = "vbr_"
ACCOUNT_ID_PREFIX = "vb_"

_hasher = PasswordHasher(time_cost=2, memory_cost=19_456, parallelism=1)


def now_ms() -> int:
    return int(time.time() * 1000)


def sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def constant_time_equals(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


def generate_account_id() -> str:
    return f"{ACCOUNT_ID_PREFIX}{secrets.token_hex(12)}"


def generate_recovery_code() -> str:
    return f"{RECOVERY_CODE_PREFIX}{secrets.token_urlsafe(24)}"


def generate_refresh_token() -> str:
    return f"{REFRESH_TOKEN_PREFIX}{secrets.token_urlsafe(32)}"


def generate_mcp_token() -> tuple[str, str]:
    raw = f"{MCP_TOKEN_PREFIX}{secrets.token_urlsafe(32)}"
    prefix = raw[:13]  # e.g. vb_mcp_a1B2c3
    return raw, prefix


def hash_recovery_code(recovery_code: str) -> str:
    return _hasher.hash(recovery_code)


def verify_recovery_code(recovery_hash: str, candidate: str) -> bool:
    try:
        return _hasher.verify(recovery_hash, candidate)
    except (VerifyMismatchError, ValueError):
        return False


def create_access_token(
    account_id: str,
    jwt_secret: str,
    expire_minutes: int,
    now_seconds: int | None = None,
) -> tuple[str, int]:
    issued_at = int(time.time()) if now_seconds is None else now_seconds
    ttl_seconds = expire_minutes * 60
    payload = {
        "sub": account_id,
        "scope": SCOPE_SYNC,
        "iat": issued_at,
        "exp": issued_at + ttl_seconds,
        "jti": secrets.token_hex(8),
    }
    token = jwt.encode(payload, jwt_secret, algorithm="HS256")
    return token, ttl_seconds


@dataclass(frozen=True)
class SyncPrincipal:
    account_id: str


@dataclass(frozen=True)
class ReadPrincipal:
    account_id: str
    token_id: int
    token_prefix: str


def decode_sync_access_token(token: str, jwt_secret: str) -> SyncPrincipal | None:
    if not token or token.startswith(MCP_TOKEN_PREFIX) or token.startswith(REFRESH_TOKEN_PREFIX):
        return None
    try:
        claims = jwt.decode(
            token,
            jwt_secret,
            algorithms=["HS256"],
            options={"require": ["sub", "scope", "exp"]},
        )
    except jwt.PyJWTError:
        return None
    if claims.get("scope") != SCOPE_SYNC:
        return None
    sub = claims.get("sub")
    if not isinstance(sub, str) or not sub.startswith(ACCOUNT_ID_PREFIX):
        return None
    return SyncPrincipal(account_id=sub)


def extract_bearer_token(auth_header: str | None) -> str | None:
    if not auth_header:
        return None
    parts = auth_header.strip().split(" ", 1)
    if len(parts) != 2 or parts[0].lower() != "bearer":
        return None
    token = parts[1].strip()
    return token or None


class SlidingWindowRateLimiter:
    """In-memory per-IP sliding window limiter for auth endpoints."""

    def __init__(self, max_requests: int, window_seconds: float = 60.0) -> None:
        self._max = max_requests
        self._window = window_seconds
        self._buckets: dict[str, deque[float]] = defaultdict(deque)

    def allow(self, key: str, now_mono: float | None = None) -> bool:
        now = time.monotonic() if now_mono is None else now_mono
        cutoff = now - self._window
        bucket = self._buckets[key]
        while bucket and bucket[0] <= cutoff:
            bucket.popleft()
        if len(bucket) >= self._max:
            return False
        bucket.append(now)
        # Opportunistic cleanup to keep memory bounded under random IPs.
        if len(self._buckets) > 4096:
            stale = [k for k, q in self._buckets.items() if not q or q[-1] <= cutoff]
            for k in stale:
                del self._buckets[k]
        return True
