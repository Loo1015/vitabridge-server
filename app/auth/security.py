from __future__ import annotations

import hashlib
import hmac
import ipaddress
import re
import secrets
import time
from collections import defaultdict, deque
from dataclasses import dataclass

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError

SCOPE_SYNC = "sync"
MCP_TOKEN_PREFIX = "vb_mcp_"
DEMO_MCP_TOKEN_PREFIX = "vb_mcp_demo_"
DEMO_ACCOUNT_ID = "vb_demo_public"
REFRESH_TOKEN_PREFIX = "vbref_"
RECOVERY_CODE_PREFIX = "vbr_"
ACCOUNT_ID_PREFIX = "vb_"

_hasher = PasswordHasher(time_cost=2, memory_cost=19_456, parallelism=1)
_DUMMY_PASSWORD_HASH = _hasher.hash("vitabridge-dummy-constant-time-probe-0000")
_EMAIL_RE = re.compile(
    r"^[a-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}@[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
    r"(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$"
)
OTP_CODE_LENGTH = 6


def normalize_and_validate_email(raw: str) -> str:
    """Normalizes an email address to lowercase ASCII-safe form and rejects invalid syntax."""
    if not raw or any(ch in raw for ch in ("\r", "\n", "\x00")):
        raise ValueError("Invalid email address.")
    cleaned = raw.strip().lower()
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in cleaned):
        raise ValueError("Invalid email address.")
    if len(cleaned) > 254 or ".." in cleaned or not _EMAIL_RE.match(cleaned):
        raise ValueError("Invalid email address.")
    local, domain = cleaned.split("@", 1)
    if local.startswith(".") or local.endswith(".") or len(domain) > 253:
        raise ValueError("Invalid email address.")
    return cleaned


def mask_email(email: str) -> str:
    cleaned = email.strip().lower()
    if "@" not in cleaned:
        return "***"
    local, domain = cleaned.split("@", 1)
    if len(local) <= 1:
        masked_local = "*"
    elif len(local) == 2:
        masked_local = f"{local[0]}***"
    else:
        masked_local = f"{local[0]}***{local[-1]}"
    return f"{masked_local}@{domain}"


def is_email_domain_blocked(normalized_email: str, blocked_domains: frozenset[str]) -> bool:
    if not blocked_domains or "@" not in normalized_email:
        return False
    domain = normalized_email.rsplit("@", 1)[1].strip().lower()
    return any(domain == blocked or domain.endswith(f".{blocked}") for blocked in blocked_domains)


def ip_subnet_key(raw_ip: str) -> str:
    """Groups client IPs into /24 (IPv4) or /48 (IPv6) buckets for subnet rate limiting."""
    cleaned = (raw_ip or "").strip()
    if not cleaned:
        return "unknown"
    try:
        addr = ipaddress.ip_address(cleaned)
    except ValueError:
        return cleaned
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    prefix = 24 if isinstance(addr, ipaddress.IPv4Address) else 48
    return str(ipaddress.ip_network(f"{addr}/{prefix}", strict=False))


def derive_email_hmac_key(jwt_secret: str, explicit_secret: str = "") -> bytes:
    source = (explicit_secret or jwt_secret).encode("utf-8")
    return hmac.new(source, b"vitabridge:email-index:v1", hashlib.sha256).digest()


def compute_email_hash(normalized_email: str, jwt_secret: str, explicit_secret: str = "") -> str:
    key = derive_email_hmac_key(jwt_secret, explicit_secret)
    return hmac.new(key, normalized_email.encode("utf-8"), hashlib.sha256).hexdigest()


def generate_otp_code() -> str:
    return f"{secrets.randbelow(10**OTP_CODE_LENGTH):0{OTP_CODE_LENGTH}d}"


def hash_otp_code(
    *,
    email_hash: str,
    purpose: str,
    code: str,
    jwt_secret: str,
    explicit_secret: str = "",
) -> str:
    key = hmac.new(
        (explicit_secret or jwt_secret).encode("utf-8"),
        b"vitabridge:email-otp:v1",
        hashlib.sha256,
    ).digest()
    msg = f"{purpose}:{email_hash}:{code.strip()}".encode()
    return hmac.new(key, msg, hashlib.sha256).hexdigest()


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
    while True:
        raw = f"{MCP_TOKEN_PREFIX}{secrets.token_urlsafe(32)}"
        if not raw.startswith(DEMO_MCP_TOKEN_PREFIX):
            break
    prefix = raw[:13]  # e.g. vb_mcp_a1B2c3
    return raw, prefix


def hash_recovery_code(recovery_code: str) -> str:
    return _hasher.hash(recovery_code)


def verify_recovery_code(recovery_hash: str, candidate: str) -> bool:
    if not recovery_hash:
        return False
    try:
        return _hasher.verify(recovery_hash, candidate)
    except (VerifyMismatchError, ValueError):
        return False


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(password_hash: str | None, candidate: str) -> bool:
    target = password_hash if password_hash else _DUMMY_PASSWORD_HASH
    try:
        ok = _hasher.verify(target, candidate)
    except (VerifyMismatchError, ValueError):
        return False
    return bool(password_hash) and ok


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
    can_write_dashboard: bool = False
    is_demo: bool = False


@dataclass(frozen=True)
class DashboardPrincipal:
    account_id: str
    auth_kind: str  # "sync_jwt" | "mcp_token"
    can_edit: bool
    token_prefix: str | None = None
    is_demo: bool = False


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

    def __init__(
        self, max_requests: int, window_seconds: float = 60.0, *, max_keys: int | None = None
    ) -> None:
        self._max = max_requests
        self._window = window_seconds
        self._max_keys = max_keys
        self._buckets: dict[str, deque[float]] = defaultdict(deque)

    def allow(self, key: str, now_mono: float | None = None) -> bool:
        if self._max <= 0:
            return True
        now = time.monotonic() if now_mono is None else now_mono
        cutoff = now - self._window
        if self._max_keys is not None and key not in self._buckets:
            if len(self._buckets) >= self._max_keys:
                self._prune(cutoff)
            if len(self._buckets) >= self._max_keys:
                return False
        bucket = self._buckets[key]
        while bucket and bucket[0] <= cutoff:
            bucket.popleft()
        if len(bucket) >= self._max:
            return False
        bucket.append(now)
        # Opportunistic cleanup to keep memory bounded under random IPs.
        if len(self._buckets) > 4096:
            self._prune(cutoff)
        return True

    def _prune(self, cutoff: float) -> None:
        stale = [k for k, q in self._buckets.items() if not q or q[-1] <= cutoff]
        for k in stale:
            del self._buckets[k]
