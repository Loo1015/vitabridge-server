from __future__ import annotations

import re
from functools import lru_cache

from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_env: str = "development"
    public_base_url: str = "http://127.0.0.1:8000"
    host: str = "0.0.0.0"
    port: int = 8000

    jwt_secret: str = "dev-insecure-jwt-secret-replace-before-production-0000"
    access_token_expire_minutes: int = Field(default=60, ge=5, le=1440)
    refresh_token_expire_days: int = Field(default=90, ge=1, le=365)
    # Optional invite code gate for closed beta (leave blank for open registration)
    invite_code: str = ""

    # === Auth Modes ===
    # Default: email verification + password enabled; anonymous accounts disabled (opt-in for self-host).
    auth_allow_email: bool = True
    auth_allow_anonymous: bool = False
    password_min_length: int = Field(default=8, ge=8, le=64)

    # === Email OTP Verification ===
    email_code_ttl_minutes: int = Field(default=10, ge=1, le=60)
    email_code_cooldown_seconds: int = Field(default=60, ge=1, le=600)
    email_code_max_attempts: int = Field(default=5, ge=1, le=20)
    email_code_max_per_hour: int = Field(default=10, ge=1, le=200)
    email_code_ip_max_per_hour: int = Field(default=30, ge=1, le=1000)
    # Per-/24 (IPv4) or /48 (IPv6) hourly OTP cap (0 disables). Defends against same-subnet rotation.
    email_code_subnet_max_per_hour: int = Field(default=60, ge=0, le=5000)
    # Persistent UTC daily global OTP circuit breaker across all users/IPs (0 disables).
    email_code_global_max_per_day: int = Field(default=500, ge=0, le=100_000)
    # Optional comma-separated blocked email domains for registration (e.g. throwaway domains).
    email_blocked_domains: str = ""
    # Optional global account capacity cap for single-node beta deployments (0 = unlimited).
    max_total_accounts: int = Field(default=0, ge=0, le=1_000_000)
    # Optional UTC daily new-account cap for controlled beta rollouts (0 = unlimited).
    max_daily_new_accounts: int = Field(default=0, ge=0, le=100_000)
    # Allow users to join the waitlist when registration capacity is full.
    waitlist_enabled: bool = True
    # One-click global cloud sync maintenance switch (clients keep local features running).
    cloud_maintenance_mode: bool = False
    cloud_maintenance_message: str = ""
    # Optional dedicated HMAC key for account email_hash lookup index; defaults to JWT_SECRET derivation.
    email_hash_secret: str = ""

    # === Outbound Mailer (`smtp` | `resend` | `console`) ===
    # Default `console` for local dev/tests; production with AUTH_ALLOW_EMAIL=true requires `smtp` or `resend`.
    mail_provider: str = "console"
    mail_from: str = "noreply@example.com"
    mail_from_name: str = "VitaBridge"
    smtp_host: str = ""
    smtp_port: int = Field(default=465, ge=1, le=65535)
    smtp_username: str = ""
    smtp_password: str = ""
    smtp_use_ssl: bool = True
    smtp_use_starttls: bool = False
    smtp_timeout_seconds: int = Field(default=15, ge=3, le=60)
    resend_api_key: str = ""
    resend_api_base: str = "https://api.resend.com"

    # 32-byte AES-256-GCM key as 64-char hex or base64/urlsafe-base64; empty disables encryption.
    data_encryption_key: str = ""

    database_url: str = "sqlite+aiosqlite:///./data/vitabridge.db"

    retention_days: int = Field(default=30, ge=1, le=3650)
    backfill_retention_days: int = Field(default=7, ge=1, le=365)
    purge_interval_minutes: int = Field(default=60, ge=1, le=1440)

    max_ingest_bytes: int = Field(default=1_048_576, ge=4096, le=10_485_760)
    max_ingest_items: int = Field(default=500, ge=1, le=2000)
    max_records_per_account: int = Field(default=50_000, ge=10, le=500_000)
    # Per-account cloud cache payload storage cap in bytes (default 20 MiB; 0 disables).
    max_storage_bytes_per_account: int = Field(default=20_971_520, ge=0, le=536_870_912)
    # Per-account sliding-window ingest rate limit per hour (default 60/hr; 0 disables).
    ingest_rate_limit_per_hour: int = Field(default=60, ge=0, le=5000)
    max_mcp_tokens_per_account: int = Field(default=10, ge=1, le=50)

    allow_query_token: bool = False
    mcp_allowed_hosts: str = ""
    # Optional public read-only MCP/Dashboard demo key (empty disables).
    demo_mcp_token: str = ""
    demo_rate_limit_per_minute: int = Field(default=30, ge=0, le=600)
    demo_global_rate_limit_per_minute: int = Field(default=300, ge=0, le=10_000)
    # Comma-separated browser origins allowed for CORS (production defaults to official site only).
    cors_allow_origins: str = "https://vitabridge.org"
    cors_allow_origin_regex: str = ""
    # Per-account sliding-window rate limit for /v1/dashboard/* per minute (default 60/min; 0 disables).
    dashboard_rate_limit_per_minute: int = Field(default=60, ge=0, le=6000)

    auth_rate_limit_per_minute: int = Field(default=20, ge=1, le=600)
    trust_proxy_headers: bool = True
    admin_secret: SecretStr = SecretStr("")
    github_releases_repo: str = "Loo1015/VitaBridge"
    github_token: SecretStr = SecretStr("")
    app_releases_cache_ttl_seconds: int = Field(default=900, ge=60, le=86400)
    # Public base URL that /v1/app/download/* redirects to after recording a download.
    app_download_redirect_base_url: str = "https://dl.vitabridge.org"
    # Optional read-only Cloudflare Web Analytics integration for /admin/traffic.
    cf_analytics_api_token: SecretStr = SecretStr("")
    cf_account_id: str = ""
    cf_web_analytics_site_tag: str = ""
    cf_analytics_cache_ttl_seconds: int = Field(default=900, ge=60, le=86400)

    @field_validator("public_base_url", "resend_api_base", "app_download_redirect_base_url")
    @classmethod
    def normalize_base_url(cls, v: str) -> str:
        return v.strip().rstrip("/")

    @field_validator(
        "invite_code",
        "data_encryption_key",
        "jwt_secret",
        "email_hash_secret",
        "mail_provider",
        "mail_from",
        "mail_from_name",
        "smtp_host",
        "smtp_username",
        "resend_api_key",
        "cors_allow_origins",
        "cors_allow_origin_regex",
        "demo_mcp_token",
        "cf_account_id",
        "cf_web_analytics_site_tag",
    )
    @classmethod
    def strip_secrets(cls, v: str) -> str:
        return v.strip()

    def validate_runtime(self) -> None:
        secret = self.admin_secret.get_secret_value()
        if secret and (len(secret) < 32 or any(not 33 <= ord(char) <= 126 for char in secret)):
            raise ValueError("ADMIN_SECRET must be empty or at least 32 printable non-space ASCII characters.")
        if not self.auth_allow_email and not self.auth_allow_anonymous:
            raise ValueError("At least one of AUTH_ALLOW_EMAIL or AUTH_ALLOW_ANONYMOUS must be true.")
        provider = self.mail_provider.lower()
        if provider not in {"console", "smtp", "resend"}:
            raise ValueError("MAIL_PROVIDER must be one of: console, smtp, resend.")
        if self.smtp_use_ssl and self.smtp_use_starttls:
            raise ValueError("SMTP_USE_SSL and SMTP_USE_STARTTLS cannot both be true.")
        if self.demo_mcp_token:
            if not re.fullmatch(r"vb_mcp_demo_[A-Za-z0-9_-]{8,116}", self.demo_mcp_token):
                raise ValueError(
                    "DEMO_MCP_TOKEN must be empty or match vb_mcp_demo_<8..116 URL-safe ASCII chars>."
                )
            if self.app_env.lower() == "production" and "replace-with" in self.demo_mcp_token.lower():
                raise ValueError(
                    "DEMO_MCP_TOKEN must not use a template placeholder ('replace-with...') in production."
                )
        if self.app_env.lower() == "production":
            if (
                len(self.jwt_secret) < 32
                or "replace-with" in self.jwt_secret
                or "dev-insecure" in self.jwt_secret
            ):
                raise ValueError(
                    "JWT_SECRET must be a high-entropy string (>= 32 chars) in production."
                )
            if "replace-with" in self.invite_code.lower():
                raise ValueError(
                    "INVITE_CODE must not use a template placeholder ('replace-with...') in production."
                )
            if self.auth_allow_email:
                if provider == "console":
                    raise ValueError(
                        "MAIL_PROVIDER=console is not allowed in production when AUTH_ALLOW_EMAIL=true. "
                        "Configure MAIL_PROVIDER=smtp (e.g. Aliyun DirectMail) or resend. "
                        "For personal self-hosting without email, set AUTH_ALLOW_EMAIL=false and "
                        "AUTH_ALLOW_ANONYMOUS=true (see .env.selfhost.example or scripts/init-selfhost.sh)."
                    )
                if not self.mail_from or self.mail_from.lower().endswith("@example.com"):
                    raise ValueError(
                        "MAIL_FROM must be set to a verified sender address in production."
                    )
                if provider == "smtp":
                    if not self.smtp_host or not self.smtp_username or not self.smtp_password:
                        raise ValueError(
                            "SMTP_HOST, SMTP_USERNAME, and SMTP_PASSWORD are required when MAIL_PROVIDER=smtp."
                        )
                elif provider == "resend":
                    if not self.resend_api_key or "replace-with" in self.resend_api_key:
                        raise ValueError(
                            "RESEND_API_KEY is required when MAIL_PROVIDER=resend."
                        )

    def parsed_mcp_allowed_hosts(self) -> list[str]:
        if not self.mcp_allowed_hosts.strip():
            return []
        return [item.strip() for item in self.mcp_allowed_hosts.split(",") if item.strip()]

    def parsed_cors_allow_origins(self) -> list[str]:
        raw = self.cors_allow_origins.strip()
        if not raw:
            return []
        items = [
            item.strip().rstrip("/") if item.strip() != "*" else "*"
            for item in raw.split(",")
            if item.strip()
        ]
        if "*" in items:
            return ["*"]
        if self.app_env.lower() != "production" and raw == "https://vitabridge.org":
            for dev_origin in ("http://localhost:4321", "http://127.0.0.1:4321"):
                if dev_origin not in items:
                    items.append(dev_origin)
        return items

    def parsed_blocked_email_domains(self) -> frozenset[str]:
        if not self.email_blocked_domains.strip():
            return frozenset()
        return frozenset(
            item.strip().lower().lstrip(".")
            for item in self.email_blocked_domains.split(",")
            if item.strip().lstrip(".")
        )


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
