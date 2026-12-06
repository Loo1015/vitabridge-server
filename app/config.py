from __future__ import annotations

from functools import lru_cache

from pydantic import Field, field_validator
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
    invite_code: str = ""

    # 32-byte AES-256-GCM key as 64-char hex or base64/urlsafe-base64; empty disables encryption.
    data_encryption_key: str = ""

    database_url: str = "sqlite+aiosqlite:///./data/vitabridge.db"

    retention_days: int = Field(default=30, ge=1, le=3650)
    backfill_retention_days: int = Field(default=7, ge=1, le=365)
    purge_interval_minutes: int = Field(default=60, ge=1, le=1440)

    max_ingest_bytes: int = Field(default=1_048_576, ge=4096, le=10_485_760)
    max_ingest_items: int = Field(default=500, ge=1, le=2000)
    max_records_per_account: int = Field(default=50_000, ge=10, le=500_000)

    allow_query_token: bool = False
    mcp_allowed_hosts: str = ""

    auth_rate_limit_per_minute: int = Field(default=20, ge=1, le=600)
    trust_proxy_headers: bool = True

    @field_validator("public_base_url")
    @classmethod
    def normalize_base_url(cls, v: str) -> str:
        return v.strip().rstrip("/")

    @field_validator("invite_code", "data_encryption_key", "jwt_secret")
    @classmethod
    def strip_secrets(cls, v: str) -> str:
        return v.strip()

    def validate_runtime(self) -> None:
        if self.app_env.lower() == "production":
            if (
                len(self.jwt_secret) < 32
                or "replace-with" in self.jwt_secret
                or "dev-insecure" in self.jwt_secret
            ):
                raise ValueError(
                    "JWT_SECRET must be a high-entropy string (>= 32 chars) in production."
                )

    def parsed_mcp_allowed_hosts(self) -> list[str]:
        if not self.mcp_allowed_hosts.strip():
            return []
        return [item.strip() for item in self.mcp_allowed_hosts.split(",") if item.strip()]


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
