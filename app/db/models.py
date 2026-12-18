from __future__ import annotations

from sqlalchemy import (
    BigInteger,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


class Base(DeclarativeBase):
    pass


class DiagnosticReport(Base):
    __tablename__ = "diagnostic_reports"

    report_id: Mapped[str] = mapped_column(String(36), primary_key=True)
    model: Mapped[str] = mapped_column(String(120), nullable=False)
    firmware: Mapped[str] = mapped_column(String(120), nullable=False)
    app_version: Mapped[str] = mapped_column(String(120), nullable=False)
    category: Mapped[str] = mapped_column(String(16), nullable=False)
    payload_json: Mapped[str] = mapped_column(Text, nullable=False)
    received_at: Mapped[int] = mapped_column(BigInteger, nullable=False, index=True)
    expires_at: Mapped[int] = mapped_column(BigInteger, nullable=False, index=True)


class Account(Base):
    """Cloud hot-cache account supporting email+password (default) and optional anonymous mode.

    True-1A privacy: email is NEVER stored as a plaintext searchable column. Lookup uses keyed
    HMAC-SHA256 `email_hash`, and optional display copy lives inside `email_encrypted`
    (AES-256-GCM `enc:v1:` when DATA_ENCRYPTION_KEY is configured).
    """

    __tablename__ = "accounts"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    # Empty string for email-only accounts so legacy NOT NULL SQLite tables migrate smoothly.
    recovery_hash: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    email_hash: Mapped[str | None] = mapped_column(String(64), nullable=True, unique=True, index=True)
    email_encrypted: Mapped[str | None] = mapped_column(Text, nullable=True)
    password_hash: Mapped[str | None] = mapped_column(String(255), nullable=True)
    timezone: Mapped[str] = mapped_column(String(64), nullable=False, default="UTC")
    # Tracks the highest health_events.id purged by TTL cleanup so cursor_expired is accurate
    # even when all older events have been deleted.
    events_purged_before_id: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)
    created_at: Mapped[int] = mapped_column(BigInteger, nullable=False)
    updated_at: Mapped[int] = mapped_column(BigInteger, nullable=False)


class EmailVerificationCode(Base):
    """Short-lived 6-digit OTP hashes for email registration and password reset."""

    __tablename__ = "email_verification_codes"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    email_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    purpose: Mapped[str] = mapped_column(String(24), nullable=False)  # register | reset_password
    code_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    expires_at: Mapped[int] = mapped_column(BigInteger, nullable=False, index=True)
    used_at: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    created_at: Mapped[int] = mapped_column(BigInteger, nullable=False)

    __table_args__ = (
        Index("ix_evc_email_purpose_created", "email_hash", "purpose", "created_at"),
    )


class EmailDailyQuota(Base):
    """Zero-PII UTC daily counter for global outbound OTP circuit breaking.

    Stored separately from `email_verification_codes` so periodic 10-minute OTP TTL purging
    or account deletion cannot reset the daily quota.
    """

    __tablename__ = "email_daily_quota"

    day_utc: Mapped[str] = mapped_column(String(16), primary_key=True)  # YYYY-MM-DD
    sent_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    updated_at: Mapped[int] = mapped_column(BigInteger, nullable=False)


class WaitlistEntry(Base):
    """Waitlist signup stored with True-1A privacy (keyed HMAC email_hash + optional AES-GCM copy)."""

    __tablename__ = "waitlist_entries"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    email_hash: Mapped[str] = mapped_column(String(64), nullable=False, unique=True, index=True)
    email_encrypted: Mapped[str | None] = mapped_column(Text, nullable=True)
    locale: Mapped[str] = mapped_column(String(16), nullable=False, default="en")
    created_at: Mapped[int] = mapped_column(BigInteger, nullable=False, index=True)


class RefreshToken(Base):
    __tablename__ = "refresh_tokens"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    account_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("accounts.id", ondelete="CASCADE"), nullable=False, index=True
    )
    token_hash: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    device_label: Mapped[str] = mapped_column(String(120), nullable=False, default="Android")
    expires_at: Mapped[int] = mapped_column(BigInteger, nullable=False, index=True)
    revoked_at: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    created_at: Mapped[int] = mapped_column(BigInteger, nullable=False)


class McpToken(Base):
    """Read-only health API token (`vb_mcp_xxx`), with optional opt-in dashboard UI control scope."""

    __tablename__ = "mcp_tokens"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    account_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("accounts.id", ondelete="CASCADE"), nullable=False, index=True
    )
    label: Mapped[str] = mapped_column(String(80), nullable=False, default="Default")
    token_prefix: Mapped[str] = mapped_column(String(24), nullable=False)
    token_hash: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    # 0 = strictly read-only; 1 = may also update /v1/dashboard/state & /v1/dashboard/pins (never health records).
    can_write_dashboard: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    last_used_at: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    revoked_at: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    created_at: Mapped[int] = mapped_column(BigInteger, nullable=False)


class DashboardState(Base):
    """True-1A encrypted Web/API Dashboard layout, metric targets, and AI-pinned insight cards.

    Zero numeric health metrics or plaintext notes exist as SQL columns; all dashboard
    configuration and pins reside exclusively inside `payload_json` (AES-256-GCM `enc:v1:`
    with AAD=`account_id:dashboard` when DATA_ENCRYPTION_KEY is configured).
    """

    __tablename__ = "dashboard_states"

    account_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("accounts.id", ondelete="CASCADE"), primary_key=True
    )
    updated_at: Mapped[int] = mapped_column(BigInteger, nullable=False)
    payload_json: Mapped[str] = mapped_column(Text, nullable=False)


class Delivery(Base):
    """Idempotency log keyed by (account_id, delivery_id)."""

    __tablename__ = "deliveries"

    account_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("accounts.id", ondelete="CASCADE"), primary_key=True
    )
    delivery_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    mode: Mapped[str] = mapped_column(String(16), nullable=False)
    record_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    received_at: Mapped[int] = mapped_column(BigInteger, nullable=False)
    expires_at: Mapped[int] = mapped_column(BigInteger, nullable=False, index=True)


class HealthRecord(Base):
    """True-1A health record row: ONLY index & lifecycle metadata in plaintext columns.

    ZERO numeric health metrics (weight, HR, sleep duration, calories, etc.) are stored as
    SQL columns. Every health value lives exclusively inside `payload_json` (optionally
    encrypted with AES-256-GCM `enc:v1:` and AAD=`account_id:record_type`).
    """

    __tablename__ = "health_records"

    account_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("accounts.id", ondelete="CASCADE"), primary_key=True
    )
    record_type: Mapped[str] = mapped_column(String(32), primary_key=True)
    record_key: Mapped[str] = mapped_column(String(192), primary_key=True)
    local_date: Mapped[str] = mapped_column(String(10), nullable=False)  # YYYY-MM-DD
    recorded_at: Mapped[int] = mapped_column(BigInteger, nullable=False)  # epoch ms
    expires_at: Mapped[int] = mapped_column(BigInteger, nullable=False)  # epoch ms
    updated_at: Mapped[int] = mapped_column(BigInteger, nullable=False)  # epoch ms
    payload_json: Mapped[str] = mapped_column(Text, nullable=False)

    __table_args__ = (
        Index("ix_hr_account_type_date", "account_id", "record_type", "local_date"),
        Index("ix_hr_account_date", "account_id", "local_date"),
        Index("ix_hr_account_recorded", "account_id", "recorded_at"),
        Index("ix_hr_expires_at", "expires_at"),
    )


class HealthEvent(Base):
    """Live event queue (`scale_weighed`, `morning_wakeup`, `device_synced`, `test_ping`).

    Backfill uploads (`mode=backfill`) NEVER insert rows here.
    All numeric/event values reside inside `payload_json` (AES-256-GCM when key is set).
    """

    __tablename__ = "health_events"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    account_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("accounts.id", ondelete="CASCADE"), nullable=False
    )
    client_event_id: Mapped[str] = mapped_column(String(192), nullable=False)
    event_type: Mapped[str] = mapped_column(String(48), nullable=False)
    local_date: Mapped[str] = mapped_column(String(10), nullable=False)
    occurred_at: Mapped[int] = mapped_column(BigInteger, nullable=False)
    expires_at: Mapped[int] = mapped_column(BigInteger, nullable=False)
    created_at: Mapped[int] = mapped_column(BigInteger, nullable=False)
    payload_json: Mapped[str] = mapped_column(Text, nullable=False)

    __table_args__ = (
        UniqueConstraint("account_id", "client_event_id", name="uq_he_account_client_event"),
        Index("ix_he_account_id", "account_id", "id"),
        Index("ix_he_account_occurred", "account_id", "occurred_at"),
        Index("ix_he_expires_at", "expires_at"),
    )


class DeviceSnapshot(Base):
    """Latest paired device snapshot keyed by truncated address_hash; payload encrypted in 1A."""

    __tablename__ = "device_snapshots"

    account_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("accounts.id", ondelete="CASCADE"), primary_key=True
    )
    device_key: Mapped[str] = mapped_column(String(64), primary_key=True)
    updated_at: Mapped[int] = mapped_column(BigInteger, nullable=False)
    expires_at: Mapped[int] = mapped_column(BigInteger, nullable=False, index=True)
    payload_json: Mapped[str] = mapped_column(Text, nullable=False)


class AppDownload(Base):
    """Anonymous download event for VitaBridge release assets (no IP or user agent stored)."""

    __tablename__ = "app_downloads"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    tag: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    filename: Mapped[str] = mapped_column(String(160), nullable=False)
    channel: Mapped[str] = mapped_column(String(32), nullable=False, default="link", index=True)
    client_version: Mapped[str | None] = mapped_column(String(64), nullable=True)
    downloaded_at: Mapped[int] = mapped_column(BigInteger, nullable=False, index=True)
