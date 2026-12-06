from __future__ import annotations

import re
from datetime import UTC, datetime
from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator

ALLOWED_RECORD_TYPES: frozenset[str] = frozenset(
    {
        "daily_summary",
        "sleep_session",
        "body_composition",
        "exercise_session",
        "vital_point",
    }
)

ALLOWED_EVENT_TYPES: frozenset[str] = frozenset(
    {
        "scale_weighed",
        "morning_wakeup",
        "device_synced",
        "test_ping",
    }
)

# Defensive server-side blacklist stripped recursively from every incoming payload
# before encryption and storage (GPS routes, raw minute/second sensor arrays, PII).
BLACKLISTED_PAYLOAD_KEYS: frozenset[str] = frozenset(
    {
        "route",
        "gps_points",
        "gps_route",
        "coordinates",
        "latitude",
        "longitude",
        "lat",
        "lng",
        "lon",
        "raw_samples",
        "samples",
        "hr_series",
        "heart_rate_samples",
        "speed_samples",
        "deltas",
        "mac_address",
        "bluetooth_address",
        "bt_address",
        "real_name",
        "full_name",
        "phone",
        "phone_number",
        "email",
        "avatar",
        "avatar_base64",
        "notification_body",
        "notification_text",
        "alarms",
        "watchface_files",
    }
)

LOCAL_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


def parse_iso_to_epoch_ms(value: str) -> int:
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    dt = datetime.fromisoformat(text)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return int(dt.timestamp() * 1000)


def sanitize_payload(value: Any, *, depth: int = 0) -> Any:
    """Recursively strips blacklisted keys without altering allowed structured fields."""
    if depth > 8:
        return None
    if isinstance(value, dict):
        cleaned: dict[str, Any] = {}
        for k, v in value.items():
            key_str = str(k)
            if key_str.lower() in BLACKLISTED_PAYLOAD_KEYS:
                continue
            cleaned[key_str] = sanitize_payload(v, depth=depth + 1)
        return cleaned
    if isinstance(value, list):
        return [sanitize_payload(item, depth=depth + 1) for item in value[:200]]
    return value


class IngestRecordItem(BaseModel):
    record_type: Literal[
        "daily_summary",
        "sleep_session",
        "body_composition",
        "exercise_session",
        "vital_point",
    ]
    record_key: str = Field(min_length=1, max_length=192)
    local_date: str = Field(min_length=10, max_length=10)
    recorded_at: str = Field(min_length=10, max_length=64)
    payload: dict[str, Any] = Field(default_factory=dict)

    @field_validator("record_key")
    @classmethod
    def clean_key(cls, v: str) -> str:
        cleaned = v.strip()
        if not cleaned:
            raise ValueError("record_key must not be blank")
        return cleaned

    @field_validator("local_date")
    @classmethod
    def check_local_date(cls, v: str) -> str:
        if not LOCAL_DATE_RE.match(v):
            raise ValueError("local_date must be YYYY-MM-DD")
        datetime.strptime(v, "%Y-%m-%d")
        return v

    @field_validator("recorded_at")
    @classmethod
    def check_recorded_at(cls, v: str) -> str:
        parse_iso_to_epoch_ms(v)
        return v.strip()


class IngestDeletionItem(BaseModel):
    record_type: (
        Literal[
            "daily_summary",
            "sleep_session",
            "body_composition",
            "exercise_session",
            "vital_point",
        ]
        | None
    ) = None
    record_key: str = Field(min_length=1, max_length=192)


class IngestEventItem(BaseModel):
    client_event_id: str = Field(min_length=1, max_length=192)
    event_type: Literal["scale_weighed", "morning_wakeup", "device_synced", "test_ping"]
    local_date: str = Field(min_length=10, max_length=10)
    occurred_at: str = Field(min_length=10, max_length=64)
    device: dict[str, Any] | None = None
    payload: dict[str, Any] = Field(default_factory=dict)

    @field_validator("local_date")
    @classmethod
    def check_local_date(cls, v: str) -> str:
        if not LOCAL_DATE_RE.match(v):
            raise ValueError("local_date must be YYYY-MM-DD")
        datetime.strptime(v, "%Y-%m-%d")
        return v

    @field_validator("occurred_at")
    @classmethod
    def check_occurred_at(cls, v: str) -> str:
        parse_iso_to_epoch_ms(v)
        return v.strip()


class IngestDeviceItem(BaseModel):
    device_key: str = Field(min_length=1, max_length=64)
    name: str = Field(default="", max_length=120)
    type: str = Field(default="unknown", max_length=48)
    battery_percent: int | None = Field(default=None, ge=0, le=100)
    state: str = Field(default="unknown", max_length=32)


class IngestRequest(BaseModel):
    schema_version: int = Field(default=1, ge=1, le=1)
    delivery_id: str = Field(min_length=1, max_length=128)
    mode: Literal["live", "backfill"] = "live"
    timezone: str | None = Field(default=None, max_length=64)
    sent_at: str | None = Field(default=None, max_length=64)
    records: list[IngestRecordItem] = Field(default_factory=list)
    deletions: list[IngestDeletionItem] = Field(default_factory=list)
    events: list[IngestEventItem] = Field(default_factory=list)
    devices: list[IngestDeviceItem] = Field(default_factory=list)


class IngestResponse(BaseModel):
    status: str = "ok"
    delivery_id: str
    mode: str
    deduplicated: bool
    accepted_records: int
    deleted_records: int
    accepted_events: int
    ignored_events: int
    updated_devices: int
    retention_days: int
    active_record_count: int
    max_records_per_account: int
