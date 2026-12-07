from __future__ import annotations

import json
import math
import re
from datetime import UTC, datetime
from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator, model_validator

ALLOWED_RECORD_TYPES: frozenset[str] = frozenset(
    {
        "daily_summary",
        "sleep_session",
        "body_composition",
        "exercise_session",
        "vital_point",
        "intraday_series",
        "workout_series",
    }
)

RecordTypeLiteral = Literal[
    "daily_summary",
    "sleep_session",
    "body_composition",
    "exercise_session",
    "vital_point",
    "intraday_series",
    "workout_series",
]

ALLOWED_INTRADAY_METRICS: frozenset[str] = frozenset({"hr", "steps", "stress", "spo2"})
WORKOUT_SERIES_CHANNELS: frozenset[str] = frozenset(
    {"hr", "pace_sec_per_km", "altitude_m", "cadence_spm"}
)

MAX_SLEEP_STAGES = 300
MAX_ROUTE_POINTS = 300
MAX_KM_SPLITS = 250
MAX_INTRADAY_VALUES = 1500
MAX_WORKOUT_SERIES_POINTS = 3600
MAX_RECORD_PAYLOAD_BYTES = 262_144

ALLOWED_EVENT_TYPES: frozenset[str] = frozenset(
    {
        "scale_weighed",
        "morning_wakeup",
        "device_synced",
        "test_ping",
    }
)

# Defensive server-side identity & communications blacklist stripped recursively
# from EVERY incoming payload (records, events, devices) before encryption & storage.
BLACKLISTED_PAYLOAD_KEYS: frozenset[str] = frozenset(
    {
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

# Legacy unstructured GPS/raw-sensor keys remain disallowed everywhere because Batch 2 uses
# dedicated, bounded fields (`exercise_session.route_points`, `intraday_series.values`,
# `workout_series.t_sec`/channels) instead of arbitrary raw dumps.
DISALLOWED_UNSTRUCTURED_SENSOR_KEYS: frozenset[str] = frozenset(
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
    }
)

_LIST_LIMIT_BY_FIELD: dict[tuple[str, str], int] = {
    ("sleep_session", "stages"): MAX_SLEEP_STAGES,
    ("exercise_session", "route_points"): MAX_ROUTE_POINTS,
    ("exercise_session", "km_splits"): MAX_KM_SPLITS,
    ("intraday_series", "values"): MAX_INTRADAY_VALUES,
    ("workout_series", "t_sec"): MAX_WORKOUT_SERIES_POINTS,
    ("workout_series", "hr"): MAX_WORKOUT_SERIES_POINTS,
    ("workout_series", "pace_sec_per_km"): MAX_WORKOUT_SERIES_POINTS,
    ("workout_series", "altitude_m"): MAX_WORKOUT_SERIES_POINTS,
    ("workout_series", "cadence_spm"): MAX_WORKOUT_SERIES_POINTS,
}

_RESERVED_LOWER_KEYS_BY_TYPE: dict[str, frozenset[str]] = {
    "sleep_session": frozenset({"stages"}),
    "exercise_session": frozenset({"route_points", "km_splits"}),
    "intraday_series": frozenset({"metric", "values", "offset_min", "interval_sec", "day_start"}),
    "workout_series": frozenset(
        {"t_sec", "sample_interval_sec", "workout_record_key", *WORKOUT_SERIES_CHANNELS}
    ),
}

LOCAL_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


def _is_finite_number(value: Any) -> bool:
    return (
        not isinstance(value, bool)
        and isinstance(value, (int, float))
        and math.isfinite(float(value))
    )


def parse_iso_to_epoch_ms(value: str) -> int:
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    dt = datetime.fromisoformat(text)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return int(dt.timestamp() * 1000)


def sanitize_payload(
    value: Any,
    *,
    depth: int = 0,
    record_type: str | None = None,
    field_name: str | None = None,
) -> Any:
    """Recursively strips blacklisted keys without altering allowed structured fields."""
    if depth > 8:
        return None
    if isinstance(value, dict):
        cleaned: dict[str, Any] = {}
        for k, v in value.items():
            key_str = str(k)
            lower = key_str.lower()
            if lower in BLACKLISTED_PAYLOAD_KEYS or lower in DISALLOWED_UNSTRUCTURED_SENSOR_KEYS:
                continue
            # `route_points` is strictly scoped to opt-in `exercise_session` records.
            if lower == "route_points" and (record_type != "exercise_session" or depth > 0):
                continue
            cleaned[key_str] = sanitize_payload(
                v,
                depth=depth + 1,
                record_type=record_type,
                field_name=key_str if depth == 0 else None,
            )
        return cleaned
    if isinstance(value, list):
        limit = (
            _LIST_LIMIT_BY_FIELD.get((record_type, field_name), 200)
            if record_type is not None and field_name is not None and depth == 1
            else 200
        )
        return [
            sanitize_payload(item, depth=depth + 1, record_type=record_type)
            for item in value[:limit]
        ]
    return value


def _validate_exercise_route_points(raw: Any) -> None:
    if not isinstance(raw, list):
        raise ValueError("exercise_session.route_points must be a list")
    if len(raw) > MAX_ROUTE_POINTS:
        raise ValueError(f"exercise_session.route_points exceeds {MAX_ROUTE_POINTS} points")
    for pt in raw:
        if not isinstance(pt, list) or not (2 <= len(pt) <= 4):
            raise ValueError("each route_points entry must be [lat, lng, ele?, offset_sec?]")
        lat, lng = pt[0], pt[1]
        if not _is_finite_number(lat) or not (-90.0 <= float(lat) <= 90.0):
            raise ValueError("route_points latitude must be within [-90, 90]")
        if not _is_finite_number(lng) or not (-180.0 <= float(lng) <= 180.0):
            raise ValueError("route_points longitude must be within [-180, 180]")
        if len(pt) >= 3 and pt[2] is not None and not _is_finite_number(pt[2]):
            raise ValueError("route_points elevation must be a finite number or null")
        if len(pt) >= 4 and pt[3] is not None:
            if not _is_finite_number(pt[3]) or float(pt[3]) < 0:
                raise ValueError("route_points offset_sec must be a non-negative number or null")


def _validate_intraday_payload(payload: dict[str, Any]) -> None:
    metric = payload.get("metric")
    if not isinstance(metric, str) or metric.strip().lower() not in ALLOWED_INTRADAY_METRICS:
        raise ValueError("intraday_series.metric must be one of: hr, steps, stress, spo2")
    values = payload.get("values")
    if not isinstance(values, list):
        raise ValueError("intraday_series.values must be a list")
    if len(values) > MAX_INTRADAY_VALUES:
        raise ValueError(f"intraday_series.values exceeds {MAX_INTRADAY_VALUES} entries")
    for item in values:
        if item is not None and not _is_finite_number(item):
            raise ValueError("intraday_series.values entries must be finite numbers or null")
    offset_min = payload.get("offset_min")
    if offset_min is not None:
        if isinstance(offset_min, bool) or not isinstance(offset_min, int) or not (
            0 <= offset_min < MAX_INTRADAY_VALUES
        ):
            raise ValueError("intraday_series.offset_min must be an integer in [0, 1499]")
        if offset_min + len(values) > MAX_INTRADAY_VALUES:
            raise ValueError(
                f"intraday_series offset_min + len(values) exceeds {MAX_INTRADAY_VALUES}"
            )
    interval_sec = payload.get("interval_sec")
    if interval_sec is not None and (
        isinstance(interval_sec, bool) or not isinstance(interval_sec, int) or interval_sec <= 0
    ):
        raise ValueError("intraday_series.interval_sec must be a positive integer")


def _validate_workout_series_payload(payload: dict[str, Any]) -> None:
    t_sec = payload.get("t_sec")
    if not isinstance(t_sec, list):
        raise ValueError("workout_series.t_sec must be a list")
    n = len(t_sec)
    if n > MAX_WORKOUT_SERIES_POINTS:
        raise ValueError(f"workout_series.t_sec exceeds {MAX_WORKOUT_SERIES_POINTS} points")
    for t in t_sec:
        if not _is_finite_number(t) or float(t) < 0:
            raise ValueError("workout_series.t_sec entries must be non-negative finite numbers")
    for ch in WORKOUT_SERIES_CHANNELS:
        raw_ch = payload.get(ch)
        if raw_ch is None:
            continue
        if not isinstance(raw_ch, list) or len(raw_ch) != n:
            raise ValueError(f"workout_series.{ch} must be a list matching t_sec length")
        for v in raw_ch:
            if v is not None and not _is_finite_number(v):
                raise ValueError(f"workout_series.{ch} entries must be finite numbers or null")


class IngestRecordItem(BaseModel):
    record_type: RecordTypeLiteral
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

    @model_validator(mode="after")
    def validate_typed_payload(self) -> IngestRecordItem:
        try:
            encoded_size = len(
                json.dumps(
                    self.payload,
                    ensure_ascii=False,
                    separators=(",", ":"),
                    allow_nan=False,
                ).encode("utf-8")
            )
        except (ValueError, TypeError, RecursionError) as exc:
            raise ValueError("record payload must contain only finite, bounded-depth JSON values") from exc
        if encoded_size > MAX_RECORD_PAYLOAD_BYTES:
            raise ValueError(f"record payload exceeds {MAX_RECORD_PAYLOAD_BYTES} bytes")
        reserved = _RESERVED_LOWER_KEYS_BY_TYPE.get(self.record_type)
        if reserved:
            for k in self.payload.keys():
                key_str = str(k)
                if key_str.lower() in reserved and key_str != key_str.lower():
                    raise ValueError(
                        f"{self.record_type} reserved field '{key_str.lower()}' must be lowercase"
                    )
        if self.record_type == "sleep_session":
            stages = self.payload.get("stages")
            if stages is not None:
                if not isinstance(stages, list):
                    raise ValueError("sleep_session.stages must be a list")
                if len(stages) > MAX_SLEEP_STAGES:
                    raise ValueError(f"sleep_session.stages exceeds {MAX_SLEEP_STAGES} entries")
        elif self.record_type == "exercise_session":
            if "route_points" in self.payload and self.payload["route_points"] is not None:
                _validate_exercise_route_points(self.payload["route_points"])
            km_splits = self.payload.get("km_splits")
            if km_splits is not None:
                if not isinstance(km_splits, list):
                    raise ValueError("exercise_session.km_splits must be a list")
                if len(km_splits) > MAX_KM_SPLITS:
                    raise ValueError(f"exercise_session.km_splits exceeds {MAX_KM_SPLITS} entries")
        elif self.record_type == "intraday_series":
            _validate_intraday_payload(self.payload)
        elif self.record_type == "workout_series":
            _validate_workout_series_payload(self.payload)
        return self


class IngestDeletionItem(BaseModel):
    record_type: RecordTypeLiteral | None = None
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
