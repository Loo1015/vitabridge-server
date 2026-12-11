from __future__ import annotations

import asyncio
import math
import sqlite3
import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from typing import Any

from sqlalchemy import event
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.pool import AsyncAdaptedQueuePool

from app.auth.security import DEMO_ACCOUNT_ID, now_ms
from app.crypto import PayloadCipher, dashboard_aad, device_aad, event_aad, record_aad
from app.db.models import Account, Base, DashboardState, DeviceSnapshot, HealthEvent, HealthRecord
from app.ingest.schemas import parse_iso_to_epoch_ms
from app.mcp_server import queries

DEMO_TIMEZONE = "UTC"
MS_PER_DAY = 86_400_000
DEMO_RETENTION_DAYS = 30

DEMO_NOTICE = (
    "Sample synthetic data from a read-only public demo account (refreshed daily in UTC). "
    "Pair your own wearable or smart scale with the VitaBridge Android app to sync personal data."
)
DEMO_PROJECT_LINKS: dict[str, str] = {
    "website": "https://vitabridge.org",
    "github": "https://github.com/Loo1015/VitaBridge",
}
_DEMO_WIDGETS: tuple[str, ...] = (
    "overview",
    "intraday",
    "sleep",
    "body",
    "workouts",
    "devices",
    "events",
)


def attach_demo_meta(result: dict[str, Any], is_demo: bool) -> dict[str, Any]:
    """Annotates `meta` with demo provenance ONLY for demo principals."""
    if not is_demo:
        return result
    meta = result.get("meta")
    if isinstance(meta, dict):
        meta["is_demo"] = True
        meta["demo_notice"] = DEMO_NOTICE
        meta["project_links"] = dict(DEMO_PROJECT_LINKS)
    return result


@dataclass
class _DemoSnapshot:
    day_key: str
    db_name: str
    keeper: sqlite3.Connection
    ro_engine: AsyncEngine
    session_factory: async_sessionmaker[AsyncSession]
    active_readers: int = 0
    retired: bool = False
    closed: bool = False

    async def close(self) -> None:
        if self.closed:
            return
        self.closed = True
        try:
            await self.ro_engine.dispose()
        finally:
            self.keeper.close()


def _build_sleep_stages(
    start_dt: datetime,
    deep_m: int,
    light_m: int,
    rem_m: int,
    awake_m: int,
) -> list[dict[str, str]]:
    """Builds a realistic non-overlapping sleep stage timeline summing to the session span."""
    first_deep = max(10, round(deep_m * 0.55))
    rem_deep = max(0, deep_m - first_deep)
    first_light = max(10, round(light_m * 0.45))
    mid_light = max(10, round(light_m * 0.35))
    end_light = max(0, light_m - first_light - mid_light)
    first_rem = max(10, round(rem_m * 0.40))
    end_rem = max(0, rem_m - first_rem)

    segments = [
        ("light", first_light),
        ("deep", first_deep),
        ("light", mid_light),
        ("rem", first_rem),
        ("awake", awake_m),
        ("deep", rem_deep),
        ("light", end_light),
        ("rem", end_rem),
    ]
    cursor = start_dt
    stages: list[dict[str, str]] = []
    for stage_name, mins in segments:
        if mins <= 0:
            continue
        nxt = cursor + timedelta(minutes=mins)
        stages.append(
            {
                "stage": stage_name,
                "start": cursor.isoformat(),
                "end": nxt.isoformat(),
            }
        )
        cursor = nxt
    return stages


def _build_intraday_values(metric: str, day_idx: int, has_workout: bool) -> list[int | None]:
    """Generates 1440 1-minute values matching realistic diurnal patterns."""
    values: list[int | None] = []
    for minute in range(1440):
        hour = minute / 60.0
        wave = math.sin((minute + day_idx * 37) * 0.045)
        fine = math.cos((minute + day_idx * 19) * 0.21)
        if metric == "hr":
            if hour < 6.5:
                val = 53 + round(3 * wave + 1.5 * fine)
            elif has_workout and 7.25 <= hour < 8.0:
                progress = (hour - 7.25) / 0.75
                val = 128 + round(26 * math.sin(progress * math.pi) + 4 * fine)
            elif 8.0 <= hour < 22.0:
                val = 74 + round(10 * wave + 5 * fine)
            else:
                val = 62 + round(4 * wave)
            values.append(max(44, min(176, int(val))))
        elif metric == "steps":
            if hour < 6.6 or hour >= 23.2:
                values.append(0)
            elif has_workout and 7.25 <= hour < 8.0:
                values.append(max(95, 138 + round(14 * fine)))
            elif int(hour) in (8, 12, 18, 20) and (minute % 60) < 25:
                values.append(max(20, 68 + round(22 * wave)))
            elif minute % 4 == 0:
                values.append(max(0, 12 + round(10 * abs(wave))))
            else:
                values.append(0)
        elif metric == "stress":
            if hour < 6.5:
                val = 19 + round(4 * wave)
            elif 9.0 <= hour < 17.5:
                val = 38 + round(12 * wave + 6 * fine)
            else:
                val = 27 + round(7 * wave)
            values.append(max(10, min(78, int(val))))
        else:  # spo2
            # Brief movement gaps during daytime workout; continuous overnight & rest readings.
            if has_workout and 7.25 <= hour < 8.0 and minute % 3 != 0:
                values.append(None)
            elif minute % 15 == 7 and 9.0 <= hour < 21.0:
                values.append(None)
            else:
                base = 98.0 if hour >= 6.5 else 97.4
                val = round(base + 0.8 * wave)
                values.append(max(94, min(100, int(val))))
    return values


def _build_workout_series_payload(
    *,
    record_key: str,
    start_dt: datetime,
    end_dt: datetime,
    duration_min: int,
    category: str,
    avg_hr: int,
    max_hr: int,
    avg_pace: int | None,
) -> dict[str, Any]:
    """Builds a 60-point workout_series payload with strictly aligned channel lengths."""
    n = 60
    total_sec = duration_min * 60
    step_sec = max(1, total_sec // (n - 1))
    t_sec = [i * step_sec for i in range(n)]

    hr_vals: list[int] = []
    pace_vals: list[int] = []
    alt_vals: list[float] = []
    cadence_vals: list[int] = []

    for i in range(n):
        frac = i / (n - 1)
        warmup = min(1.0, frac / 0.15)
        ramp = math.sin(frac * math.pi)
        hr = round(avg_hr - 16 * (1.0 - warmup) + (max_hr - avg_hr) * 0.65 * ramp + 2 * math.sin(i * 0.7))
        hr_vals.append(max(95, min(max_hr, hr)))
        alt_vals.append(round(18.0 + 14.0 * math.sin(frac * math.pi * 1.5) + 0.6 * math.cos(i * 0.4), 1))
        if avg_pace is not None:
            pace = round(avg_pace + 18 * (1.0 - warmup) - 14 * ramp + 4 * math.cos(i * 0.5))
            pace_vals.append(max(240, pace))
        if category == "running":
            cadence_vals.append(round(170 + 8 * ramp + 2 * math.sin(i * 0.6)))
        elif category == "cycling":
            cadence_vals.append(round(84 + 8 * ramp + 2 * math.sin(i * 0.6)))

    payload: dict[str, Any] = {
        "workout_record_key": record_key,
        "start_time": start_dt.isoformat(),
        "end_time": end_dt.isoformat(),
        "sample_interval_sec": step_sec,
        "point_count": n,
        "t_sec": t_sec,
        "hr": hr_vals,
        "altitude_m": alt_vals,
    }
    if category in ("running", "cycling", "swimming"):
        payload["pace_sec_per_km"] = pace_vals
    if category in ("running", "cycling"):
        payload["cadence_spm"] = cadence_vals
    return payload


def generate_demo_dataset(day_key: str, build_ts: int | None = None) -> dict[str, Any]:
    """Generates a deterministic, schema-valid, zero-PII 30-day synthetic dataset."""
    today = date.fromisoformat(day_key)
    ts = now_ms() if build_ts is None else build_ts

    records: list[dict[str, Any]] = []
    events: list[dict[str, Any]] = []
    devices: list[dict[str, Any]] = []

    workout_offsets: dict[int, tuple[str, str, int, int, float | None, int | None]] = {
        0: ("running", "Morning Tempo Run", 38, 152, 6400.0, 356),
        2: ("strength_training", "Upper Body & Core", 48, 124, None, None),
        4: ("running", "Aerobic Base 5K", 31, 144, 5100.0, 365),
        6: ("cycling", "Evening River Ride", 52, 138, 18400.0, 170),
        9: ("strength_training", "Lower Body Strength", 50, 128, None, None),
        11: ("running", "Interval Track Session", 42, 158, 7200.0, 350),
        14: ("swimming", "Pool Endurance Laps", 36, 134, 1500.0, 1440),
        17: ("running", "Easy Recovery Jog", 28, 136, 4200.0, 400),
    }

    # 1. 30 days of daily_summary (today - 29d .. today)
    for offset in range(29, -1, -1):
        d = today - timedelta(days=offset)
        d_iso = d.isoformat()
        has_wk = offset in workout_offsets
        base_steps = 7600 + ((29 - offset) * 173) % 2100 + (3200 if has_wk else 0)
        distance_m = round(base_steps * 0.76, 1)
        active_kcal = 290 + (base_steps - 7000) // 18 + (240 if has_wk else 0)
        resting_kcal = 1520
        total_kcal = resting_kcal + active_kcal
        active_min = 34 + (base_steps - 7000) // 150 + (28 if has_wk else 0)
        resting_hr = 55 - (29 - offset) // 12 + (offset % 3 - 1)
        avg_hr = round(68.5 + 2.4 * math.sin(offset * 0.5) + (3.2 if has_wk else 0.0), 1)
        min_hr = max(45, resting_hr - 6)
        max_hr = 162 + (offset % 11) if has_wk else 124 + (offset % 9)
        hrv = round(58.0 + (29 - offset) * 0.25 + 4.0 * math.cos(offset * 0.6), 1)
        spo2_avg = round(97.8 + 0.5 * math.sin(offset * 0.4), 1)
        stress_avg = round(34.0 - (29 - offset) * 0.15 + 4.5 * math.sin(offset * 0.7), 1)
        recorded_at = f"{d_iso}T21:30:00+00:00"
        records.append(
            {
                "record_type": "daily_summary",
                "record_key": f"daily:{d_iso}",
                "local_date": d_iso,
                "recorded_at": recorded_at,
                "payload": {
                    "steps": base_steps,
                    "distance_m": distance_m,
                    "active_kcal": active_kcal,
                    "total_kcal": total_kcal,
                    "resting_kcal": resting_kcal,
                    "active_minutes": active_min,
                    "resting_hr": resting_hr,
                    "avg_hr": avg_hr,
                    "min_hr": min_hr,
                    "max_hr": max_hr,
                    "hrv_rmssd_ms": hrv,
                    "spo2_avg": spo2_avg,
                    "spo2_min": 95,
                    "stress_avg": stress_avg,
                    "hydration_liters": round(2.0 + 0.3 * math.sin(offset * 0.5), 2),
                    "elevation_gained_m": round(32.0 + (45.0 if has_wk else 10.0), 1),
                    "respiratory_rate_bpm": round(14.4 + 0.4 * math.cos(offset * 0.3), 1),
                    "vo2_max": round(48.2 + (29 - offset) * 0.04, 1),
                },
            }
        )

    # 2. 14 days of sleep_session (14 main nights + 3 afternoon naps)
    for offset in range(13, -1, -1):
        d = today - timedelta(days=offset)
        d_iso = d.isoformat()
        deep_m = 94 + ((13 - offset) * 3) % 22
        rem_m = 102 + ((13 - offset) * 5) % 20
        light_m = 225 + (offset % 4) * 12
        awake_m = 12 + (offset % 3) * 4
        total_m = deep_m + rem_m + light_m
        end_dt = datetime(d.year, d.month, d.day, 6, 50, tzinfo=UTC)
        start_dt = end_dt - timedelta(minutes=total_m + awake_m)
        stages = _build_sleep_stages(start_dt, deep_m, light_m, rem_m, awake_m)
        records.append(
            {
                "record_type": "sleep_session",
                "record_key": f"sleep:main:{d_iso}",
                "local_date": d_iso,
                "recorded_at": end_dt.isoformat(),
                "payload": {
                    "start_time": start_dt.isoformat(),
                    "end_time": end_dt.isoformat(),
                    "is_nap": False,
                    "total_sleep_minutes": total_m,
                    "deep_minutes": deep_m,
                    "light_minutes": light_m,
                    "rem_minutes": rem_m,
                    "awake_minutes": awake_m,
                    "awake_count": 1 + (offset % 2),
                    "sleep_hr_avg": 53.0 + (offset % 3),
                    "sleep_hr_min": 47 + (offset % 2),
                    "sleep_hr_max": 66 + (offset % 4),
                    "score": min(94, 80 + (total_m - 410) // 5),
                    "stages": stages,
                    "data_origin": "demo.band",
                },
            }
        )
        if offset in (1, 5, 10):
            nap_start = datetime(d.year, d.month, d.day, 13, 25, tzinfo=UTC)
            nap_dur = 28 if offset != 5 else 34
            nap_end = nap_start + timedelta(minutes=nap_dur)
            records.append(
                {
                    "record_type": "sleep_session",
                    "record_key": f"sleep:nap:{d_iso}",
                    "local_date": d_iso,
                    "recorded_at": nap_end.isoformat(),
                    "payload": {
                        "start_time": nap_start.isoformat(),
                        "end_time": nap_end.isoformat(),
                        "is_nap": True,
                        "total_sleep_minutes": nap_dur,
                        "deep_minutes": 6,
                        "light_minutes": nap_dur - 6,
                        "rem_minutes": 0,
                        "awake_minutes": 0,
                        "awake_count": 0,
                        "sleep_hr_avg": 57.0,
                        "sleep_hr_min": 53,
                        "sleep_hr_max": 64,
                        "score": 82,
                        "stages": [
                            {"stage": "light", "start": nap_start.isoformat(), "end": nap_end.isoformat()}
                        ],
                        "data_origin": "demo.band",
                    },
                }
            )

    # 3. 14 body_composition measurements over 30 days (including today)
    body_offsets = [29, 27, 25, 22, 20, 18, 15, 13, 11, 8, 6, 4, 2, 0]
    for idx, offset in enumerate(body_offsets):
        d = today - timedelta(days=offset)
        d_iso = d.isoformat()
        weight = round(72.4 - idx * 0.09 + 0.08 * math.sin(idx), 2)
        bf = round(18.5 - idx * 0.055, 1)
        lbm = round(weight * (1.0 - bf / 100.0), 2)
        muscle = round(lbm * 0.942, 2)
        water_pct = round(59.2 + idx * 0.05, 1)
        water_kg = round(weight * water_pct / 100.0, 2)
        bmi = round(weight / (1.79 * 1.79), 1)
        recorded_at = f"{d_iso}T07:05:00+00:00"
        records.append(
            {
                "record_type": "body_composition",
                "record_key": f"body:scale:{d_iso}",
                "local_date": d_iso,
                "recorded_at": recorded_at,
                "payload": {
                    "time": recorded_at,
                    "weight_kg": weight,
                    "bmi": bmi,
                    "body_fat_percent": bf,
                    "body_fat_trend_percent": round(bf + 0.1, 1),
                    "lean_body_mass_kg": lbm,
                    "muscle_mass_kg": muscle,
                    "body_water_percent": water_pct,
                    "body_water_mass_kg": water_kg,
                    "bone_mass_kg": 3.12,
                    "bmr_kcal": round(1660 + lbm * 1.2),
                    "impedance_ohm": 488 - idx,
                    "was_stabilized": True,
                    "source": "scale_calibrated",
                },
            }
        )

    # 4. 8 exercise_session workouts + 8 paired workout_series
    ex_type_map = {
        "running": 56,
        "cycling": 65,
        "strength_training": 80,
        "swimming": 74,
    }
    for w_idx, offset in enumerate(sorted(workout_offsets.keys()), start=1):
        category, title, dur_min, avg_hr, dist_m, avg_pace = workout_offsets[offset]
        d = today - timedelta(days=offset)
        d_iso = d.isoformat()
        start_dt = datetime(d.year, d.month, d.day, 7, 15, tzinfo=UTC)
        end_dt = start_dt + timedelta(minutes=dur_min)
        rec_key = f"ex:demo:{d_iso}:{w_idx}"
        max_hr = avg_hr + 21
        active_kcal = round(dur_min * (10.8 if category == "running" else 8.2))

        ex_payload: dict[str, Any] = {
            "category": category,
            "exercise_type": ex_type_map[category],
            "title": title,
            "start_time": start_dt.isoformat(),
            "end_time": end_dt.isoformat(),
            "duration_minutes": dur_min,
            "active_calories_kcal": active_kcal,
            "total_calories_kcal": active_kcal + 45,
            "avg_heart_rate": avg_hr,
            "max_heart_rate": max_hr,
            "has_gps_route_locally": False,
            "hr_zones_minutes": {
                "z1_warmup": round(dur_min * 0.10, 1),
                "z2_fat_burn": round(dur_min * 0.30, 1),
                "z3_aerobic": round(dur_min * 0.38, 1),
                "z4_threshold": round(dur_min * 0.18, 1),
                "z5_max": round(dur_min * 0.04, 1),
            },
            "data_origin": "demo.watch",
        }
        if dist_m is not None:
            ex_payload["distance_meters"] = dist_m
        if avg_pace is not None:
            ex_payload["avg_pace_sec_per_km"] = avg_pace
        if category == "running" and dist_m is not None and avg_pace is not None:
            full_kms = max(1, int(dist_m // 1000))
            ex_payload["km_splits"] = [
                {
                    "km": km,
                    "duration_sec": avg_pace + (km % 3 - 1) * 6,
                    "pace_sec_per_km": avg_pace + (km % 3 - 1) * 6,
                    "distance_m": 1000.0,
                    "avg_hr": avg_hr - 4 + km * 2,
                    "elevation_gain_m": round(3.5 + (km % 2) * 2.1, 1),
                }
                for km in range(1, full_kms + 1)
            ]
        elif category == "strength_training":
            ex_payload["strength_exercises"] = [
                {
                    "name": "Barbell Bench Press" if "Upper" in title else "Barbell Back Squat",
                    "sets": 4,
                    "reps": 8,
                    "weight_kg": 72.5 if "Upper" in title else 95.0,
                },
                {
                    "name": "Dumbbell Row (Drop Set)" if "Upper" in title else "Romanian Deadlift",
                    "sets": 3,
                    "reps": 10,
                    "weight_kg": 28.0 if "Upper" in title else 80.0,
                    "parts": [
                        {"weight_kg": 28.0, "reps": 10},
                        {"weight_kg": 20.0, "reps": 12},
                    ]
                    if "Upper" in title
                    else None,
                },
            ]
            # Remove None `parts` cleanly
            for item in ex_payload["strength_exercises"]:
                if item.get("parts") is None:
                    item.pop("parts", None)

        records.append(
            {
                "record_type": "exercise_session",
                "record_key": rec_key,
                "local_date": d_iso,
                "recorded_at": start_dt.isoformat(),
                "payload": ex_payload,
            }
        )
        series_payload = _build_workout_series_payload(
            record_key=rec_key,
            start_dt=start_dt,
            end_dt=end_dt,
            duration_min=dur_min,
            category=category,
            avg_hr=avg_hr,
            max_hr=max_hr,
            avg_pace=avg_pace,
        )
        records.append(
            {
                "record_type": "workout_series",
                "record_key": rec_key,
                "local_date": d_iso,
                "recorded_at": start_dt.isoformat(),
                "payload": series_payload,
            }
        )

    # 5. vital_point rows (blood_pressure, skin_temperature, vo2_max)
    for idx, offset in enumerate((12, 9, 6, 4, 2, 0)):
        d = today - timedelta(days=offset)
        d_iso = d.isoformat()
        rec_iso = f"{d_iso}T07:20:00+00:00"
        records.append(
            {
                "record_type": "vital_point",
                "record_key": f"vital:bp:{d_iso}",
                "local_date": d_iso,
                "recorded_at": rec_iso,
                "payload": {
                    "vital_type": "blood_pressure",
                    "recorded_at": rec_iso,
                    "systolic_mmhg": round(117.0 + (idx % 3) * 1.5, 1),
                    "diastolic_mmhg": round(75.0 + (idx % 2) * 1.5, 1),
                    "data_origin": "demo.cuff",
                },
            }
        )

    for offset in range(6, -1, -1):
        d = today - timedelta(days=offset)
        d_iso = d.isoformat()
        delta = round(0.15 * math.sin(offset * 0.9), 2)
        records.append(
            {
                "record_type": "vital_point",
                "record_key": f"vital:skin:{d_iso}",
                "local_date": d_iso,
                "recorded_at": f"{d_iso}T06:30:00+00:00",
                "payload": {
                    "vital_type": "skin_temperature",
                    "start_time": f"{d_iso}T00:00:00+00:00",
                    "end_time": f"{d_iso}T06:30:00+00:00",
                    "baseline_celsius": 33.4,
                    "value": round(33.4 + delta, 2),
                    "delta_avg_celsius": delta,
                    "delta_min_celsius": round(delta - 0.25, 2),
                    "delta_max_celsius": round(delta + 0.3, 2),
                    "data_origin": "demo.band",
                },
            }
        )

    for idx, offset in enumerate((21, 14, 7, 0)):
        d = today - timedelta(days=offset)
        d_iso = d.isoformat()
        vo2 = round(48.4 + idx * 0.3, 1)
        records.append(
            {
                "record_type": "vital_point",
                "record_key": f"vital:vo2:{d_iso}",
                "local_date": d_iso,
                "recorded_at": f"{d_iso}T08:05:00+00:00",
                "payload": {
                    "vital_type": "vo2_max",
                    "value": vo2,
                    "vo2_max": vo2,
                    "data_origin": "demo.watch",
                },
            }
        )

    # 6. Recent 3 days (including avail_to = today) of all 4 intraday_series metrics
    for offset in (2, 1, 0):
        d = today - timedelta(days=offset)
        d_iso = d.isoformat()
        has_wk = offset in workout_offsets
        for metric in ("hr", "steps", "stress", "spo2"):
            vals = _build_intraday_values(metric, offset, has_wk)
            non_null = [v for v in vals if v is not None]
            records.append(
                {
                    "record_type": "intraday_series",
                    "record_key": f"local:intraday:{d_iso}:{metric}",
                    "local_date": d_iso,
                    "recorded_at": f"{d_iso}T23:55:00+00:00",
                    "payload": {
                        "metric": metric,
                        "unit": queries.INTRADAY_UNITS[metric],
                        "interval_sec": 60,
                        "day_start": f"{d_iso}T00:00:00+00:00",
                        "offset_min": 0,
                        "valid_count": len(non_null),
                        "min": min(non_null),
                        "max": max(non_null),
                        "avg": round(sum(non_null) / len(non_null), 1),
                        "values": vals,
                    },
                }
            )

    # 7. 3 live events on day_key (always within 24h window all day UTC)
    events.extend(
        [
            {
                "client_event_id": f"demo:evt:wakeup:{day_key}",
                "event_type": "morning_wakeup",
                "local_date": day_key,
                "occurred_at": f"{day_key}T06:50:00+00:00",
                "device": {"name": "VitaBand Demo Pro", "type": "band"},
                "payload": {"total_sleep_minutes": 455, "deep_minutes": 105, "sleep_score": 88},
            },
            {
                "client_event_id": f"demo:evt:scale:{day_key}",
                "event_type": "scale_weighed",
                "local_date": day_key,
                "occurred_at": f"{day_key}T07:05:00+00:00",
                "device": {"name": "VitaScale Demo S2", "type": "scale"},
                "payload": {"weight_kg": 71.2, "body_fat_percent": 17.8},
            },
            {
                "client_event_id": f"demo:evt:sync:{day_key}",
                "event_type": "device_synced",
                "local_date": day_key,
                "occurred_at": f"{day_key}T08:30:00+00:00",
                "device": {"name": "VitaBand Demo Pro", "type": "band"},
                "payload": {"records_synced": 6, "battery_percent": 82},
            },
        ]
    )

    # 8. 2 fictional paired devices (truncated hash keys only, zero MAC)
    devices.extend(
        [
            {
                "device_key": "demo_band_9a4f2c",
                "name": "VitaBand Demo Pro",
                "type": "band",
                "battery_percent": 82,
                "state": "connected",
            },
            {
                "device_key": "demo_scale_3e7b1d",
                "name": "VitaScale Demo S2",
                "type": "scale",
                "battery_percent": 91,
                "state": "ready",
            },
        ]
    )

    # 9. Preset DashboardState with 2 non-expiring demo AI insight pins
    dashboard_state: dict[str, Any] = {
        "title": "VitaBridge Live Demo Console",
        "default_days": 14,
        "focus_metric": "steps",
        "intraday_metric": "hr",
        "intraday_resolution": "15m",
        "visible_widgets": list(_DEMO_WIDGETS),
        "widget_order": list(_DEMO_WIDGETS),
        "targets": {
            "daily_steps": 8500,
            "sleep_minutes": 450,
            "weight_kg": 71.0,
            "body_fat_percent": 17.5,
            "resting_hr_max": 58,
        },
        "banner": {
            "title": "Public Read-Only Demo",
            "body": (
                "Viewing synthetic 30-day wearable & smart-scale data refreshed daily (UTC). "
                "Install the VitaBridge Android app to sync your own device."
            ),
            "tone": "info",
            "updated_by": "VitaBridge Demo",
        },
        "pins": [
            {
                "id": "demo-recovery-readiness",
                "title": "HRV 66 ms · Ready for Tempo Run",
                "body": (
                    "Resting heart rate held steady at 53 bpm (-2 bpm vs 14d baseline) "
                    "following 7h 35m sleep with 105 min deep sleep."
                ),
                "tone": "good",
                "metric": "hrv",
                "value_label": "66 ms",
                "source_label": "Demo AI Coach",
                "created_at": f"{day_key}T07:10:00+00:00",
                "expires_at": None,
            },
            {
                "id": "demo-body-trend",
                "title": "Body Fat Trend -0.7% over 30 Days",
                "body": (
                    "Calibrated morning weigh-ins settled near 71.2 kg while lean body mass "
                    "stayed consistent around 58.6 kg."
                ),
                "tone": "accent",
                "metric": "body_fat",
                "value_label": "17.8%",
                "source_label": "Demo AI Coach",
                "created_at": f"{day_key}T07:15:00+00:00",
                "expires_at": None,
            },
        ],
    }

    return {
        "day_key": day_key,
        "build_ts": ts,
        "records": records,
        "events": events,
        "devices": devices,
        "dashboard_state": dashboard_state,
    }


async def _populate_demo_data(
    session: AsyncSession,
    day_key: str,
    cipher: PayloadCipher,
    build_ts: int | None = None,
) -> None:
    dataset = generate_demo_dataset(day_key, build_ts=build_ts)
    ts: int = dataset["build_ts"]
    expires_at = ts + DEMO_RETENTION_DAYS * MS_PER_DAY

    session.add(
        Account(
            id=DEMO_ACCOUNT_ID,
            recovery_hash="",
            email_hash=None,
            email_encrypted=None,
            password_hash=None,
            timezone=DEMO_TIMEZONE,
            events_purged_before_id=0,
            created_at=ts - DEMO_RETENTION_DAYS * MS_PER_DAY,
            updated_at=ts,
        )
    )
    await session.flush()

    for rec in dataset["records"]:
        payload = dict(rec["payload"])
        payload["recorded_at"] = rec["recorded_at"]
        payload["local_date"] = rec["local_date"]
        session.add(
            HealthRecord(
                account_id=DEMO_ACCOUNT_ID,
                record_type=rec["record_type"],
                record_key=rec["record_key"],
                local_date=rec["local_date"],
                recorded_at=parse_iso_to_epoch_ms(rec["recorded_at"]),
                expires_at=expires_at,
                updated_at=ts,
                payload_json=cipher.encode(payload, record_aad(DEMO_ACCOUNT_ID, rec["record_type"])),
            )
        )

    for ev in dataset["events"]:
        envelope = {
            "occurred_at": ev["occurred_at"],
            "local_date": ev["local_date"],
            "payload": ev["payload"],
            "device": ev["device"],
        }
        session.add(
            HealthEvent(
                account_id=DEMO_ACCOUNT_ID,
                client_event_id=ev["client_event_id"],
                event_type=ev["event_type"],
                local_date=ev["local_date"],
                occurred_at=parse_iso_to_epoch_ms(ev["occurred_at"]),
                expires_at=expires_at,
                created_at=ts,
                payload_json=cipher.encode(envelope, event_aad(DEMO_ACCOUNT_ID, ev["event_type"])),
            )
        )

    for dev in dataset["devices"]:
        dev_payload = {
            "device_key": dev["device_key"],
            "name": dev["name"],
            "type": dev["type"],
            "battery_percent": dev["battery_percent"],
            "state": dev["state"],
            "updated_at_ms": ts,
        }
        session.add(
            DeviceSnapshot(
                account_id=DEMO_ACCOUNT_ID,
                device_key=dev["device_key"],
                updated_at=ts,
                expires_at=expires_at,
                payload_json=cipher.encode(dev_payload, device_aad(DEMO_ACCOUNT_ID)),
            )
        )

    session.add(
        DashboardState(
            account_id=DEMO_ACCOUNT_ID,
            updated_at=ts,
            payload_json=cipher.encode(dataset["dashboard_state"], dashboard_aad(DEMO_ACCOUNT_ID)),
        )
    )


async def _build_snapshot(day_key: str, cipher: PayloadCipher) -> _DemoSnapshot:
    db_name = f"vb_demo_{day_key}_{uuid.uuid4().hex[:12]}"
    keeper_uri = f"file:{db_name}?mode=memory&cache=shared"
    sqlalchemy_uri = f"sqlite+aiosqlite:///file:{db_name}?mode=memory&cache=shared&uri=true"

    keeper = sqlite3.connect(keeper_uri, uri=True, check_same_thread=False)
    seed_engine: AsyncEngine | None = None
    ro_engine: AsyncEngine | None = None
    try:
        seed_engine = create_async_engine(
            sqlalchemy_uri,
            poolclass=AsyncAdaptedQueuePool,
            pool_size=1,
            max_overflow=0,
            connect_args={"uri": True, "timeout": 5.0},
            echo=False,
            hide_parameters=True,
            future=True,
        )
        async with seed_engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)
        seed_factory = async_sessionmaker(
            seed_engine, class_=AsyncSession, expire_on_commit=False, autoflush=False
        )
        async with seed_factory() as seed_session:
            await _populate_demo_data(seed_session, day_key, cipher)
            await seed_session.commit()
        await seed_engine.dispose()
        seed_engine = None

        ro_engine = create_async_engine(
            sqlalchemy_uri,
            poolclass=AsyncAdaptedQueuePool,
            pool_size=8,
            max_overflow=16,
            connect_args={"uri": True, "timeout": 5.0},
            echo=False,
            hide_parameters=True,
            future=True,
        )

        @event.listens_for(ro_engine.sync_engine, "connect")
        def _set_ro_pragmas(dbapi_conn: Any, _record: Any) -> None:
            cursor = dbapi_conn.cursor()
            try:
                cursor.execute("PRAGMA query_only=ON;")
                cursor.execute("PRAGMA busy_timeout=5000;")
            finally:
                cursor.close()

        session_factory = async_sessionmaker(
            ro_engine, class_=AsyncSession, expire_on_commit=False, autoflush=False
        )
        return _DemoSnapshot(
            day_key=day_key,
            db_name=db_name,
            keeper=keeper,
            ro_engine=ro_engine,
            session_factory=session_factory,
        )
    except BaseException:
        if ro_engine is not None:
            await ro_engine.dispose()
        if seed_engine is not None:
            await seed_engine.dispose()
        keeper.close()
        raise


class DemoRuntime:
    """Lazy, daily-refreshed, concurrency-safe read-only in-memory demo database runtime."""

    def __init__(self) -> None:
        self.cipher = PayloadCipher(None)
        self._current: _DemoSnapshot | None = None
        self._build_lock = asyncio.Lock()

    def _today_key(self) -> str:
        return queries._account_today(DEMO_TIMEZONE, now_ms()).isoformat()

    async def _acquire_snapshot(self) -> _DemoSnapshot:
        day_key = self._today_key()
        snap = self._current
        if snap is not None and snap.day_key == day_key and not snap.retired and not snap.closed:
            snap.active_readers += 1
            return snap

        old_to_close: _DemoSnapshot | None = None
        async with self._build_lock:
            day_key = self._today_key()
            snap = self._current
            if snap is not None and snap.day_key == day_key and not snap.retired and not snap.closed:
                snap.active_readers += 1
                return snap

            new_snap = await _build_snapshot(day_key, self.cipher)
            old_snap = self._current
            new_snap.active_readers += 1
            self._current = new_snap
            if old_snap is not None:
                old_snap.retired = True
                if old_snap.active_readers == 0 and not old_snap.closed:
                    old_to_close = old_snap

        if old_to_close is not None:
            try:
                await old_to_close.close()
            except BaseException:
                new_snap.active_readers -= 1
                if new_snap.retired and new_snap.active_readers == 0 and not new_snap.closed:
                    await new_snap.close()
                raise
        return new_snap

    @asynccontextmanager
    async def session(self) -> AsyncIterator[AsyncSession]:
        snap = await self._acquire_snapshot()
        try:
            async with snap.session_factory() as read_session:
                yield read_session
        finally:
            snap.active_readers -= 1
            if snap.retired and snap.active_readers == 0 and not snap.closed:
                await snap.close()

    async def close(self) -> None:
        async with self._build_lock:
            snap = self._current
            self._current = None
            if snap is not None:
                snap.retired = True
                if snap.active_readers == 0 and not snap.closed:
                    await snap.close()
