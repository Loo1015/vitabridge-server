from __future__ import annotations

import math
from collections import defaultdict
from datetime import UTC, date, datetime, timedelta
from typing import Any, Literal
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.security import now_ms
from app.config import Settings
from app.crypto import PayloadCipher, device_aad, event_aad, record_aad
from app.db.models import Account, DeviceSnapshot, HealthEvent, HealthRecord
from app.ingest.schemas import parse_iso_to_epoch_ms

Granularity = Literal["auto", "day", "week", "month"]
ResolvedGranularity = Literal["day", "week", "month"]
IntradayMetric = Literal["hr", "steps", "stress", "spo2"]
IntradayResolution = Literal["1h", "15m", "5m", "1m"]

INTRADAY_UNITS: dict[str, str] = {
    "hr": "bpm",
    "steps": "count",
    "stress": "score",
    "spo2": "%",
}

INTRADAY_RESOLUTION_MINUTES: dict[str, int] = {
    "1m": 1,
    "5m": 5,
    "15m": 15,
    "1h": 60,
}

WORKOUT_SERIES_CHANNEL_ORDER: tuple[str, ...] = (
    "hr",
    "pace_sec_per_km",
    "altitude_m",
    "cadence_spm",
)

MS_PER_HOUR = 3_600_000
MS_PER_24H = 24 * MS_PER_HOUR

DAILY_VITAL_FIELDS: dict[str, tuple[str, str]] = {
    "steps": ("steps", "count"),
    "distance": ("distance_m", "m"),
    "active_kcal": ("active_kcal", "kcal"),
    "total_kcal": ("total_kcal", "kcal"),
    "resting_kcal": ("resting_kcal", "kcal"),
    "active_minutes": ("active_minutes", "min"),
    "resting_hr": ("resting_hr", "bpm"),
    "avg_hr": ("avg_hr", "bpm"),
    "min_hr": ("min_hr", "bpm"),
    "max_hr": ("max_hr", "bpm"),
    "hrv": ("hrv_rmssd_ms", "ms"),
    "spo2": ("spo2_avg", "%"),
    "stress": ("stress_avg", "score"),
    "hydration": ("hydration_liters", "L"),
    "elevation_gained": ("elevation_gained_m", "m"),
    "respiratory_rate": ("respiratory_rate_bpm", "brpm"),
    "vo2_max": ("vo2_max", "mL/kg/min"),
}

POINT_VITAL_TYPES: frozenset[str] = frozenset(
    {
        "blood_pressure",
        "blood_glucose",
        "body_temperature",
        "skin_temperature",
        "spo2",
        "respiratory_rate",
        "vo2_max",
        "hydration",
    }
)


_POINT_ONLY_VITAL_FIELDS: dict[str, tuple[str, str]] = {
    "blood_glucose": ("level_mmol_l", "mmol/L"),
    "body_temperature": ("temperature_celsius", "C"),
    "skin_temperature": ("baseline_celsius", "C"),
}


def _num(val: Any) -> float | None:
    if isinstance(val, bool) or val is None:
        return None
    if isinstance(val, (int, float)):
        fval = float(val)
        return fval if math.isfinite(fval) else None
    return None


def _avg(values: list[float], digits: int = 1) -> float | None:
    if not values:
        return None
    return round(sum(values) / len(values), digits)


def _sum(values: list[float], digits: int = 1) -> float | None:
    if not values:
        return None
    return round(sum(values), digits)


def _min(values: list[float], digits: int = 1) -> float | None:
    return round(min(values), digits) if values else None


def _max(values: list[float], digits: int = 1) -> float | None:
    return round(max(values), digits) if values else None


def _account_today(tz_name: str, clock_ms: int) -> date:
    try:
        tz = ZoneInfo(tz_name)
    except ZoneInfoNotFoundError:
        tz = UTC
    return datetime.fromtimestamp(clock_ms / 1000.0, tz=tz).date()


def resolve_date_range(
    *,
    tz_name: str,
    clock_ms: int,
    days: int,
    start_date: str | None = None,
    end_date: str | None = None,
    max_span_days: int = 3650,
) -> tuple[date, date]:
    today = _account_today(tz_name, clock_ms)
    end = date.fromisoformat(end_date) if end_date else today
    if start_date:
        start = date.fromisoformat(start_date)
    else:
        clamped_days = max(1, min(days, max_span_days))
        start = end - timedelta(days=clamped_days - 1)
    if start > end:
        raise ValueError("start_date must be on or before end_date.")
    if (end - start).days + 1 > max_span_days:
        raise ValueError(f"Requested date span cannot exceed {max_span_days} days.")
    return start, end


def resolve_granularity(requested: Granularity, start: date, end: date) -> ResolvedGranularity:
    if requested != "auto":
        return requested
    span = (end - start).days + 1
    if span <= 90:
        return "day"
    if span <= 365:
        return "week"
    return "month"


def bucket_key_for_date(local_date_str: str, granularity: ResolvedGranularity) -> str:
    if granularity == "day":
        return local_date_str
    d = date.fromisoformat(local_date_str)
    if granularity == "week":
        monday = d - timedelta(days=d.weekday())
        return monday.isoformat()
    return f"{d.year:04d}-{d.month:02d}"


async def _load_account_and_bounds(
    session: AsyncSession,
    account_id: str,
    ts: int,
    record_types: tuple[str, ...] | None = None,
) -> tuple[Account, str | None, str | None]:
    account = await session.get(Account, account_id)
    if account is None:
        raise LookupError("Account not found")
    stmt = select(func.min(HealthRecord.local_date), func.max(HealthRecord.local_date)).where(
        HealthRecord.account_id == account_id,
        HealthRecord.expires_at >= ts,
    )
    if record_types:
        stmt = stmt.where(HealthRecord.record_type.in_(record_types))
    avail_from, avail_to = (await session.execute(stmt)).one()
    return account, avail_from, avail_to


def _build_meta(
    *,
    settings: Settings,
    tz_name: str,
    available_from: str | None,
    available_to: str | None,
    requested_from: str | None = None,
    requested_to: str | None = None,
    granularity: str | None = None,
    cursor_expired: bool = False,
    custom_hint: str | None = None,
) -> dict[str, Any]:
    truncated = False
    hints: list[str] = []
    if requested_from is not None:
        if available_from is None:
            hints.append(
                "No unexpired health records are cached yet. Sync from the VitaBridge app "
                "or run a historical backfill (90d / 1y / all, temporarily cached for "
                f"{settings.backfill_retention_days} days)."
            )
        elif requested_from < available_from:
            truncated = True
            hints.append(
                f"Requested start date ({requested_from}) is earlier than the earliest cached "
                f"cloud date ({available_from}). Live sync keeps a rolling "
                f"{settings.retention_days}-day hot cache. For older trends, trigger a temporary "
                f"{settings.backfill_retention_days}-day backfill in the VitaBridge app or import "
                "local JSONL exports."
            )
    if cursor_expired:
        hints.append(
            "Event cursor was missing or older than expired/purged events; showing only events "
            "from the last 24 hours. Use next_cursor on subsequent polls."
        )
    if custom_hint:
        hints.append(custom_hint)

    meta: dict[str, Any] = {
        "timezone": tz_name,
        "retention_days": settings.retention_days,
        "backfill_retention_days": settings.backfill_retention_days,
        "available_from": available_from,
        "available_to": available_to,
        "truncated": truncated,
        "cursor_expired": cursor_expired,
        "hint": " ".join(hints) if hints else None,
    }
    if requested_from is not None:
        meta["requested_from"] = requested_from
    if requested_to is not None:
        meta["requested_to"] = requested_to
    if granularity is not None:
        meta["granularity"] = granularity
    return meta


async def _fetch_decrypted_records(
    session: AsyncSession,
    cipher: PayloadCipher,
    account_id: str,
    record_types: tuple[str, ...],
    start: date,
    end: date,
    ts: int,
) -> list[tuple[HealthRecord, dict[str, Any]]]:
    rows = (
        await session.scalars(
            select(HealthRecord)
            .where(
                HealthRecord.account_id == account_id,
                HealthRecord.record_type.in_(record_types),
                HealthRecord.local_date >= start.isoformat(),
                HealthRecord.local_date <= end.isoformat(),
                HealthRecord.expires_at >= ts,
            )
            .order_by(HealthRecord.local_date.asc(), HealthRecord.recorded_at.asc())
        )
    ).all()
    out: list[tuple[HealthRecord, dict[str, Any]]] = []
    for row in rows:
        payload = cipher.decode(row.payload_json, record_aad(account_id, row.record_type))
        out.append((row, payload))
    return out


async def get_health_overview(
    *,
    session: AsyncSession,
    settings: Settings,
    cipher: PayloadCipher,
    account_id: str,
    days: int = 7,
    start_date: str | None = None,
    end_date: str | None = None,
    granularity: Granularity = "auto",
    clock_ms: int | None = None,
) -> dict[str, Any]:
    ts = now_ms() if clock_ms is None else clock_ms
    account, avail_from, avail_to = await _load_account_and_bounds(session, account_id, ts)
    start, end = resolve_date_range(
        tz_name=account.timezone,
        clock_ms=ts,
        days=days,
        start_date=start_date,
        end_date=end_date,
    )
    resolved_gran = resolve_granularity(granularity, start, end)
    items = await _fetch_decrypted_records(
        session,
        cipher,
        account_id,
        ("daily_summary", "sleep_session", "body_composition", "exercise_session"),
        start,
        end,
        ts,
    )

    buckets: dict[str, dict[str, list[float]]] = defaultdict(lambda: defaultdict(list))
    workout_counts: dict[str, int] = defaultdict(int)
    workout_minutes: dict[str, float] = defaultdict(float)
    nap_minutes_by_bucket: dict[str, float] = defaultdict(float)
    all_steps: list[float] = []
    all_rhr: list[float] = []
    all_hrv: list[tuple[str, int, float]] = []
    all_spo2: list[float] = []
    all_stress: list[float] = []
    all_active_kcal: list[float] = []
    all_total_kcal: list[float] = []
    all_sleep_min: list[float] = []
    all_weights: list[tuple[int, float, float | None]] = []
    total_workouts = 0
    total_workout_min = 0.0

    for row, p in items:
        bk = bucket_key_for_date(row.local_date, resolved_gran)
        if row.record_type == "daily_summary":
            for fld in (
                "steps",
                "distance_m",
                "active_kcal",
                "total_kcal",
                "active_minutes",
                "resting_hr",
                "avg_hr",
                "min_hr",
                "max_hr",
                "hrv_rmssd_ms",
                "spo2_avg",
                "stress_avg",
                "hydration_liters",
            ):
                v = _num(p.get(fld))
                if v is not None:
                    buckets[bk][fld].append(v)
                    if fld == "steps":
                        all_steps.append(v)
                    elif fld == "resting_hr":
                        all_rhr.append(v)
                    elif fld == "hrv_rmssd_ms":
                        all_hrv.append((row.local_date, row.recorded_at, v))
                    elif fld == "spo2_avg":
                        all_spo2.append(v)
                    elif fld == "stress_avg":
                        all_stress.append(v)
                    elif fld == "active_kcal":
                        all_active_kcal.append(v)
                    elif fld == "total_kcal":
                        all_total_kcal.append(v)
        elif row.record_type == "sleep_session":
            total_m = _num(p.get("total_sleep_minutes"))
            is_nap = bool(p.get("is_nap", False))
            if total_m is not None:
                if is_nap:
                    nap_minutes_by_bucket[bk] += total_m
                else:
                    buckets[bk]["sleep_minutes"].append(total_m)
                    all_sleep_min.append(total_m)
            for sf in ("deep_minutes", "light_minutes", "rem_minutes", "awake_minutes"):
                sv = _num(p.get(sf))
                if sv is not None and not is_nap:
                    buckets[bk][sf].append(sv)
        elif row.record_type == "body_composition":
            w = _num(p.get("weight_kg"))
            bf = _num(p.get("body_fat_percent"))
            if w is not None:
                buckets[bk]["weight_kg"].append(w)
                all_weights.append((row.recorded_at, w, bf))
            if bf is not None:
                buckets[bk]["body_fat_percent"].append(bf)
        elif row.record_type == "exercise_session":
            total_workouts += 1
            workout_counts[bk] += 1
            dur = _num(p.get("duration_minutes")) or 0.0
            workout_minutes[bk] += dur
            total_workout_min += dur

    series: list[dict[str, Any]] = []
    all_keys = sorted(set(buckets.keys()) | set(workout_counts.keys()) | set(nap_minutes_by_bucket.keys()))
    for bk in all_keys:
        b = buckets[bk]
        entry: dict[str, Any] = {
            "period": bk,
            "steps_avg": _avg(b["steps"], 0) if resolved_gran != "day" else _sum(b["steps"], 0),
            "steps_total": _sum(b["steps"], 0) if b["steps"] else None,
            "distance_m_total": _sum(b["distance_m"], 1),
            "active_kcal_avg": _avg(b["active_kcal"], 0),
            "total_kcal_avg": _avg(b["total_kcal"], 0),
            "active_minutes_avg": _avg(b["active_minutes"], 0),
            "resting_hr_avg": _avg(b["resting_hr"], 1),
            "hr_avg": _avg(b["avg_hr"], 1),
            "hr_min": _min(b["min_hr"], 0),
            "hr_max": _max(b["max_hr"], 0),
            "hrv_rmssd_ms_avg": _avg(b["hrv_rmssd_ms"], 1),
            "spo2_avg": _avg(b["spo2_avg"], 1),
            "stress_avg": _avg(b["stress_avg"], 1),
            "sleep_minutes_avg": _avg(b["sleep_minutes"], 0),
            "nap_minutes_total": round(nap_minutes_by_bucket[bk]) if nap_minutes_by_bucket[bk] > 0 else None,
            "weight_kg_avg": _avg(b["weight_kg"], 2),
            "body_fat_percent_avg": _avg(b["body_fat_percent"], 1),
            "workout_count": workout_counts.get(bk, 0),
            "workout_minutes_total": round(workout_minutes.get(bk, 0.0), 1),
        }
        series.append({k: v for k, v in entry.items() if v is not None})

    all_hrv.sort(key=lambda t: (t[0], t[1]))
    all_hrv_vals = [t[2] for t in all_hrv]
    all_weights.sort(key=lambda t: t[0])
    latest_weight = all_weights[-1] if all_weights else None
    weight_delta = (
        round(all_weights[-1][1] - all_weights[0][1], 2) if len(all_weights) >= 2 else None
    )

    summary = {
        "days_requested": (end - start).days + 1,
        "buckets_with_data": len(series),
        "avg_daily_steps": _avg(all_steps, 0),
        "avg_resting_hr": _avg(all_rhr, 1),
        "avg_hrv_rmssd_ms": _avg(all_hrv_vals, 1),
        "latest_hrv_rmssd_ms": round(all_hrv[-1][2], 1) if all_hrv else None,
        "avg_spo2": _avg(all_spo2, 1),
        "avg_stress": _avg(all_stress, 1),
        "avg_active_kcal": _avg(all_active_kcal, 0),
        "avg_total_kcal": _avg(all_total_kcal, 0),
        "avg_sleep_minutes": _avg(all_sleep_min, 0),
        "latest_weight_kg": round(latest_weight[1], 2) if latest_weight else None,
        "latest_body_fat_percent": (
            round(latest_weight[2], 1) if latest_weight and latest_weight[2] is not None else None
        ),
        "weight_delta_kg": weight_delta,
        "workout_count": total_workouts,
        "workout_minutes_total": round(total_workout_min, 1),
    }

    return {
        "meta": _build_meta(
            settings=settings,
            tz_name=account.timezone,
            available_from=avail_from,
            available_to=avail_to,
            requested_from=start.isoformat(),
            requested_to=end.isoformat(),
            granularity=resolved_gran,
        ),
        "summary": summary,
        "series": series,
    }


async def get_sleep_analysis(
    *,
    session: AsyncSession,
    settings: Settings,
    cipher: PayloadCipher,
    account_id: str,
    days: int = 14,
    start_date: str | None = None,
    end_date: str | None = None,
    include_naps: bool = True,
    include_stages: bool = False,
    granularity: Granularity = "auto",
    clock_ms: int | None = None,
) -> dict[str, Any]:
    ts = now_ms() if clock_ms is None else clock_ms
    account, avail_from, avail_to = await _load_account_and_bounds(
        session, account_id, ts, ("sleep_session",)
    )
    start, end = resolve_date_range(
        tz_name=account.timezone, clock_ms=ts, days=days, start_date=start_date, end_date=end_date
    )
    resolved_gran = resolve_granularity(granularity, start, end)
    rows = await _fetch_decrypted_records(
        session, cipher, account_id, ("sleep_session",), start, end, ts
    )

    sessions_out: list[dict[str, Any]] = []
    buckets: dict[str, dict[str, list[float]]] = defaultdict(lambda: defaultdict(list))
    main_totals: list[float] = []
    main_deep: list[float] = []
    main_rem: list[float] = []
    nap_count = 0

    for row, p in rows:
        is_nap = bool(p.get("is_nap", False))
        if is_nap and not include_naps:
            continue
        if is_nap:
            nap_count += 1
        else:
            for key, sink in (
                ("total_sleep_minutes", main_totals),
                ("deep_minutes", main_deep),
                ("rem_minutes", main_rem),
            ):
                v = _num(p.get(key))
                if v is not None:
                    sink.append(v)

        if resolved_gran == "day":
            item = {"record_key": row.record_key, "local_date": row.local_date, **p}
            if not include_stages:
                item = {k: v for k, v in item.items() if k.lower() != "stages"}
            sessions_out.append(item)
        else:
            bk = bucket_key_for_date(row.local_date, resolved_gran)
            if is_nap:
                nm = _num(p.get("total_sleep_minutes"))
                if nm is not None:
                    buckets[bk]["nap_minutes"].append(nm)
            else:
                for k in (
                    "total_sleep_minutes",
                    "deep_minutes",
                    "light_minutes",
                    "rem_minutes",
                    "awake_minutes",
                    "awake_count",
                    "sleep_hr_avg",
                    "sleep_hr_min",
                    "score",
                ):
                    v = _num(p.get(k))
                    if v is not None:
                        buckets[bk][k].append(v)

    series_out: list[dict[str, Any]] = []
    if resolved_gran != "day":
        for bk in sorted(buckets.keys()):
            b = buckets[bk]
            row_out = {
                "period": bk,
                "nights": len(b["total_sleep_minutes"]),
                "avg_total_sleep_minutes": _avg(b["total_sleep_minutes"], 0),
                "min_total_sleep_minutes": _min(b["total_sleep_minutes"], 0),
                "max_total_sleep_minutes": _max(b["total_sleep_minutes"], 0),
                "avg_deep_minutes": _avg(b["deep_minutes"], 0),
                "avg_light_minutes": _avg(b["light_minutes"], 0),
                "avg_rem_minutes": _avg(b["rem_minutes"], 0),
                "avg_awake_minutes": _avg(b["awake_minutes"], 0),
                "avg_awake_count": _avg(b["awake_count"], 1),
                "avg_sleep_hr": _avg(b["sleep_hr_avg"], 1),
                "min_sleep_hr": _min(b["sleep_hr_min"], 0),
                "avg_score": _avg(b["score"], 0),
                "nap_count": len(b["nap_minutes"]) or None,
                "nap_minutes_total": _sum(b["nap_minutes"], 0),
            }
            series_out.append({k: v for k, v in row_out.items() if v is not None})

    result: dict[str, Any] = {
        "meta": _build_meta(
            settings=settings,
            tz_name=account.timezone,
            available_from=avail_from,
            available_to=avail_to,
            requested_from=start.isoformat(),
            requested_to=end.isoformat(),
            granularity=resolved_gran,
        ),
        "summary": {
            "main_sleep_nights": len(main_totals),
            "avg_total_sleep_minutes": _avg(main_totals, 0),
            "avg_deep_minutes": _avg(main_deep, 0),
            "avg_rem_minutes": _avg(main_rem, 0),
            "nap_count": nap_count,
        },
    }
    if resolved_gran == "day":
        result["sessions"] = sessions_out
    else:
        result["series"] = series_out
    return result


async def get_body_composition(
    *,
    session: AsyncSession,
    settings: Settings,
    cipher: PayloadCipher,
    account_id: str,
    days: int = 30,
    start_date: str | None = None,
    end_date: str | None = None,
    granularity: Granularity = "auto",
    clock_ms: int | None = None,
) -> dict[str, Any]:
    ts = now_ms() if clock_ms is None else clock_ms
    account, avail_from, avail_to = await _load_account_and_bounds(
        session, account_id, ts, ("body_composition",)
    )
    start, end = resolve_date_range(
        tz_name=account.timezone, clock_ms=ts, days=days, start_date=start_date, end_date=end_date
    )
    resolved_gran = resolve_granularity(granularity, start, end)
    rows = await _fetch_decrypted_records(
        session, cipher, account_id, ("body_composition",), start, end, ts
    )

    weights: list[float] = []
    fats: list[float] = []
    lean: list[float] = []
    entries_out: list[dict[str, Any]] = []
    buckets: dict[str, dict[str, list[float]]] = defaultdict(lambda: defaultdict(list))

    for row, p in rows:
        w = _num(p.get("weight_kg"))
        bf = _num(p.get("body_fat_percent"))
        lbm = _num(p.get("lean_body_mass_kg"))
        if w is not None:
            weights.append(w)
        if bf is not None:
            fats.append(bf)
        if lbm is not None:
            lean.append(lbm)

        if resolved_gran == "day":
            entries_out.append({"record_key": row.record_key, "local_date": row.local_date, **p})
        else:
            bk = bucket_key_for_date(row.local_date, resolved_gran)
            for k in (
                "weight_kg",
                "bmi",
                "body_fat_percent",
                "body_fat_trend_percent",
                "lean_body_mass_kg",
                "muscle_mass_kg",
                "body_water_mass_kg",
                "bone_mass_kg",
                "bmr_kcal",
            ):
                v = _num(p.get(k))
                if v is not None:
                    buckets[bk][k].append(v)

    result: dict[str, Any] = {
        "meta": _build_meta(
            settings=settings,
            tz_name=account.timezone,
            available_from=avail_from,
            available_to=avail_to,
            requested_from=start.isoformat(),
            requested_to=end.isoformat(),
            granularity=resolved_gran,
        ),
        "summary": {
            "measurement_count": len(rows),
            "latest_weight_kg": round(weights[-1], 2) if weights else None,
            "avg_weight_kg": _avg(weights, 2),
            "min_weight_kg": _min(weights, 2),
            "max_weight_kg": _max(weights, 2),
            "delta_weight_kg": round(weights[-1] - weights[0], 2) if len(weights) >= 2 else None,
            "latest_body_fat_percent": round(fats[-1], 1) if fats else None,
            "avg_body_fat_percent": _avg(fats, 1),
            "delta_body_fat_percent": round(fats[-1] - fats[0], 1) if len(fats) >= 2 else None,
            "latest_lean_body_mass_kg": round(lean[-1], 2) if lean else None,
        },
    }
    if resolved_gran == "day":
        result["measurements"] = entries_out
    else:
        series_out: list[dict[str, Any]] = []
        for bk in sorted(buckets.keys()):
            b = buckets[bk]
            row_out = {
                "period": bk,
                "count": len(b["weight_kg"]),
                "weight_kg_avg": _avg(b["weight_kg"], 2),
                "weight_kg_min": _min(b["weight_kg"], 2),
                "weight_kg_max": _max(b["weight_kg"], 2),
                "bmi_avg": _avg(b["bmi"], 1),
                "body_fat_percent_avg": _avg(b["body_fat_percent"], 1),
                "lean_body_mass_kg_avg": _avg(b["lean_body_mass_kg"], 2),
                "muscle_mass_kg_avg": _avg(b["muscle_mass_kg"], 2),
                "bmr_kcal_avg": _avg(b["bmr_kcal"], 0),
            }
            series_out.append({k: v for k, v in row_out.items() if v is not None})
        result["series"] = series_out
    return result


async def get_workouts(
    *,
    session: AsyncSession,
    settings: Settings,
    cipher: PayloadCipher,
    account_id: str,
    days: int = 14,
    start_date: str | None = None,
    end_date: str | None = None,
    category: str | None = None,
    limit: int = 50,
    granularity: Granularity = "auto",
    clock_ms: int | None = None,
) -> dict[str, Any]:
    ts = now_ms() if clock_ms is None else clock_ms
    account, avail_from, avail_to = await _load_account_and_bounds(
        session, account_id, ts, ("exercise_session",)
    )
    start, end = resolve_date_range(
        tz_name=account.timezone, clock_ms=ts, days=days, start_date=start_date, end_date=end_date
    )
    resolved_gran = resolve_granularity(granularity, start, end)
    rows = await _fetch_decrypted_records(
        session, cipher, account_id, ("exercise_session",), start, end, ts
    )
    cat_filter = category.strip().lower() if category and category.strip() else None

    filtered: list[tuple[HealthRecord, dict[str, Any]]] = []
    for row, p in rows:
        if cat_filter:
            cat_val = str(p.get("category") or p.get("exercise_type") or "").lower()
            title_val = str(p.get("title") or "").lower()
            if cat_filter not in cat_val and cat_filter not in title_val:
                continue
        filtered.append((row, p))

    durations: list[float] = []
    calories: list[float] = []
    distances: list[float] = []
    cat_counts: dict[str, int] = defaultdict(int)
    for _, p in filtered:
        d = _num(p.get("duration_minutes"))
        if d is not None:
            durations.append(d)
        c = _num(p.get("active_calories_kcal"))
        if c is None:
            c = _num(p.get("total_calories_kcal"))
        if c is not None:
            calories.append(c)
        dist = _num(p.get("distance_meters"))
        if dist is not None:
            distances.append(dist)
        cat_counts[str(p.get("category") or "other").lower()] += 1

    clamped_limit = max(1, min(limit, 200))
    result: dict[str, Any] = {
        "meta": _build_meta(
            settings=settings,
            tz_name=account.timezone,
            available_from=avail_from,
            available_to=avail_to,
            requested_from=start.isoformat(),
            requested_to=end.isoformat(),
            granularity=resolved_gran,
        ),
        "summary": {
            "session_count": len(filtered),
            "total_duration_minutes": _sum(durations, 1) or 0.0,
            "total_calories_kcal": _sum(calories, 0) or 0.0,
            "total_distance_meters": _sum(distances, 1) or 0.0,
            "by_category": dict(sorted(cat_counts.items())),
        },
    }
    if resolved_gran == "day":
        # Return most recent first up to limit so recent sessions are never clipped.
        recent = list(reversed(filtered))[:clamped_limit]
        result["workouts"] = [
            {"record_key": row.record_key, "local_date": row.local_date, **p}
            for row, p in recent
        ]
        result["has_more"] = len(filtered) > clamped_limit
    else:
        buckets: dict[str, dict[str, Any]] = {}
        for row, p in filtered:
            bk = bucket_key_for_date(row.local_date, resolved_gran)
            entry = buckets.setdefault(
                bk,
                {
                    "period": bk,
                    "session_count": 0,
                    "duration_minutes": 0.0,
                    "calories_kcal": 0.0,
                    "distance_meters": 0.0,
                    "avg_hr_values": [],
                    "by_category": defaultdict(int),
                },
            )
            entry["session_count"] += 1
            entry["duration_minutes"] += _num(p.get("duration_minutes")) or 0.0
            entry["calories_kcal"] += (
                _num(p.get("active_calories_kcal")) or _num(p.get("total_calories_kcal")) or 0.0
            )
            entry["distance_meters"] += _num(p.get("distance_meters")) or 0.0
            hr = _num(p.get("avg_heart_rate"))
            if hr is not None:
                entry["avg_hr_values"].append(hr)
            entry["by_category"][str(p.get("category") or "other").lower()] += 1

        series_out = []
        for bk in sorted(buckets.keys()):
            e = buckets[bk]
            series_out.append(
                {
                    "period": bk,
                    "session_count": e["session_count"],
                    "total_duration_minutes": round(e["duration_minutes"], 1),
                    "total_calories_kcal": round(e["calories_kcal"], 0),
                    "total_distance_meters": round(e["distance_meters"], 1),
                    "avg_heart_rate": _avg(e["avg_hr_values"], 1),
                    "by_category": dict(sorted(e["by_category"].items())),
                }
            )
        result["series"] = series_out
    return result


async def get_vitals(
    *,
    session: AsyncSession,
    settings: Settings,
    cipher: PayloadCipher,
    account_id: str,
    metric: str,
    days: int = 30,
    start_date: str | None = None,
    end_date: str | None = None,
    granularity: Granularity = "auto",
    clock_ms: int | None = None,
) -> dict[str, Any]:
    key = metric.strip().lower()
    if key not in DAILY_VITAL_FIELDS and key not in POINT_VITAL_TYPES:
        allowed = sorted(set(DAILY_VITAL_FIELDS.keys()) | POINT_VITAL_TYPES)
        raise ValueError(f"Unsupported metric '{metric}'. Allowed: {', '.join(allowed)}")

    ts = now_ms() if clock_ms is None else clock_ms
    target_types: tuple[str, ...] = (
        ("daily_summary", "vital_point")
        if key in DAILY_VITAL_FIELDS and key in POINT_VITAL_TYPES
        else ("daily_summary",)
        if key in DAILY_VITAL_FIELDS
        else ("vital_point",)
    )
    account, avail_from, avail_to = await _load_account_and_bounds(
        session, account_id, ts, target_types
    )
    start, end = resolve_date_range(
        tz_name=account.timezone, clock_ms=ts, days=days, start_date=start_date, end_date=end_date
    )
    resolved_gran = resolve_granularity(granularity, start, end)
    rows = await _fetch_decrypted_records(
        session, cipher, account_id, target_types, start, end, ts
    )

    if key == "blood_pressure":
        bp_buckets: dict[str, tuple[list[float], list[float]]] = defaultdict(lambda: ([], []))
        points_out: list[dict[str, Any]] = []
        all_sys: list[float] = []
        all_dia: list[float] = []
        for row, p in rows:
            if row.record_type != "vital_point" or p.get("vital_type") != "blood_pressure":
                continue
            sys_v = _num(p.get("systolic_mmhg"))
            dia_v = _num(p.get("diastolic_mmhg"))
            if sys_v is None or dia_v is None:
                continue
            all_sys.append(sys_v)
            all_dia.append(dia_v)
            if resolved_gran == "day":
                points_out.append(
                    {
                        "local_date": row.local_date,
                        "recorded_at": p.get("recorded_at"),
                        "systolic_mmhg": round(sys_v, 1),
                        "diastolic_mmhg": round(dia_v, 1),
                    }
                )
            else:
                bk = bucket_key_for_date(row.local_date, resolved_gran)
                bp_buckets[bk][0].append(sys_v)
                bp_buckets[bk][1].append(dia_v)
        series = (
            points_out
            if resolved_gran == "day"
            else [
                {
                    "period": bk,
                    "count": len(bp_buckets[bk][0]),
                    "systolic_avg": _avg(bp_buckets[bk][0], 1),
                    "systolic_max": _max(bp_buckets[bk][0], 1),
                    "diastolic_avg": _avg(bp_buckets[bk][1], 1),
                    "diastolic_max": _max(bp_buckets[bk][1], 1),
                }
                for bk in sorted(bp_buckets.keys())
            ]
        )
        return {
            "meta": _build_meta(
                settings=settings,
                tz_name=account.timezone,
                available_from=avail_from,
                available_to=avail_to,
                requested_from=start.isoformat(),
                requested_to=end.isoformat(),
                granularity=resolved_gran,
            ),
            "metric": key,
            "unit": "mmHg",
            "summary": {
                "count": len(all_sys),
                "systolic_avg": _avg(all_sys, 1),
                "diastolic_avg": _avg(all_dia, 1),
            },
            "series": series,
        }

    field_name, unit = (
        DAILY_VITAL_FIELDS[key] if key in DAILY_VITAL_FIELDS else _POINT_ONLY_VITAL_FIELDS[key]
    )
    point_vals_by_date: dict[str, list[float]] = defaultdict(list)
    daily_vals_by_date: dict[str, list[float]] = defaultdict(list)
    for row, p in rows:
        if row.record_type == "daily_summary" and key in DAILY_VITAL_FIELDS:
            val = _num(p.get(field_name))
            if val is not None:
                daily_vals_by_date[row.local_date].append(val)
        elif row.record_type == "vital_point" and p.get("vital_type") == key:
            val = _num(p.get("value"))
            if val is None:
                val = _num(p.get(field_name))
            if val is not None:
                point_vals_by_date[row.local_date].append(val)

    # Prefer granular `vital_point` samples per local_date when present; fall back to
    # `daily_summary` only on days with no `vital_point` rows so hybrid metrics
    # (`respiratory_rate`, `vo2_max`, `spo2`, `hydration`) are never double-counted.
    bucket_vals: dict[str, list[float]] = defaultdict(list)
    all_vals: list[float] = []
    for d in sorted(set(point_vals_by_date.keys()) | set(daily_vals_by_date.keys())):
        chosen = point_vals_by_date[d] if point_vals_by_date.get(d) else daily_vals_by_date[d]
        bk = bucket_key_for_date(d, resolved_gran)
        bucket_vals[bk].extend(chosen)
        all_vals.extend(chosen)

    is_additive = key in ("steps", "distance", "active_kcal", "total_kcal", "resting_kcal", "active_minutes", "hydration", "elevation_gained")
    series = []
    for bk in sorted(bucket_vals.keys()):
        vals = bucket_vals[bk]
        if resolved_gran == "day":
            series.append(
                {
                    "period": bk,
                    "value": _sum(vals, 2) if is_additive else _avg(vals, 2),
                    "samples": len(vals),
                }
            )
        else:
            item: dict[str, Any] = {
                "period": bk,
                "days": len(vals),
                "avg": _avg(vals, 2),
                "min": _min(vals, 2),
                "max": _max(vals, 2),
            }
            if is_additive:
                item["total"] = _sum(vals, 2)
            series.append(item)

    return {
        "meta": _build_meta(
            settings=settings,
            tz_name=account.timezone,
            available_from=avail_from,
            available_to=avail_to,
            requested_from=start.isoformat(),
            requested_to=end.isoformat(),
            granularity=resolved_gran,
        ),
        "metric": key,
        "unit": unit,
        "summary": {
            "count": len(all_vals),
            "avg": _avg(all_vals, 2),
            "min": _min(all_vals, 2),
            "max": _max(all_vals, 2),
            "total": _sum(all_vals, 2) if is_additive else None,
        },
        "series": series,
    }


async def get_recent_events(
    *,
    session: AsyncSession,
    settings: Settings,
    cipher: PayloadCipher,
    account_id: str,
    cursor: int | None = None,
    since: str | None = None,
    event_types: list[str] | None = None,
    limit: int = 20,
    clock_ms: int | None = None,
) -> dict[str, Any]:
    """Cursor-based live event reader with strict 24-hour fallback when cursor is missing/expired.

    Never dumps the full historical event log on missing or expired cursors.
    """
    ts = now_ms() if clock_ms is None else clock_ms
    account, avail_from, avail_to = await _load_account_and_bounds(session, account_id, ts)
    clamped_limit = max(1, min(limit, 100))

    min_evt_id, max_evt_id = (
        await session.execute(
            select(func.min(HealthEvent.id), func.max(HealthEvent.id)).where(
                HealthEvent.account_id == account_id,
                HealthEvent.expires_at >= ts,
            )
        )
    ).one()

    purged_before = int(account.events_purged_before_id or 0)
    cursor_expired = False
    cutoff_24h = ts - MS_PER_24H

    stmt = select(HealthEvent).where(
        HealthEvent.account_id == account_id,
        HealthEvent.expires_at >= ts,
    )

    clean_types = [t.strip() for t in (event_types or []) if t and t.strip()]
    if clean_types:
        stmt = stmt.where(HealthEvent.event_type.in_(clean_types))

    if cursor is not None:
        if cursor < 0:
            raise ValueError("cursor must be a non-negative integer.")
        if purged_before > 0 and cursor < purged_before:
            cursor_expired = True
            stmt = stmt.where(HealthEvent.occurred_at >= cutoff_24h)
        elif min_evt_id is not None and cursor > 0 and cursor < min_evt_id - 1:
            cursor_expired = True
            stmt = stmt.where(HealthEvent.occurred_at >= cutoff_24h)
        else:
            stmt = stmt.where(HealthEvent.id > cursor)
    elif since is not None and since.strip():
        since_ms = parse_iso_to_epoch_ms(since.strip())
        # Cap un-cursored `since` lookup to the retention horizon (and flag if before cache).
        stmt = stmt.where(HealthEvent.occurred_at >= since_ms)
    else:
        # No cursor provided: strictly cap to last 24 hours and mark cursor_expired=True when
        # older events exist or have been purged so callers adopt `next_cursor`.
        has_older = await session.scalar(
            select(func.count(HealthEvent.id)).where(
                HealthEvent.account_id == account_id,
                HealthEvent.expires_at >= ts,
                HealthEvent.occurred_at < cutoff_24h,
            )
        )
        if purged_before > 0 or (has_older and int(has_older) > 0):
            cursor_expired = True
        stmt = stmt.where(HealthEvent.occurred_at >= cutoff_24h)

    rows = (
        await session.scalars(stmt.order_by(HealthEvent.id.asc()).limit(clamped_limit + 1))
    ).all()
    has_more = len(rows) > clamped_limit
    page = rows[:clamped_limit]

    events_out = []
    for row in page:
        decoded = cipher.decode(row.payload_json, event_aad(account_id, row.event_type))
        item: dict[str, Any] = {
            "id": row.id,
            "client_event_id": row.client_event_id,
            "event_type": row.event_type,
            "local_date": row.local_date,
            "occurred_at": decoded.get("occurred_at"),
            "payload": decoded.get("payload", {}),
        }
        if "device" in decoded:
            item["device"] = decoded["device"]
        events_out.append(item)

    if page:
        next_cursor: int | None = page[-1].id
    elif max_evt_id is not None:
        next_cursor = max(int(max_evt_id), cursor or 0)
    elif purged_before > 0:
        next_cursor = max(purged_before, cursor or 0)
    else:
        next_cursor = cursor

    return {
        "meta": _build_meta(
            settings=settings,
            tz_name=account.timezone,
            available_from=avail_from,
            available_to=avail_to,
            cursor_expired=cursor_expired,
        ),
        "events": events_out,
        "next_cursor": next_cursor,
        "has_more": has_more,
    }


async def get_devices_status(
    *,
    session: AsyncSession,
    settings: Settings,
    cipher: PayloadCipher,
    account_id: str,
    clock_ms: int | None = None,
) -> dict[str, Any]:
    ts = now_ms() if clock_ms is None else clock_ms
    account, avail_from, avail_to = await _load_account_and_bounds(session, account_id, ts)
    rows = (
        await session.scalars(
            select(DeviceSnapshot)
            .where(DeviceSnapshot.account_id == account_id, DeviceSnapshot.expires_at >= ts)
            .order_by(DeviceSnapshot.updated_at.desc())
        )
    ).all()
    devices = []
    for row in rows:
        decoded = cipher.decode(row.payload_json, device_aad(account_id))
        decoded["updated_at"] = datetime.fromtimestamp(
            row.updated_at / 1000.0, tz=UTC
        ).isoformat()
        devices.append(decoded)
    return {
        "meta": _build_meta(
            settings=settings,
            tz_name=account.timezone,
            available_from=avail_from,
            available_to=avail_to,
        ),
        "devices": devices,
    }


def _parse_day_start(raw: Any, tz_name: str) -> tuple[datetime | None, ZoneInfo | None]:
    if not isinstance(raw, str) or not raw.strip():
        return None, None
    text = raw.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None, None
    tz: ZoneInfo | None
    try:
        tz = ZoneInfo(tz_name)
    except ZoneInfoNotFoundError:
        tz = None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=tz or UTC)
    return dt, tz


def _format_minute_label(
    minute_offset: int,
    day_start_dt: datetime | None = None,
    tz: ZoneInfo | None = None,
) -> str:
    if day_start_dt is not None:
        target = day_start_dt.astimezone(UTC) + timedelta(minutes=minute_offset)
        local_dt = target.astimezone(tz) if tz is not None else target.astimezone(day_start_dt.tzinfo)
        return local_dt.strftime("%H:%M")
    return f"{minute_offset // 60:02d}:{minute_offset % 60:02d}"


def _median_positive_step(t_sec: list[int | float]) -> int:
    diffs = sorted(
        int(round(t_sec[i] - t_sec[i - 1]))
        for i in range(1, len(t_sec))
        if t_sec[i] > t_sec[i - 1]
    )
    if not diffs:
        return 1
    return max(1, diffs[len(diffs) // 2])


async def get_intraday_series(
    *,
    session: AsyncSession,
    settings: Settings,
    cipher: PayloadCipher,
    account_id: str,
    date_str: str | None = None,
    metric: IntradayMetric = "hr",
    resolution: IntradayResolution = "15m",
    clock_ms: int | None = None,
) -> dict[str, Any]:
    """Reads a single day's compact 1-minute intraday array with on-demand bucket aggregation."""
    metric_key = metric.strip().lower()
    if metric_key not in INTRADAY_UNITS:
        allowed = ", ".join(sorted(INTRADAY_UNITS.keys()))
        raise ValueError(f"Unsupported intraday metric '{metric}'. Allowed: {allowed}")
    res_key = resolution.strip().lower()
    if res_key not in INTRADAY_RESOLUTION_MINUTES:
        raise ValueError(f"Unsupported resolution '{resolution}'. Allowed: 1h, 15m, 5m, 1m")

    ts = now_ms() if clock_ms is None else clock_ms
    account, avail_from, avail_to = await _load_account_and_bounds(
        session, account_id, ts, ("intraday_series",)
    )
    target_date = (
        date.fromisoformat(date_str.strip())
        if date_str and date_str.strip()
        else _account_today(account.timezone, ts)
    )
    iso_date = target_date.isoformat()
    bucket_min = INTRADAY_RESOLUTION_MINUTES[res_key]
    preferred_key = f"local:intraday:{iso_date}:{metric_key}"

    row = await session.scalar(
        select(HealthRecord).where(
            HealthRecord.account_id == account_id,
            HealthRecord.record_type == "intraday_series",
            HealthRecord.record_key == preferred_key,
            HealthRecord.expires_at >= ts,
        )
    )
    payload: dict[str, Any] | None = None
    if row is not None:
        decoded_pref = cipher.decode(row.payload_json, record_aad(account_id, "intraday_series"))
        if str(decoded_pref.get("metric") or "").strip().lower() == metric_key:
            payload = decoded_pref
        else:
            row = None
    if payload is None:
        day_rows = (
            await session.scalars(
                select(HealthRecord)
                .where(
                    HealthRecord.account_id == account_id,
                    HealthRecord.record_type == "intraday_series",
                    HealthRecord.local_date == iso_date,
                    HealthRecord.expires_at >= ts,
                )
                .order_by(HealthRecord.updated_at.desc())
            )
        ).all()
        for candidate in day_rows:
            decoded = cipher.decode(
                candidate.payload_json, record_aad(account_id, "intraday_series")
            )
            if str(decoded.get("metric") or "").strip().lower() == metric_key:
                row = candidate
                payload = decoded
                break

    unit = INTRADAY_UNITS[metric_key]
    if payload is None:
        return {
            "meta": _build_meta(
                settings=settings,
                tz_name=account.timezone,
                available_from=avail_from,
                available_to=avail_to,
                requested_from=iso_date,
                requested_to=iso_date,
                custom_hint=(
                    f"No cached intraday '{metric_key}' series for {iso_date}. "
                    f"1-minute intraday series are uploaded only within the rolling "
                    f"{settings.retention_days}-day live hot cache (not during historical backfill)."
                ),
            ),
            "date": iso_date,
            "metric": metric_key,
            "unit": unit,
            "resolution": res_key,
            "interval_sec": bucket_min * 60,
            "day_start": None,
            "found": False,
            "summary": None,
            "points": [],
        }

    raw_offset = payload.get("offset_min")
    offset_min = (
        raw_offset
        if isinstance(raw_offset, int) and not isinstance(raw_offset, bool) and raw_offset >= 0
        else 0
    )
    raw_values = payload.get("values") if isinstance(payload.get("values"), list) else []

    valid_pairs: list[tuple[int, float]] = []
    for idx, val in enumerate(raw_values):
        num = _num(val)
        if num is None:
            continue
        valid_pairs.append((offset_min + idx, num))

    all_nums = [v for _, v in valid_pairs]
    summary: dict[str, Any] = {
        "valid_count": len(all_nums),
        "min": _min(all_nums, 1),
        "max": _max(all_nums, 1),
        "avg": _avg(all_nums, 1),
    }
    if metric_key == "steps":
        summary["total"] = int(round(sum(all_nums))) if all_nums else 0

    points_out: list[Any] = []
    if res_key == "1m":
        for minute_offset, num in valid_pairs:
            compact_val: int | float = int(round(num)) if float(num).is_integer() else round(num, 1)
            points_out.append([minute_offset, compact_val])
    else:
        day_start_dt, display_tz = _parse_day_start(payload.get("day_start"), account.timezone)
        buckets: dict[int, list[float]] = defaultdict(list)
        for minute_offset, num in valid_pairs:
            buckets[(minute_offset // bucket_min) * bucket_min].append(num)
        for start_min in sorted(buckets.keys()):
            vals = buckets[start_min]
            label = _format_minute_label(start_min, day_start_dt, display_tz)
            if metric_key == "steps":
                points_out.append(
                    {
                        "t": label,
                        "minute_offset": start_min,
                        "sum": int(round(sum(vals))),
                        "count": len(vals),
                    }
                )
            else:
                min_v = min(vals)
                max_v = max(vals)
                points_out.append(
                    {
                        "t": label,
                        "minute_offset": start_min,
                        "avg": _avg(vals, 1),
                        "min": int(round(min_v)) if float(min_v).is_integer() else round(min_v, 1),
                        "max": int(round(max_v)) if float(max_v).is_integer() else round(max_v, 1),
                        "count": len(vals),
                    }
                )

    result: dict[str, Any] = {
        "meta": _build_meta(
            settings=settings,
            tz_name=account.timezone,
            available_from=avail_from,
            available_to=avail_to,
            requested_from=iso_date,
            requested_to=iso_date,
        ),
        "date": iso_date,
        "metric": metric_key,
        "unit": str(payload.get("unit") or unit),
        "resolution": res_key,
        "interval_sec": bucket_min * 60,
        "day_start": payload.get("day_start"),
        "found": True,
        "summary": summary,
        "points": points_out,
    }
    if res_key == "1m":
        result["point_format"] = "[minute_offset, value]"
    return result


def _downsample_workout_channels(
    t_sec: list[int | float],
    channels: dict[str, list[int | float | None]],
    max_points: int,
) -> tuple[list[int], dict[str, list[int | float | None]]]:
    n = len(t_sec)
    if n <= max_points:
        return (
            [int(round(t)) for t in t_sec],
            {k: list(v) for k, v in channels.items()},
        )
    if max_points <= 1:
        return (
            [int(round(t_sec[0]))],
            {k: [v[0]] for k, v in channels.items()},
        )

    out_t: list[int] = []
    out_ch: dict[str, list[int | float | None]] = {k: [] for k in channels}
    for b in range(max_points):
        start_idx = (b * n) // max_points
        end_idx = ((b + 1) * n) // max_points
        if end_idx <= start_idx:
            end_idx = min(n, start_idx + 1)
        if b == 0:
            rep_t = t_sec[0]
        elif b == max_points - 1:
            rep_t = t_sec[n - 1]
        else:
            rep_t = t_sec[(start_idx + end_idx - 1) // 2]
        out_t.append(int(round(rep_t)))

        for ch_name, raw_vals in channels.items():
            valid = [float(v) for v in raw_vals[start_idx:end_idx] if _num(v) is not None]
            if not valid:
                out_ch[ch_name].append(None)
            elif ch_name == "altitude_m":
                out_ch[ch_name].append(round(sum(valid) / len(valid), 1))
            else:
                out_ch[ch_name].append(int(round(sum(valid) / len(valid))))
    return out_t, out_ch


async def get_workout_series(
    *,
    session: AsyncSession,
    settings: Settings,
    cipher: PayloadCipher,
    account_id: str,
    record_key: str,
    max_points: int = 360,
    clock_ms: int | None = None,
) -> dict[str, Any]:
    """Reads a single workout's high-frequency time-series curves with optional downsampling."""
    cleaned_key = record_key.strip()
    if not cleaned_key:
        raise ValueError("record_key must not be blank.")
    clamped_max = max(1, min(max_points, 3600))

    ts = now_ms() if clock_ms is None else clock_ms
    account, avail_from, avail_to = await _load_account_and_bounds(
        session, account_id, ts, ("workout_series",)
    )
    row = await session.scalar(
        select(HealthRecord).where(
            HealthRecord.account_id == account_id,
            HealthRecord.record_type == "workout_series",
            HealthRecord.record_key == cleaned_key,
            HealthRecord.expires_at >= ts,
        )
    )
    if row is None:
        return {
            "meta": _build_meta(
                settings=settings,
                tz_name=account.timezone,
                available_from=avail_from,
                available_to=avail_to,
                custom_hint=(
                    f"No high-resolution workout series cached for '{cleaned_key}'. "
                    f"Workout series are uploaded only for workouts inside the rolling "
                    f"{settings.retention_days}-day live hot cache that have HR or track samples."
                ),
            ),
            "workout_record_key": cleaned_key,
            "local_date": None,
            "found": False,
            "downsampled": False,
            "original_point_count": 0,
            "point_count": 0,
            "channels": [],
            "t_sec": [],
        }

    p = cipher.decode(row.payload_json, record_aad(account_id, "workout_series"))
    raw_t = p.get("t_sec") if isinstance(p.get("t_sec"), list) else []
    t_sec: list[int | float] = [float(x) for x in raw_t if _num(x) is not None]
    orig_count = len(t_sec)

    present_channels: dict[str, list[int | float | None]] = {}
    channel_stats: dict[str, dict[str, Any]] = {}
    for ch in WORKOUT_SERIES_CHANNEL_ORDER:
        raw_vals = p.get(ch)
        if not isinstance(raw_vals, list) or len(raw_vals) != orig_count:
            continue
        norm: list[int | float | None] = []
        valid_nums: list[float] = []
        for item in raw_vals:
            v = _num(item)
            if v is None:
                norm.append(None)
            else:
                valid_nums.append(v)
                norm.append(round(v, 1) if ch == "altitude_m" else int(round(v)))
        if not valid_nums:
            continue
        present_channels[ch] = norm
        digits = 1 if ch == "altitude_m" else 0
        channel_stats[ch] = {
            "valid_count": len(valid_nums),
            "avg": _avg(valid_nums, 1),
            "min": _min(valid_nums, digits),
            "max": _max(valid_nums, digits),
        }

    downsampled = orig_count > clamped_max
    out_t, out_ch = _downsample_workout_channels(t_sec, present_channels, clamped_max)
    raw_interval = p.get("sample_interval_sec")
    sample_interval = (
        _median_positive_step(out_t)
        if downsampled
        or isinstance(raw_interval, bool)
        or not isinstance(raw_interval, int)
        or raw_interval <= 0
        else raw_interval
    )

    result: dict[str, Any] = {
        "meta": _build_meta(
            settings=settings,
            tz_name=account.timezone,
            available_from=avail_from,
            available_to=avail_to,
            requested_from=row.local_date,
            requested_to=row.local_date,
        ),
        "workout_record_key": str(p.get("workout_record_key") or cleaned_key),
        "local_date": row.local_date,
        "start_time": p.get("start_time"),
        "end_time": p.get("end_time"),
        "found": True,
        "downsampled": downsampled,
        "sample_interval_sec": sample_interval,
        "original_point_count": orig_count,
        "point_count": len(out_t),
        "channels": list(out_ch.keys()),
        "summary": channel_stats,
        "t_sec": out_t,
    }
    for ch_name, vals in out_ch.items():
        result[ch_name] = vals
    return result
