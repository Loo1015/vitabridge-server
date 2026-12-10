from __future__ import annotations

import json
import secrets
from datetime import UTC, date, datetime, timedelta
from pathlib import Path

from httpx import ASGITransport, AsyncClient
from sqlalchemy import update

from app.auth.security import now_ms
from app.config import Settings
from app.db.models import HealthEvent
from app.main import create_app
from app.tasks.retention import purge_all_expired


def _settings(tmp_path: Path) -> Settings:
    return Settings(
        database_url=f"sqlite+aiosqlite:///{(tmp_path / 'queries.db').as_posix()}",
        jwt_secret="test-jwt-secret-0123456789abcdef0123456789",
        data_encryption_key=secrets.token_hex(32),
        public_base_url="https://api.example.com",
        retention_days=30,
        backfill_retention_days=7,
        auth_allow_anonymous=True,
    )


async def test_auto_granularity_truncation_hints_events_24h_cap_and_mcp_parity(tmp_path: Path):
    app = create_app(_settings(tmp_path))
    async with app.router.lifespan_context(app):
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            # Public guide endpoint works without auth.
            guide_md = await client.get("/v1/health/guide")
            assert guide_md.status_code == 200
            assert "/v1/health/overview" in guide_md.text
            guide_json = await client.get("/v1/health/guide?format=json")
            assert guide_json.status_code == 200
            assert len(guide_json.json()["endpoints"]) == 9
            assert "/v1/health/intraday" in guide_md.text
            assert "/v1/health/workouts/{record_key}/series" in guide_md.text
            assert "include_stages=false" in guide_md.text

            reg = (await client.post("/v1/auth/register", json={"timezone": "Asia/Shanghai"})).json()
            access, mcp_tok = reg["access_token"], reg["mcp_token"]

            # Seed 20 days in late 2026 plus 1 record 150 days earlier (backfill).
            base_day = date(2026, 12, 6)
            live_records = [
                {
                    "record_type": "daily_summary",
                    "record_key": (base_day - timedelta(days=i)).isoformat(),
                    "local_date": (base_day - timedelta(days=i)).isoformat(),
                    "recorded_at": f"{(base_day - timedelta(days=i)).isoformat()}T22:00:00+08:00",
                    "payload": {"steps": 7000 + i * 100, "resting_hr": 56 + (i % 4), "stress_avg": 32},
                }
                for i in range(10)
            ]
            live_records.append(
                {
                    "record_type": "sleep_session",
                    "record_key": "hc:sleep-1",
                    "local_date": "2026-12-06",
                    "recorded_at": "2026-12-06T07:05:00+08:00",
                    "payload": {
                        "start_time": "2026-12-05T23:10:00+08:00",
                        "end_time": "2026-12-06T07:05:00+08:00",
                        "is_nap": False,
                        "total_sleep_minutes": 455,
                        "deep_minutes": 95,
                        "light_minutes": 250,
                        "rem_minutes": 110,
                        "awake_minutes": 20,
                        "awake_count": 2,
                        "sleep_hr_avg": 54,
                    },
                }
            )
            live_records.append(
                {
                    "record_type": "body_composition",
                    "record_key": "local:w-1",
                    "local_date": "2026-12-06",
                    "recorded_at": "2026-12-06T07:15:00+08:00",
                    "payload": {
                        "weight_kg": 70.4,
                        "bmi": 22.1,
                        "body_fat_percent": 17.5,
                        "lean_body_mass_kg": 58.1,
                        "was_stabilized": True,
                    },
                }
            )
            now_dt = datetime.now(UTC)
            old_evt_dt = now_dt - timedelta(hours=48)
            fresh_evt_dt = now_dt - timedelta(hours=2)
            assert (
                await client.post(
                    "/v1/ingest",
                    headers={"Authorization": f"Bearer {access}"},
                    json={
                        "delivery_id": "seed-1",
                        "mode": "live",
                        "records": live_records,
                        "events": [
                            {
                                "client_event_id": "evt-old",
                                "event_type": "morning_wakeup",
                                "local_date": old_evt_dt.date().isoformat(),
                                "occurred_at": old_evt_dt.isoformat(),
                                "payload": {"total_sleep_minutes": 420},
                            },
                            {
                                "client_event_id": "evt-fresh",
                                "event_type": "scale_weighed",
                                "local_date": fresh_evt_dt.date().isoformat(),
                                "occurred_at": fresh_evt_dt.isoformat(),
                                "payload": {"weight_kg": 70.4},
                            },
                        ],
                    },
                )
            ).status_code == 200

            # Auto granularity checks:
            # <= 90d -> day
            d_res = (
                await client.get(
                    "/v1/health/overview?start_date=2026-11-27&end_date=2026-12-06",
                    headers={"Authorization": f"Bearer {mcp_tok}"},
                )
            ).json()
            assert d_res["meta"]["granularity"] == "day"
            assert d_res["meta"]["truncated"] is False
            assert len(d_res["series"]) == 10

            # 91..365d -> week + truncated=True with hint because earliest date is 2026-11-27
            w_res = (
                await client.get(
                    "/v1/health/overview?start_date=2026-06-01&end_date=2026-12-06",
                    headers={"Authorization": f"Bearer {mcp_tok}"},
                )
            ).json()
            assert w_res["meta"]["granularity"] == "week"
            assert w_res["meta"]["truncated"] is True
            assert w_res["meta"]["available_from"] == "2026-11-27"
            assert w_res["meta"]["hint"]

            # > 365d -> month
            m_res = (
                await client.get(
                    "/v1/health/overview?start_date=2025-01-01&end_date=2026-12-06",
                    headers={"Authorization": f"Bearer {mcp_tok}"},
                )
            ).json()
            assert m_res["meta"]["granularity"] == "month"

            # Events without cursor: strictly last 24h ONLY, never dumps the 48h-old event!
            ev_no_cur = (
                await client.get(
                    "/v1/health/events", headers={"Authorization": f"Bearer {mcp_tok}"}
                )
            ).json()
            assert [e["client_event_id"] for e in ev_no_cur["events"]] == ["evt-fresh"]
            assert ev_no_cur["meta"]["cursor_expired"] is True
            next_cursor = ev_no_cur["next_cursor"]
            assert isinstance(next_cursor, int)

            # Polling with current next_cursor returns empty list and cursor_expired=False.
            ev_caught_up = (
                await client.get(
                    f"/v1/health/events?cursor={next_cursor}",
                    headers={"Authorization": f"Bearer {mcp_tok}"},
                )
            ).json()
            assert ev_caught_up["events"] == []
            assert ev_caught_up["meta"]["cursor_expired"] is False

            # Simulate purging old event -> stale cursor triggers cursor_expired=True + 24h fallback.
            runtime = app.state.runtime
            async with runtime.db.session_factory() as s:
                async with s.begin():
                    await s.execute(
                        update(HealthEvent)
                        .where(HealthEvent.client_event_id == "evt-old")
                        .values(expires_at=now_ms() - 1000)
                    )
            await purge_all_expired(runtime.db)
            ev_stale = (
                await client.get(
                    "/v1/health/events?cursor=0", headers={"Authorization": f"Bearer {mcp_tok}"}
                )
            ).json()
            assert ev_stale["meta"]["cursor_expired"] is True
            assert [e["client_event_id"] for e in ev_stale["events"]] == ["evt-fresh"]

            # Remote stateless MCP endpoint works at BOTH `/mcp` (no 307) and `/mcp/`.
            mcp_init = {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-03-26",
                    "capabilities": {},
                    "clientInfo": {"name": "pytest", "version": "1.0"},
                },
            }
            assert (await client.post("/mcp", json=mcp_init)).status_code == 401
            assert (
                await client.post(
                    "/mcp",
                    headers={"Authorization": f"Bearer {access}"},
                    json=mcp_init,
                )
            ).status_code == 403

            mcp_headers = {
                "Authorization": f"Bearer {mcp_tok}",
                "Accept": "application/json, text/event-stream",
            }
            call_res = await client.post(
                "/mcp",
                headers=mcp_headers,
                json={
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {
                        "name": "get_health_overview",
                        "arguments": {"start_date": "2026-11-27", "end_date": "2026-12-06"},
                    },
                },
            )
            assert call_res.status_code == 200
            rpc = call_res.json()
            tool_text = rpc["result"]["content"][0]["text"]
            mcp_payload = json.loads(tool_text)
            # REST and MCP share the exact same query kernel.
            assert mcp_payload["summary"] == d_res["summary"]
            assert mcp_payload["meta"]["granularity"] == "day"

            # Verify tools/list exposes all 9 strictly read-only tools with all 4 boolean hints.
            list_res = await client.post(
                "/mcp",
                headers=mcp_headers,
                json={"jsonrpc": "2.0", "id": 3, "method": "tools/list", "params": {}},
            )
            assert list_res.status_code == 200
            tools = list_res.json()["result"]["tools"]
            tool_names = {t["name"] for t in tools}
            assert tool_names == {
                "get_health_overview",
                "get_sleep_analysis",
                "get_body_composition",
                "get_workouts",
                "get_vitals",
                "get_recent_events",
                "get_devices_status",
                "get_intraday_series",
                "get_workout_series",
            }
            expected_annotations = {
                "readOnlyHint": True,
                "destructiveHint": False,
                "idempotentHint": True,
                "openWorldHint": False,
            }
            for tool in tools:
                annotations = tool.get("annotations")
                assert isinstance(annotations, dict), f"{tool['name']} missing annotations"
                for hint_key, expected_val in expected_annotations.items():
                    assert type(annotations.get(hint_key)) is bool, (
                        f"{tool['name']}.{hint_key} must be explicit bool"
                    )
                    assert annotations[hint_key] is expected_val, (
                        f"{tool['name']}.{hint_key} expected {expected_val}, got {annotations[hint_key]}"
                    )

            # Verify sleep, body-composition, vitals (incl. blood_pressure), devices, and cross-account isolation.
            assert (
                await client.post(
                    "/v1/ingest",
                    headers={"Authorization": f"Bearer {access}"},
                    json={
                        "delivery_id": "seed-vitals",
                        "mode": "live",
                        "records": [
                            {
                                "record_type": "vital_point",
                                "record_key": "hc:bp-1",
                                "local_date": "2026-12-06",
                                "recorded_at": "2026-12-06T08:00:00+08:00",
                                "payload": {
                                    "vital_type": "blood_pressure",
                                    "systolic_mmhg": 118,
                                    "diastolic_mmhg": 76,
                                },
                            }
                        ],
                        "devices": [
                            {
                                "device_key": "deadbeef1234",
                                "name": "Honor Band 10",
                                "type": "activity_tracker",
                                "battery_percent": 68,
                                "state": "initialized",
                            }
                        ],
                    },
                )
            ).status_code == 200

            slp = (
                await client.get(
                    "/v1/health/sleep?start_date=2026-12-06&end_date=2026-12-06",
                    headers={"Authorization": f"Bearer {mcp_tok}"},
                )
            ).json()
            assert slp["summary"]["avg_total_sleep_minutes"] == 455
            assert slp["sessions"][0]["sleep_hr_avg"] == 54

            bc = (
                await client.get(
                    "/v1/health/body-composition?start_date=2026-12-06&end_date=2026-12-06",
                    headers={"Authorization": f"Bearer {mcp_tok}"},
                )
            ).json()
            assert bc["summary"]["latest_weight_kg"] == 70.4
            assert bc["summary"]["latest_body_fat_percent"] == 17.5

            bp = (
                await client.get(
                    "/v1/health/vitals?metric=blood_pressure&start_date=2026-12-06&end_date=2026-12-06",
                    headers={"Authorization": f"Bearer {mcp_tok}"},
                )
            ).json()
            assert bp["summary"]["systolic_avg"] == 118.0
            assert bp["summary"]["diastolic_avg"] == 76.0

            devs = (
                await client.get(
                    "/v1/health/devices", headers={"Authorization": f"Bearer {mcp_tok}"}
                )
            ).json()
            assert devs["devices"][0]["device_key"] == "deadbeef1234"
            assert devs["devices"][0]["battery_percent"] == 68

            # Second anonymous account CANNOT see first account's records.
            reg2 = (await client.post("/v1/auth/register", json={})).json()
            ov2 = (
                await client.get(
                    "/v1/health/overview?start_date=2026-11-27&end_date=2026-12-06",
                    headers={"Authorization": f"Bearer {reg2['mcp_token']}"},
                )
            ).json()
            assert ov2["series"] == []
            assert ov2["meta"]["available_from"] is None


async def test_validation_error_never_logs_request_body_or_secret(tmp_path: Path, caplog):
    app = create_app(_settings(tmp_path))
    secret_marker = "SUPER-PRIVATE-WORKOUT-NOTE-999111"
    async with app.router.lifespan_context(app):
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            reg = (await client.post("/v1/auth/register", json={})).json()
            with caplog.at_level("DEBUG"):
                res = await client.post(
                    "/v1/ingest",
                    headers={"Authorization": f"Bearer {reg['access_token']}"},
                    json={
                        "delivery_id": "bad-1",
                        "records": [
                            {
                                "record_type": "invalid_type",
                                "record_key": "k",
                                "local_date": "2026-12-06",
                                "recorded_at": "2026-12-06T08:00:00+08:00",
                                "payload": {"notes": secret_marker},
                            }
                        ],
                    },
                )
            assert res.status_code == 422
            assert secret_marker not in res.text
            assert secret_marker not in caplog.text
            assert reg["access_token"] not in caplog.text


async def test_overview_summary_includes_hrv_spo2_stress_and_kcal(tmp_path: Path):
    app = create_app(_settings(tmp_path))
    async with app.router.lifespan_context(app):
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            reg = (await client.post("/v1/auth/register", json={"timezone": "Asia/Shanghai"})).json()
            access, mcp_tok = reg["access_token"], reg["mcp_token"]
            res = await client.post(
                "/v1/ingest",
                headers={"Authorization": f"Bearer {access}"},
                json={
                    "delivery_id": "hrv-ov-1",
                    "mode": "live",
                    "records": [
                        {
                            "record_type": "daily_summary",
                            "record_key": "2026-12-05",
                            "local_date": "2026-12-05",
                            "recorded_at": "2026-12-05T23:59:00+08:00",
                            "payload": {
                                "steps": 8000,
                                "resting_hr": 54,
                                "hrv_rmssd_ms": 50.0,
                                "spo2_avg": 97.5,
                                "stress_avg": 30,
                                "active_kcal": 400,
                                "total_kcal": 2100,
                            },
                        },
                        {
                            "record_type": "daily_summary",
                            "record_key": "2026-12-06",
                            "local_date": "2026-12-06",
                            "recorded_at": "2026-12-06T23:59:00+08:00",
                            "payload": {
                                "steps": 10000,
                                "resting_hr": 52,
                                "hrv_rmssd_ms": 62.0,
                                "spo2_avg": 98.5,
                                "stress_avg": 36,
                                "active_kcal": 600,
                                "total_kcal": 2300,
                            },
                        },
                    ],
                },
            )
            assert res.status_code == 200
            ov = (
                await client.get(
                    "/v1/health/overview?start_date=2026-12-05&end_date=2026-12-06",
                    headers={"Authorization": f"Bearer {mcp_tok}"},
                )
            ).json()
            s = ov["summary"]
            assert s["avg_hrv_rmssd_ms"] == 56.0
            assert s["latest_hrv_rmssd_ms"] == 62.0
            assert s["avg_spo2"] == 98.0
            assert s["avg_stress"] == 33.0
            assert s["avg_active_kcal"] == 500.0
            assert s["avg_total_kcal"] == 2200.0


async def test_sleep_stages_intraday_and_workout_series_endpoints_and_mcp(tmp_path: Path):
    app = create_app(_settings(tmp_path))
    async with app.router.lifespan_context(app):
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            reg = (await client.post("/v1/auth/register", json={"timezone": "Asia/Shanghai"})).json()
            access, mcp_tok = reg["access_token"], reg["mcp_token"]
            sync_hdr = {"Authorization": f"Bearer {access}"}
            read_hdr = {"Authorization": f"Bearer {mcp_tok}"}
            mcp_hdr = {
                "Authorization": f"Bearer {mcp_tok}",
                "Accept": "application/json, text/event-stream",
            }

            # 250 sleep stages (> legacy 200 cap) must be preserved end-to-end.
            many_stages = [
                {
                    "stage": "light" if i % 2 == 0 else "deep",
                    "start": f"2026-12-06T00:{i // 60:02d}:{i % 60:02d}+08:00",
                    "end": f"2026-12-06T00:{(i + 1) // 60:02d}:{(i + 1) % 60:02d}+08:00",
                }
                for i in range(250)
            ]
            # 1500 intraday values (25h DST day) with non-null points across 08:00..08:19.
            hr_vals: list[int | None] = [None] * 1440
            for m in range(480, 495):
                hr_vals[m] = 60 + (m - 480)
            hr_vals[500] = 100
            steps_vals: list[int | None] = [10, 20, None, 30, 40, 50]  # offset_min=480 -> 08:00..08:05

            # 720-point workout series (> legacy 200 cap, 5s interval = 1 hour).
            t_sec = [i * 5 for i in range(720)]
            wk_hr = [100 + (i % 50) for i in range(720)]
            wk_alt = [round(10.0 + i * 0.05, 1) for i in range(720)]

            ing = await client.post(
                "/v1/ingest",
                headers=sync_hdr,
                json={
                    "delivery_id": "series-1",
                    "mode": "live",
                    "records": [
                        {
                            "record_type": "sleep_session",
                            "record_key": "local:sleep:1",
                            "local_date": "2026-12-06",
                            "recorded_at": "2026-12-06T07:00:00+08:00",
                            "payload": {
                                "start_time": "2026-12-05T23:00:00+08:00",
                                "end_time": "2026-12-06T07:00:00+08:00",
                                "is_nap": False,
                                "total_sleep_minutes": 480,
                                "deep_minutes": 120,
                                "light_minutes": 260,
                                "rem_minutes": 100,
                                "stages": many_stages,
                            },
                        },
                        {
                            "record_type": "exercise_session",
                            "record_key": "local:summary:99",
                            "local_date": "2026-12-06",
                            "recorded_at": "2026-12-06T18:00:00+08:00",
                            "payload": {
                                "category": "running",
                                "title": "Evening Run",
                                "duration_minutes": 60,
                                "avg_heart_rate": 124,
                                "route_points": [[31.23041, 121.47371, 12.0, 0], [31.23512, 121.47891, 14.5, 300]],
                                "route_trimmed_meters": 200,
                            },
                        },
                        {
                            "record_type": "intraday_series",
                            "record_key": "local:intraday:2026-12-06:hr",
                            "local_date": "2026-12-06",
                            "recorded_at": "2026-12-06T23:59:00+08:00",
                            "payload": {
                                "metric": "hr",
                                "unit": "bpm",
                                "interval_sec": 60,
                                "day_start": "2026-12-06T00:00:00+08:00",
                                "values": hr_vals,
                            },
                        },
                        {
                            "record_type": "intraday_series",
                            "record_key": "local:intraday:2026-12-06:steps",
                            "local_date": "2026-12-06",
                            "recorded_at": "2026-12-06T23:59:00+08:00",
                            "payload": {
                                "metric": "steps",
                                "unit": "count",
                                "interval_sec": 60,
                                "day_start": "2026-12-06T00:00:00+08:00",
                                "offset_min": 480,
                                "values": steps_vals,
                            },
                        },
                        {
                            "record_type": "workout_series",
                            "record_key": "local:summary:99",
                            "local_date": "2026-12-06",
                            "recorded_at": "2026-12-06T18:00:00+08:00",
                            "payload": {
                                "workout_record_key": "local:summary:99",
                                "start_time": "2026-12-06T18:00:00+08:00",
                                "end_time": "2026-12-06T19:00:00+08:00",
                                "sample_interval_sec": 5,
                                "point_count": 720,
                                "t_sec": t_sec,
                                "hr": wk_hr,
                                "altitude_m": wk_alt,
                            },
                        },
                    ],
                },
            )
            assert ing.status_code == 200
            assert ing.json()["accepted_records"] == 5

            # Overview & workouts MUST NOT bloat with stages, intraday_series, or workout_series.
            ov = (
                await client.get(
                    "/v1/health/overview?start_date=2026-12-06&end_date=2026-12-06",
                    headers=read_hdr,
                )
            ).json()
            assert "stages" not in json.dumps(ov)
            assert "t_sec" not in json.dumps(ov)
            assert "values" not in json.dumps(ov)

            wk_list = (
                await client.get(
                    "/v1/health/workouts?start_date=2026-12-06&end_date=2026-12-06",
                    headers=read_hdr,
                )
            ).json()
            assert len(wk_list["workouts"]) == 1
            assert "t_sec" not in wk_list["workouts"][0]
            assert len(wk_list["workouts"][0]["route_points"]) == 2
            assert wk_list["workouts"][0]["route_trimmed_meters"] == 200

            # Sleep default omits stages; include_stages=true returns all 250 stages.
            slp_default = (
                await client.get(
                    "/v1/health/sleep?start_date=2026-12-06&end_date=2026-12-06",
                    headers=read_hdr,
                )
            ).json()
            assert "stages" not in slp_default["sessions"][0]
            slp_full = (
                await client.get(
                    "/v1/health/sleep?start_date=2026-12-06&end_date=2026-12-06&include_stages=true",
                    headers=read_hdr,
                )
            ).json()
            assert len(slp_full["sessions"][0]["stages"]) == 250

            # Intraday HR at 15m default (2 buckets: 08:00 with 15 pts, 08:15 with 1 pt) and 1m skipping nulls.
            hr_15m = (
                await client.get(
                    "/v1/health/intraday?date=2026-12-06&metric=hr",
                    headers=read_hdr,
                )
            ).json()
            assert hr_15m["found"] is True
            assert hr_15m["resolution"] == "15m"
            assert len(hr_15m["points"]) == 2
            assert hr_15m["points"][0] == {
                "t": "08:00",
                "minute_offset": 480,
                "avg": 67.0,
                "min": 60,
                "max": 74,
                "count": 15,
            }
            assert hr_15m["points"][1]["avg"] == 100.0

            hr_1m = (
                await client.get(
                    "/v1/health/intraday?date=2026-12-06&metric=hr&resolution=1m",
                    headers=read_hdr,
                )
            ).json()
            assert len(hr_1m["points"]) == 16
            assert hr_1m["points"][0] == [480, 60]
            assert hr_1m["points"][-1] == [500, 100]

            # Intraday steps sums buckets (5m: 08:00 = 10+20+30+40=100, 08:05 = 50) honoring offset_min=480.
            st_5m = (
                await client.get(
                    "/v1/health/intraday?date=2026-12-06&metric=steps&resolution=5m",
                    headers=read_hdr,
                )
            ).json()
            assert st_5m["summary"]["total"] == 150
            assert st_5m["points"] == [
                {"t": "08:00", "minute_offset": 480, "sum": 100, "count": 4},
                {"t": "08:05", "minute_offset": 485, "sum": 50, "count": 1},
            ]

            # Missing intraday date returns found=False cleanly.
            missing_day = (
                await client.get(
                    "/v1/health/intraday?date=2026-12-01&metric=spo2",
                    headers=read_hdr,
                )
            ).json()
            assert missing_day["found"] is False
            assert missing_day["points"] == []

            # Workout series default max_points=360 downsamples 720 -> 360; max_points=3600 keeps all 720.
            ws_compact = (
                await client.get(
                    "/v1/health/workouts/local:summary:99/series",
                    headers=read_hdr,
                )
            ).json()
            assert ws_compact["found"] is True
            assert ws_compact["downsampled"] is True
            assert ws_compact["original_point_count"] == 720
            assert ws_compact["point_count"] == 360
            assert ws_compact["t_sec"][0] == 0
            assert ws_compact["t_sec"][-1] == 719 * 5
            assert ws_compact["channels"] == ["hr", "altitude_m"]

            ws_full = (
                await client.get(
                    "/v1/health/workouts/local:summary:99/series?max_points=3600",
                    headers=read_hdr,
                )
            ).json()
            assert ws_full["downsampled"] is False
            assert ws_full["point_count"] == 720
            assert len(ws_full["hr"]) == 720

            # MCP parity for get_intraday_series and get_workout_series.
            mcp_intr = await client.post(
                "/mcp",
                headers=mcp_hdr,
                json={
                    "jsonrpc": "2.0",
                    "id": 10,
                    "method": "tools/call",
                    "params": {
                        "name": "get_intraday_series",
                        "arguments": {"date": "2026-12-06", "metric": "steps", "resolution": "5m"},
                    },
                },
            )
            assert mcp_intr.status_code == 200
            assert json.loads(mcp_intr.json()["result"]["content"][0]["text"])["points"] == st_5m["points"]

            mcp_ws = await client.post(
                "/mcp",
                headers=mcp_hdr,
                json={
                    "jsonrpc": "2.0",
                    "id": 11,
                    "method": "tools/call",
                    "params": {
                        "name": "get_workout_series",
                        "arguments": {"record_key": "local:summary:99", "max_points": 120},
                    },
                },
            )
            assert mcp_ws.status_code == 200
            mcp_ws_body = json.loads(mcp_ws.json()["result"]["content"][0]["text"])
            assert mcp_ws_body["point_count"] == 120

            # Cross-account isolation on workout_series & intraday_series.
            reg2 = (await client.post("/v1/auth/register", json={})).json()
            other_hdr = {"Authorization": f"Bearer {reg2['mcp_token']}"}
            assert (
                await client.get(
                    "/v1/health/workouts/local:summary:99/series",
                    headers=other_hdr,
                )
            ).json()["found"] is False
            assert (
                await client.get(
                    "/v1/health/intraday?date=2026-12-06&metric=hr",
                    headers=other_hdr,
                )
            ).json()["found"] is False


async def test_batch2_review_regressions_vitals_case_nan_depth_dst_and_bool(tmp_path: Path):
    from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

    from app.mcp_server.queries import DAILY_VITAL_FIELDS, _format_minute_label, _parse_day_start

    app = create_app(_settings(tmp_path))
    async with app.router.lifespan_context(app):
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            reg = (await client.post("/v1/auth/register", json={"timezone": "Asia/Shanghai"})).json()
            write_hdr = {"Authorization": f"Bearer {reg['access_token']}"}
            read_hdr = {"Authorization": f"Bearer {reg['mcp_token']}"}

            # Seed daily_summary + vital_point on 2026-12-06, plus daily_summary only on 2026-12-05.
            res = await client.post(
                "/v1/ingest",
                headers=write_hdr,
                json={
                    "delivery_id": "b2-reg-1",
                    "mode": "live",
                    "records": [
                        {
                            "record_type": "daily_summary",
                            "record_key": "2026-12-05",
                            "local_date": "2026-12-05",
                            "recorded_at": "2026-12-05T23:59:00+08:00",
                            "payload": {"steps": 7500, "respiratory_rate_bpm": 15.0, "vo2_max": 45.0},
                        },
                        {
                            "record_type": "daily_summary",
                            "record_key": "2026-12-06",
                            "local_date": "2026-12-06",
                            "recorded_at": "2026-12-06T23:59:00+08:00",
                            "payload": {"steps": 9000, "respiratory_rate_bpm": 19.0, "vo2_max": 49.0},
                        },
                        {
                            "record_type": "vital_point",
                            "record_key": "local:vital:rr:1",
                            "local_date": "2026-12-06",
                            "recorded_at": "2026-12-06T03:00:00+08:00",
                            "payload": {"vital_type": "respiratory_rate", "value": 14.0},
                        },
                        {
                            "record_type": "vital_point",
                            "record_key": "local:vital:rr:2",
                            "local_date": "2026-12-06",
                            "recorded_at": "2026-12-06T05:00:00+08:00",
                            "payload": {"vital_type": "respiratory_rate", "value": 16.0},
                        },
                        # Mismatched metric inside preferred_key must NOT be returned for metric=hr.
                        {
                            "record_type": "intraday_series",
                            "record_key": "local:intraday:2026-12-06:hr",
                            "local_date": "2026-12-06",
                            "recorded_at": "2026-12-06T23:59:00+08:00",
                            "payload": {"metric": "steps", "values": [10, 20]},
                        },
                        # Boolean sample_interval_sec must NOT pass through as `true`.
                        {
                            "record_type": "workout_series",
                            "record_key": "local:summary:bool",
                            "local_date": "2026-12-06",
                            "recorded_at": "2026-12-06T18:00:00+08:00",
                            "payload": {
                                "workout_record_key": "local:summary:bool",
                                "sample_interval_sec": True,
                                "t_sec": [0, 5, 10],
                                "hr": [110, 120, 130],
                            },
                        },
                    ],
                },
            )
            assert res.status_code == 200

            # P0-1: every single DAILY_VITAL_FIELDS key must return 200 (never KeyError 500).
            for metric in DAILY_VITAL_FIELDS:
                vr = await client.get(
                    f"/v1/health/vitals?metric={metric}&start_date=2026-12-05&end_date=2026-12-06",
                    headers=read_hdr,
                )
                assert vr.status_code == 200, f"metric={metric} returned {vr.status_code}"

            # P1-7: respiratory_rate prefers vital_point on 12-06 (avg 15.0, 2 samples, ignoring daily 19.0)
            # and falls back to daily_summary on 12-05 (15.0, 1 sample).
            rr = (
                await client.get(
                    "/v1/health/vitals?metric=respiratory_rate&start_date=2026-12-05&end_date=2026-12-06",
                    headers=read_hdr,
                )
            ).json()
            by_day = {s["period"]: s for s in rr["series"]}
            assert by_day["2026-12-05"] == {"period": "2026-12-05", "value": 15.0, "samples": 1}
            assert by_day["2026-12-06"] == {"period": "2026-12-06", "value": 15.0, "samples": 2}

            # P2-8: preferred_key metric mismatch returns found=False; bool sample_interval_sec normalized.
            bad_hr = (
                await client.get("/v1/health/intraday?date=2026-12-06&metric=hr", headers=read_hdr)
            ).json()
            assert bad_hr["found"] is False

            ws_bool = (
                await client.get("/v1/health/workouts/local:summary:bool/series", headers=read_hdr)
            ).json()
            assert ws_bool["sample_interval_sec"] == 5
            assert type(ws_bool["sample_interval_sec"]) is int

            # P1-2: mixed-case reserved fields rejected with 422.
            for rtype, rkey, payload in (
                ("exercise_session", "ex-case", {"Route_Points": [[999.0, -999.0]]}),
                ("sleep_session", "slp-case", {"Stages": [{"stage": "deep"}]}),
                ("workout_series", "ws-case", {"t_sec": [0], "HR": ["bad"]}),
                ("exercise_session", "ex-splits", {"km_splits": [{"km": i} for i in range(251)]}),
            ):
                bad = await client.post(
                    "/v1/ingest",
                    headers=write_hdr,
                    json={
                        "delivery_id": f"case-{rkey}",
                        "mode": "live",
                        "records": [
                            {
                                "record_type": rtype,
                                "record_key": rkey,
                                "local_date": "2026-12-06",
                                "recorded_at": "2026-12-06T10:00:00+08:00",
                                "payload": payload,
                            }
                        ],
                    },
                )
                assert bad.status_code == 422, f"{rkey} expected 422 got {bad.status_code}"

            # P1-3: non-finite NaN/Infinity rejected with 400; deeply nested JSON rejected with 400 (never 500).
            nan_res = await client.post(
                "/v1/ingest",
                headers={**write_hdr, "Content-Type": "application/json"},
                content=b'{"delivery_id":"nan-1","records":[{"record_type":"daily_summary","record_key":"2026-12-06","local_date":"2026-12-06","recorded_at":"2026-12-06T10:00:00+08:00","payload":{"steps":NaN}}]}',
            )
            assert nan_res.status_code == 400

            deep_payload = b'{"a":' * 10_000 + b"1" + b"}" * 10_000
            deep_body = (
                b'{"delivery_id":"deep-1","records":[{"record_type":"daily_summary",'
                b'"record_key":"2026-12-06","local_date":"2026-12-06",'
                b'"recorded_at":"2026-12-06T10:00:00+08:00","payload":'
                + deep_payload
                + b"}]}"
            )
            deep_res = await client.post(
                "/v1/ingest",
                headers={**write_hdr, "Content-Type": "application/json"},
                content=deep_body,
            )
            assert deep_res.status_code in (400, 422)

    # P1-4: DST-aware minute labels when IANA tzdata is present.
    try:
        ZoneInfo("America/New_York")
    except ZoneInfoNotFoundError:
        pass
    else:
        spring_dt, ny_tz = _parse_day_start("2026-03-08T00:00:00-05:00", "America/New_York")
        assert _format_minute_label(120, spring_dt, ny_tz) == "03:00"
        fall_dt, ny_tz = _parse_day_start("2026-11-01T00:00:00-04:00", "America/New_York")
        assert _format_minute_label(1440, fall_dt, ny_tz) == "23:00"
        assert _format_minute_label(1485, fall_dt, ny_tz) == "23:45"




