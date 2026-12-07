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
            assert len(guide_json.json()["endpoints"]) == 7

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

            # Verify tools/list exposes all 7 strictly read-only tools.
            list_res = await client.post(
                "/mcp",
                headers=mcp_headers,
                json={"jsonrpc": "2.0", "id": 3, "method": "tools/list", "params": {}},
            )
            assert list_res.status_code == 200
            tool_names = {t["name"] for t in list_res.json()["result"]["tools"]}
            assert tool_names == {
                "get_health_overview",
                "get_sleep_analysis",
                "get_body_composition",
                "get_workouts",
                "get_vitals",
                "get_recent_events",
                "get_devices_status",
            }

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


