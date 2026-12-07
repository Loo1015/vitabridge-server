from __future__ import annotations

import gzip
import json
import secrets
from pathlib import Path

from httpx import ASGITransport, AsyncClient
from sqlalchemy import select

from app.auth.security import now_ms
from app.config import Settings
from app.db.models import HealthEvent, HealthRecord
from app.main import create_app
from app.tasks.retention import purge_all_expired

MS_PER_DAY = 86_400_000


def _settings(tmp_path: Path, **overrides) -> Settings:
    defaults = dict(
        database_url=f"sqlite+aiosqlite:///{(tmp_path / 'ingest.db').as_posix()}",
        jwt_secret="test-jwt-secret-0123456789abcdef0123456789",
        data_encryption_key=secrets.token_hex(32),
        retention_days=30,
        backfill_retention_days=7,
        max_ingest_items=500,
        max_ingest_bytes=1_048_576,
        max_records_per_account=50_000,
        auth_allow_anonymous=True,
    )
    defaults.update(overrides)
    return Settings(**defaults)


async def test_gzip_ingest_idempotency_blacklist_stripping_and_clear_data(tmp_path: Path):
    app = create_app(_settings(tmp_path))
    async with app.router.lifespan_context(app):
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            reg = (await client.post("/v1/auth/register", json={"timezone": "Asia/Shanghai"})).json()
            access, mcp_tok = reg["access_token"], reg["mcp_token"]

            payload = {
                "delivery_id": "deliv-gzip-1",
                "mode": "live",
                "timezone": "Asia/Shanghai",
                "records": [
                    {
                        "record_type": "exercise_session",
                        "record_key": "hc:run-1",
                        "local_date": "2026-12-06",
                        "recorded_at": "2026-12-06T07:30:00+08:00",
                        "payload": {
                            "category": "running",
                            "title": "Morning 5K",
                            "duration_minutes": 28,
                            "distance_meters": 5020.0,
                            "avg_heart_rate": 152,
                            "notes": "felt strong",
                            # Blacklisted fields that MUST be stripped defensively:
                            "route": [{"latitude": 31.23, "longitude": 121.47}],
                            "hr_series": [140, 150, 160],
                            "mac_address": "AA:BB:CC:DD:EE:FF",
                        },
                    }
                ],
                "events": [
                    {
                        "client_event_id": "scale_weighed:abc:1765000000000",
                        "event_type": "scale_weighed",
                        "local_date": "2026-12-06",
                        "occurred_at": "2026-12-06T07:10:00+08:00",
                        "payload": {"weight_kg": 70.4, "mac_address": "11:22:33:44:55:66"},
                    }
                ],
                "devices": [
                    {
                        "device_key": "a1b2c3d4e5f6",
                        "name": "Band 10",
                        "type": "activity_tracker",
                        "battery_percent": 82,
                        "state": "initialized",
                    }
                ],
            }
            gz = gzip.compress(json.dumps(payload).encode("utf-8"))
            r1 = await client.post(
                "/v1/ingest",
                headers={
                    "Authorization": f"Bearer {access}",
                    "Content-Encoding": "gzip",
                    "Content-Type": "application/json",
                },
                content=gz,
            )
            assert r1.status_code == 200
            assert r1.json()["deduplicated"] is False
            assert r1.json()["accepted_records"] == 1
            assert r1.json()["accepted_events"] == 1

            # Retry with same delivery_id -> deduplicated without duplicating event or record.
            r2 = await client.post(
                "/v1/ingest",
                headers={"Authorization": f"Bearer {access}", "Content-Encoding": "gzip"},
                content=gz,
            )
            assert r2.status_code == 200
            assert r2.json()["deduplicated"] is True

            # Retry with NEW delivery_id but SAME client_event_id -> event ignored cleanly.
            payload["delivery_id"] = "deliv-gzip-2"
            r3 = await client.post(
                "/v1/ingest",
                headers={"Authorization": f"Bearer {access}"},
                json=payload,
            )
            assert r3.status_code == 200
            assert r3.json()["accepted_events"] == 0

            # Verify blacklisted keys were stripped before storage.
            wo = (
                await client.get(
                    "/v1/health/workouts?start_date=2026-12-06&end_date=2026-12-06",
                    headers={"Authorization": f"Bearer {mcp_tok}"},
                )
            ).json()["workouts"][0]
            assert wo["title"] == "Morning 5K"
            assert "route" not in wo
            assert "hr_series" not in wo
            assert "mac_address" not in wo

            # Clear data removes records & events but keeps account & tokens valid.
            clr = await client.delete(
                "/v1/account/data", headers={"Authorization": f"Bearer {access}"}
            )
            assert clr.status_code == 200
            assert clr.json()["deleted_records"] == 1
            assert clr.json()["deleted_events"] == 1
            creds = await client.get(
                "/v1/mcp/credentials", headers={"Authorization": f"Bearer {access}"}
            )
            assert creds.status_code == 200
            assert creds.json()["active_record_count"] == 0


async def test_dual_ttl_max_expires_at_silent_backfill_and_purge_by_expires_at_only(tmp_path: Path):
    app = create_app(_settings(tmp_path, retention_days=30, backfill_retention_days=7))
    async with app.router.lifespan_context(app):
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            reg = (await client.post("/v1/auth/register", json={"timezone": "Asia/Shanghai"})).json()
            access = reg["access_token"]
            account_id = reg["account_id"]

            # 1) Live upload for 2026-12-05 -> gets ~30-day TTL.
            await client.post(
                "/v1/ingest",
                headers={"Authorization": f"Bearer {access}"},
                json={
                    "delivery_id": "live-1",
                    "mode": "live",
                    "records": [
                        {
                            "record_type": "daily_summary",
                            "record_key": "2026-12-05",
                            "local_date": "2026-12-05",
                            "recorded_at": "2026-12-05T23:00:00+08:00",
                            "payload": {"steps": 8000},
                        }
                    ],
                },
            )
            runtime = app.state.runtime
            async with runtime.db.session_factory() as s:
                live_exp_before = (
                    await s.scalar(
                        select(HealthRecord.expires_at).where(
                            HealthRecord.account_id == account_id,
                            HealthRecord.record_key == "2026-12-05",
                        )
                    )
                )

            # 2) Backfill overlapping 2026-12-05 PLUS a 2-year-old historical date 2024-06-01,
            #    PLUS an event that MUST be ignored silently in backfill mode!
            bf_res = await client.post(
                "/v1/ingest",
                headers={"Authorization": f"Bearer {access}"},
                json={
                    "delivery_id": "bf-1",
                    "mode": "backfill",
                    "records": [
                        {
                            "record_type": "daily_summary",
                            "record_key": "2026-12-05",
                            "local_date": "2026-12-05",
                            "recorded_at": "2026-12-05T23:00:00+08:00",
                            "payload": {"steps": 8120},
                        },
                        {
                            "record_type": "daily_summary",
                            "record_key": "2024-06-01",
                            "local_date": "2024-06-01",
                            "recorded_at": "2024-06-01T23:00:00+08:00",
                            "payload": {"steps": 12000},
                        },
                    ],
                    "events": [
                        {
                            "client_event_id": "bf-should-ignore",
                            "event_type": "scale_weighed",
                            "local_date": "2024-06-01",
                            "occurred_at": "2024-06-01T07:00:00+08:00",
                            "payload": {"weight_kg": 75.0},
                        }
                    ],
                },
            )
            assert bf_res.status_code == 200
            assert bf_res.json()["accepted_events"] == 0
            assert bf_res.json()["ignored_events"] == 1

            async with runtime.db.session_factory() as s:
                live_exp_after = await s.scalar(
                    select(HealthRecord.expires_at).where(
                        HealthRecord.account_id == account_id,
                        HealthRecord.record_key == "2026-12-05",
                    )
                )
                hist_exp = await s.scalar(
                    select(HealthRecord.expires_at).where(
                        HealthRecord.account_id == account_id,
                        HealthRecord.record_key == "2024-06-01",
                    )
                )
                event_rows = (await s.scalars(select(HealthEvent))).all()

            # Overlapping 7d backfill MUST NOT shorten the existing 30d live record!
            assert live_exp_after == live_exp_before
            assert hist_exp is not None and live_exp_after is not None
            assert live_exp_after - hist_exp >= 22 * MS_PER_DAY
            assert event_rows == []

            # Purge right now MUST KEEP the 2024-06-01 backfill record (old recorded_at, fresh expires_at)!
            stats_now = await purge_all_expired(runtime.db, cutoff_ms=now_ms())
            assert stats_now.records_deleted == 0

            # Purge at +8 days removes ONLY the 7-day backfill row, keeping the 30-day live row.
            stats_8d = await purge_all_expired(runtime.db, cutoff_ms=now_ms() + 8 * MS_PER_DAY)
            assert stats_8d.records_deleted == 1


async def test_batch_size_gzip_bomb_and_account_quota_guardrails(tmp_path: Path):
    app = create_app(
        _settings(
            tmp_path,
            max_ingest_items=5,
            max_ingest_bytes=8192,
            max_records_per_account=10,
        )
    )
    async with app.router.lifespan_context(app):
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            reg = (await client.post("/v1/auth/register", json={})).json()
            access = reg["access_token"]

            def mk_rec(idx: int) -> dict:
                return {
                    "record_type": "vital_point",
                    "record_key": f"k-{idx}",
                    "local_date": "2026-12-06",
                    "recorded_at": "2026-12-06T08:00:00+00:00",
                    "payload": {"vital_type": "spo2", "value": 98},
                }

            # 1) > max_ingest_items -> 413
            r_many = await client.post(
                "/v1/ingest",
                headers={"Authorization": f"Bearer {access}"},
                json={"delivery_id": "too-many", "records": [mk_rec(i) for i in range(6)]},
            )
            assert r_many.status_code == 413
            assert r_many.json()["code"] == "batch_too_large"

            # 2) Gzip bomb (small compressed body expanding past max_ingest_bytes) -> 413
            huge_plain = json.dumps({"delivery_id": "bomb", "pad": "A" * 20_000}).encode("utf-8")
            gz_bomb = gzip.compress(huge_plain)
            assert len(gz_bomb) < 1024
            r_bomb = await client.post(
                "/v1/ingest",
                headers={"Authorization": f"Bearer {access}", "Content-Encoding": "gzip"},
                content=gz_bomb,
            )
            assert r_bomb.status_code == 413
            assert r_bomb.json()["code"] == "payload_too_large"

            # 3) Per-account quota (10): insert 5 + 5 ok, update existing ok, 11th new -> 429
            assert (
                await client.post(
                    "/v1/ingest",
                    headers={"Authorization": f"Bearer {access}"},
                    json={"delivery_id": "b1", "records": [mk_rec(i) for i in range(5)]},
                )
            ).status_code == 200
            assert (
                await client.post(
                    "/v1/ingest",
                    headers={"Authorization": f"Bearer {access}"},
                    json={"delivery_id": "b2", "records": [mk_rec(i) for i in range(5, 10)]},
                )
            ).status_code == 200
            # Updating existing key stays within cap (net_new = 0).
            assert (
                await client.post(
                    "/v1/ingest",
                    headers={"Authorization": f"Bearer {access}"},
                    json={"delivery_id": "b-upd", "records": [mk_rec(0)]},
                )
            ).status_code == 200
            # Inserting 11th distinct record triggers 429.
            r_cap = await client.post(
                "/v1/ingest",
                headers={"Authorization": f"Bearer {access}"},
                json={"delivery_id": "b3", "records": [mk_rec(10)]},
            )
            assert r_cap.status_code == 429
            assert r_cap.json()["code"] == "account_quota_exceeded"


async def test_route_points_and_series_validation_and_identity_blacklist(tmp_path: Path):
    app = create_app(_settings(tmp_path))
    async with app.router.lifespan_context(app):
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            reg = (await client.post("/v1/auth/register", json={"timezone": "Asia/Shanghai"})).json()
            access, mcp_tok = reg["access_token"], reg["mcp_token"]
            sync_hdr = {"Authorization": f"Bearer {access}"}
            read_hdr = {"Authorization": f"Bearer {mcp_tok}"}

            # > 300 route_points -> 422
            bad_route = await client.post(
                "/v1/ingest",
                headers=sync_hdr,
                json={
                    "delivery_id": "bad-route-len",
                    "records": [
                        {
                            "record_type": "exercise_session",
                            "record_key": "ex:too-many",
                            "local_date": "2026-12-06",
                            "recorded_at": "2026-12-06T08:00:00+08:00",
                            "payload": {
                                "category": "running",
                                "route_points": [[31.23, 121.47] for _ in range(301)],
                            },
                        }
                    ],
                },
            )
            assert bad_route.status_code == 422

            # Out-of-range latitude -> 422
            bad_lat = await client.post(
                "/v1/ingest",
                headers=sync_hdr,
                json={
                    "delivery_id": "bad-route-lat",
                    "records": [
                        {
                            "record_type": "exercise_session",
                            "record_key": "ex:bad-lat",
                            "local_date": "2026-12-06",
                            "recorded_at": "2026-12-06T08:00:00+08:00",
                            "payload": {
                                "category": "running",
                                "route_points": [[95.0, 121.47]],
                            },
                        }
                    ],
                },
            )
            assert bad_lat.status_code == 422

            # intraday_series > 1500 values -> 422
            bad_intraday = await client.post(
                "/v1/ingest",
                headers=sync_hdr,
                json={
                    "delivery_id": "bad-intraday",
                    "records": [
                        {
                            "record_type": "intraday_series",
                            "record_key": "local:intraday:2026-12-06:hr",
                            "local_date": "2026-12-06",
                            "recorded_at": "2026-12-06T23:59:00+08:00",
                            "payload": {"metric": "hr", "values": [60] * 1501},
                        }
                    ],
                },
            )
            assert bad_intraday.status_code == 422

            # workout_series channel length mismatch & > 3600 points -> 422
            bad_ws = await client.post(
                "/v1/ingest",
                headers=sync_hdr,
                json={
                    "delivery_id": "bad-ws-len",
                    "records": [
                        {
                            "record_type": "workout_series",
                            "record_key": "local:summary:1",
                            "local_date": "2026-12-06",
                            "recorded_at": "2026-12-06T08:00:00+08:00",
                            "payload": {"t_sec": [0, 5, 10], "hr": [110, 115]},
                        }
                    ],
                },
            )
            assert bad_ws.status_code == 422

            bad_ws_count = await client.post(
                "/v1/ingest",
                headers=sync_hdr,
                json={
                    "delivery_id": "bad-ws-count",
                    "records": [
                        {
                            "record_type": "workout_series",
                            "record_key": "local:summary:2",
                            "local_date": "2026-12-06",
                            "recorded_at": "2026-12-06T08:00:00+08:00",
                            "payload": {"t_sec": list(range(3601))},
                        }
                    ],
                },
            )
            assert bad_ws_count.status_code == 422

            bad_intraday_offset = await client.post(
                "/v1/ingest",
                headers=sync_hdr,
                json={
                    "delivery_id": "bad-intraday-offset",
                    "records": [
                        {
                            "record_type": "intraday_series",
                            "record_key": "local:intraday:2026-12-06:steps",
                            "local_date": "2026-12-06",
                            "recorded_at": "2026-12-06T23:59:00+08:00",
                            "payload": {"metric": "steps", "offset_min": 1495, "values": [1] * 6},
                        }
                    ],
                },
            )
            assert bad_intraday_offset.status_code == 422

            # Identity/comms keys stripped everywhere, while valid 300-point route_points kept on exercise_session
            # and stripped if injected into daily_summary / sleep_session.
            ok_res = await client.post(
                "/v1/ingest",
                headers=sync_hdr,
                json={
                    "delivery_id": "ok-route-and-strip",
                    "records": [
                        {
                            "record_type": "exercise_session",
                            "record_key": "ex:ok-300",
                            "local_date": "2026-12-06",
                            "recorded_at": "2026-12-06T08:00:00+08:00",
                            "payload": {
                                "category": "running",
                                "route_points": [[31.23, 121.47, 10.0, i * 5] for i in range(300)],
                                "mac_address": "AA:BB:CC:DD:EE:FF",
                                "email": "alice@example.com",
                                "phone_number": "13800138000",
                                "notification_body": "secret otp 123456",
                                "real_name": "Alice",
                                "alarms": ["07:00"],
                                "watchface_files": ["dial.bin"],
                            },
                        },
                        {
                            "record_type": "sleep_session",
                            "record_key": "slp:strip-route",
                            "local_date": "2026-12-06",
                            "recorded_at": "2026-12-06T07:00:00+08:00",
                            "payload": {
                                "total_sleep_minutes": 400,
                                "route_points": [[31.23, 121.47]],
                                "phone": "12345",
                            },
                        },
                    ],
                },
            )
            assert ok_res.status_code == 200

            wo = (
                await client.get(
                    "/v1/health/workouts?start_date=2026-12-06&end_date=2026-12-06",
                    headers=read_hdr,
                )
            ).json()["workouts"][0]
            assert len(wo["route_points"]) == 300
            for forbidden in (
                "mac_address",
                "email",
                "phone_number",
                "notification_body",
                "real_name",
                "alarms",
                "watchface_files",
            ):
                assert forbidden not in wo

            slp = (
                await client.get(
                    "/v1/health/sleep?start_date=2026-12-06&end_date=2026-12-06",
                    headers=read_hdr,
                )
            ).json()["sessions"][0]
            assert "route_points" not in slp
            assert "phone" not in slp

