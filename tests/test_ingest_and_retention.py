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
