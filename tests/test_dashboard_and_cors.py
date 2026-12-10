from __future__ import annotations

import secrets
import sqlite3
from pathlib import Path

from httpx import ASGITransport, AsyncClient

from app.config import Settings
from app.crypto import ENC_PREFIX_V1
from app.db.models import DashboardState
from app.main import create_app


def _make_settings(tmp_path: Path, **overrides) -> Settings:
    db_file = tmp_path / "dashboard.db"
    defaults = dict(
        database_url=f"sqlite+aiosqlite:///{db_file.as_posix()}",
        jwt_secret="test-jwt-secret-dashboard-0123456789abcdef",
        data_encryption_key=secrets.token_hex(32),
        public_base_url="https://api.vitabridge.org",
        auth_rate_limit_per_minute=200,
        auth_allow_anonymous=True,
        cors_allow_origins="https://vitabridge.org,http://localhost:4321",
    )
    defaults.update(overrides)
    return Settings(**defaults)


def test_dashboard_state_table_has_zero_plaintext_health_or_config_columns() -> None:
    cols = set(DashboardState.__table__.columns.keys())
    assert cols == {"account_id", "updated_at", "payload_json"}


async def test_cors_preflight_and_error_headers(tmp_path: Path) -> None:
    app = create_app(_make_settings(tmp_path))
    async with app.router.lifespan_context(app):
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            pre = await client.options(
                "/v1/dashboard/snapshot",
                headers={
                    "Origin": "https://vitabridge.org",
                    "Access-Control-Request-Method": "GET",
                    "Access-Control-Request-Headers": "Authorization,Content-Type",
                },
            )
            assert pre.status_code == 200
            assert pre.headers.get("access-control-allow-origin") == "https://vitabridge.org"

            blocked = await client.options(
                "/v1/dashboard/snapshot",
                headers={
                    "Origin": "https://evil.example.org",
                    "Access-Control-Request-Method": "GET",
                },
            )
            assert blocked.headers.get("access-control-allow-origin") is None

            # 401 responses also carry CORS header for allowed origins so browser UI reads error code.
            unauth = await client.get(
                "/v1/dashboard/snapshot",
                headers={"Origin": "https://vitabridge.org"},
            )
            assert unauth.status_code == 401
            assert unauth.headers.get("access-control-allow-origin") == "https://vitabridge.org"


async def test_dashboard_snapshot_state_pins_encryption_and_token_scopes(tmp_path: Path) -> None:
    db_file = tmp_path / "dashboard.db"
    app = create_app(_make_settings(tmp_path))
    async with app.router.lifespan_context(app):
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            reg = (
                await client.post("/v1/auth/register", json={"timezone": "Asia/Shanghai"})
            ).json()
            jwt_hdr = {"Authorization": f"Bearer {reg['access_token']}"}
            ro_hdr = {"Authorization": f"Bearer {reg['mcp_token']}"}

            # Seed sample health data
            ing = await client.post(
                "/v1/ingest",
                headers=jwt_hdr,
                json={
                    "delivery_id": "dash-seed-1",
                    "mode": "live",
                    "records": [
                        {
                            "record_type": "daily_summary",
                            "record_key": "2026-12-08",
                            "local_date": "2026-12-08",
                            "recorded_at": "2026-12-08T22:00:00+08:00",
                            "payload": {"steps": 9240, "resting_hr": 54, "hrv_rmssd_ms": 64},
                        }
                    ],
                    "devices": [
                        {
                            "device_key": "hash_hb10",
                            "name": "Honor Band 10",
                            "type": "band",
                            "battery_percent": 79,
                            "state": "connected",
                        }
                    ],
                },
            )
            assert ing.status_code == 200

            # 1) Both account JWT and default read-only vb_mcp_xxx can READ /v1/dashboard/snapshot
            snap_jwt = await client.get("/v1/dashboard/snapshot", headers=jwt_hdr)
            assert snap_jwt.status_code == 200
            assert snap_jwt.json()["account"]["can_edit"] is True
            assert snap_jwt.json()["overview"]["summary"]["avg_daily_steps"] == 9240.0

            snap_ro = await client.get("/v1/dashboard/snapshot", headers=ro_hdr)
            assert snap_ro.status_code == 200
            assert snap_ro.json()["account"]["can_edit"] is False

            # 2) Default read-only vb_mcp_xxx CANNOT mutate dashboard state or pins (403)
            assert (
                await client.patch(
                    "/v1/dashboard/state",
                    headers=ro_hdr,
                    json={"default_days": 30},
                )
            ).status_code == 403
            assert (
                await client.post(
                    "/v1/dashboard/pins",
                    headers=ro_hdr,
                    json={"title": "Blocked", "body": "Read only key"},
                )
            ).status_code == 403

            # 3) Issue an opt-in dashboard-controller vb_mcp_xxx key
            ctrl_res = await client.post(
                "/v1/mcp/tokens",
                headers=jwt_hdr,
                json={"label": "Hermes Dashboard Agent", "can_write_dashboard": True},
            )
            assert ctrl_res.status_code == 201
            ctrl_tok = ctrl_res.json()["mcp_token"]
            ctrl_id = ctrl_res.json()["id"]
            assert ctrl_res.json()["can_write_dashboard"] is True
            ctrl_hdr = {"Authorization": f"Bearer {ctrl_tok}"}

            # Even with can_write_dashboard=True, health write & account endpoints remain strictly 403!
            assert (
                await client.post(
                    "/v1/ingest",
                    headers=ctrl_hdr,
                    json={"delivery_id": "nope", "records": []},
                )
            ).status_code == 403
            assert (await client.delete("/v1/account", headers=ctrl_hdr)).status_code == 403

            # 4) Dashboard-controller key CAN update layout/targets and upsert idempotent pins
            patch_res = await client.patch(
                "/v1/dashboard/state",
                headers=ctrl_hdr,
                json={
                    "title": "Training Block Console",
                    "default_days": 30,
                    "focus_metric": "hrv",
                    "visible_widgets": ["overview", "sleep", "workouts", "body"],
                    "targets": {"daily_steps": 10500, "sleep_minutes": 465, "weight_kg": 70.5},
                },
            )
            assert patch_res.status_code == 200
            assert patch_res.json()["default_days"] == 30
            assert patch_res.json()["targets"]["daily_steps"] == 10500

            pin1 = await client.post(
                "/v1/dashboard/pins",
                headers=ctrl_hdr,
                json={
                    "id": "morning-brief",
                    "title": "HRV 64 ms · Ready for Push Day",
                    "body": "Resting HR dropped 2 bpm vs 7-day baseline.",
                    "tone": "good",
                    "metric": "hrv",
                    "value_label": "64 ms",
                    "source_label": "Hermes",
                    "ttl_hours": 24,
                },
            )
            assert pin1.status_code == 201
            assert len(pin1.json()["pins"]) == 1

            # Upserting same id updates in place without duplicating
            pin2 = await client.post(
                "/v1/dashboard/pins",
                headers=ctrl_hdr,
                json={
                    "id": "morning-brief",
                    "title": "Updated Recovery Brief",
                    "body": "Hydration target added.",
                    "tone": "accent",
                },
            )
            assert pin2.status_code == 201
            assert len(pin2.json()["pins"]) == 1
            assert pin2.json()["pins"][0]["title"] == "Updated Recovery Brief"

            # Verify True-1A AES-256-GCM ciphertext on disk (zero plaintext leakage)
            conn = sqlite3.connect(db_file)
            try:
                (stored_blob,) = conn.execute(
                    "SELECT payload_json FROM dashboard_states"
                ).fetchone()
                assert stored_blob.startswith(ENC_PREFIX_V1)
                assert "Updated Recovery Brief" not in stored_blob
                assert "10500" not in stored_blob
                assert "70.5" not in stored_blob
            finally:
                conn.close()

            # 5) Owner can toggle can_write_dashboard OFF live via PATCH /v1/mcp/tokens/{id}
            downgrade = await client.patch(
                f"/v1/mcp/tokens/{ctrl_id}",
                headers=jwt_hdr,
                json={"can_write_dashboard": False},
            )
            assert downgrade.status_code == 200
            assert downgrade.json()["can_write_dashboard"] is False
            assert (
                await client.delete("/v1/dashboard/pins/morning-brief", headers=ctrl_hdr)
            ).status_code == 403

            # Account JWT can still delete the pin
            del_pin = await client.delete("/v1/dashboard/pins/morning-brief", headers=jwt_hdr)
            assert del_pin.status_code == 200
            assert del_pin.json()["pins"] == []

            # 6) Lightweight dashboard intraday & workout series endpoints accept BOTH account JWT and vb_mcp_xxx
            ing_curves = await client.post(
                "/v1/ingest",
                headers=jwt_hdr,
                json={
                    "delivery_id": "dash-seed-curves",
                    "mode": "live",
                    "records": [
                        {
                            "record_type": "intraday_series",
                            "record_key": "local:intraday:2026-12-08:hr",
                            "local_date": "2026-12-08",
                            "recorded_at": "2026-12-08T23:55:00+08:00",
                            "payload": {
                                "metric": "hr",
                                "unit": "bpm",
                                "interval_sec": 60,
                                "day_start": "2026-12-08T00:00:00+08:00",
                                "offset_min": 480,
                                "valid_count": 3,
                                "min": 62,
                                "max": 71,
                                "avg": 66.3,
                                "values": [62, 66, 71],
                            },
                        },
                        {
                            "record_type": "workout_series",
                            "record_key": "local:wk-42",
                            "local_date": "2026-12-08",
                            "recorded_at": "2026-12-08T18:30:00+08:00",
                            "payload": {
                                "workout_record_key": "local:wk-42",
                                "start_time": "2026-12-08T18:30:00+08:00",
                                "end_time": "2026-12-08T18:32:00+08:00",
                                "sample_interval_sec": 60,
                                "point_count": 3,
                                "t_sec": [0, 60, 120],
                                "hr": [112, 138, 146],
                            },
                        },
                    ],
                },
            )
            assert ing_curves.status_code == 200
            for hdr in (jwt_hdr, ro_hdr):
                intr_res = await client.get(
                    "/v1/dashboard/intraday?date=2026-12-08&metric=hr&resolution=15m",
                    headers=hdr,
                )
                assert intr_res.status_code == 200
                assert intr_res.json()["found"] is True

                wk_res = await client.get(
                    "/v1/dashboard/workouts/local:wk-42/series?max_points=120",
                    headers=hdr,
                )
                assert wk_res.status_code == 200
                assert wk_res.json()["found"] is True
                assert wk_res.json()["hr"] == [112, 138, 146]

            # 7) Clearing account data removes encrypted dashboard_states as well
            clear_res = await client.delete("/v1/account/data", headers=jwt_hdr)
            assert clear_res.status_code == 200
            conn = sqlite3.connect(db_file)
            try:
                (cnt,) = conn.execute("SELECT COUNT(*) FROM dashboard_states").fetchone()
                assert cnt == 0
            finally:
                conn.close()


async def test_production_cors_excludes_localhost_and_dashboard_rate_limit(tmp_path: Path) -> None:
    prod_settings = Settings(
        app_env="production",
        database_url=f"sqlite+aiosqlite:///{(tmp_path / 'prod.db').as_posix()}",
        jwt_secret="prod-high-entropy-secret-0123456789abcdef012345",
        data_encryption_key=secrets.token_hex(32),
        public_base_url="https://api.vitabridge.org",
        auth_allow_email=False,
        auth_allow_anonymous=True,
        dashboard_rate_limit_per_minute=2,
    )
    assert prod_settings.parsed_cors_allow_origins() == ["https://vitabridge.org"]

    app = create_app(prod_settings)
    async with app.router.lifespan_context(app):
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            # Localhost must NOT be allowed in production by default
            local_pre = await client.options(
                "/v1/dashboard/snapshot",
                headers={
                    "Origin": "http://localhost:4321",
                    "Access-Control-Request-Method": "GET",
                },
            )
            assert local_pre.headers.get("access-control-allow-origin") is None

            # Official origin IS allowed
            prod_pre = await client.options(
                "/v1/dashboard/snapshot",
                headers={
                    "Origin": "https://vitabridge.org",
                    "Access-Control-Request-Method": "GET",
                },
            )
            assert prod_pre.headers.get("access-control-allow-origin") == "https://vitabridge.org"

            # Rate limit enforces 429 on 3rd request within 60s when limit=2
            reg = (await client.post("/v1/auth/register", json={"timezone": "UTC"})).json()
            hdr = {"Authorization": f"Bearer {reg['access_token']}"}
            assert (await client.get("/v1/dashboard/state", headers=hdr)).status_code == 200
            assert (await client.get("/v1/dashboard/state", headers=hdr)).status_code == 200
            limited = await client.get("/v1/dashboard/state", headers=hdr)
            assert limited.status_code == 429
            assert limited.json()["code"] == "rate_limited"
