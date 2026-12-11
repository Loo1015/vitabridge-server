from __future__ import annotations

import asyncio
import json
import re
import secrets
from contextlib import asynccontextmanager
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import func, select, text
from sqlalchemy.exc import OperationalError

from app.auth.security import DEMO_ACCOUNT_ID, generate_mcp_token
from app.config import Settings
from app.db.models import Account, DashboardState, DeviceSnapshot, HealthEvent, HealthRecord
from app.ingest.schemas import (
    BLACKLISTED_PAYLOAD_KEYS,
    DISALLOWED_UNSTRUCTURED_SENSOR_KEYS,
    IngestDeviceItem,
    IngestEventItem,
    IngestRecordItem,
)
from app.main import create_app
from app.mcp_server import queries
from app.mcp_server.demo_data import (
    DEMO_PROJECT_LINKS,
    DEMO_TIMEZONE,
    generate_demo_dataset,
)

DEMO_TOKEN = "vb_mcp_demo_public_sample_2026"
MAC_RE = re.compile(r"\b(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}\b")
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")


def _make_settings(tmp_path: Path, **overrides: Any) -> Settings:
    db_file = tmp_path / "prod.db"
    defaults: dict[str, Any] = dict(
        app_env="development",
        database_url=f"sqlite+aiosqlite:///{db_file.as_posix()}",
        jwt_secret="test-jwt-secret-demo-suite-0123456789abcdef",
        data_encryption_key=secrets.token_hex(32),
        public_base_url="https://api.vitabridge.org",
        auth_allow_anonymous=True,
        auth_rate_limit_per_minute=200,
        demo_mcp_token=DEMO_TOKEN,
        demo_rate_limit_per_minute=200,
        demo_global_rate_limit_per_minute=1000,
    )
    defaults.update(overrides)
    return Settings(**defaults)


def _collect_keys(node: Any) -> set[str]:
    keys: set[str] = set()
    if isinstance(node, dict):
        for k, v in node.items():
            keys.add(str(k).lower())
            keys.update(_collect_keys(v))
    elif isinstance(node, list):
        for item in node:
            keys.update(_collect_keys(item))
    return keys


async def _mcp_call(
    client: AsyncClient,
    token: str,
    tool_name: str,
    arguments: dict[str, Any] | None = None,
    *,
    headers: dict[str, str] | None = None,
) -> dict[str, Any]:
    req_headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/json, text/event-stream",
    }
    if headers:
        req_headers.update(headers)
    res = await client.post(
        "/mcp",
        headers=req_headers,
        json={
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": tool_name, "arguments": arguments or {}},
        },
    )
    assert res.status_code == 200, res.text
    rpc = res.json()
    assert "result" in rpc, rpc
    return json.loads(rpc["result"]["content"][0]["text"])


def test_demo_dataset_schema_and_zero_pii_validation() -> None:
    day_key = queries._account_today(DEMO_TIMEZONE, 1_765_500_000_000).isoformat()
    dataset = generate_demo_dataset(day_key, build_ts=1_765_500_000_000)

    forbidden_keys = BLACKLISTED_PAYLOAD_KEYS | DISALLOWED_UNSTRUCTURED_SENSOR_KEYS
    for rec in dataset["records"]:
        validated = IngestRecordItem.model_validate(rec)
        overlap = _collect_keys(validated.payload) & forbidden_keys
        assert not overlap, f"Forbidden key in demo record {rec['record_key']}: {overlap}"

    for ev in dataset["events"]:
        validated_ev = IngestEventItem.model_validate(ev)
        overlap = _collect_keys(validated_ev.payload) & forbidden_keys
        assert not overlap, f"Forbidden key in demo event {ev['client_event_id']}: {overlap}"
        if validated_ev.device:
            assert not (_collect_keys(validated_ev.device) & forbidden_keys)

    for dev in dataset["devices"]:
        IngestDeviceItem.model_validate(dev)

    serialized = json.dumps(dataset, ensure_ascii=False)
    assert not MAC_RE.search(serialized), "Demo dataset must never contain raw MAC addresses"
    assert not EMAIL_RE.search(serialized), "Demo dataset must never contain email addresses"

    # Every workout_series must match an exercise_session key and have >= 10 points.
    ex_keys = {r["record_key"] for r in dataset["records"] if r["record_type"] == "exercise_session"}
    ws_records = [r for r in dataset["records"] if r["record_type"] == "workout_series"]
    assert len(ws_records) == len(ex_keys) == 8
    for ws in ws_records:
        assert ws["record_key"] in ex_keys
        t_sec = ws["payload"]["t_sec"]
        assert len(t_sec) >= 10
        for ch in ("hr", "pace_sec_per_km", "altitude_m", "cadence_spm"):
            if ch in ws["payload"]:
                assert len(ws["payload"][ch]) == len(t_sec)


def test_generate_mcp_token_never_collides_with_demo_prefix(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = iter(["demo_colliding_token_value", "safe_real_token_value"])
    monkeypatch.setattr("app.auth.security.secrets.token_urlsafe", lambda _n: next(calls))
    raw, prefix = generate_mcp_token()
    assert raw == "vb_mcp_safe_real_token_value"
    assert not raw.startswith("vb_mcp_demo_")
    assert prefix == raw[:13]


def test_demo_config_validation(tmp_path: Path) -> None:
    # Valid token (also strips whitespace)
    cfg_ok = _make_settings(tmp_path, demo_mcp_token=f"  {DEMO_TOKEN}  ")
    cfg_ok.validate_runtime()
    assert cfg_ok.demo_mcp_token == DEMO_TOKEN

    # Invalid prefixes / characters / length
    for bad in (
        "vb_mcp_not_demo_12345678",
        "vb_mcp_demo_short",
        "vb_mcp_demo_has space_123",
        "vb_mcp_demo_has\nnewline1",
        "vb_mcp_demo_back`tick123",
        "vb_mcp_demo_quote'123456",
        "vb_mcp_demo_" + "a" * 117,
    ):
        with pytest.raises(ValueError, match="DEMO_MCP_TOKEN"):
            _make_settings(tmp_path, demo_mcp_token=bad).validate_runtime()

    # Placeholder rejected in production
    with pytest.raises(ValueError, match="replace-with"):
        Settings(
            app_env="production",
            jwt_secret="x" * 64,
            auth_allow_email=False,
            auth_allow_anonymous=True,
            demo_mcp_token="vb_mcp_demo_replace-with-real-token",
        ).validate_runtime()


async def test_demo_disabled_by_default_and_never_touches_prod_db(tmp_path: Path) -> None:
    app = create_app(_make_settings(tmp_path, demo_mcp_token=""))
    runtime = app.state.runtime

    async with app.router.lifespan_context(app):
        await asyncio.sleep(0.05)
        prod_db_calls = 0
        orig_factory = runtime.db.session_factory

        @asynccontextmanager
        async def spy_factory():
            nonlocal prod_db_calls
            prod_db_calls += 1
            async with orig_factory() as s:
                yield s

        runtime.db.session_factory = spy_factory  # type: ignore[method-assign]
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            guide_json = (await client.get("/v1/health/guide?format=json")).json()
            assert "demo" not in guide_json
            guide_md = (await client.get("/v1/health/guide")).text
            assert "Public Read-Only Demo Key" not in guide_md

            hdr = {"Authorization": f"Bearer {DEMO_TOKEN}"}
            for method, path in (
                ("GET", "/v1/health/overview"),
                ("GET", "/v1/dashboard/state"),
                ("GET", "/v1/dashboard/snapshot"),
            ):
                res = await client.request(method, path, headers=hdr)
                assert res.status_code == 401
                assert res.json()["code"] == "invalid_mcp_token"

            mcp_res = await client.post(
                "/mcp",
                headers={**hdr, "Accept": "application/json, text/event-stream"},
                json={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
            )
            assert mcp_res.status_code == 401
            assert prod_db_calls == 0


async def test_demo_full_read_surface_write_blocks_and_real_user_isolation(tmp_path: Path) -> None:
    app = create_app(_make_settings(tmp_path, cloud_maintenance_mode=True))
    runtime = app.state.runtime

    async with app.router.lifespan_context(app):
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            # Create a real user BEFORE enabling the prod-DB spy for demo calls.
            runtime.maintenance_mode_override = False
            reg = (await client.post("/v1/auth/register", json={"timezone": "UTC"})).json()
            sync_hdr = {"Authorization": f"Bearer {reg['access_token']}"}
            real_hdr = {"Authorization": f"Bearer {reg['mcp_token']}"}
            today_iso = queries._account_today(DEMO_TIMEZONE, queries.now_ms()).isoformat()
            assert (
                await client.post(
                    "/v1/ingest",
                    headers=sync_hdr,
                    json={
                        "delivery_id": "real-user-seed",
                        "mode": "live",
                        "records": [
                            {
                                "record_type": "daily_summary",
                                "record_key": f"daily:{today_iso}",
                                "local_date": today_iso,
                                "recorded_at": f"{today_iso}T10:00:00+00:00",
                                "payload": {"steps": 1234, "resting_hr": 61},
                            },
                            {
                                "record_type": "intraday_series",
                                "record_key": f"local:intraday:{today_iso}:hr",
                                "local_date": today_iso,
                                "recorded_at": f"{today_iso}T10:00:00+00:00",
                                "payload": {
                                    "metric": "hr",
                                    "interval_sec": 60,
                                    "day_start": f"{today_iso}T00:00:00+00:00",
                                    "offset_min": 600,
                                    "values": [61, 62, 63],
                                },
                            },
                            {
                                "record_type": "workout_series",
                                "record_key": "ex:real-only-1",
                                "local_date": today_iso,
                                "recorded_at": f"{today_iso}T09:00:00+00:00",
                                "payload": {
                                    "workout_record_key": "ex:real-only-1",
                                    "t_sec": [0, 10, 20, 30, 40, 50, 60, 70, 80, 90],
                                    "hr": [110, 115, 120, 125, 130, 132, 134, 135, 136, 138],
                                },
                            },
                        ],
                    },
                )
            ).status_code == 200
            # Re-enable maintenance mode to verify Demo Key bypasses cloud_maintenance_mode.
            runtime.maintenance_mode_override = True

            # Verify /v1/health/guide advertises demo block when configured.
            guide_json = (await client.get("/v1/health/guide?format=json")).json()
            assert guide_json["demo"]["enabled"] is True
            assert guide_json["demo"]["token"] == DEMO_TOKEN
            assert guide_json["demo"]["project_links"] == DEMO_PROJECT_LINKS
            guide_md = (await client.get("/v1/health/guide")).text
            assert DEMO_TOKEN in guide_md
            assert "Public Read-Only Demo Key" in guide_md

            # Spy on runtime.db.session_factory during all demo requests.
            prod_db_calls = 0
            orig_factory = runtime.db.session_factory

            @asynccontextmanager
            async def spy_factory():
                nonlocal prod_db_calls
                prod_db_calls += 1
                async with orig_factory() as s:
                    yield s

            runtime.db.session_factory = spy_factory  # type: ignore[method-assign]
            demo_hdr = {"Authorization": f"Bearer {DEMO_TOKEN}"}

            # Wrong demo token must also short-circuit before vitabridge.db.
            bad_demo = await client.get(
                "/v1/health/overview",
                headers={"Authorization": "Bearer vb_mcp_demo_wrong_secret_value"},
            )
            assert bad_demo.status_code == 401
            assert prod_db_calls == 0

            # 1) All 9 MCP tools via /mcp
            ov_mcp = await _mcp_call(client, DEMO_TOKEN, "get_health_overview", {"days": 30})
            assert ov_mcp["summary"]["buckets_with_data"] == 30
            assert ov_mcp["meta"]["is_demo"] is True
            assert ov_mcp["meta"]["project_links"] == DEMO_PROJECT_LINKS
            assert ov_mcp["meta"]["demo_notice"]

            slp_mcp = await _mcp_call(
                client, DEMO_TOKEN, "get_sleep_analysis", {"days": 14, "include_stages": True}
            )
            assert slp_mcp["summary"]["main_sleep_nights"] == 14
            assert slp_mcp["sessions"][0]["stages"]
            assert slp_mcp["meta"]["is_demo"] is True

            bc_mcp = await _mcp_call(client, DEMO_TOKEN, "get_body_composition", {"days": 30})
            assert bc_mcp["summary"]["measurement_count"] == 14
            assert bc_mcp["meta"]["is_demo"] is True

            wk_mcp = await _mcp_call(client, DEMO_TOKEN, "get_workouts", {"days": 30})
            assert wk_mcp["summary"]["session_count"] == 8
            assert wk_mcp["meta"]["is_demo"] is True
            sample_wk_key = wk_mcp["workouts"][0]["record_key"]

            ws_mcp = await _mcp_call(
                client, DEMO_TOKEN, "get_workout_series", {"record_key": sample_wk_key}
            )
            assert ws_mcp["found"] is True
            assert ws_mcp["point_count"] >= 10
            assert ws_mcp["meta"]["is_demo"] is True

            intr_mcp = await _mcp_call(
                client, DEMO_TOKEN, "get_intraday_series", {"metric": "hr", "resolution": "15m"}
            )
            assert intr_mcp["found"] is True
            assert len(intr_mcp["points"]) > 0
            assert intr_mcp["meta"]["is_demo"] is True

            for vital_metric in ("steps", "blood_pressure", "skin_temperature", "vo2_max"):
                vit_mcp = await _mcp_call(
                    client, DEMO_TOKEN, "get_vitals", {"metric": vital_metric, "days": 30}
                )
                assert vit_mcp["summary"]["count"] > 0
                assert vit_mcp["meta"]["is_demo"] is True

            evt_mcp = await _mcp_call(client, DEMO_TOKEN, "get_recent_events")
            assert len(evt_mcp["events"]) == 3
            assert evt_mcp["meta"]["cursor_expired"] is False
            assert evt_mcp["meta"]["is_demo"] is True

            dev_mcp = await _mcp_call(client, DEMO_TOKEN, "get_devices_status")
            assert len(dev_mcp["devices"]) == 2
            assert dev_mcp["meta"]["is_demo"] is True

            # 2) All 9 /v1/health/* REST endpoints
            rest_checks = [
                ("/v1/health/overview?days=14", lambda d: d["summary"]["workout_count"] > 0),
                ("/v1/health/sleep?days=14", lambda d: d["summary"]["main_sleep_nights"] == 14),
                ("/v1/health/body-composition?days=30", lambda d: d["summary"]["measurement_count"] == 14),
                ("/v1/health/workouts?days=30", lambda d: d["summary"]["session_count"] == 8),
                (
                    f"/v1/health/workouts/{sample_wk_key}/series?max_points=60",
                    lambda d: d["found"] is True and d["point_count"] >= 10,
                ),
                ("/v1/health/intraday?metric=spo2&resolution=15m", lambda d: d["found"] is True),
                ("/v1/health/vitals?metric=blood_pressure&days=30", lambda d: d["summary"]["count"] == 6),
                ("/v1/health/events", lambda d: len(d["events"]) == 3),
                ("/v1/health/devices", lambda d: len(d["devices"]) == 2),
            ]
            for url, predicate in rest_checks:
                r = await client.get(url, headers=demo_hdr)
                assert r.status_code == 200, f"{url} -> {r.text}"
                body = r.json()
                assert predicate(body), f"Predicate failed for {url}: {body}"
                assert body["meta"]["is_demo"] is True
                assert body["meta"]["project_links"] == DEMO_PROJECT_LINKS

            # 3) All 4 /v1/dashboard/* read endpoints (including /state)
            d_state = await client.get("/v1/dashboard/state", headers=demo_hdr)
            assert d_state.status_code == 200
            state_body = d_state.json()
            assert state_body["account_id"] == DEMO_ACCOUNT_ID
            assert state_body["is_demo"] is True
            assert state_body["can_edit"] is False
            assert len(state_body["pins"]) == 2
            assert state_body["banner"]["title"] == "Public Read-Only Demo"

            d_snap = await client.get("/v1/dashboard/snapshot", headers=demo_hdr)
            assert d_snap.status_code == 200
            snap_body = d_snap.json()
            assert snap_body["account"]["account_id"] == DEMO_ACCOUNT_ID
            assert snap_body["account"]["is_demo"] is True
            assert snap_body["account"]["auth_mode"] == "demo"
            assert snap_body["account"]["can_edit"] is False
            assert snap_body["account"]["encryption_enabled"] is False
            assert snap_body["account"]["active_token_count"] == 1
            assert snap_body["state"]["is_demo"] is True
            assert len(snap_body["state"]["pins"]) == 2
            assert snap_body["intraday"]["found"] is True
            for section_name in (
                "overview",
                "sleep",
                "body_composition",
                "workouts",
                "intraday",
                "devices",
                "events",
            ):
                sec_meta = snap_body[section_name]["meta"]
                assert sec_meta["is_demo"] is True, f"Missing is_demo on {section_name}"
                assert sec_meta["project_links"] == DEMO_PROJECT_LINKS

            for intr_m in ("hr", "steps", "stress", "spo2"):
                d_intr = await client.get(
                    f"/v1/dashboard/intraday?metric={intr_m}&resolution=15m",
                    headers=demo_hdr,
                )
                assert d_intr.status_code == 200
                assert d_intr.json()["found"] is True
                assert d_intr.json()["meta"]["is_demo"] is True

            d_ws = await client.get(
                f"/v1/dashboard/workouts/{sample_wk_key}/series?max_points=60",
                headers=demo_hdr,
            )
            assert d_ws.status_code == 200
            assert d_ws.json()["found"] is True
            assert d_ws.json()["meta"]["is_demo"] is True

            # 4) All 6 dashboard write routes + ingest + account + credentials return 403
            for method, path, payload in (
                ("PUT", "/v1/dashboard/state", {"title": "Hacked"}),
                ("PATCH", "/v1/dashboard/state", {"default_days": 7}),
                ("DELETE", "/v1/dashboard/state", None),
                ("POST", "/v1/dashboard/pins", {"title": "Injected", "body": "Nope"}),
                ("DELETE", "/v1/dashboard/pins/demo-recovery-readiness", None),
                ("DELETE", "/v1/dashboard/pins", None),
            ):
                w_res = await client.request(method, path, headers=demo_hdr, json=payload)
                assert w_res.status_code == 403, f"{method} {path} -> {w_res.status_code}"
                assert w_res.json()["code"] == "demo_read_only"

            ing_res = await client.post(
                "/v1/ingest",
                headers=demo_hdr,
                json={"delivery_id": "nope", "records": []},
            )
            assert ing_res.status_code == 403
            assert ing_res.json()["code"] == "read_only_token"

            del_acc = await client.delete("/v1/account", headers=demo_hdr)
            assert del_acc.status_code == 403
            assert del_acc.json()["code"] == "read_only_token"

            creds = await client.get("/v1/mcp/credentials", headers=demo_hdr)
            assert creds.status_code == 403
            assert creds.json()["code"] == "read_only_token"

            # Zero vitabridge.db accesses across the entire demo flow!
            assert prod_db_calls == 0

            # Restore real factory and verify real user responses have NO demo metadata pollution.
            runtime.db.session_factory = orig_factory
            real_ov = (await client.get("/v1/health/overview?days=7", headers=real_hdr)).json()
            assert "is_demo" not in real_ov["meta"]
            assert "demo_notice" not in real_ov["meta"]
            assert "project_links" not in real_ov["meta"]
            assert real_ov["summary"]["avg_daily_steps"] == 1234.0

            real_mcp = await _mcp_call(client, reg["mcp_token"], "get_health_overview", {"days": 7})
            assert "is_demo" not in real_mcp["meta"]

            real_state = (await client.get("/v1/dashboard/state", headers=real_hdr)).json()
            assert real_state["is_demo"] is False

            real_snap = (await client.get("/v1/dashboard/snapshot", headers=real_hdr)).json()
            assert real_snap["account"]["is_demo"] is False
            assert real_snap["account"]["auth_mode"] == "anonymous"
            assert real_snap["account"]["encryption_enabled"] is True
            assert "is_demo" not in real_snap["overview"]["meta"]


async def test_demo_concurrency_cancellation_rollover_and_shutdown(tmp_path: Path) -> None:
    app = create_app(_make_settings(tmp_path))
    runtime = app.state.runtime
    demo = runtime.demo
    assert demo is not None

    async with app.router.lifespan_context(app):
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            demo_hdr = {"Authorization": f"Bearer {DEMO_TOKEN}"}

            # 1) Parallel asyncio.gather across MCP, REST, and Dashboard
            tasks = [
                client.get("/v1/health/overview?days=7", headers=demo_hdr),
                client.get("/v1/dashboard/snapshot", headers=demo_hdr),
                client.get("/v1/dashboard/state", headers=demo_hdr),
                client.get("/v1/health/intraday?metric=hr&resolution=15m", headers=demo_hdr),
                _mcp_call(client, DEMO_TOKEN, "get_sleep_analysis", {"days": 7}),
                _mcp_call(client, DEMO_TOKEN, "get_workouts", {"days": 14}),
            ] * 4
            results = await asyncio.gather(*tasks)
            for item in results:
                if isinstance(item, dict):
                    assert item["meta"]["is_demo"] is True
                else:
                    assert item.status_code == 200

            # 2) Database-level immutability: PRAGMA query_only=ON rejects writes
            async with demo.session() as ro_sess:
                with pytest.raises(OperationalError):
                    await ro_sess.execute(
                        text("DELETE FROM health_records WHERE account_id = :aid"),
                        {"aid": DEMO_ACCOUNT_ID},
                    )

            # 3) Mid-query CancelledError storm must NOT wipe the shared-cache demo DB
            async def cancel_victim() -> None:
                async with demo.session() as s:
                    await s.scalar(select(func.count(HealthRecord.record_key)))
                    await asyncio.sleep(5)

            victims = [asyncio.create_task(cancel_victim()) for _ in range(12)]
            await asyncio.sleep(0.05)
            for v in victims:
                v.cancel()
            await asyncio.gather(*victims, return_exceptions=True)

            # Verify DB is 100% intact after cancellations
            async with demo.session() as verify_sess:
                rec_cnt = await verify_sess.scalar(select(func.count(HealthRecord.record_key)))
                evt_cnt = await verify_sess.scalar(select(func.count(HealthEvent.id)))
                dev_cnt = await verify_sess.scalar(select(func.count(DeviceSnapshot.device_key)))
                state_cnt = await verify_sess.scalar(select(func.count(DashboardState.account_id)))
                assert rec_cnt and rec_cnt > 80
                assert evt_cnt == 3
                assert dev_cnt == 2
                assert state_cnt == 1

            # 4) Simulated daily rollover while an active reader holds an older snapshot session
            async with demo.session() as old_reader:
                old_snap = demo._current
                assert old_snap is not None
                assert old_snap.active_readers == 1

                # Advance _today_key by 1 day to trigger rollover.
                next_day = (
                    queries._account_today(DEMO_TIMEZONE, queries.now_ms()) + timedelta(days=1)
                ).isoformat()
                demo._today_key = lambda: next_day  # type: ignore[method-assign]

                # Concurrent reader triggers new snapshot build while old_reader is still open.
                new_snap_res = await client.get("/v1/health/overview?days=7", headers=demo_hdr)
                assert new_snap_res.status_code == 200
                new_snap = demo._current
                assert new_snap is not None
                assert new_snap is not old_snap
                assert new_snap.day_key == next_day
                assert old_snap.retired is True
                assert old_snap.closed is False  # Deferred until old_reader exits!

                # Old reader can still finish querying its pinned snapshot cleanly.
                acc = await old_reader.get(Account, DEMO_ACCOUNT_ID)
                assert acc is not None

            # Once old_reader exits, old_snap is automatically disposed and keeper closed.
            assert old_snap.active_readers == 0
            assert old_snap.closed is True

            active_snap = demo._current
            assert active_snap is not None

    # Lifespan shutdown disposes and closes the active snapshot cleanly.
    assert active_snap.closed is True
    assert demo._current is None


async def test_demo_rate_limit_ip_before_global_xff_and_dashboard_bypass(tmp_path: Path) -> None:
    app = create_app(
        _make_settings(
            tmp_path,
            trust_proxy_headers=True,
            demo_rate_limit_per_minute=2,
            demo_global_rate_limit_per_minute=3,
            dashboard_rate_limit_per_minute=1,  # Must be bypassed for demo principals!
        )
    )
    async with app.router.lifespan_context(app):
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            ip_a_headers = [
                ("authorization", f"Bearer {DEMO_TOKEN}"),
                ("x-forwarded-for", "10.0.0.1"),
                ("x-forwarded-for", "198.51.100.10"),
            ]
            # IP A uses 2 requests on /v1/dashboard/state (exceeds dashboard_rate_limit=1,
            # proving per-account dashboard_account_limiter is bypassed for demo).
            assert (await client.get("/v1/dashboard/state", headers=ip_a_headers)).status_code == 200
            assert (await client.get("/v1/dashboard/state", headers=ip_a_headers)).status_code == 200

            # 3rd request from IP A hits per-IP limit (2/min) -> 429 demo_rate_limited + Retry-After
            # and MUST NOT consume the 3rd global slot!
            for _ in range(4):
                limited_a = await client.post(
                    "/mcp",
                    headers=[
                        *ip_a_headers,
                        ("accept", "application/json, text/event-stream"),
                    ],
                    json={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
                )
                assert limited_a.status_code == 429
                assert limited_a.json()["code"] == "demo_rate_limited"
                assert limited_a.headers.get("retry-after") == "60"

            # IP B (different rightmost hop, even sharing spoofed leftmost hop 10.0.0.1) still gets
            # the remaining 3rd global slot!
            ip_b_headers = [
                ("authorization", f"Bearer {DEMO_TOKEN}"),
                ("x-forwarded-for", "10.0.0.1, 203.0.113.77"),
                ("accept", "application/json, text/event-stream"),
            ]
            ok_b = await client.post(
                "/mcp",
                headers=ip_b_headers,
                json={"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
            )
            assert ok_b.status_code == 200

            # Next request from IP B exhausts global limit (3/min) -> 429 demo_rate_limited.
            limited_global = await client.get(
                "/v1/health/overview",
                headers={"Authorization": f"Bearer {DEMO_TOKEN}", "X-Forwarded-For": "203.0.113.77"},
            )
            assert limited_global.status_code == 429
            assert limited_global.json()["code"] == "demo_rate_limited"
            assert limited_global.headers.get("retry-after") == "60"
