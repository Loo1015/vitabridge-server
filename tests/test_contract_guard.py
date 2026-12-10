from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from httpx import ASGITransport, AsyncClient

from app.config import Settings
from app.ingest.schemas import ALLOWED_RECORD_TYPES, BLACKLISTED_PAYLOAD_KEYS, IngestRequest
from app.main import create_app
from scripts.export_openapi import SNAPSHOT_PATH, build_openapi_json

CONTRACTS_DIR = Path(__file__).resolve().parents[1] / "contracts"
GOLDEN_INGEST_PATH = CONTRACTS_DIR / "ingest_v1_golden.json"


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


def test_openapi_v1_snapshot_matches_live_app() -> None:
    assert SNAPSHOT_PATH.exists(), (
        "Missing contracts/openapi.v1.json. Run `python scripts/export_openapi.py`."
    )
    expected = SNAPSHOT_PATH.read_text(encoding="utf-8")
    actual = build_openapi_json()
    assert actual == expected, (
        "contracts/openapi.v1.json is out of date with FastAPI routes/schemas! "
        "Run `python scripts/export_openapi.py`, keep /v1/ changes additive-only, "
        "and cross-check VitaBridge Android (VitaBridgeCloudClient.kt / "
        "VitaBridgeCloudPayloadBuilder.kt)."
    )

    spec = json.loads(actual)
    # Ensure /v1/ingest explicitly documents IngestRequest for oasdiff breaking checks.
    ingest_ref = spec["paths"]["/v1/ingest"]["post"]["requestBody"]["content"]["application/json"][
        "schema"
    ]["$ref"]
    assert ingest_ref == "#/components/schemas/IngestRequest"
    schemas = spec["components"]["schemas"]
    for required_schema in (
        "IngestRequest",
        "IngestRecordItem",
        "IngestDeletionItem",
        "IngestEventItem",
        "IngestDeviceItem",
        "IngestResponse",
        "RegisterRequest",
        "RegisterResponse",
        "LoginRequest",
        "LoginResponse",
        "AuthCapabilitiesResponse",
        "SendEmailCodeRequest",
        "SendEmailCodeResponse",
        "EmailRegisterRequest",
        "EmailRegisterResponse",
        "EmailLoginRequest",
        "EmailLoginResponse",
        "EmailResetPasswordRequest",
        "RefreshRequest",
        "RefreshResponse",
        "McpCredentialsResponse",
        "RotateMcpResponse",
        "McpTokenItem",
        "McpTokenListResponse",
        "CreateMcpTokenRequest",
        "UpdateMcpTokenRequest",
        "CreateMcpTokenResponse",
        "RevokeMcpTokenResponse",
        "ClearAccountDataResponse",
        "DeleteAccountResponse",
        "StatusResponse",
        "DashboardTargets",
        "DashboardBanner",
        "DashboardPinItem",
        "DashboardPinUpsertRequest",
        "DashboardStatePatchRequest",
        "DashboardStateResponse",
        "DashboardAccountSummary",
        "DashboardSnapshotResponse",
    ):
        assert required_schema in schemas, f"Missing OpenAPI schema: {required_schema}"


async def test_golden_ingest_v1_fixture_roundtrip_across_queries(tmp_path: Path) -> None:
    raw = json.loads(GOLDEN_INGEST_PATH.read_text(encoding="utf-8"))
    parsed = IngestRequest.model_validate(raw)
    assert parsed.schema_version == 1

    # Golden fixture covers every whitelisted record_type and carries zero blacklisted keys.
    present_types = {r.record_type for r in parsed.records}
    assert present_types == set(ALLOWED_RECORD_TYPES)
    for rec in parsed.records:
        overlap = _collect_keys(rec.payload) & BLACKLISTED_PAYLOAD_KEYS
        assert not overlap, f"Blacklisted keys leaked into golden fixture: {sorted(overlap)}"

    db_file = tmp_path / "contract.db"
    settings = Settings(
        app_env="development",
        jwt_secret="contract-test-secret-key-at-least-32b",
        database_url=f"sqlite+aiosqlite:///{db_file.as_posix()}",
        data_encryption_key="11" * 32,
        auth_allow_anonymous=True,
    )
    app = create_app(settings)
    async with app.router.lifespan_context(app):
        transport = ASGITransport(app=app)
        async with AsyncClient(transport=transport, base_url="https://api.example.com") as client:
            reg = await client.post("/v1/auth/register", json={"timezone": "Asia/Shanghai"})
            assert reg.status_code == 201
            reg_body = reg.json()
            sync_hdr = {"Authorization": f"Bearer {reg_body['access_token']}"}
            read_hdr = {"Authorization": f"Bearer {reg_body['mcp_token']}"}

            ing = await client.post("/v1/ingest", headers=sync_hdr, json=raw)
            assert ing.status_code == 200
            ing_body = ing.json()
            assert ing_body["accepted_records"] == len(parsed.records)
            assert ing_body["accepted_events"] == len(parsed.events)
            assert ing_body["updated_devices"] == len(parsed.devices)

            # Verify server aggregators actually extract Android's golden field names.
            ov = await client.get(
                "/v1/health/overview",
                headers=read_hdr,
                params={"start_date": "2026-12-06", "end_date": "2026-12-06"},
            )
            assert ov.status_code == 200
            assert ov.json()["meta"]["available_from"] == "2026-12-06"

            sleep = await client.get(
                "/v1/health/sleep",
                headers=read_hdr,
                params={"start_date": "2026-12-06", "end_date": "2026-12-06"},
            )
            assert sleep.status_code == 200
            assert sleep.json()["summary"]["main_sleep_nights"] == 1
            assert sleep.json()["summary"]["avg_total_sleep_minutes"] == 390.0
            assert "stages" not in sleep.json()["sessions"][0]

            sleep_stages = await client.get(
                "/v1/health/sleep",
                headers=read_hdr,
                params={
                    "start_date": "2026-12-06",
                    "end_date": "2026-12-06",
                    "include_stages": "true",
                },
            )
            assert sleep_stages.status_code == 200
            assert len(sleep_stages.json()["sessions"][0]["stages"]) == 4

            body = await client.get(
                "/v1/health/body-composition",
                headers=read_hdr,
                params={"start_date": "2026-12-06", "end_date": "2026-12-06"},
            )
            assert body.status_code == 200
            assert body.json()["summary"]["latest_weight_kg"] == 72.0
            assert body.json()["summary"]["latest_body_fat_percent"] == 18.2

            wk = await client.get(
                "/v1/health/workouts",
                headers=read_hdr,
                params={"start_date": "2026-12-06", "end_date": "2026-12-06"},
            )
            assert wk.status_code == 200
            assert wk.json()["summary"]["session_count"] == 1
            assert wk.json()["summary"]["total_distance_meters"] == 5000.0

            bp = await client.get(
                "/v1/health/vitals",
                headers=read_hdr,
                params={
                    "metric": "blood_pressure",
                    "start_date": "2026-12-06",
                    "end_date": "2026-12-06",
                },
            )
            assert bp.status_code == 200
            assert bp.json()["series"][0]["systolic_mmhg"] == 118.0
            assert bp.json()["series"][0]["recorded_at"] == "2026-12-06T07:10:00+08:00"

            devs = await client.get("/v1/health/devices", headers=read_hdr)
            assert devs.status_code == 200
            assert devs.json()["devices"][0]["device_key"] == "hash_a1b2c3d4"

            evts = await client.get(
                "/v1/health/events",
                headers=read_hdr,
                params={"since": "2026-12-06T00:00:00+08:00", "limit": 10},
            )
            assert evts.status_code == 200
            assert evts.json()["events"][0]["event_type"] == "scale_weighed"

            intr = await client.get(
                "/v1/health/intraday",
                headers=read_hdr,
                params={"date": "2026-12-06", "metric": "hr", "resolution": "1m"},
            )
            assert intr.status_code == 200
            intr_body = intr.json()
            assert intr_body["found"] is True
            assert intr_body["points"] == [[420, 54], [422, 58], [423, 62]]

            ws = await client.get(
                "/v1/health/workouts/ex:ex1/series",
                headers=read_hdr,
            )
            assert ws.status_code == 200
            ws_body = ws.json()
            assert ws_body["found"] is True
            assert ws_body["point_count"] == 3
            assert ws_body["hr"] == [132, 140, 146]
