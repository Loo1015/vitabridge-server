from __future__ import annotations

import asyncio
from pathlib import Path
from secrets import token_hex
from uuid import uuid4

import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import func, select, update

from app.auth.security import now_ms
from app.config import Settings
from app.db.models import Account, Delivery, DiagnosticReport, HealthRecord
from app.diagnostics import MAX_REPORT_BYTES, REPORT_TTL_MS
from app.main import create_app
from app.tasks.retention import purge_all_expired

UPLOAD = "/v1/diagnostics/reports"


def settings(tmp_path: Path, **kwargs) -> Settings:
    return Settings(
        database_url=f"sqlite+aiosqlite:///{(tmp_path / 'diagnostic.db').as_posix()}",
        data_encryption_key=token_hex(32),
        auth_allow_anonymous=False,
        trust_proxy_headers=False,
        **kwargs,
    )


def report() -> dict:
    return {
        "report_id": str(uuid4()),
        "model": "Band 10",
        "firmware": "1.2",
        "app_version": "0.1.0",
        "android_version": "15",
        "category": "pairing",
        "description": "Pairing fails after scan",
        "events": [{"stage": "pair", "outcome": "failed", "elapsed_ms": 124}],
    }


async def test_account_free_upsert_and_expiry(tmp_path: Path):
    secret = token_hex(32)
    app = create_app(settings(tmp_path, admin_secret=secret, retention_days=7))
    payload = report()
    report_id = payload["report_id"]
    async with (
        app.router.lifespan_context(app),
        AsyncClient(transport=ASGITransport(app=app), base_url="https://test") as client,
    ):
        first = await client.post(UPLOAD, json=payload)
        assert first.status_code == 200
        assert first.json() == {"report_id": report_id}
        db = app.state.runtime.db
        async with db.session_factory() as session:
            original = await session.get(DiagnosticReport, report_id)
            assert original.expires_at - original.received_at == REPORT_TTL_MS
            assert original.payload_json.startswith("enc:v1:")
            assert await session.scalar(select(func.count()).select_from(Account)) == 0

        duplicates = await asyncio.gather(
            *(
                client.post(UPLOAD, json=dict(payload, description="Replacement", model="Other"))
                for _ in range(3)
            )
        )
        assert all(r.status_code == 200 and r.json() == first.json() for r in duplicates)
        async with db.session_factory() as session:
            saved = await session.get(DiagnosticReport, report_id)
            assert saved.model == original.model
            assert saved.payload_json == original.payload_json
            assert saved.expires_at == original.expires_at
            deadline = now_ms() - 2000
            await session.execute(
                update(DiagnosticReport)
                .where(DiagnosticReport.report_id == report_id)
                .values(expires_at=deadline)
            )
            await session.commit()

        auth = ("admin", secret)
        assert (await client.get(f"/admin/reports/{report_id}", auth=auth)).status_code == 404
        assert report_id not in (await client.get("/admin/reports", auth=auth)).text
        assert (await purge_all_expired(db, cutoff_ms=deadline)).diagnostic_reports_deleted == 0
        assert (await purge_all_expired(db, cutoff_ms=deadline + 1)).diagnostic_reports_deleted == 1
        async with db.session_factory() as session:
            assert await session.get(DiagnosticReport, report_id) is None


@pytest.mark.parametrize(
    "override",
    [
        {"raw_logs": "private"},
        {"report_id": "not-uuid"},
        {"category": "unknown"},
        {"contact_email": "invalid"},
        {"events": [{"stage": "packet", "outcome": "observed", "elapsed_ms": 0}]},
        {"events": [{"stage": "sync", "outcome": "disconnected", "elapsed_ms": 0}]},
        {"events": [{"stage": "sync", "outcome": "success", "elapsed_ms": -1}]},
        {
            "events": [
                {"stage": "sync", "outcome": "success", "elapsed_ms": 0, "address": "private"}
            ]
        },
        {"events": [{"stage": "sync", "outcome": "success", "elapsed_ms": 0}] * 101},
    ],
)
async def test_rejects_out_of_contract_reports(tmp_path: Path, override: dict):
    app = create_app(settings(tmp_path))
    async with AsyncClient(transport=ASGITransport(app=app), base_url="https://test") as client:
        response = await client.post(UPLOAD, json=report() | override)
    assert response.status_code == 422
    assert response.json() == {"code": "http_error", "detail": "Invalid diagnostic report."}


async def test_size_media_type_and_per_ip_limit(tmp_path: Path):
    app = create_app(settings(tmp_path))

    async def chunks():
        yield b"x" * MAX_REPORT_BYTES
        yield b"x"

    async with AsyncClient(transport=ASGITransport(app=app), base_url="https://test") as client:
        too_big = await client.post(
            UPLOAD, headers={"Content-Type": "application/json"}, content=chunks()
        )
        assert too_big.status_code == 413
        assert (await client.post(UPLOAD, content="{}")).status_code == 415
        assert (
            await client.post(UPLOAD, json={}, headers={"Content-Encoding": "gzip"})
        ).status_code == 415
        for _ in range(3):
            assert (await client.post(UPLOAD, json={})).status_code == 422
        limited = await client.post(UPLOAD, json=report(), headers={"X-Real-IP": "203.0.113.4"})
        assert limited.status_code == 429
        assert limited.headers["Retry-After"] == "60"


async def test_total_limit_across_ips(tmp_path: Path):
    app = create_app(settings(tmp_path))
    for address in range(1, 62):
        transport = ASGITransport(app=app, client=(f"192.0.2.{address}", 43210))
        async with AsyncClient(transport=transport, base_url="https://test") as client:
            result = await client.post(UPLOAD, json={})
            assert result.status_code == (422 if address <= 60 else 429)


async def test_admin_disabled_even_with_malformed_authorization(tmp_path: Path):
    app = create_app(settings(tmp_path))
    async with AsyncClient(transport=ASGITransport(app=app), base_url="https://test") as client:
        for path in ("/admin", "/admin/reports", f"/admin/reports/{uuid4()}"):
            result = await client.get(path, headers={"Authorization": "Basic invalid"})
            assert result.status_code == 404
            assert "WWW-Authenticate" not in result.headers


async def test_read_only_dashboard_aggregates_filters_and_escapes(tmp_path: Path):
    secret = token_hex(32)
    app = create_app(
        settings(tmp_path, admin_secret=secret, allow_query_token=True, max_total_accounts=100)
    )
    auth = ("admin", secret)
    payload = report() | {
        "description": "<script>bad()</script>",
        "contact_email": "person@example.com",
    }
    async with (
        app.router.lifespan_context(app),
        AsyncClient(transport=ASGITransport(app=app), base_url="https://test") as client,
    ):
        unauth = await client.get("/admin", params={"token": secret})
        assert unauth.status_code == 401
        assert unauth.headers["WWW-Authenticate"].startswith("Basic")
        assert (await client.get("/admin", auth=("operator", secret))).status_code == 401
        assert (await client.get("http://test/admin", auth=auth)).status_code == 404
        assert (await client.post("/admin/reports", auth=auth)).status_code == 405
        assert (await client.post(UPLOAD, json=payload)).status_code == 200

        ts = now_ms()
        async with app.state.runtime.db.session_factory() as session:
            account = Account(id="account-with-private-id", created_at=ts, updated_at=ts)
            session.add(account)
            await session.flush()
            session.add_all(
                [
                    Delivery(
                        account_id=account.id,
                        delivery_id="delivery-private",
                        received_at=ts,
                        mode="live",
                        record_count=3,
                        expires_at=ts + 60_000,
                    ),
                    HealthRecord(
                        account_id=account.id,
                        record_type="weight_entry",
                        record_key="private",
                        recorded_at=ts,
                        updated_at=ts,
                        expires_at=ts + 60_000,
                        local_date="2026-12-07",
                        payload_json="{}",
                    ),
                ]
            )
            await session.commit()

        overview = await client.get("/admin", auth=auth)
        assert overview.status_code == 200
        assert "<dt>Current accounts</dt><dd>1 / 100</dd>" in overview.text
        assert "<dt>New accounts (24 hours)</dt><dd>1</dd>" in overview.text
        assert "<dt>Accounts that synced (7 days)</dt><dd>1</dd>" in overview.text
        assert "<dt>Unexpired records</dt><dd>1</dd>" in overview.text
        assert "<td>live</td><td>1</td><td>3</td>" in overview.text
        assert account.id not in overview.text
        assert "delivery-private" not in overview.text

        for key in ("model", "firmware", "app_version", "category"):
            value = payload[key]
            assert (
                payload["report_id"]
                in (await client.get("/admin/reports", params={key: value}, auth=auth)).text
            )
            alternate = "other" if key == "category" else "invalid"
            assert (
                payload["report_id"]
                not in (await client.get("/admin/reports", params={key: alternate}, auth=auth)).text
            )
        inbox = await client.get("/admin/reports", auth=auth)
        assert "person@example.com" not in inbox.text
        detail = await client.get(f"/admin/reports/{payload['report_id']}", auth=auth)
        assert detail.status_code == 200
        assert detail.headers["Cache-Control"] == "no-store, private"
        assert "frame-ancestors 'none'" in detail.headers["Content-Security-Policy"]
        assert "person@example.com" in detail.text
        assert "<td>pair</td><td>failed</td><td>124</td>" in detail.text
        assert "<script>bad()</script>" not in detail.text
        assert "&lt;script&gt;bad()&lt;/script&gt;" in detail.text


def test_diagnostics_openapi_shape():
    spec = create_app(Settings(database_url="sqlite+aiosqlite:///:memory:")).openapi()
    operation = spec["paths"][UPLOAD]["post"]
    assert "security" not in operation
    assert operation["requestBody"]["content"]["application/json"]["schema"] == {
        "$ref": "#/components/schemas/DiagnosticReportRequest"
    }
    assert "/admin" not in spec["paths"]
    schemas = spec["components"]["schemas"]
    request = schemas["DiagnosticReportRequest"]
    assert request["additionalProperties"] is False
    assert set(request["required"]) == set(report())
    assert request["properties"]["report_id"]["format"] == "uuid"
    assert set(schemas["DiagnosticReportResponse"]["properties"]) == {"report_id"}
