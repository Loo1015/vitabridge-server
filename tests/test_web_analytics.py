from __future__ import annotations

from pathlib import Path
from secrets import token_hex

import pytest
from httpx import ASGITransport, AsyncClient

from app.auth.security import now_ms
from app.config import Settings
from app.db.models import AppDownload
from app.main import create_app
from app.web_analytics import _parse_graphql_response, reset_traffic_cache


def _settings(tmp_path: Path, **kwargs) -> Settings:
    return Settings(
        database_url=f"sqlite+aiosqlite:///{(tmp_path / 'traffic.db').as_posix()}",
        data_encryption_key=token_hex(32),
        auth_allow_anonymous=False,
        trust_proxy_headers=False,
        **kwargs,
    )


def _sample_graphql_payload() -> dict:
    return {
        "data": {
            "viewer": {
                "accounts": [
                    {
                        "totals": [{"count": 42, "sum": {"visits": 20}}],
                        "daily": [
                            {"count": 12, "sum": {"visits": 6}, "dimensions": {"date": "2026-12-19"}},
                            {"count": 30, "sum": {"visits": 14}, "dimensions": {"date": "2026-12-20"}},
                        ],
                        "paths": [
                            {"count": 20, "sum": {"visits": 12}, "dimensions": {"requestPath": "/"}},
                            {"count": 10, "sum": {"visits": 8}, "dimensions": {"requestPath": "/download/"}},
                        ],
                        "referrers": [
                            {"count": 15, "sum": {"visits": 9}, "dimensions": {"refererHost": ""}},
                            {"count": 8, "sum": {"visits": 5}, "dimensions": {"refererHost": "github.com"}},
                        ],
                    }
                ]
            }
        }
    }


@pytest.fixture(autouse=True)
def _clear_cache() -> None:
    reset_traffic_cache()


async def test_traffic_page_shows_setup_note_when_unconfigured(tmp_path: Path) -> None:
    secret = token_hex(32)
    app = create_app(_settings(tmp_path, admin_secret=secret))
    auth = ("admin", secret)
    async with (
        app.router.lifespan_context(app),
        AsyncClient(transport=ASGITransport(app=app), base_url="https://test") as client,
    ):
        overview = await client.get("/admin", auth=auth)
        assert overview.status_code == 200
        assert 'href="/admin/traffic"' in overview.text
        assert "Site visits (7 days)" not in overview.text

        traffic = await client.get("/admin/traffic", auth=auth)
        assert traffic.status_code == 200
        assert "CF_ANALYTICS_API_TOKEN" in traffic.text
        assert "CF_WEB_ANALYTICS_SITE_TAG" in traffic.text


async def test_traffic_page_renders_metrics_conversion_and_caches(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    secret = token_hex(32)
    app = create_app(
        _settings(
            tmp_path,
            admin_secret=secret,
            cf_analytics_api_token="cf-test-token",
            cf_account_id="acc-123",
            cf_web_analytics_site_tag="site-456",
            cf_analytics_cache_ttl_seconds=900,
        )
    )
    calls = 0

    async def fake_fetch(runtime, days: int):
        nonlocal calls
        calls += 1
        return _parse_graphql_response(
            _sample_graphql_payload(),
            days=days,
            start_iso="2026-12-13T00:00:00Z",
            end_iso="2026-12-20T00:00:00Z",
        )

    monkeypatch.setattr("app.web_analytics._fetch_cloudflare_traffic", fake_fetch)

    auth = ("admin", secret)
    async with (
        app.router.lifespan_context(app),
        AsyncClient(transport=ASGITransport(app=app), base_url="https://test") as client,
    ):
        async with app.state.runtime.db.session_factory() as session:
            ts = now_ms()
            for idx in range(5):
                session.add(
                    AppDownload(
                        tag="v0.2.3",
                        filename="VitaBridge-v0.2.3-release.apk",
                        channel="site",
                        downloaded_at=ts - idx * 1000,
                    )
                )
            await session.commit()

        overview = await client.get("/admin", auth=auth)
        assert overview.status_code == 200
        assert "Site visits (7 days)" in overview.text
        assert "20" in overview.text
        assert "42" in overview.text

        traffic = await client.get("/admin/traffic", auth=auth)
        assert traffic.status_code == 200
        assert "25.0%" in traffic.text  # 5 downloads / 20 visits
        assert "/download/" in traffic.text
        assert "(direct)" in traffic.text
        assert "github.com" in traffic.text
        assert "2026-12-20" in traffic.text
        assert calls == 1  # served from cache on second request

        # Different window (30 days) fetches separately.
        traffic_30 = await client.get("/admin/traffic?days=30", auth=auth)
        assert traffic_30.status_code == 200
        assert "Visits (30d)" in traffic_30.text
        assert calls == 2


async def test_traffic_page_handles_upstream_failure_gracefully(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    secret = token_hex(32)
    app = create_app(
        _settings(
            tmp_path,
            admin_secret=secret,
            cf_analytics_api_token="cf-test-token",
            cf_account_id="acc-123",
            cf_web_analytics_site_tag="site-456",
            cf_analytics_cache_ttl_seconds=60,
        )
    )

    async def failing_fetch(runtime, days: int):
        raise RuntimeError("boom")

    monkeypatch.setattr("app.web_analytics._fetch_cloudflare_traffic", failing_fetch)

    auth = ("admin", secret)
    async with (
        app.router.lifespan_context(app),
        AsyncClient(transport=ASGITransport(app=app), base_url="https://test") as client,
    ):
        overview = await client.get("/admin", auth=auth)
        assert overview.status_code == 200
        assert "unavailable" in overview.text

        traffic = await client.get("/admin/traffic", auth=auth)
        assert traffic.status_code == 200
        assert "Cloudflare API unavailable." in traffic.text
