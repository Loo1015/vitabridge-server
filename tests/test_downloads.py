from __future__ import annotations

from pathlib import Path
from secrets import token_hex

from httpx import ASGITransport, AsyncClient
from sqlalchemy import func, select

from app.config import Settings
from app.db.models import AppDownload
from app.main import create_app


def _settings(tmp_path: Path, **kwargs) -> Settings:
    return Settings(
        database_url=f"sqlite+aiosqlite:///{(tmp_path / 'downloads.db').as_posix()}",
        data_encryption_key=token_hex(32),
        auth_allow_anonymous=False,
        trust_proxy_headers=False,
        **kwargs,
    )


async def test_download_redirect_records_apk_only_and_admin_shows_counts(
    tmp_path: Path, monkeypatch
) -> None:
    secret = token_hex(32)
    app = create_app(_settings(tmp_path, admin_secret=secret))
    apk_path = "/v1/app/download/v0.2.3/VitaBridge-v0.2.3-release.apk"

    async with (
        app.router.lifespan_context(app),
        AsyncClient(transport=ASGITransport(app=app), base_url="https://test") as client,
    ):
        first = await client.get(
            apk_path, params={"channel": "site", "from": "0.2.2"}, follow_redirects=False
        )
        assert first.status_code == 302
        assert first.headers["location"] == (
            "https://dl.vitabridge.org/v0.2.3/VitaBridge-v0.2.3-release.apk"
        )
        assert first.headers["cache-control"] == "no-store"

        second = await client.get(apk_path, params={"channel": "app"}, follow_redirects=False)
        assert second.status_code == 302

        checksum = await client.get(
            "/v1/app/download/v0.2.3/VitaBridge-v0.2.3-release.apk.sha256",
            params={"channel": "app"},
            follow_redirects=False,
        )
        assert checksum.status_code == 302
        assert checksum.headers["location"].endswith(".apk.sha256")

        # Reject unknown tags/filenames and traversal attempts without recording anything.
        for bad in (
            "/v1/app/download/v0.2.3/other.apk",
            "/v1/app/download/not-a-version/VitaBridge-not-a-version-release.apk",
            "/v1/app/download/v0.2.3/..%2Fsecret.apk",
        ):
            resp = await client.get(bad, follow_redirects=False)
            assert resp.status_code == 404

        async with app.state.runtime.db.session_factory() as session:
            rows = (await session.execute(select(AppDownload))).scalars().all()
            assert [(row.tag, row.channel, row.client_version) for row in rows] == [
                ("v0.2.3", "site", "0.2.2"),
                ("v0.2.3", "app", None),
            ]

        auth = ("admin", secret)
        overview = await client.get("/admin", auth=auth)
        assert overview.status_code == 200
        assert "App downloads (tracked)" in overview.text
        assert "Downloads by version (2 tracked)" in overview.text

        async def fake_github_counts(runtime):
            return {"v0.2.3": 5, "v0.2.2": 11}

        monkeypatch.setattr("app.admin.github_direct_download_counts", fake_github_counts)
        page = await client.get("/admin/downloads", auth=auth)
        assert page.status_code == 200
        assert "v0.2.3" in page.text
        assert "v0.2.2" in page.text
        assert "app=1, site=1" in page.text
        assert "Total downloads" in page.text
        assert "18" in page.text  # tracked 2 + GitHub direct 16


async def test_download_records_sanitize_channel_and_unknown_channel_defaults_to_link(
    tmp_path: Path,
) -> None:
    app = create_app(_settings(tmp_path))
    async with (
        app.router.lifespan_context(app),
        AsyncClient(transport=ASGITransport(app=app), base_url="https://test") as client,
    ):
        resp = await client.get(
            "/v1/app/download/v0.2.3/VitaBridge-v0.2.3-release.apk",
            params={"channel": "bad channel!"},
        )
        assert resp.status_code in (307, 302)
        async with app.state.runtime.db.session_factory() as session:
            assert await session.scalar(select(func.count(AppDownload.id))) == 1
            row = (await session.execute(select(AppDownload))).scalar_one()
            assert row.channel == "link"
