from __future__ import annotations

from datetime import UTC, datetime

from fastapi.testclient import TestClient

from app.config import Settings
from app.main import create_app


def _make_client(tmp_path, **overrides) -> TestClient:
    db_file = tmp_path / "guardrails.db"
    cfg = Settings(
        app_env="development",
        database_url=f"sqlite+aiosqlite:///{db_file.as_posix()}",
        jwt_secret="test-secret-key-for-vitabridge-guardrails-0001",
        auth_allow_email=True,
        auth_allow_anonymous=True,
        mail_provider="console",
        admin_secret="a" * 36,
        **overrides,
    )
    app = create_app(cfg)
    return TestClient(app)


def test_total_and_daily_capacity_caps_and_waitlist(tmp_path):
    with _make_client(tmp_path, max_total_accounts=1, max_daily_new_accounts=5) as client:
        caps0 = client.get("/v1/auth/capabilities").json()
        assert caps0["registration_open"] is True
        assert caps0["registration_full"] is False
        assert caps0["waitlist_enabled"] is True
        assert caps0["maintenance_mode"] is False

        r1 = client.post("/v1/auth/register", json={"timezone": "UTC"})
        assert r1.status_code == 201

        caps1 = client.get("/v1/auth/capabilities").json()
        assert caps1["registration_open"] is False
        assert caps1["registration_full"] is True

        r2 = client.post("/v1/auth/register", json={"timezone": "UTC"})
        assert r2.status_code == 503
        assert r2.json()["code"] == "registration_capacity_reached"

        w1 = client.post("/v1/auth/waitlist", json={"email": "BetaUser@Example.COM", "locale": "zh-CN"})
        assert w1.status_code == 200
        assert w1.json() == {"status": "ok", "already_registered": False}

        w2 = client.post("/v1/auth/waitlist", json={"email": "betauser@example.com", "locale": "zh-CN"})
        assert w2.status_code == 200
        assert w2.json() == {"status": "ok", "already_registered": True}

    daily_dir = tmp_path / "daily"
    daily_dir.mkdir(parents=True, exist_ok=True)
    with _make_client(daily_dir, max_total_accounts=100, max_daily_new_accounts=1) as client:
        assert client.post("/v1/auth/register", json={"timezone": "UTC"}).status_code == 201
        caps = client.get("/v1/auth/capabilities").json()
        assert caps["registration_full"] is True
        assert client.post("/v1/auth/register", json={"timezone": "UTC"}).status_code == 503


def test_ingest_hourly_rate_limit_and_storage_quota(tmp_path):
    with _make_client(
        tmp_path,
        ingest_rate_limit_per_hour=2,
        max_storage_bytes_per_account=1200,
    ) as client:
        reg = client.post("/v1/auth/register", json={"timezone": "UTC"}).json()
        headers = {"Authorization": f"Bearer {reg['access_token']}"}
        now_iso = datetime.now(tz=UTC).isoformat()

        def payload(delivery_id: str, key: str, note: str = "ok") -> dict:
            return {
                "delivery_id": delivery_id,
                "mode": "live",
                "timezone": "UTC",
                "records": [
                    {
                        "record_type": "daily_summary",
                        "record_key": key,
                        "local_date": "2026-12-08",
                        "recorded_at": now_iso,
                        "payload": {"steps": 5000, "note": note},
                    }
                ],
            }

        assert client.post("/v1/ingest", json=payload("d1", "2026-12-08"), headers=headers).status_code == 200

        # Exceeds 1200-byte per-account storage cap.
        big = client.post(
            "/v1/ingest",
            json=payload("d2", "2026-12-07", note="x" * 1500),
            headers=headers,
        )
        assert big.status_code == 429
        assert big.json()["code"] == "account_storage_quota_exceeded"

        # Third ingest in the same hour hits per-account hourly rate limiter (limit=2).
        third = client.post("/v1/ingest", json=payload("d3", "2026-12-06"), headers=headers)
        assert third.status_code == 429
        assert third.json()["code"] == "ingest_rate_limited"
        assert third.headers.get("retry-after") == "600"


def test_maintenance_mode_blocks_ingest_and_registration_and_toggles_via_admin(tmp_path):
    with _make_client(tmp_path, cloud_maintenance_mode=False) as client:
        reg = client.post("/v1/auth/register", json={"timezone": "UTC"}).json()
        headers = {"Authorization": f"Bearer {reg['access_token']}"}

        # Toggle maintenance mode live via admin HTTPS endpoint.
        res = client.post(
            "https://testserver/admin/maintenance",
            data={"enabled": "1", "message": "Upgrading capacity"},
            auth=("admin", "a" * 36),
            follow_redirects=False,
        )
        assert res.status_code == 303

        caps = client.get("/v1/auth/capabilities").json()
        assert caps["maintenance_mode"] is True
        assert caps["registration_open"] is False
        assert caps["maintenance_message"] == "Upgrading capacity"

        reg2 = client.post("/v1/auth/register", json={"timezone": "UTC"})
        assert reg2.status_code == 503
        assert reg2.json()["code"] == "cloud_maintenance"

        ing = client.post("/v1/ingest", json={}, headers=headers)
        assert ing.status_code == 503
        assert ing.json()["code"] == "cloud_maintenance"
        assert ing.headers.get("retry-after") == "1800"

        # Toggle back OFF live.
        res_off = client.post(
            "https://testserver/admin/maintenance",
            data={"enabled": "0", "message": ""},
            auth=("admin", "a" * 36),
            follow_redirects=False,
        )
        assert res_off.status_code == 303
        assert client.get("/v1/auth/capabilities").json()["maintenance_mode"] is False


def test_admin_live_capacity_override_and_waitlist_csv(tmp_path):
    auth = ("admin", "a" * 36)
    with _make_client(tmp_path, max_total_accounts=1, max_daily_new_accounts=1) as client:
        reg1 = client.post("/v1/auth/register", json={"timezone": "UTC"})
        assert reg1.status_code == 201
        account_id = reg1.json()["account_id"]
        assert client.get("/v1/auth/capabilities").json()["registration_full"] is True

        # Waitlist signup + CSV export
        assert (
            client.post("/v1/auth/waitlist", json={"email": "first@example.com", "locale": "zh-CN"}).status_code
            == 200
        )
        assert (
            client.post("/v1/auth/waitlist", json={"email": "second@example.com", "locale": "en"}).status_code
            == 200
        )
        csv_res = client.get("https://testserver/admin/waitlist.csv", auth=auth)
        assert csv_res.status_code == 200
        assert "text/csv" in csv_res.headers["content-type"]
        assert 'filename="vitabridge-waitlist.csv"' in csv_res.headers["content-disposition"]
        assert csv_res.headers["cache-control"] == "no-store, private"
        lines = [line.strip() for line in csv_res.text.splitlines() if line.strip()]
        assert lines[0] == "id,email,locale,signed_up_utc"
        assert "first@example.com" in lines[1]
        assert "second@example.com" in lines[2]

        # Raise capacity live via /admin/capacity (no restart)
        cap_res = client.post(
            "https://testserver/admin/capacity",
            data={"max_total_accounts": "5", "max_daily_new_accounts": "5"},
            auth=auth,
            follow_redirects=False,
        )
        assert cap_res.status_code == 303
        assert client.get("/v1/auth/capabilities").json()["registration_full"] is False
        assert client.post("/v1/auth/register", json={"timezone": "UTC"}).status_code == 201

        # Verify overview shows updated caps & anonymized storage table without leaking account_id
        overview = client.get("https://testserver/admin", auth=auth)
        assert overview.status_code == 200
        assert "2 / 5" in overview.text
        assert "Top storage accounts (anonymized)" in overview.text
        assert account_id not in overview.text


def test_app_releases_cache_and_atom_parser(tmp_path, monkeypatch):
    from app import updates

    sample_atom = """<?xml version="1.0" encoding="UTF-8"?>
<feed xmlns="http://www.w3.org/2005/Atom">
  <entry>
    <id>tag:github.com,2008:Repository/1/v0.1.0-beta.2</id>
    <updated>2026-12-08T08:00:00Z</updated>
    <link rel="alternate" type="text/html" href="https://github.com/Loo1015/VitaBridge/releases/tag/v0.1.0-beta.2"/>
    <title>VitaBridge v0.1.0-beta.2</title>
    <content type="html">&lt;h2&gt;简体中文&lt;/h2&gt;&lt;p&gt;修复更新检查&lt;/p&gt;</content>
  </entry>
</feed>"""
    parsed = updates.parse_github_releases_atom(sample_atom, "Loo1015/VitaBridge")
    assert len(parsed) == 1
    assert parsed[0]["tag_name"] == "v0.1.0-beta.2"
    assert parsed[0]["prerelease"] is True
    assert parsed[0]["assets"][0]["name"] == "VitaBridge-v0.1.0-beta.2-release.apk"

    # Reset in-memory cache and mock upstream fetch
    updates._CACHE.items = None
    updates._CACHE.fetched_monotonic = 0.0
    updates._CACHE.response_etag = None
    calls = {"n": 0}

    async def fake_fetch(_runtime):
        calls["n"] += 1
        return parsed

    monkeypatch.setattr(updates, "_fetch_upstream_releases", fake_fetch)
    with _make_client(tmp_path) as client:
        r1 = client.get("/v1/app/releases")
        assert r1.status_code == 200
        assert calls["n"] == 1
        etag = r1.headers.get("etag")
        assert etag
        assert r1.json()[0]["tag_name"] == "v0.1.0-beta.2"

        r2 = client.get("/v1/app/releases", headers={"If-None-Match": etag})
        assert r2.status_code == 304
        assert calls["n"] == 1
