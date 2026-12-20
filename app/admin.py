from __future__ import annotations

import csv
import io
import re
from datetime import UTC, datetime
from html import escape
from secrets import compare_digest
from typing import Annotated, get_args
from urllib.parse import urlencode
from uuid import UUID

from fastapi import APIRouter, Depends, Form, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from fastapi.security import HTTPBasic
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.security import now_ms
from app.crypto import email_aad
from app.db.models import (
    Account,
    AppDownload,
    Delivery,
    DiagnosticReport,
    HealthRecord,
    WaitlistEntry,
)
from app.diagnostics import Category, DiagnosticReportRequest
from app.state import AppRuntime, get_db_session, get_runtime
from app.updates import github_direct_download_counts
from app.web_analytics import get_web_traffic_snapshot, is_web_analytics_configured

basic_auth = HTTPBasic(auto_error=False, realm="VitaBridge maintenance")


async def require_admin(
    request: Request,
    runtime: AppRuntime = Depends(get_runtime),
) -> None:
    secret = runtime.settings.admin_secret.get_secret_value()
    if not secret or request.url.scheme != "https":
        raise HTTPException(404, "Not found.")
    credentials = await basic_auth(request)
    if (
        credentials is None
        or not compare_digest(credentials.password, secret)
        or credentials.username != "admin"
    ):
        raise HTTPException(
            401,
            "Maintainer credentials required.",
            headers={"WWW-Authenticate": 'Basic realm="VitaBridge maintenance"'},
        )


router = APIRouter(prefix="/admin", include_in_schema=False, dependencies=[Depends(require_admin)])
PAGE_SIZE = 30
DAY_MS = 86_400_000
FilterText = Annotated[str, Query(max_length=120)]


def html_page(title: str, body: str) -> HTMLResponse:
    return HTMLResponse(
        f"""<!doctype html>
<html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width">
<title>{title} | VitaBridge</title>
<style>
:root {{ color-scheme: light; background: #f2f6f8; color: #182d3b; }}
body {{ max-width: 72rem; margin: 0 auto; padding: 1rem; font: 1rem/1.5 "Segoe UI", sans-serif; }}
header {{ padding: .75rem 0 1rem; border-bottom: 3px solid #137078; }}
h1 {{ margin: 1.2rem 0 .8rem; font-size: clamp(1.8rem, 4vw, 2.6rem); letter-spacing: -.035em; }}
h2 {{ margin: 1.5rem 0 .5rem; font-size: 1.25rem; }}
a {{ color: #075960; text-underline-offset: .2em; }}
nav, form, dl {{ display: flex; flex-wrap: wrap; gap: .75rem 1.5rem; align-items: end; }}
form, dl {{ padding: 1rem; background: #e3edf1; }}
dd {{ margin: 0; font-weight: 600; overflow-wrap: anywhere; }}
label {{ display: grid; gap: .2rem; }}
input, select, button {{ font: inherit; box-sizing: border-box; max-width: 100%; padding: .3rem .5rem; }}
button {{ background: #075960; color: white; border: 1px solid #075960; cursor: pointer; }}
table {{ width: 100%; border-collapse: collapse; background: white; font-variant-numeric: tabular-nums; }}
th, td {{ padding: .45rem .7rem; border-bottom: 1px solid #cad9e0; text-align: left; }}
.scroll {{ overflow: auto; }}
.description {{ max-width: 72ch; white-space: pre-wrap; overflow-wrap: anywhere; }}
:focus-visible {{ outline: 3px solid #137078; outline-offset: 2px; }}
</style>
<body><header><nav aria-label="Maintenance"><strong>VitaBridge</strong>
<a href="/admin">Overview</a><a href="/admin/reports">Report inbox</a><a href="/admin/waitlist">Waitlist</a><a href="/admin/downloads">Downloads</a><a href="/admin/traffic">Traffic</a></nav></header>
<main><h1>{title}</h1>{body}</main></body></html>""",
        headers={
            "Content-Security-Policy": (
                "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; "
                "frame-ancestors 'none'; form-action 'self'"
            ),
        },
    )


def stamp(epoch_ms: int) -> str:
    return datetime.fromtimestamp(epoch_ms / 1000, UTC).strftime("%Y-%m-%d %H:%M:%S UTC")


def table(columns: tuple[str, ...], rows: list[tuple], empty: str) -> str:
    if not rows:
        return f"<p>{escape(empty)}</p>"
    headings = "".join(f'<th scope="col">{escape(name)}</th>' for name in columns)
    data = "".join(
        "<tr>" + "".join(f"<td>{escape(str(cell))}</td>" for cell in row) + "</tr>" for row in rows
    )
    return (
        '<div class="scroll" tabindex="0"><table>'
        f"<thead><tr>{headings}</tr></thead><tbody>{data}</tbody></table></div>"
    )


def facts(entries: dict[str, object]) -> str:
    return (
        "<dl>"
        + "".join(
            f"<div><dt>{escape(label)}</dt><dd>{escape(str(value))}</dd></div>"
            for label, value in entries.items()
        )
        + "</dl>"
    )


def _format_bytes(num_bytes: int) -> str:
    if num_bytes < 1024:
        return f"{num_bytes} B"
    if num_bytes < 1024 * 1024:
        return f"{num_bytes / 1024:.1f} KiB"
    return f"{num_bytes / (1024 * 1024):.2f} MiB"


def _csv_safe(value: str) -> str:
    if value and value[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + value
    return value


def _decrypt_waitlist_email(entry: WaitlistEntry, runtime: AppRuntime) -> str:
    if not entry.email_encrypted:
        return "(encrypted)"
    if runtime.cipher.enabled and entry.email_encrypted.startswith("enc:v1:"):
        try:
            return runtime.cipher.decrypt_text(
                entry.email_encrypted, aad=email_aad(f"waitlist:{entry.email_hash}")
            )
        except Exception:
            return "(decrypt failed)"
    return entry.email_encrypted


@router.get("", response_class=HTMLResponse)
async def overview(
    session: AsyncSession = Depends(get_db_session),
    runtime: AppRuntime = Depends(get_runtime),
) -> HTMLResponse:
    ts = now_ms()
    now_dt = datetime.fromtimestamp(ts / 1000, UTC)
    day_start_ms = int(datetime(now_dt.year, now_dt.month, now_dt.day, tzinfo=UTC).timestamp() * 1000)
    account_count, new_accounts, today_accounts = (
        await session.execute(
            select(
                func.count(Account.id),
                func.count(Account.id).filter(Account.created_at >= ts - DAY_MS),
                func.count(Account.id).filter(Account.created_at >= day_start_ms),
            )
        )
    ).one()
    active_records = HealthRecord.expires_at >= ts
    record_count, total_storage_bytes = (
        await session.execute(
            select(
                func.count(),
                func.coalesce(func.sum(func.length(HealthRecord.payload_json)), 0),
            ).where(active_records)
        )
    ).one()
    record_count = int(record_count or 0)
    total_storage_bytes = int(total_storage_bytes or 0)
    report_count = int(
        await session.scalar(select(func.count()).where(DiagnosticReport.expires_at >= ts)) or 0
    )
    waitlist_count = int(await session.scalar(select(func.count(WaitlistEntry.id))) or 0)
    tracked_downloads = int(await session.scalar(select(func.count(AppDownload.id))) or 0)
    sync_window = (Delivery.expires_at >= ts, Delivery.received_at >= ts - 7 * DAY_MS)
    sync_accounts, deliveries = (
        await session.execute(
            select(func.count(Delivery.account_id.distinct()), func.count()).where(*sync_window)
        )
    ).one()
    modes = (
        await session.execute(
            select(Delivery.mode, func.count(), func.sum(Delivery.record_count))
            .where(*sync_window)
            .group_by(Delivery.mode)
            .order_by(Delivery.mode)
        )
    ).all()
    storage_expr = func.coalesce(func.sum(func.length(HealthRecord.payload_json)), 0)
    top_storage = (
        await session.execute(
            select(
                func.count(),
                storage_expr.label("bytes_used"),
                func.max(HealthRecord.updated_at),
            )
            .where(active_records)
            .group_by(HealthRecord.account_id)
            .order_by(storage_expr.desc())
            .limit(10)
        )
    ).all()
    capacity = runtime.settings.max_records_per_account
    account_limit = runtime.effective_max_total_accounts()
    daily_limit = runtime.effective_max_daily_new_accounts()
    storage_quota = runtime.settings.max_storage_bytes_per_account
    ingest_limit = runtime.settings.ingest_rate_limit_per_hour
    account_display = (
        f"{account_count:,} / {account_limit:,}" if account_limit else f"{account_count:,}"
    )
    daily_display = (
        f"{today_accounts:,} / {daily_limit:,}" if daily_limit else f"{today_accounts:,}"
    )
    maintenance_active = runtime.is_maintenance_mode()
    maintenance_msg = runtime.maintenance_message()
    summary_entries: dict[str, object] = {
        "Current accounts": account_display,
        "New accounts (today UTC)": daily_display,
        "New accounts (24 hours)": f"{new_accounts:,}",
        "Waitlist signups": f"{waitlist_count:,}",
        "App downloads (tracked)": f"{tracked_downloads:,}",
    }
    if is_web_analytics_configured(runtime):
        traffic = await get_web_traffic_snapshot(runtime, days=7)
        if traffic is not None:
            if traffic.error and not traffic.total_visits and not traffic.total_page_views:
                summary_entries["Site visits (7 days)"] = "unavailable"
            else:
                suffix = " (cached)" if traffic.stale else ""
                summary_entries["Site visits (7 days)"] = f"{traffic.total_visits:,}{suffix}"
                summary_entries["Site page views (7 days)"] = f"{traffic.total_page_views:,}{suffix}"
    summary_entries.update(
        {
            "Cloud maintenance mode": "ENABLED" if maintenance_active else "Off",
            "Accounts that synced (7 days)": f"{sync_accounts:,}",
            "Sync deliveries (7 days)": f"{deliveries:,}",
            "Unexpired records": f"{record_count:,}",
            "Total cached storage": _format_bytes(total_storage_bytes),
            "Storage quota / account": _format_bytes(storage_quota) if storage_quota else "Unlimited",
            "Record limit per account": f"{capacity:,}",
            "Hourly ingest limit": f"{ingest_limit:,}/hr" if ingest_limit else "Unlimited",
            "Unexpired reports": f"{report_count:,}",
        }
    )
    summary = facts(summary_entries)
    toggle_val = "0" if maintenance_active else "1"
    toggle_label = "Resume cloud sync" if maintenance_active else "Enable maintenance mode"
    maintenance_form = (
        '<section><h2>Cloud maintenance switch</h2>'
        '<form method="post" action="/admin/maintenance">'
        f'<input type="hidden" name="enabled" value="{toggle_val}">'
        '<label>Optional notice<input name="message" maxlength="200" '
        f'value="{escape(maintenance_msg)}"></label>'
        f'<button type="submit">{escape(toggle_label)}</button>'
        "</form></section>"
    )
    capacity_form = (
        '<section><h2>Live registration caps</h2>'
        '<form method="post" action="/admin/capacity">'
        '<label>Max total accounts (0 = unlimited)'
        f'<input type="number" name="max_total_accounts" min="0" max="1000000" value="{account_limit}">'
        "</label>"
        '<label>Max daily new accounts (0 = unlimited)'
        f'<input type="number" name="max_daily_new_accounts" min="0" max="100000" value="{daily_limit}">'
        "</label>"
        '<button type="submit">Update caps</button>'
        "</form>"
        "<p><small>Takes effect immediately in memory; update <code>.env</code> to persist across restarts.</small></p>"
        "</section>"
    )
    sync_table = table(
        ("Mode", "Deliveries", "Records received"),
        [tuple(row) for row in modes],
        "No sync deliveries in the past 7 days.",
    )
    top_rows = []
    for idx, (rec_cnt, used_bytes, last_updated) in enumerate(top_storage, start=1):
        used_int = int(used_bytes or 0)
        pct = f"{(used_int / storage_quota) * 100:.1f}%" if storage_quota else "-"
        top_rows.append(
            (
                f"#{idx}",
                f"{int(rec_cnt):,}",
                _format_bytes(used_int),
                pct,
                stamp(int(last_updated)) if last_updated else "-",
            )
        )
    storage_table = table(
        ("Rank", "Records", "Cached payload", "Quota used", "Last updated"),
        top_rows,
        "No active cached records.",
    )
    return html_page(
        "Maintenance overview",
        f"{summary}{maintenance_form}{capacity_form}"
        f"<section><h2>Syncs by mode (7 days)</h2>{sync_table}</section>"
        f"<section><h2>Top storage accounts (anonymized)</h2>{storage_table}</section>"
        f"<section><h2>App downloads</h2><p><a href=\"/admin/downloads\">\n"
        f"Downloads by version ({tracked_downloads:,} tracked)</a></p></section>",
    )


@router.post("/maintenance")
async def toggle_maintenance(
    enabled: Annotated[str, Form()],
    message: Annotated[str, Form()] = "",
    runtime: AppRuntime = Depends(get_runtime),
) -> RedirectResponse:
    runtime.maintenance_mode_override = enabled.strip() in {"1", "true", "on"}
    runtime.maintenance_message_override = message.strip()[:200]
    return RedirectResponse("/admin", status_code=303)


@router.post("/capacity")
async def update_capacity(
    max_total_accounts: Annotated[int, Form(ge=0, le=1_000_000)],
    max_daily_new_accounts: Annotated[int, Form(ge=0, le=100_000)],
    runtime: AppRuntime = Depends(get_runtime),
) -> RedirectResponse:
    runtime.max_total_accounts_override = max_total_accounts
    runtime.max_daily_new_accounts_override = max_daily_new_accounts
    return RedirectResponse("/admin", status_code=303)


def _version_sort_key(tag: str) -> tuple[int, int, int, int, str]:
    match = re.fullmatch(r"v?(\d+)\.(\d+)\.(\d+)(?:-(.+))?", tag)
    if not match:
        return (0, 0, 0, 0, tag)
    major, minor, patch = (int(match.group(i)) for i in range(1, 4))
    prerelease = match.group(4)
    return (major, minor, patch, 0 if prerelease else 1, prerelease or "")


@router.get("/downloads", response_class=HTMLResponse)
async def downloads_page(
    session: AsyncSession = Depends(get_db_session),
    runtime: AppRuntime = Depends(get_runtime),
) -> HTMLResponse:
    grouped = (
        await session.execute(
            select(AppDownload.tag, AppDownload.channel, func.count(AppDownload.id))
            .group_by(AppDownload.tag, AppDownload.channel)
        )
    ).all()
    by_tag: dict[str, dict[str, int]] = {}
    for tag, channel, count in grouped:
        by_tag.setdefault(str(tag), {})[str(channel)] = int(count)

    github_direct: dict[str, int] = {}
    try:
        github_direct = await github_direct_download_counts(runtime)
    except Exception:
        github_direct = {}

    all_tags = sorted(set(by_tag) | set(github_direct), key=_version_sort_key, reverse=True)
    rows = []
    tracked_total = 0
    github_total = 0
    for tag in all_tags:
        channels = by_tag.get(tag, {})
        tracked = sum(channels.values())
        direct = int(github_direct.get(tag, 0))
        tracked_total += tracked
        github_total += direct
        breakdown = ", ".join(
            f"{channel}={count}" for channel, count in sorted(channels.items())
        ) or "-"
        rows.append((tag, breakdown, tracked, direct, tracked + direct))

    summary = facts(
        {
            "Tracked downloads (site / app / links)": f"{tracked_total:,}",
            "GitHub direct downloads": f"{github_total:,}",
            "Total downloads": f"{tracked_total + github_total:,}",
        }
    )
    return html_page(
        "App downloads by version",
        summary
        + "<p><small>Tracked requests redirect to dl.vitabridge.org; GitHub direct counts come "
        + "from the GitHub Releases API and exclude assets served through the tracking endpoint. "
        + "Checksum files are not counted.</small></p>"
        + table(
            ("Version", "Channels", "Tracked", "GitHub direct", "Total"),
            rows,
            "No app downloads recorded yet.",
        ),
    )


@router.get("/traffic", response_class=HTMLResponse)
async def traffic_page(
    days: Annotated[int, Query(ge=7, le=30)] = 7,
    session: AsyncSession = Depends(get_db_session),
    runtime: AppRuntime = Depends(get_runtime),
) -> HTMLResponse:
    window_days = 30 if days == 30 else 7
    switcher = (
        '<nav aria-label="Time window">'
        + (
            "<strong>Last 7 days</strong>"
            if window_days == 7
            else '<a href="/admin/traffic?days=7">Last 7 days</a>'
        )
        + (
            "<strong>Last 30 days</strong>"
            if window_days == 30
            else '<a href="/admin/traffic?days=30">Last 30 days</a>'
        )
        + "</nav>"
    )
    if not is_web_analytics_configured(runtime):
        return html_page(
            "Website traffic",
            switcher
            + "<p>Cloudflare Web Analytics is not configured. Set "
            + "<code>CF_ANALYTICS_API_TOKEN</code>, <code>CF_ACCOUNT_ID</code>, and "
            + "<code>CF_WEB_ANALYTICS_SITE_TAG</code> in <code>.env</code> to display site traffic here.</p>",
        )

    snapshot = await get_web_traffic_snapshot(runtime, days=window_days)
    if snapshot is None:
        return html_page("Website traffic", switcher + "<p>Cloudflare Web Analytics is not configured.</p>")

    cutoff_ms = now_ms() - window_days * DAY_MS
    tracked_downloads = int(
        await session.scalar(
            select(func.count(AppDownload.id)).where(AppDownload.downloaded_at >= cutoff_ms)
        )
        or 0
    )
    conversion = (
        f"{(tracked_downloads / snapshot.total_visits) * 100:.1f}%"
        if snapshot.total_visits > 0
        else "-"
    )
    summary = facts(
        {
            f"Visits ({window_days}d)": f"{snapshot.total_visits:,}",
            f"Page views ({window_days}d)": f"{snapshot.total_page_views:,}",
            f"Tracked downloads ({window_days}d)": f"{tracked_downloads:,}",
            "Download / visit": conversion,
            "Last updated": stamp(snapshot.fetched_at_ms),
        }
    )
    notice = f"<p><strong>Note:</strong> {escape(snapshot.error)}</p>" if snapshot.error else ""
    scope_note = (
        "<p><small>Source: Cloudflare Web Analytics (public marketing, docs, and download pages only; "
        "/dashboard/ and /download/thanks/ are excluded by CSP). Conversion divides tracked APK downloads "
        "by reported visits in the same window.</small></p>"
    )
    daily_table = table(
        ("Date (UTC)", "Visits", "Page views"),
        [(row.date, f"{row.visits:,}", f"{row.page_views:,}") for row in snapshot.daily],
        "No daily traffic recorded in this window.",
    )
    paths_table = table(
        ("Path", "Visits", "Page views"),
        [(row.label, f"{row.visits:,}", f"{row.page_views:,}") for row in snapshot.top_paths],
        "No page traffic recorded in this window.",
    )
    referrers_table = table(
        ("Referrer host", "Visits", "Page views"),
        [(row.label, f"{row.visits:,}", f"{row.page_views:,}") for row in snapshot.top_referrers],
        "No referrer data recorded in this window.",
    )
    return html_page(
        "Website traffic",
        f"{switcher}{notice}{summary}{scope_note}"
        f"<section><h2>Daily trend</h2>{daily_table}</section>"
        f"<section><h2>Top pages</h2>{paths_table}</section>"
        f"<section><h2>Top referrers</h2>{referrers_table}</section>",
    )


@router.get("/waitlist", response_class=HTMLResponse)
async def waitlist_page(
    session: AsyncSession = Depends(get_db_session),
    runtime: AppRuntime = Depends(get_runtime),
) -> HTMLResponse:
    rows = (
        await session.execute(
            select(WaitlistEntry).order_by(WaitlistEntry.created_at.desc()).limit(500)
        )
    ).scalars().all()
    table_rows = [
        (entry.id, _decrypt_waitlist_email(entry, runtime), entry.locale, stamp(entry.created_at))
        for entry in rows
    ]
    export_bar = '<p><a href="/admin/waitlist.csv">Export CSV (FIFO signup order)</a></p>'
    return html_page(
        f"Waitlist ({len(rows)})",
        export_bar
        + table(("ID", "Email", "Locale", "Signed up"), table_rows, "No waitlist entries yet."),
    )


@router.get("/waitlist.csv")
async def waitlist_csv(
    session: AsyncSession = Depends(get_db_session),
    runtime: AppRuntime = Depends(get_runtime),
) -> Response:
    rows = (
        await session.execute(select(WaitlistEntry).order_by(WaitlistEntry.created_at.asc()))
    ).scalars().all()
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["id", "email", "locale", "signed_up_utc"])
    for entry in rows:
        writer.writerow(
            [
                entry.id,
                _csv_safe(_decrypt_waitlist_email(entry, runtime)),
                _csv_safe(entry.locale),
                stamp(entry.created_at),
            ]
        )
    return Response(
        content=buf.getvalue(),
        media_type="text/csv; charset=utf-8",
        headers={
            "Content-Disposition": 'attachment; filename="vitabridge-waitlist.csv"',
            "Cache-Control": "no-store, private",
        },
    )


@router.get("/reports", response_class=HTMLResponse)
async def inbox(
    model: FilterText = "",
    firmware: FilterText = "",
    app_version: FilterText = "",
    category: Annotated[str, Query(max_length=16)] = "",
    page: Annotated[int, Query(ge=1, le=100_000)] = 1,
    session: AsyncSession = Depends(get_db_session),
) -> HTMLResponse:
    filters = {
        "model": model.strip(),
        "firmware": firmware.strip(),
        "app_version": app_version.strip(),
        "category": category,
    }
    categories = get_args(Category)
    if category and category not in categories:
        raise HTTPException(400, "Unknown report category.")
    query = select(
        DiagnosticReport.report_id,
        DiagnosticReport.received_at,
        DiagnosticReport.model,
        DiagnosticReport.firmware,
        DiagnosticReport.app_version,
        DiagnosticReport.category,
    )
    query = query.where(DiagnosticReport.expires_at >= now_ms()).filter_by(
        **{key: value for key, value in filters.items() if value}
    )
    rows = (
        await session.execute(
            query.order_by(DiagnosticReport.received_at.desc(), DiagnosticReport.report_id)
            .offset((page - 1) * PAGE_SIZE)
            .limit(PAGE_SIZE + 1)
        )
    ).all()

    fields = "".join(
        f'<label>{label}<input name="{name}" maxlength="120" value="{escape(filters[name])}"></label>'
        for name, label in (
            ("model", "Model"),
            ("firmware", "Firmware"),
            ("app_version", "App version"),
        )
    )
    options = '<option value="">All categories</option>'
    for choice in categories:
        selected = " selected" if choice == category else ""
        options += f'<option value="{choice}"{selected}>{choice.title()}</option>'
    form = (
        f'<form action="/admin/reports">{fields}<label>Category<select name="category">{options}'
        '</select></label><button>Filter reports</button><a href="/admin/reports">Clear</a></form>'
    )
    results = "".join(
        f'<tr><td>{stamp(received)}</td><td><a href="/admin/reports/{escape(report_id)}">'
        f"{escape(report_id)}</a></td><td>{escape(device)}</td><td>{escape(fw)}</td>"
        f"<td>{escape(version)}</td><td>{escape(kind)}</td></tr>"
        for report_id, received, device, fw, version, kind in rows[:PAGE_SIZE]
    )
    listing = (
        '<div class="scroll" tabindex="0"><table><thead><tr>'
        '<th scope="col">Received</th><th scope="col">Report ID</th><th scope="col">Model</th>'
        '<th scope="col">Firmware</th><th scope="col">App version</th><th scope="col">Category</th>'
        f"</tr></thead><tbody>{results}</tbody></table></div>"
        if results
        else "<p>No reports match these filters.</p>"
    )
    links = []
    if page > 1:
        links.append((page - 1, "Previous page"))
    if len(rows) > PAGE_SIZE and page < 100_000:
        links.append((page + 1, "Next page"))
    pagination = "".join(
        f'<a href="/admin/reports?{escape(urlencode(dict(filters, page=target)))}">{label}</a>'
        for target, label in links
    )
    return html_page(
        "Report inbox", f"{form}{listing}<nav aria-label='Report pages'>{pagination}</nav>"
    )


@router.get("/reports/{report_id}", response_class=HTMLResponse)
async def report_detail(
    report_id: UUID,
    session: AsyncSession = Depends(get_db_session),
    runtime: AppRuntime = Depends(get_runtime),
) -> HTMLResponse:
    row = await session.scalar(
        select(DiagnosticReport).where(
            DiagnosticReport.report_id == str(report_id), DiagnosticReport.expires_at >= now_ms()
        )
    )
    if row is None:
        raise HTTPException(404, "Report not found.")
    payload = runtime.cipher.decode(row.payload_json, f"diagnostics:{report_id}")
    report = DiagnosticReportRequest(
        report_id=report_id,
        model=row.model,
        firmware=row.firmware,
        app_version=row.app_version,
        category=row.category,
        **payload,
    )
    metadata = facts(
        {
            "Report ID": report_id,
            "Received": stamp(row.received_at),
            "Expires": stamp(row.expires_at),
            "Model": report.model,
            "Firmware": report.firmware,
            "App version": report.app_version,
            "Android": report.android_version,
            "Category": report.category.title(),
            "Contact email": report.contact_email or "Not provided",
        }
    )
    events = table(
        ("Stage", "Outcome", "Elapsed (ms)"),
        [(event.stage, event.outcome, event.elapsed_ms) for event in report.events],
        "No events were submitted.",
    )
    return html_page(
        "Diagnostic report",
        f'{metadata}<h2>Description</h2><p class="description">{escape(report.description)}</p>'
        f"<h2>Events</h2>{events}",
    )
