from __future__ import annotations

from datetime import UTC, datetime
from html import escape
from secrets import compare_digest
from typing import Annotated, get_args
from urllib.parse import urlencode
from uuid import UUID

from fastapi import APIRouter, Depends, Form, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.security import HTTPBasic
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.security import now_ms
from app.crypto import email_aad
from app.db.models import Account, Delivery, DiagnosticReport, HealthRecord, WaitlistEntry
from app.diagnostics import Category, DiagnosticReportRequest
from app.state import AppRuntime, get_db_session, get_runtime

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
<a href="/admin">Overview</a><a href="/admin/reports">Report inbox</a><a href="/admin/waitlist">Waitlist</a></nav></header>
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


@router.get("", response_class=HTMLResponse)
async def overview(
    session: AsyncSession = Depends(get_db_session),
    runtime: AppRuntime = Depends(get_runtime),
) -> HTMLResponse:
    ts = now_ms()
    account_count, new_accounts = (
        await session.execute(
            select(
                func.count(Account.id),
                func.count(Account.id).filter(Account.created_at >= ts - DAY_MS),
            )
        )
    ).one()
    active_records = HealthRecord.expires_at >= ts
    record_count = int(await session.scalar(select(func.count()).where(active_records)) or 0)
    report_count = int(
        await session.scalar(select(func.count()).where(DiagnosticReport.expires_at >= ts)) or 0
    )
    waitlist_count = int(await session.scalar(select(func.count(WaitlistEntry.id))) or 0)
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
    capacity = runtime.settings.max_records_per_account
    account_limit = runtime.settings.max_total_accounts
    account_display = (
        f"{account_count:,} / {account_limit:,}" if account_limit else f"{account_count:,}"
    )
    maintenance_active = runtime.is_maintenance_mode()
    maintenance_msg = runtime.maintenance_message()
    summary = facts(
        {
            "Current accounts": account_display,
            "New accounts (24 hours)": f"{new_accounts:,}",
            "Waitlist signups": f"{waitlist_count:,}",
            "Cloud maintenance mode": "ENABLED" if maintenance_active else "Off",
            "Accounts that synced (7 days)": f"{sync_accounts:,}",
            "Sync deliveries (7 days)": f"{deliveries:,}",
            "Unexpired records": f"{record_count:,}",
            "Record limit per account": f"{capacity:,}",
            "Unexpired reports": f"{report_count:,}",
        }
    )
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
    sync_table = table(
        ("Mode", "Deliveries", "Records received"),
        [tuple(row) for row in modes],
        "No sync deliveries in the past 7 days.",
    )
    return html_page(
        "Maintenance overview",
        f"{summary}{maintenance_form}<section><h2>Syncs by mode (7 days)</h2>{sync_table}</section>",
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
    table_rows = []
    for entry in rows:
        email_text = "(encrypted)"
        if entry.email_encrypted:
            if runtime.cipher.enabled and entry.email_encrypted.startswith("enc:v1:"):
                try:
                    email_text = runtime.cipher.decrypt_text(
                        entry.email_encrypted, aad=email_aad(f"waitlist:{entry.email_hash}")
                    )
                except Exception:
                    email_text = "(decrypt failed)"
            else:
                email_text = entry.email_encrypted
        table_rows.append((entry.id, email_text, entry.locale, stamp(entry.created_at)))
    return html_page(
        f"Waitlist ({len(rows)})",
        table(("ID", "Email", "Locale", "Signed up"), table_rows, "No waitlist entries yet."),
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
