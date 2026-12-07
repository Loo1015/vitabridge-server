from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass

from sqlalchemy import delete, func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.security import now_ms
from app.db.models import (
    Account,
    Delivery,
    DeviceSnapshot,
    DiagnosticReport,
    EmailVerificationCode,
    HealthEvent,
    HealthRecord,
    RefreshToken,
)
from app.db.session import Database

LOG = logging.getLogger("vitabridge.retention")


@dataclass(frozen=True)
class PurgeStats:
    records_deleted: int
    events_deleted: int
    devices_deleted: int
    deliveries_deleted: int
    refresh_tokens_deleted: int
    verification_codes_deleted: int = 0
    diagnostic_reports_deleted: int = 0


async def purge_expired_for_account(
    session: AsyncSession,
    account_id: str,
    cutoff_ms: int | None = None,
) -> tuple[int, int]:
    """Lazily purges expired rows for one account strictly by `expires_at < cutoff_ms`.

    NEVER compares `recorded_at`, so freshly backfilled historical records retain their
    full `BACKFILL_RETENTION_DAYS` lifetime. Caller owns transaction commit.
    """
    ts = now_ms() if cutoff_ms is None else cutoff_ms

    max_expired_event_id = await session.scalar(
        select(func.max(HealthEvent.id)).where(
            HealthEvent.account_id == account_id,
            HealthEvent.expires_at < ts,
        )
    )
    if max_expired_event_id is not None:
        await session.execute(
            update(Account)
            .where(Account.id == account_id)
            .values(
                events_purged_before_id=func.max(
                    Account.events_purged_before_id, max_expired_event_id
                )
            )
        )

    rec_res = await session.execute(
        delete(HealthRecord).where(
            HealthRecord.account_id == account_id,
            HealthRecord.expires_at < ts,
        )
    )
    evt_res = await session.execute(
        delete(HealthEvent).where(
            HealthEvent.account_id == account_id,
            HealthEvent.expires_at < ts,
        )
    )
    await session.execute(
        delete(DeviceSnapshot).where(
            DeviceSnapshot.account_id == account_id,
            DeviceSnapshot.expires_at < ts,
        )
    )
    await session.execute(
        delete(Delivery).where(
            Delivery.account_id == account_id,
            Delivery.expires_at < ts,
        )
    )
    return int(rec_res.rowcount or 0), int(evt_res.rowcount or 0)


async def purge_all_expired(db: Database, cutoff_ms: int | None = None) -> PurgeStats:
    """Global periodic sweep strictly by `expires_at < cutoff_ms` (NEVER `recorded_at`)."""
    ts = now_ms() if cutoff_ms is None else cutoff_ms
    async with db.session_factory() as session:
        async with session.begin():
            expired_event_watermarks = (
                await session.execute(
                    select(HealthEvent.account_id, func.max(HealthEvent.id))
                    .where(HealthEvent.expires_at < ts)
                    .group_by(HealthEvent.account_id)
                )
            ).all()
            for acc_id, max_id in expired_event_watermarks:
                if max_id is not None:
                    await session.execute(
                        update(Account)
                        .where(Account.id == acc_id)
                        .values(
                            events_purged_before_id=func.max(
                                Account.events_purged_before_id, max_id
                            )
                        )
                    )

            rec_res = await session.execute(
                delete(HealthRecord).where(HealthRecord.expires_at < ts)
            )
            evt_res = await session.execute(
                delete(HealthEvent).where(HealthEvent.expires_at < ts)
            )
            dev_res = await session.execute(
                delete(DeviceSnapshot).where(DeviceSnapshot.expires_at < ts)
            )
            del_res = await session.execute(delete(Delivery).where(Delivery.expires_at < ts))
            ref_res = await session.execute(
                delete(RefreshToken).where(RefreshToken.expires_at < ts)
            )
            otp_res = await session.execute(
                delete(EmailVerificationCode).where(EmailVerificationCode.expires_at < ts)
            )
            diag_res = await session.execute(
                delete(DiagnosticReport).where(DiagnosticReport.expires_at < ts)
            )

    stats = PurgeStats(
        records_deleted=int(rec_res.rowcount or 0),
        events_deleted=int(evt_res.rowcount or 0),
        devices_deleted=int(dev_res.rowcount or 0),
        deliveries_deleted=int(del_res.rowcount or 0),
        refresh_tokens_deleted=int(ref_res.rowcount or 0),
        verification_codes_deleted=int(otp_res.rowcount or 0),
        diagnostic_reports_deleted=int(diag_res.rowcount or 0),
    )
    if any(
        (
            stats.records_deleted,
            stats.events_deleted,
            stats.devices_deleted,
            stats.deliveries_deleted,
            stats.refresh_tokens_deleted,
            stats.verification_codes_deleted,
            stats.diagnostic_reports_deleted,
        )
    ):
        LOG.info(
            "Expired rows purged: records=%d events=%d devices=%d deliveries=%d tokens=%d otp=%d diagnostics=%d",
            stats.records_deleted,
            stats.events_deleted,
            stats.devices_deleted,
            stats.deliveries_deleted,
            stats.refresh_tokens_deleted,
            stats.verification_codes_deleted,
            stats.diagnostic_reports_deleted,
        )
    return stats


async def run_retention_loop(db: Database, interval_minutes: int, stop_event: asyncio.Event) -> None:
    interval_sec = max(60, interval_minutes * 60)
    while not stop_event.is_set():
        try:
            await purge_all_expired(db)
        except Exception:
            LOG.exception("Periodic TTL purge failed")
        try:
            await asyncio.wait_for(stop_event.wait(), timeout=interval_sec)
        except TimeoutError:
            continue
