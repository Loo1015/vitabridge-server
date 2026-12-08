from __future__ import annotations

from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from fastapi import HTTPException, status
from sqlalchemy import delete, func, select, tuple_, update
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.security import now_ms
from app.config import Settings
from app.crypto import PayloadCipher, device_aad, event_aad, record_aad
from app.db.models import Account, Delivery, DeviceSnapshot, HealthEvent, HealthRecord
from app.ingest.schemas import (
    IngestRequest,
    IngestResponse,
    parse_iso_to_epoch_ms,
    sanitize_payload,
)
from app.tasks.retention import purge_expired_for_account

MS_PER_DAY = 86_400_000


async def process_ingest(
    *,
    session: AsyncSession,
    settings: Settings,
    cipher: PayloadCipher,
    account_id: str,
    body: IngestRequest,
    clock_ms: int | None = None,
) -> IngestResponse:
    total_items = len(body.records) + len(body.deletions) + len(body.events)
    if total_items > settings.max_ingest_items:
        raise HTTPException(
            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
            detail={
                "code": "batch_too_large",
                "detail": (
                    f"Batch contains {total_items} items, exceeding limit of "
                    f"{settings.max_ingest_items} per request."
                ),
                "max_items": settings.max_ingest_items,
            },
        )

    ts = now_ms() if clock_ms is None else clock_ms
    ttl_days = (
        settings.retention_days if body.mode == "live" else settings.backfill_retention_days
    )
    expires_at = ts + ttl_days * MS_PER_DAY

    async with session.begin():
        # 1. Delivery-level idempotency check.
        existing_delivery = await session.scalar(
            select(Delivery.delivery_id).where(
                Delivery.account_id == account_id,
                Delivery.delivery_id == body.delivery_id,
            )
        )
        if existing_delivery is not None:
            active_count = int(
                await session.scalar(
                    select(func.count(HealthRecord.record_key)).where(
                        HealthRecord.account_id == account_id,
                        HealthRecord.expires_at >= ts,
                    )
                )
                or 0
            )
            return IngestResponse(
                delivery_id=body.delivery_id,
                mode=body.mode,
                deduplicated=True,
                accepted_records=0,
                deleted_records=0,
                accepted_events=0,
                ignored_events=0,
                updated_devices=0,
                retention_days=ttl_days,
                active_record_count=active_count,
                max_records_per_account=settings.max_records_per_account,
            )

        # 2. Lazy purge expired rows strictly by `expires_at < ts` before quota calculation.
        await purge_expired_for_account(session, account_id, cutoff_ms=ts)

        # 3. Update account timezone when client supplies a valid IANA zone.
        if body.timezone:
            tz_clean = body.timezone.strip()
            try:
                ZoneInfo(tz_clean)
                await session.execute(
                    update(Account)
                    .where(Account.id == account_id)
                    .values(timezone=tz_clean, updated_at=ts)
                )
            except ZoneInfoNotFoundError:
                pass

        # 4. Apply deletions first so replaced keys free quota inside the same batch.
        deleted_count = 0
        for item in body.deletions:
            stmt = delete(HealthRecord).where(
                HealthRecord.account_id == account_id,
                HealthRecord.record_key == item.record_key.strip(),
            )
            if item.record_type is not None:
                stmt = stmt.where(HealthRecord.record_type == item.record_type)
            res = await session.execute(stmt)
            deleted_count += int(res.rowcount or 0)

        # 5. Deduplicate within the incoming batch by (record_type, record_key) — last write wins.
        deduped_records: dict[tuple[str, str], dict[str, object]] = {}
        for rec in body.records:
            clean_payload = sanitize_payload(rec.payload, record_type=rec.record_type)
            if not isinstance(clean_payload, dict):
                clean_payload = {}
            clean_payload["recorded_at"] = rec.recorded_at
            clean_payload["local_date"] = rec.local_date
            encoded = cipher.encode(clean_payload, record_aad(account_id, rec.record_type))
            deduped_records[(rec.record_type, rec.record_key)] = {
                "account_id": account_id,
                "record_type": rec.record_type,
                "record_key": rec.record_key,
                "local_date": rec.local_date,
                "recorded_at": parse_iso_to_epoch_ms(rec.recorded_at),
                "expires_at": expires_at,
                "updated_at": ts,
                "payload_json": encoded,
            }

        # 6. Per-account unexpired record cap (count only genuinely new keys).
        current_count = int(
            await session.scalar(
                select(func.count(HealthRecord.record_key)).where(
                    HealthRecord.account_id == account_id,
                    HealthRecord.expires_at >= ts,
                )
            )
            or 0
        )
        if deduped_records:
            keys_list = list(deduped_records.keys())
            existing_hits = 0
            # SQLite parameter cap safety: probe in chunks of 200 pairs (400 bind vars).
            for offset in range(0, len(keys_list), 200):
                chunk = keys_list[offset : offset + 200]
                hits = await session.scalar(
                    select(func.count(HealthRecord.record_key)).where(
                        HealthRecord.account_id == account_id,
                        tuple_(HealthRecord.record_type, HealthRecord.record_key).in_(chunk),
                    )
                )
                existing_hits += int(hits or 0)
            net_new = len(deduped_records) - existing_hits
            if current_count + net_new > settings.max_records_per_account:
                raise HTTPException(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    detail={
                        "code": "account_quota_exceeded",
                        "detail": (
                            f"Unexpired record limit ({settings.max_records_per_account}) exceeded "
                            f"(current={current_count}, new={net_new}). Clear cloud data or wait "
                            "for older records to expire."
                        ),
                        "current_records": current_count,
                        "max_records": settings.max_records_per_account,
                    },
                )

            if settings.max_storage_bytes_per_account > 0:
                current_bytes = int(
                    await session.scalar(
                        select(func.coalesce(func.sum(func.length(HealthRecord.payload_json)), 0)).where(
                            HealthRecord.account_id == account_id,
                            HealthRecord.expires_at >= ts,
                        )
                    )
                    or 0
                )
                incoming_bytes = sum(len(str(row["payload_json"])) for row in deduped_records.values())
                if current_bytes + incoming_bytes > settings.max_storage_bytes_per_account:
                    raise HTTPException(
                        status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                        detail={
                            "code": "account_storage_quota_exceeded",
                            "detail": (
                                f"Account cloud cache storage limit ({settings.max_storage_bytes_per_account} bytes) "
                                "exceeded. Clear cloud data or wait for older records to expire."
                            ),
                            "current_bytes": current_bytes,
                            "max_bytes": settings.max_storage_bytes_per_account,
                        },
                    )

            # 7. Batch UPSERT preserving MAX(old expires_at, new expires_at) so a 7-day
            #    backfill NEVER shortens an existing 30-day live hot-cache record.
            rows = list(deduped_records.values())
            for offset in range(0, len(rows), 100):
                batch_rows = rows[offset : offset + 100]
                insert_stmt = sqlite_insert(HealthRecord).values(batch_rows)
                upsert_stmt = insert_stmt.on_conflict_do_update(
                    index_elements=["account_id", "record_type", "record_key"],
                    set_={
                        "local_date": insert_stmt.excluded.local_date,
                        "recorded_at": insert_stmt.excluded.recorded_at,
                        "updated_at": insert_stmt.excluded.updated_at,
                        "payload_json": insert_stmt.excluded.payload_json,
                        "expires_at": func.max(
                            HealthRecord.expires_at, insert_stmt.excluded.expires_at
                        ),
                    },
                )
                await session.execute(upsert_stmt)
            current_count += net_new

        # 8. Events: SILENT BACKFILL — `mode=backfill` MUST NEVER write to health_events.
        accepted_events = 0
        ignored_events = 0
        if body.mode == "backfill":
            ignored_events = len(body.events)
        elif body.events:
            event_expires = ts + settings.retention_days * MS_PER_DAY
            for ev in body.events:
                clean_ev = sanitize_payload(ev.payload)
                if not isinstance(clean_ev, dict):
                    clean_ev = {}
                envelope_obj: dict[str, object] = {
                    "occurred_at": ev.occurred_at,
                    "local_date": ev.local_date,
                    "payload": clean_ev,
                }
                if ev.device is not None:
                    clean_dev = sanitize_payload(ev.device)
                    if isinstance(clean_dev, dict):
                        envelope_obj["device"] = clean_dev
                encoded_ev = cipher.encode(envelope_obj, event_aad(account_id, ev.event_type))
                ev_stmt = (
                    sqlite_insert(HealthEvent)
                    .values(
                        account_id=account_id,
                        client_event_id=ev.client_event_id.strip(),
                        event_type=ev.event_type,
                        local_date=ev.local_date,
                        occurred_at=parse_iso_to_epoch_ms(ev.occurred_at),
                        expires_at=event_expires,
                        created_at=ts,
                        payload_json=encoded_ev,
                    )
                    .on_conflict_do_nothing(index_elements=["account_id", "client_event_id"])
                )
                ev_res = await session.execute(ev_stmt)
                accepted_events += int(ev_res.rowcount or 0)

        # 9. Device snapshots (keyed by truncated address_hash; payload encrypted in 1A).
        updated_devices = 0
        if body.devices:
            dev_expires = ts + settings.retention_days * MS_PER_DAY
            for dev in body.devices:
                dev_payload = {
                    "device_key": dev.device_key,
                    "name": dev.name,
                    "type": dev.type,
                    "battery_percent": dev.battery_percent,
                    "state": dev.state,
                    "updated_at_ms": ts,
                }
                encoded_dev = cipher.encode(dev_payload, device_aad(account_id))
                dev_stmt = sqlite_insert(DeviceSnapshot).values(
                    account_id=account_id,
                    device_key=dev.device_key.strip(),
                    updated_at=ts,
                    expires_at=dev_expires,
                    payload_json=encoded_dev,
                )
                await session.execute(
                    dev_stmt.on_conflict_do_update(
                        index_elements=["account_id", "device_key"],
                        set_={
                            "updated_at": dev_stmt.excluded.updated_at,
                            "expires_at": func.max(
                                DeviceSnapshot.expires_at, dev_stmt.excluded.expires_at
                            ),
                            "payload_json": dev_stmt.excluded.payload_json,
                        },
                    )
                )
                updated_devices += 1

        # 10. Persist delivery idempotency receipt.
        delivery_ttl = ts + max(settings.retention_days, settings.backfill_retention_days) * MS_PER_DAY
        session.add(
            Delivery(
                account_id=account_id,
                delivery_id=body.delivery_id.strip(),
                mode=body.mode,
                record_count=len(deduped_records),
                received_at=ts,
                expires_at=delivery_ttl,
            )
        )

    return IngestResponse(
        delivery_id=body.delivery_id,
        mode=body.mode,
        deduplicated=False,
        accepted_records=len(deduped_records),
        deleted_records=deleted_count,
        accepted_events=accepted_events,
        ignored_events=ignored_events,
        updated_devices=updated_devices,
        retention_days=ttl_days,
        active_record_count=current_count,
        max_records_per_account=settings.max_records_per_account,
    )
