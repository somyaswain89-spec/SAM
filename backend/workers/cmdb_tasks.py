"""Durable CMDB delivery and outbox recovery jobs."""

from __future__ import annotations

import random
from datetime import UTC, datetime, timedelta

from celery.utils.log import get_task_logger
from sqlalchemy import or_, select, update

from backend.core.config import CMDB_PROVIDER, SMTP_FROM, SMTP_HOST
from backend.core.database import SessionLocal
from backend.core.util import now
from backend.db.models import Asset, AssetLifecycleEvent, CMDBSyncEvent
from backend.integrations.base import IntegrationError
from backend.services.audit import record_event
from backend.services.cmdb_sync import process_inbound, process_outbound
from backend.services.lifecycle_notifications import create_lifecycle_notifications
from backend.workers.celery_app import celery_app

logger = get_task_logger(__name__)


def _transient(error: IntegrationError) -> bool:
    return error.status_code is None or error.status_code in {408, 425, 429, 500, 502, 503, 504}


@celery_app.task(name="sam.deliver_cmdb_event", acks_late=True)
def deliver_cmdb_event(event_id: str) -> dict[str, str]:
    session = SessionLocal()
    try:
        event_row = session.get(CMDBSyncEvent, event_id)
        if event_row is None:
            return {"status": "missing"}
        claimed = session.execute(
            update(CMDBSyncEvent)
            .where(
                CMDBSyncEvent.id == event_id,
                CMDBSyncEvent.status.in_(("queued", "retry_scheduled")),
            )
            .values(
                status="running",
                attempt_count=CMDBSyncEvent.attempt_count + 1,
                last_attempt_at=now(),
                updated_at=now(),
                last_error=None,
            )
        )
        if getattr(claimed, "rowcount", 0) != 1:
            session.rollback()
            current = session.get(CMDBSyncEvent, event_id)
            return {"status": current.status if current else "missing"}
        session.commit()
        event_row = session.get(CMDBSyncEvent, event_id)
        if event_row is None:
            return {"status": "missing"}
        try:
            if event_row.provider != CMDB_PROVIDER:
                raise IntegrationError(
                    "CMDB provider is not configured for this event; restore its original provider before retrying"
                )
            if event_row.direction == "outbound":
                external_reference = process_outbound(session, event_row)
                event_row.provider_reference = external_reference
            else:
                imported_asset_id = process_inbound(session, event_row)
                if event_row.event_type in {
                    "asset.decommissioned",
                    "asset.deleted",
                    "asset.reactivated",
                }:
                    lifecycle_event = session.scalar(
                        select(AssetLifecycleEvent).where(
                            AssetLifecycleEvent.idempotency_key == f"cmdb:{event_row.id}"
                        )
                    )
                    imported_asset = session.get(Asset, imported_asset_id)
                    if lifecycle_event and imported_asset:
                        created_notifications = create_lifecycle_notifications(
                            session,
                            event=lifecycle_event,
                            asset=imported_asset,
                            smtp_configured=bool(SMTP_HOST and SMTP_FROM),
                        )
                        session.info["lifecycle_notification_ids"] = [
                            notification.id
                            for notification in created_notifications
                            if notification.status == "queued"
                        ]
            if event_row.status == "running":
                event_row.status = "succeeded"
                event_row.completed_at = now()
            event_row.updated_at = now()
            if event_row.status == "succeeded":
                record_event(
                    session,
                    {"id": event_row.created_by} if event_row.created_by else None,
                    "cmdb.sync.succeeded",
                    "cmdb_sync_event",
                    event_row.id,
                    {
                        "direction": event_row.direction,
                        "provider": event_row.provider,
                        "asset_id": event_row.asset_id,
                        "provider_reference": event_row.provider_reference,
                    },
                )
            session.commit()
            notification_ids = session.info.pop("lifecycle_notification_ids", [])
            for notification_id in notification_ids:
                from backend.workers.lifecycle_tasks import deliver_lifecycle_notification

                deliver_lifecycle_notification.delay(notification_id)
            return {"status": event_row.status}
        except IntegrationError as exc:
            session.rollback()
            current = session.get(CMDBSyncEvent, event_id)
            if current is None:
                return {"status": "missing"}
            current.last_error = str(exc)[:500]
            current.updated_at = now()
            current.completed_at = None
            not_configured = (
                "not configured" in str(exc).lower()
                or "no cmdb provider" in str(exc).lower()
                or "not enabled" in str(exc).lower()
            )
            if not_configured:
                current.status = "awaiting_configuration"
                current.next_attempt_at = None
            elif _transient(exc) and current.attempt_count < current.max_attempts:
                delay = min(3600.0, 2 ** min(current.attempt_count, 10))
                delay += random.SystemRandom().uniform(0.0, max(1.0, delay * 0.2))
                current.status = "retry_scheduled"
                current.next_attempt_at = (datetime.now(UTC) + timedelta(seconds=delay)).isoformat()
            elif current.attempt_count >= current.max_attempts:
                current.status = "dead_letter"
                current.next_attempt_at = None
            else:
                current.status = "failed"
                current.next_attempt_at = None
            record_event(
                session,
                {"id": current.created_by} if current.created_by else None,
                "cmdb.sync.failed",
                "cmdb_sync_event",
                current.id,
                {
                    "direction": current.direction,
                    "provider": current.provider,
                    "status": current.status,
                    "attempt": current.attempt_count,
                },
            )
            session.commit()
            logger.warning(
                "cmdb_sync_event_failed",
                extra={
                    "event_id": current.id,
                    "provider": current.provider,
                    "status": current.status,
                    "error_type": type(exc).__name__,
                },
            )
            return {"status": current.status}
        except Exception as exc:
            session.rollback()
            current = session.get(CMDBSyncEvent, event_id)
            if current is not None:
                current.last_error = "Unexpected CMDB processing error"
                current.status = (
                    "dead_letter" if current.attempt_count >= current.max_attempts else "failed"
                )
                current.completed_at = None
                current.updated_at = now()
                session.commit()
            logger.exception(
                "cmdb_sync_event_unexpected_failure",
                extra={"event_id": event_id, "error_type": type(exc).__name__},
            )
            return {"status": current.status if current else "missing"}
    finally:
        session.close()


@celery_app.task(name="sam.recover_cmdb_outbox")
def recover_cmdb_outbox() -> dict[str, int]:
    """Re-dispatch due events and recover jobs lost after a worker crash."""
    session = SessionLocal()
    try:
        timestamp = now()
        rows = session.scalars(
            select(CMDBSyncEvent)
            .where(
                or_(
                    CMDBSyncEvent.status == "queued",
                    (CMDBSyncEvent.status == "retry_scheduled")
                    & (CMDBSyncEvent.next_attempt_at <= timestamp),
                    (CMDBSyncEvent.status == "running")
                    & (
                        CMDBSyncEvent.last_attempt_at
                        <= (datetime.now(UTC) - timedelta(minutes=10)).isoformat()
                    ),
                )
            )
            .order_by(CMDBSyncEvent.created_at, CMDBSyncEvent.id)
            .limit(100)
        ).all()
        ids = [row.id for row in rows]
        for row in rows:
            if row.status == "running":
                row.status = "retry_scheduled"
                row.next_attempt_at = timestamp
                row.last_error = "Worker did not record completion before its lease expired"
                row.updated_at = timestamp
        session.commit()
        for event_id in ids:
            deliver_cmdb_event.delay(event_id)
        return {"dispatched": len(ids)}
    finally:
        session.close()
