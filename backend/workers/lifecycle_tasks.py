from __future__ import annotations

import secrets
from datetime import UTC, datetime, timedelta

from celery.utils.log import get_task_logger
from sqlalchemy import or_, select

from backend.core.database import SessionLocal
from backend.core.util import now
from backend.db.models import (
    Asset,
    AssetLifecycleEvent,
    LifecycleNotification,
    LifecycleNotificationAttempt,
)
from backend.integrations.email import EmailDeliveryNotConfigured, send_lifecycle_alert
from backend.services.audit import record_event
from backend.workers.celery_app import celery_app

logger = get_task_logger(__name__)


@celery_app.task(bind=True, name="sam.deliver_lifecycle_notification", max_retries=4)
def deliver_lifecycle_notification(self, notification_id: str) -> dict[str, str]:
    attempted_at = now()
    with SessionLocal() as session:
        notification = session.scalar(
            select(LifecycleNotification)
            .where(LifecycleNotification.id == notification_id)
            .with_for_update()
        )
        if notification is None:
            return {"status": "missing"}
        if notification.status in {"sent", "no_recipient", "awaiting_configuration"}:
            return {"status": "skipped"}
        if notification.status == "running":
            return {"status": "already_running"}
        if notification.recipient is None:
            notification.status = "no_recipient"
            record_event(
                session,
                None,
                "lifecycle_notification.no_recipient",
                "lifecycle_notification",
                notification.id,
                {"event_id": notification.event_id},
            )
            session.commit()
            return {"status": "no_recipient"}
        event = session.get(AssetLifecycleEvent, notification.event_id)
        asset = session.get(Asset, notification.asset_id)
        if event is None or asset is None:
            notification.status = "failed"
            notification.last_error = "Lifecycle event or asset record is missing"
            record_event(
                session,
                None,
                "lifecycle_notification.failed",
                "lifecycle_notification",
                notification.id,
                {"error": notification.last_error},
            )
            session.commit()
            return {"status": "failed"}

        notification.status = "running"
        notification.attempt_count += 1
        notification.last_attempt_at = attempted_at
        notification.next_retry_at = None
        attempt = LifecycleNotificationAttempt(
            id=secrets.token_urlsafe(18),
            notification_id=notification.id,
            attempt_number=notification.attempt_count,
            status="running",
            attempted_at=attempted_at,
        )
        session.add(attempt)
        record_event(
            session,
            None,
            "lifecycle_notification.attempt_started",
            "lifecycle_notification",
            notification.id,
            {"attempt_number": notification.attempt_count, "event_id": event.id},
        )
        session.commit()
        event_action = event.action
        source_system = event.source_system
        asset_name = asset.name
        asset_id = asset.id
        prior_status = event.previous_status
        new_status = event.new_status
        reason = event.reason
        recipient = notification.recipient
        attempt_id = attempt.id

    try:
        send_lifecycle_alert(
            recipient,
            f"SAM asset {event_action}: {asset_name}",
            f"Asset: {asset_name} ({asset_id})\nAction: {event_action}\n"
            f"Source: {source_system}\nStatus: {prior_status} → {new_status}\n"
            f"Reason: {reason}\nRecorded: {attempted_at}",
        )
    except EmailDeliveryNotConfigured:
        with SessionLocal() as session:
            notification = session.get(LifecycleNotification, notification_id)
            delivery_attempt = session.get(LifecycleNotificationAttempt, attempt_id)
            if notification and delivery_attempt:
                notification.status = "awaiting_configuration"
                notification.last_error = "SMTP delivery is not configured"
                notification.next_retry_at = None
                delivery_attempt.status = "awaiting_configuration"
                delivery_attempt.error = notification.last_error
                delivery_attempt.completed_at = now()
                record_event(
                    session,
                    None,
                    "lifecycle_notification.awaiting_configuration",
                    "lifecycle_notification",
                    notification_id,
                    {"attempt_number": delivery_attempt.attempt_number},
                )
                session.commit()
        return {"status": "awaiting_configuration"}
    except Exception as error:
        delay = min(300, 15 * (2**self.request.retries))
        next_retry = (datetime.now(UTC) + timedelta(seconds=delay)).isoformat()
        with SessionLocal() as session:
            notification = session.get(LifecycleNotification, notification_id)
            delivery_attempt = session.get(LifecycleNotificationAttempt, attempt_id)
            if notification and delivery_attempt:
                notification.last_error = f"{type(error).__name__}: delivery failed"
                delivery_attempt.status = "failed"
                delivery_attempt.error = notification.last_error
                delivery_attempt.completed_at = now()
                if self.request.retries < self.max_retries:
                    notification.status = "retry_scheduled"
                    notification.next_retry_at = next_retry
                else:
                    notification.status = "dead_letter"
                    notification.next_retry_at = None
                record_event(
                    session,
                    None,
                    "lifecycle_notification.delivery_failed",
                    "lifecycle_notification",
                    notification_id,
                    {
                        "attempt_number": delivery_attempt.attempt_number,
                        "status": notification.status,
                        "error": notification.last_error,
                    },
                )
                session.commit()
        if self.request.retries < self.max_retries:
            try:
                raise self.retry(exc=error, countdown=delay) from error
            except self.MaxRetriesExceededError:
                pass
        logger.exception(
            "lifecycle_notification_delivery_failed",
            extra={"notification_id": notification_id, "attempt": self.request.retries + 1},
        )
        return {"status": "dead_letter"}

    completed_at = now()
    with SessionLocal() as session:
        notification = session.get(LifecycleNotification, notification_id)
        delivery_attempt = session.get(LifecycleNotificationAttempt, attempt_id)
        if notification is None or delivery_attempt is None:
            return {"status": "missing"}
        notification.status = "sent"
        notification.last_error = None
        notification.next_retry_at = None
        notification.sent_at = completed_at
        delivery_attempt.status = "sent"
        delivery_attempt.completed_at = completed_at
        record_event(
            session,
            None,
            "lifecycle_notification.delivered",
            "lifecycle_notification",
            notification_id,
            {"attempt_number": delivery_attempt.attempt_number},
        )
        session.commit()
    return {"status": "sent"}


@celery_app.task(name="sam.recover_lifecycle_notifications")
def recover_lifecycle_notifications() -> dict[str, int]:
    """Requeue due notifications and recover attempts stranded by worker loss."""
    timestamp = now()
    expired_running = (datetime.now(UTC) - timedelta(minutes=10)).isoformat()
    with SessionLocal() as session:
        rows = session.scalars(
            select(LifecycleNotification)
            .where(
                or_(
                    LifecycleNotification.status == "queued",
                    (LifecycleNotification.status == "retry_scheduled")
                    & (LifecycleNotification.next_retry_at <= timestamp),
                    (LifecycleNotification.status == "running")
                    & (LifecycleNotification.last_attempt_at <= expired_running),
                )
            )
            .order_by(LifecycleNotification.created_at, LifecycleNotification.id)
            .limit(100)
        ).all()
        ids = [row.id for row in rows]
        for row in rows:
            if row.status == "running":
                last_attempt = session.scalar(
                    select(LifecycleNotificationAttempt).where(
                        LifecycleNotificationAttempt.notification_id == row.id,
                        LifecycleNotificationAttempt.attempt_number == row.attempt_count,
                    )
                )
                if last_attempt and last_attempt.status == "running":
                    last_attempt.status = "interrupted"
                    last_attempt.error = "Worker lease expired before delivery completion"
                    last_attempt.completed_at = timestamp
                    record_event(
                        session,
                        None,
                        "lifecycle_notification.attempt_interrupted",
                        "lifecycle_notification",
                        row.id,
                        {"attempt_number": last_attempt.attempt_number},
                    )
                row.status = "retry_scheduled"
                row.next_retry_at = timestamp
                row.last_error = "Worker lease expired before delivery completion"
        session.commit()
    for notification_id in ids:
        deliver_lifecycle_notification.delay(notification_id)
    return {"dispatched": len(ids)}
