from datetime import UTC, datetime

from celery.utils.log import get_task_logger

from backend.core.database import SessionLocal
from backend.db.models import Asset, AssetLifecycleEvent, LifecycleNotification
from backend.integrations.email import EmailDeliveryNotConfigured, send_lifecycle_alert
from backend.workers.celery_app import celery_app

logger = get_task_logger(__name__)


@celery_app.task(bind=True, name="sam.deliver_lifecycle_notification", max_retries=4)
def deliver_lifecycle_notification(self, notification_id: str) -> dict[str, str]:
    with SessionLocal() as session:
        notification = session.get(LifecycleNotification, notification_id)
        if notification is None or notification.status in {
            "sent",
            "no_recipient",
            "awaiting_configuration",
        }:
            return {"status": "skipped"}
        event = session.get(AssetLifecycleEvent, notification.event_id)
        asset = session.get(Asset, notification.asset_id)
        if event is None or asset is None or notification.recipient is None:
            notification.status = "no_recipient"
            session.commit()
            return {"status": "no_recipient"}
        notification.attempt_count += 1
        session.commit()
        try:
            send_lifecycle_alert(
                notification.recipient,
                f"SAM asset {event.action}: {asset.name}",
                f"Asset: {asset.name} ({asset.id})\nAction: {event.action}\n"
                f"Status: {event.previous_status} → {event.new_status}\n"
                f"Reason: {event.reason}\nRecorded: {event.created_at}",
            )
        except EmailDeliveryNotConfigured:
            notification.status = "awaiting_configuration"
            notification.last_error = "SMTP delivery is not configured"
            session.commit()
            return {"status": notification.status}
        except Exception as error:
            notification.status = "queued"
            notification.last_error = type(error).__name__
            session.commit()
            if self.request.retries < self.max_retries:
                raise self.retry(
                    exc=error, countdown=min(300, 15 * (2**self.request.retries))
                ) from error
            notification.status = "failed"
            session.commit()
            logger.exception("Lifecycle notification delivery exhausted retries")
            return {"status": "failed"}
        notification.status = "sent"
        notification.last_error = None
        notification.sent_at = datetime.now(UTC).isoformat()
        session.commit()
        return {"status": "sent"}
