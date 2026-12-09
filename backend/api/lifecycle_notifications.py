from __future__ import annotations

from datetime import UTC, datetime

from fastapi import APIRouter, BackgroundTasks, Depends, Header, HTTPException, Query
from sqlalchemy.orm import Session

from backend.core.config import SMTP_FROM, SMTP_HOST
from backend.core.database import get_db
from backend.core.security import require_roles
from backend.core.util import now
from backend.db.models import LifecycleNotification
from backend.schemas.lifecycle_notifications import (
    LifecycleNotificationPage,
    NotificationAcknowledged,
    NotificationRetryQueued,
)
from backend.services.audit import record_event
from backend.services.idempotency import IdempotencyConflict, execute_idempotently
from backend.services.lifecycle_notifications import list_lifecycle_notifications
from backend.workers.lifecycle_tasks import deliver_lifecycle_notification

router = APIRouter(prefix="/lifecycle-notifications", tags=["lifecycle notifications"])
READERS = ("admin", "security_admin", "analyst")
WRITERS = ("admin", "security_admin")
STATUSES = {
    "queued",
    "running",
    "sent",
    "awaiting_configuration",
    "retry_scheduled",
    "failed",
    "dead_letter",
    "no_recipient",
}
CMDB_STATUSES = {
    "queued",
    "running",
    "succeeded",
    "awaiting_configuration",
    "retry_scheduled",
    "failed",
    "dead_letter",
    "conflict",
    "none",
}
EVENT_ACTIONS = {"create", "created", "onboard", "decommission"}


def _utc_iso(value: datetime | None) -> str | None:
    if value is None:
        return None
    normalized = value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)
    return normalized.isoformat()


@router.get("", response_model=LifecycleNotificationPage)
def list_notifications(
    limit: int = Query(50, ge=1, le=100),
    offset: int = Query(0, ge=0),
    status: str | None = Query(None, max_length=32),
    cmdb_status: str | None = Query(None, max_length=32),
    action: str | None = Query(None, max_length=32),
    source_system: str | None = Query(None, max_length=80),
    q: str | None = Query(None, max_length=200),
    since: datetime | None = None,
    until: datetime | None = None,
    user=Depends(require_roles(*READERS)),
    session: Session = Depends(get_db),
):
    if status and status not in STATUSES:
        raise HTTPException(422, "Unsupported notification status")
    if cmdb_status and cmdb_status not in CMDB_STATUSES:
        raise HTTPException(422, "Unsupported CMDB synchronization status")
    if action and action not in EVENT_ACTIONS:
        raise HTTPException(422, "Unsupported lifecycle action")
    if since and until and since > until:
        raise HTTPException(422, "since must be earlier than until")
    return list_lifecycle_notifications(
        session,
        limit=limit,
        offset=offset,
        status=status,
        cmdb_status=cmdb_status,
        action=action,
        source_system=source_system,
        query=q.strip() if q else None,
        since=_utc_iso(since),
        until=_utc_iso(until),
    )


@router.post("/{notification_id}/acknowledge", response_model=NotificationAcknowledged)
def acknowledge_notification(
    notification_id: str,
    idempotency_key: str = Header(
        ...,
        alias="Idempotency-Key",
        min_length=16,
        max_length=128,
        pattern=r"^[A-Za-z0-9._:-]+$",
    ),
    user=Depends(require_roles(*WRITERS)),
    session: Session = Depends(get_db),
):
    notification = session.get(LifecycleNotification, notification_id)
    if notification is None:
        raise HTTPException(404, "Lifecycle notification not found")

    def acknowledge() -> dict:
        row = session.get(LifecycleNotification, notification_id)
        if row is None:
            raise HTTPException(404, "Lifecycle notification not found")
        if row.acknowledged_at is None:
            row.acknowledged_by = int(user["id"])
            row.acknowledged_at = now()
            record_event(
                session,
                user,
                "lifecycle_notification.acknowledge",
                "lifecycle_notification",
                notification_id,
                {"status": row.status},
            )
        return {
            "id": row.id,
            "acknowledged_by": row.acknowledged_by,
            "acknowledged_at": row.acknowledged_at,
            "status": row.status,
        }

    try:
        return execute_idempotently(
            session,
            actor=user,
            operation="lifecycle_notification.acknowledge",
            idempotency_key=idempotency_key,
            request_payload={"notification_id": notification_id},
            response_status=200,
            execute=acknowledge,
        )
    except IdempotencyConflict as exc:
        raise HTTPException(409, str(exc)) from None


@router.post("/{notification_id}/retry", response_model=NotificationRetryQueued)
def retry_notification(
    notification_id: str,
    background_tasks: BackgroundTasks,
    idempotency_key: str = Header(
        ...,
        alias="Idempotency-Key",
        min_length=16,
        max_length=128,
        pattern=r"^[A-Za-z0-9._:-]+$",
    ),
    user=Depends(require_roles(*WRITERS)),
    session: Session = Depends(get_db),
):
    notification = session.get(LifecycleNotification, notification_id)
    if notification is None:
        raise HTTPException(404, "Lifecycle notification not found")
    if notification.status not in {
        "awaiting_configuration",
        "retry_scheduled",
        "failed",
        "dead_letter",
    }:
        raise HTTPException(
            409, "Only notifications awaiting configuration or a retry can be retried"
        )
    if not SMTP_HOST or not SMTP_FROM:
        raise HTTPException(409, "SMTP delivery is not configured; no retry was queued")

    def queue_retry() -> dict:
        row = session.get(LifecycleNotification, notification_id)
        if row is None:
            raise HTTPException(404, "Lifecycle notification not found")
        if row.status not in {"awaiting_configuration", "retry_scheduled", "failed", "dead_letter"}:
            raise HTTPException(409, "Notification is no longer eligible for retry")
        row.status = "queued"
        row.next_retry_at = None
        row.last_error = None
        record_event(
            session,
            user,
            "lifecycle_notification.retry_queued",
            "lifecycle_notification",
            notification_id,
            {"previous_status": notification.status},
        )
        return {"id": row.id, "status": row.status, "queued_at": now()}

    try:
        result = execute_idempotently(
            session,
            actor=user,
            operation="lifecycle_notification.retry",
            idempotency_key=idempotency_key,
            request_payload={"notification_id": notification_id},
            response_status=202,
            execute=queue_retry,
        )
    except IdempotencyConflict as exc:
        raise HTTPException(409, str(exc)) from None
    background_tasks.add_task(deliver_lifecycle_notification.delay, notification_id)
    return result
