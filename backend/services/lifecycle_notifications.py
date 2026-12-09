"""Recipient-scoped lifecycle notifications shared by UI and CMDB workflows."""

from __future__ import annotations

import hashlib
import json
import secrets
from datetime import UTC, datetime

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from backend.core.config import SMTP_FROM, SMTP_HOST
from backend.core.util import now
from backend.db.models import (
    Asset,
    AssetLifecycleEvent,
    CMDBSyncEvent,
    LifecycleNotification,
    LifecycleNotificationAttempt,
    User,
)


def create_lifecycle_notifications(
    session: Session,
    *,
    event: AssetLifecycleEvent,
    asset: Asset,
    smtp_configured: bool,
) -> list[LifecycleNotification]:
    recipients = list(
        session.scalars(
            select(User.email).where(
                User.active.is_(True), User.role.in_(("admin", "security_admin"))
            )
        ).all()
    )
    if asset.assigned_owner_user_id is not None:
        owner_email = session.scalar(
            select(User.email).where(
                User.id == asset.assigned_owner_user_id,
                User.active.is_(True),
                User.role == "application_owner",
            )
        )
        if owner_email:
            recipients.append(owner_email)
    unique_recipients: list[str | None] = list(sorted(set(recipients)))
    existing_recipients = set(
        session.scalars(
            select(LifecycleNotification.recipient).where(
                LifecycleNotification.event_id == event.id
            )
        ).all()
    )
    if not unique_recipients and not existing_recipients:
        unique_recipients.append(None)
    unique_recipients = [
        recipient for recipient in unique_recipients if recipient not in existing_recipients
    ]
    rows = [
        LifecycleNotification(
            id=secrets.token_urlsafe(18),
            event_id=event.id,
            asset_id=asset.id,
            recipient=recipient,
            status=(
                "no_recipient"
                if recipient is None
                else "queued"
                if smtp_configured
                else "awaiting_configuration"
            ),
            created_at=event.created_at,
        )
        for recipient in unique_recipients
    ]
    session.add_all(rows)
    session.flush()
    return rows


def record_lifecycle_event(
    session: Session,
    *,
    asset: Asset,
    action: str,
    source_system: str,
    previous_status: str,
    new_status: str,
    reason: str,
    idempotency_key: str,
    actor_id: int | None = None,
    correlation_id: str | None = None,
    created_at: str | None = None,
) -> tuple[AssetLifecycleEvent, list[LifecycleNotification]]:
    """Persist one idempotent lifecycle event and its recipient outbox rows."""
    existing = session.scalar(
        select(AssetLifecycleEvent).where(
            AssetLifecycleEvent.asset_id == asset.id,
            AssetLifecycleEvent.idempotency_key == idempotency_key,
        )
    )
    if existing is not None:
        return existing, []
    event_time = created_at or now()
    correlation = (
        correlation_id
        or f"sam:lifecycle:{hashlib.sha256(idempotency_key.encode()).hexdigest()[:40]}"
    )
    event = AssetLifecycleEvent(
        id=secrets.token_urlsafe(18),
        asset_id=asset.id,
        action=action,
        source_system=source_system,
        previous_status=previous_status,
        new_status=new_status,
        reason=reason,
        actor_id=actor_id,
        idempotency_key=idempotency_key,
        correlation_id=correlation,
        created_at=event_time,
    )
    session.add(event)
    session.flush()
    notifications = create_lifecycle_notifications(
        session,
        event=event,
        asset=asset,
        smtp_configured=bool(SMTP_HOST and SMTP_FROM),
    )
    queued_ids = [row.id for row in notifications if row.status == "queued"]
    if queued_ids:
        pending = session.info.setdefault("lifecycle_notification_ids", [])
        pending.extend(queued_ids)
    return event, notifications


def list_lifecycle_notifications(
    session: Session,
    *,
    limit: int = 50,
    offset: int = 0,
    status: str | None = None,
    cmdb_status: str | None = None,
    action: str | None = None,
    source_system: str | None = None,
    query: str | None = None,
    since: str | None = None,
    until: str | None = None,
    owner_id: int | None = None,
    owner_email: str | None = None,
) -> dict:
    """Return a paginated, filterable delivery view with append-only attempt history."""
    statement = (
        select(LifecycleNotification, AssetLifecycleEvent, Asset)
        .join(AssetLifecycleEvent, LifecycleNotification.event_id == AssetLifecycleEvent.id)
        .join(Asset, LifecycleNotification.asset_id == Asset.id)
    )
    filters = []
    if status:
        filters.append(LifecycleNotification.status == status)
    if action:
        filters.append(AssetLifecycleEvent.action == action)
    if source_system:
        filters.append(AssetLifecycleEvent.source_system == source_system)
    if cmdb_status == "none":
        filters.append(
            ~select(CMDBSyncEvent.id)
            .where(CMDBSyncEvent.correlation_id == AssetLifecycleEvent.correlation_id)
            .exists()
        )
    elif cmdb_status:
        filters.append(
            select(CMDBSyncEvent.id)
            .where(
                CMDBSyncEvent.correlation_id == AssetLifecycleEvent.correlation_id,
                CMDBSyncEvent.status == cmdb_status,
            )
            .exists()
        )
    if since:
        filters.append(LifecycleNotification.created_at >= since)
    if until:
        filters.append(LifecycleNotification.created_at <= until)
    if owner_id is not None:
        filters.append(Asset.assigned_owner_user_id == owner_id)
    if owner_email is not None:
        filters.append(LifecycleNotification.recipient == owner_email)
    if query:
        pattern = f"%{query}%"
        filters.append(
            or_(
                Asset.id.ilike(pattern),
                Asset.name.ilike(pattern),
                AssetLifecycleEvent.reason.ilike(pattern),
                AssetLifecycleEvent.source_system.ilike(pattern),
                LifecycleNotification.recipient.ilike(pattern),
            )
        )
    if filters:
        statement = statement.where(*filters)
    count_statement = select(func.count()).select_from(statement.order_by(None).subquery())
    total = int(session.scalar(count_statement) or 0)
    rows = session.execute(
        statement.order_by(LifecycleNotification.created_at.desc(), LifecycleNotification.id)
        .limit(limit)
        .offset(offset)
    ).all()
    notification_ids = [row[0].id for row in rows]
    attempt_rows = (
        session.scalars(
            select(LifecycleNotificationAttempt)
            .where(LifecycleNotificationAttempt.notification_id.in_(notification_ids))
            .order_by(
                LifecycleNotificationAttempt.notification_id,
                LifecycleNotificationAttempt.attempt_number,
            )
        ).all()
        if notification_ids
        else []
    )
    correlation_ids = [
        event.correlation_id for _notification, event, _asset in rows if event.correlation_id
    ]
    cmdb_rows = (
        session.scalars(
            select(CMDBSyncEvent)
            .where(CMDBSyncEvent.correlation_id.in_(correlation_ids))
            .order_by(CMDBSyncEvent.created_at.desc(), CMDBSyncEvent.id)
        ).all()
        if correlation_ids
        else []
    )
    cmdb_by_correlation: dict[str, CMDBSyncEvent] = {}
    for cmdb_row in cmdb_rows:
        cmdb_by_correlation.setdefault(cmdb_row.correlation_id, cmdb_row)
    actor_ids = [
        event.actor_id for _notification, event, _asset in rows if event.actor_id is not None
    ]
    actors = session.scalars(select(User).where(User.id.in_(actor_ids))).all() if actor_ids else []
    actor_emails = {actor.id: actor.email for actor in actors}
    attempts_by_notification: dict[str, list[LifecycleNotificationAttempt]] = {}
    for attempt in attempt_rows:
        attempts_by_notification.setdefault(attempt.notification_id, []).append(attempt)
    items = []
    for notification, event, asset in rows:
        attempts = attempts_by_notification.get(notification.id, [])
        provider_reference = next(
            (
                attempt.provider_reference
                for attempt in reversed(attempts)
                if attempt.provider_reference
            ),
            None,
        )
        cmdb_event = cmdb_by_correlation.get(event.correlation_id or "")
        try:
            attributes = json.loads(asset.attributes or "{}")
        except (TypeError, ValueError):
            attributes = {}
        business_service = attributes.get("business_service") or attributes.get("service_name")
        items.append(
            {
                "id": notification.id,
                "event_id": event.id,
                "asset_id": asset.id,
                "asset_name": asset.name,
                "asset_kind": asset.kind,
                "asset_owner": asset.owner,
                "business_service": business_service,
                "event_action": event.action,
                "actor_id": event.actor_id,
                "actor_email": actor_emails.get(event.actor_id),
                "previous_status": event.previous_status,
                "new_status": event.new_status,
                "reason": event.reason,
                "idempotency_key": event.idempotency_key,
                "source_system": event.source_system,
                "correlation_id": event.correlation_id,
                "recipient": notification.recipient,
                "status": notification.status,
                "attempt_count": notification.attempt_count,
                "last_attempt_at": notification.last_attempt_at,
                "next_retry_at": notification.next_retry_at,
                "last_error": notification.last_error,
                "provider_reference": provider_reference,
                "cmdb_sync_event_id": cmdb_event.id if cmdb_event else None,
                "cmdb_provider": cmdb_event.provider if cmdb_event else None,
                "cmdb_sync_status": cmdb_event.status if cmdb_event else None,
                "cmdb_external_reference": (
                    (cmdb_event.provider_reference or cmdb_event.external_id)
                    if cmdb_event
                    else None
                ),
                "cmdb_last_error": cmdb_event.last_error if cmdb_event else None,
                "sent_at": notification.sent_at,
                "acknowledged_by": notification.acknowledged_by,
                "acknowledged_at": notification.acknowledged_at,
                "created_at": notification.created_at,
                "attempts": [
                    {
                        "id": attempt.id,
                        "attempt_number": attempt.attempt_number,
                        "status": attempt.status,
                        "attempted_at": attempt.attempted_at,
                        "completed_at": attempt.completed_at,
                        "error": attempt.error,
                        "provider_reference": attempt.provider_reference,
                    }
                    for attempt in attempts
                ],
            }
        )
    return {"items": items, "total": total, "limit": limit, "offset": offset}


def utc_now() -> str:
    return datetime.now(UTC).isoformat()
