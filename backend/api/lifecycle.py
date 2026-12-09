from __future__ import annotations

import secrets
from datetime import UTC, datetime

from fastapi import APIRouter, BackgroundTasks, Depends, Header, HTTPException, Query
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from backend.core.config import SMTP_FROM, SMTP_HOST
from backend.core.database import get_db
from backend.core.security import current_user, require_roles
from backend.db.models import Asset, AssetLifecycleEvent
from backend.schemas.lifecycle import LifecycleEventRead, LifecycleTransition
from backend.services.audit import record_event
from backend.services.cmdb import asset_snapshot, enqueue_asset_event
from backend.services.lifecycle_notifications import create_lifecycle_notifications
from backend.workers.lifecycle_tasks import deliver_lifecycle_notification

router = APIRouter(prefix="/assets", tags=["asset lifecycle"])
WRITERS = ("admin", "security_admin", "analyst")


@router.post("/{asset_id}/lifecycle", response_model=LifecycleEventRead, status_code=201)
def transition_asset(
    asset_id: str,
    body: LifecycleTransition,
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
    previous = session.scalar(
        select(AssetLifecycleEvent).where(
            AssetLifecycleEvent.asset_id == asset_id,
            AssetLifecycleEvent.idempotency_key == idempotency_key,
        )
    )
    if previous:
        if previous.action != body.action or previous.reason != body.reason:
            raise HTTPException(409, "Idempotency key was already used for another transition")
        return previous

    asset = session.scalar(select(Asset).where(Asset.id == asset_id).with_for_update())
    if asset is None:
        raise HTTPException(404, "Asset not found")
    target = "Active" if body.action == "onboard" else "Retired"
    if body.action == "onboard" and asset.status not in {"Pending Verification", "Discovered"}:
        raise HTTPException(409, "Only discovered or pending assets can be onboarded")
    if body.action == "decommission" and asset.status not in {"Active", "Monitored"}:
        raise HTTPException(409, "Only active or monitored assets can be decommissioned")

    now = datetime.now(UTC).isoformat()
    before = asset_snapshot(asset)
    event = AssetLifecycleEvent(
        id=secrets.token_urlsafe(18),
        asset_id=asset_id,
        action=body.action,
        previous_status=asset.status,
        new_status=target,
        reason=body.reason,
        actor_id=user["id"],
        idempotency_key=idempotency_key,
        created_at=now,
    )
    asset.status = target
    asset.updated_at = now
    enqueue_asset_event(
        session,
        asset,
        event_type=f"asset.{body.action}ed" if body.action == "onboard" else "asset.decommissioned",
        actor_id=int(user["id"]),
        before=before,
    )
    session.add(event)
    notifications = create_lifecycle_notifications(
        session,
        event=event,
        asset=asset,
        smtp_configured=bool(SMTP_HOST and SMTP_FROM),
    )
    try:
        session.flush()
    except IntegrityError:
        session.rollback()
        raise HTTPException(409, "A duplicate lifecycle transition was recorded") from None
    record_event(
        session,
        user,
        f"asset.{body.action}",
        "asset",
        asset_id,
        {
            "event_id": event.id,
            "previous_status": event.previous_status,
            "new_status": event.new_status,
            "reason": event.reason,
            "notification_ids": [notification.id for notification in notifications],
            "notification_statuses": [notification.status for notification in notifications],
        },
    )
    for notification in notifications:
        if notification.status == "queued":
            background_tasks.add_task(deliver_lifecycle_notification.delay, notification.id)
    return event


@router.get("/{asset_id}/lifecycle", response_model=list[LifecycleEventRead])
def lifecycle_history(
    asset_id: str,
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
    user=Depends(current_user),
    session: Session = Depends(get_db),
):
    if session.get(Asset, asset_id) is None:
        raise HTTPException(404, "Asset not found")
    return list(
        session.scalars(
            select(AssetLifecycleEvent)
            .where(AssetLifecycleEvent.asset_id == asset_id)
            .order_by(AssetLifecycleEvent.created_at.desc(), AssetLifecycleEvent.id)
            .limit(limit)
            .offset(offset)
        ).all()
    )
