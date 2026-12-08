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
from backend.db.models import Asset, AssetLifecycleEvent, LifecycleNotification, User
from backend.schemas.lifecycle import LifecycleEventRead, LifecycleTransition
from backend.services.audit import record_event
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
    session.add(event)
    assigned_owner = (
        session.get(User, asset.assigned_owner_user_id) if asset.assigned_owner_user_id else None
    )
    recipient = assigned_owner.email if assigned_owner and assigned_owner.active else None
    delivery_status = (
        "no_recipient"
        if not recipient
        else "queued"
        if SMTP_HOST and SMTP_FROM
        else "awaiting_configuration"
    )
    notification = LifecycleNotification(
        id=secrets.token_urlsafe(18),
        event_id=event.id,
        asset_id=asset.id,
        recipient=recipient,
        status=delivery_status,
        created_at=now,
    )
    session.add(notification)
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
            "notification_id": notification.id,
            "notification_status": delivery_status,
        },
    )
    if delivery_status == "queued":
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
