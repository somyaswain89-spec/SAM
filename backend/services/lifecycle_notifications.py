"""Recipient-scoped lifecycle notifications shared by UI and CMDB workflows."""

from __future__ import annotations

import secrets

from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.db.models import Asset, AssetLifecycleEvent, LifecycleNotification, User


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
    if not unique_recipients:
        unique_recipients.append(None)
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
