"""Transactional CMDB outbox helpers shared by asset and lifecycle services."""

from __future__ import annotations

import json
import logging
import secrets
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import event
from sqlalchemy.orm import Session as OrmSession

from backend.core.config import CMDB_OUTBOUND_ENABLED, CMDB_PROVIDER
from backend.db.models import Asset, CMDBSyncEvent

logger = logging.getLogger("sam.cmdb")


def asset_snapshot(asset: Asset) -> dict[str, Any]:
    return {
        "id": asset.id,
        "name": asset.name,
        "kind": asset.kind,
        "classification": asset.classification,
        "owner": asset.owner,
        "environment": asset.environment,
        "criticality": asset.criticality,
        "status": asset.status,
        "source": asset.source,
        "source_id": asset.source_id,
        "attributes": json.loads(asset.attributes or "{}"),
    }


def enqueue_asset_event(
    session: OrmSession,
    asset: Asset,
    *,
    event_type: str,
    actor_id: int | None,
    before: dict[str, Any] | None = None,
    correlation_id: str | None = None,
) -> CMDBSyncEvent:
    """Record an outbound event in the same transaction as the SAM asset change."""
    timestamp = datetime.now(UTC).isoformat()
    after = asset_snapshot(asset)
    provider = CMDB_PROVIDER
    status = "queued" if provider != "none" and CMDB_OUTBOUND_ENABLED else "awaiting_configuration"
    event_row = CMDBSyncEvent(
        id=secrets.token_urlsafe(18),
        direction="outbound",
        provider=provider,
        event_type=event_type,
        asset_id=asset.id,
        external_id=asset.source_id,
        idempotency_key=secrets.token_urlsafe(32),
        correlation_id=correlation_id or secrets.token_urlsafe(24),
        source_system="sam",
        payload=json.dumps({"before": before, "asset": after}, sort_keys=True),
        status=status,
        max_attempts=8,
        created_by=actor_id,
        created_at=timestamp,
        updated_at=timestamp,
    )
    session.add(event_row)
    session.flush()
    if status == "queued":
        session.info.setdefault("cmdb_outbox_ids", []).append(event_row.id)
    return event_row


@event.listens_for(OrmSession, "after_commit")
def _dispatch_cmdb_outbox(session: OrmSession) -> None:
    """Best-effort fast dispatch; the scheduled outbox poll recovers queue outages."""
    event_ids = session.info.pop("cmdb_outbox_ids", [])
    if not event_ids:
        return
    try:
        from backend.workers.cmdb_tasks import deliver_cmdb_event

        for event_id in event_ids:
            try:
                deliver_cmdb_event.delay(event_id)
            except Exception as exc:  # Durable row remains queued for the recovery poll.
                logger.warning(
                    "cmdb_outbox_dispatch_failed",
                    extra={"event_id": event_id, "error_type": type(exc).__name__},
                )
    except Exception as exc:
        logger.warning(
            "cmdb_outbox_dispatch_unavailable",
            extra={"error_type": type(exc).__name__},
        )
