from __future__ import annotations

from datetime import UTC, datetime

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session, selectinload

from backend.core.database import get_db
from backend.core.security import current_user
from backend.db.models import Asset, AssetLifecycleEvent, Finding, LifecycleNotification
from backend.services.assets import serialize_asset

router = APIRouter(prefix="/owner", tags=["application owner portal"])


def _owned_asset(session: Session, owner_id: int, asset_id: str) -> Asset:
    asset = session.scalar(
        select(Asset)
        .options(selectinload(Asset.findings))
        .where(Asset.id == asset_id, Asset.assigned_owner_user_id == owner_id)
    )
    if asset is None:
        # Same response for missing and unassigned assets prevents asset ID probing.
        raise HTTPException(404, "Assigned asset not found")
    return asset


@router.get("/dashboard")
def owner_dashboard(user=Depends(current_user), session: Session = Depends(get_db)):
    owner_id = user["id"]
    assigned = select(Asset).where(Asset.assigned_owner_user_id == owner_id).subquery()
    asset_count = session.scalar(select(func.count()).select_from(assigned)) or 0
    finding_count = (
        session.scalar(
            select(func.count())
            .select_from(Finding)
            .join(Asset)
            .where(
                Asset.assigned_owner_user_id == owner_id, Finding.state.in_(("Open", "In Progress"))
            )
        )
        or 0
    )
    critical_count = (
        session.scalar(
            select(func.count())
            .select_from(Finding)
            .join(Asset)
            .where(
                Asset.assigned_owner_user_id == owner_id,
                Finding.state.in_(("Open", "In Progress")),
                Finding.severity == "Critical",
            )
        )
        or 0
    )
    rows = session.scalars(
        select(Asset)
        .options(selectinload(Asset.findings))
        .where(Asset.assigned_owner_user_id == owner_id)
        .order_by(Asset.name, Asset.id)
        .limit(100)
    ).all()
    return {
        "assignedAssetCount": asset_count,
        "openFindingCount": finding_count,
        "criticalFindingCount": critical_count,
        "assets": [serialize_asset(row, include_findings=True) for row in rows],
        "readOnly": True,
    }


@router.get("/notifications")
def owner_notifications(
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
    user=Depends(current_user),
    session: Session = Depends(get_db),
):
    rows = session.scalars(
        select(LifecycleNotification)
        .join(Asset, Asset.id == LifecycleNotification.asset_id)
        .where(Asset.assigned_owner_user_id == user["id"])
        .order_by(LifecycleNotification.created_at.desc(), LifecycleNotification.id)
        .limit(limit)
        .offset(offset)
    ).all()
    return {"items": rows, "limit": limit, "offset": offset, "readOnly": True}


@router.get("/assets")
def owner_assets(
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
    user=Depends(current_user),
    session: Session = Depends(get_db),
):
    conditions = Asset.assigned_owner_user_id == user["id"]
    total = session.scalar(select(func.count()).select_from(Asset).where(conditions)) or 0
    assets = session.scalars(
        select(Asset)
        .options(selectinload(Asset.findings))
        .where(conditions)
        .order_by(Asset.name, Asset.id)
        .limit(limit)
        .offset(offset)
    ).all()
    return {
        "items": [serialize_asset(a, include_findings=True) for a in assets],
        "total": total,
        "limit": limit,
        "offset": offset,
        "readOnly": True,
    }


@router.get("/assets/{asset_id}/lifecycle")
def owner_lifecycle(
    asset_id: str,
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
    user=Depends(current_user),
    session: Session = Depends(get_db),
):
    _owned_asset(session, user["id"], asset_id)
    events = session.scalars(
        select(AssetLifecycleEvent)
        .where(AssetLifecycleEvent.asset_id == asset_id)
        .order_by(AssetLifecycleEvent.created_at.desc(), AssetLifecycleEvent.id)
        .limit(limit)
        .offset(offset)
    ).all()
    return {"items": events, "readOnly": True}


@router.get("/assets/{asset_id}/findings")
def owner_findings(
    asset_id: str,
    user=Depends(current_user),
    session: Session = Depends(get_db),
):
    asset = _owned_asset(session, user["id"], asset_id)
    return {
        "items": [
            {
                "id": f.id,
                "title": f.title,
                "severity": f.severity,
                "state": f.state,
                "due_at": f.due_at,
                "cve": f.cve,
            }
            for f in asset.findings
        ],
        "readOnly": True,
    }


@router.get("/assets/{asset_id}/sla")
def owner_sla(
    asset_id: str,
    user=Depends(current_user),
    session: Session = Depends(get_db),
):
    asset = _owned_asset(session, user["id"], asset_id)
    now = datetime.now(UTC)
    items = []
    for finding in asset.findings:
        if finding.state not in {"Open", "In Progress"} or not finding.due_at:
            continue
        try:
            due = datetime.fromisoformat(finding.due_at.replace("Z", "+00:00"))
            if due.tzinfo is None:
                due = due.replace(tzinfo=UTC)
        except ValueError:
            continue
        items.append(
            {
                "findingId": finding.id,
                "dueAt": finding.due_at,
                "daysRemaining": round((due - now).total_seconds() / 86400, 1),
            }
        )
    return {"items": items, "readOnly": True}
