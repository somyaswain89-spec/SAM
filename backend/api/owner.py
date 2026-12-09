from __future__ import annotations

from datetime import UTC, datetime

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session, selectinload

from backend.core.database import get_db
from backend.core.security import current_user
from backend.db.models import Asset, AssetLifecycleEvent, Finding, LifecycleNotification
from backend.services.assets import serialize_asset
from backend.services.dashboard import prioritize_findings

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
        .limit(10)
    ).all()
    open_findings = session.scalars(
        select(Finding)
        .join(Asset)
        .where(
            Asset.assigned_owner_user_id == owner_id,
            Finding.state.in_(("Open", "In Progress")),
        )
    ).all()
    now = datetime.now(UTC)
    overdue = 0
    upcoming = 0
    by_severity = {name: 0 for name in ("Critical", "High", "Medium", "Low", "Informational")}
    for finding in open_findings:
        by_severity[finding.severity] = by_severity.get(finding.severity, 0) + 1
        if not finding.due_at:
            continue
        try:
            due = datetime.fromisoformat(finding.due_at.replace("Z", "+00:00"))
            if due.tzinfo is None:
                due = due.replace(tzinfo=UTC)
        except ValueError:
            continue
        if due < now:
            overdue += 1
        elif (due - now).total_seconds() <= 7 * 86400:
            upcoming += 1
    exposed_count = (
        session.scalar(
            select(func.count())
            .select_from(Asset)
            .where(
                Asset.assigned_owner_user_id == owner_id,
                Asset.classification == "External facing",
                Asset.status != "Retired",
            )
        )
        or 0
    )
    compliance_average = session.scalar(
        select(func.avg(Asset.compliance)).where(
            Asset.assigned_owner_user_id == owner_id,
            Asset.compliance.is_not(None),
        )
    )
    return {
        "assignedAssetCount": asset_count,
        "openFindingCount": finding_count,
        "criticalFindingCount": critical_count,
        "findingsBySeverity": by_severity,
        "overdueFindingCount": overdue,
        "upcomingSlaCount": upcoming,
        "internetFacingAssetCount": exposed_count,
        "averageRecordedCompliance": round(float(compliance_average), 1)
        if compliance_average is not None
        else None,
        "assets": [serialize_asset(row, include_findings=True) for row in rows],
        "assetPreviewLimit": 10,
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
        .where(
            Asset.assigned_owner_user_id == user["id"],
            LifecycleNotification.recipient == user["email"],
        )
        .order_by(LifecycleNotification.created_at.desc(), LifecycleNotification.id)
        .limit(limit)
        .offset(offset)
    ).all()
    return {"items": rows, "limit": limit, "offset": offset, "readOnly": True}


@router.get("/assets")
def owner_assets(
    q: str | None = Query(None, max_length=200),
    entity: str | None = Query(None, pattern=r"^(Website|Server)$"),
    classification: str | None = Query(
        None, pattern=r"^(Internal facing|External facing|Unknown)$"
    ),
    status: str | None = Query(None, max_length=40),
    sort: str = Query("name", pattern=r"^(name|criticality|compliance|updated_at)$"),
    direction: str = Query("asc", pattern=r"^(asc|desc)$"),
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
    user=Depends(current_user),
    session: Session = Depends(get_db),
):
    conditions = [Asset.assigned_owner_user_id == user["id"]]
    if q:
        needle = f"%{q.strip()}%"
        conditions.append(
            (Asset.name.ilike(needle)) | (Asset.id.ilike(needle)) | (Asset.owner.ilike(needle))
        )
    if entity:
        conditions.append(Asset.kind == entity)
    if classification:
        conditions.append(Asset.classification == classification)
    if status:
        conditions.append(Asset.status == status)
    total = session.scalar(select(func.count()).select_from(Asset).where(*conditions)) or 0
    sort_column = getattr(Asset, sort)
    order_by = (
        sort_column.asc().nullslast() if direction == "asc" else sort_column.desc().nullslast()
    )
    assets = session.scalars(
        select(Asset)
        .options(selectinload(Asset.findings))
        .where(*conditions)
        .order_by(order_by, Asset.id)
        .limit(limit)
        .offset(offset)
    ).all()
    return {
        "items": [serialize_asset(a, include_findings=True) for a in assets],
        "total": total,
        "limit": limit,
        "offset": offset,
        "sort": sort,
        "direction": direction,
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
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
    user=Depends(current_user),
    session: Session = Depends(get_db),
):
    asset = _owned_asset(session, user["id"], asset_id)
    priorities = prioritize_findings(
        session,
        entity=asset.kind,
        owner_id=int(user["id"]),
        asset_id=asset.id,
        limit=limit,
        offset=offset,
    )
    return {
        "items": priorities["items"],
        "total": priorities["total"],
        "limit": limit,
        "offset": offset,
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
