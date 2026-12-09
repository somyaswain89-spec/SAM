import secrets
from datetime import UTC, datetime

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from backend.core.database import get_db
from backend.core.security import current_user, require_roles
from backend.core.util import now
from backend.db.models import (
    Asset,
    ComplianceControl,
    ComplianceControlAsset,
    ComplianceControlFinding,
    ComplianceEvidence,
    Finding,
)
from backend.schemas.analytics import ComplianceAssetsRead, ComplianceSummaryRead
from backend.schemas.compliance_controls import (
    ComplianceAssetLinkCreate,
    ComplianceControlCreate,
    ComplianceControlPage,
    ComplianceControlRead,
    ComplianceControlUpdate,
    ComplianceEvidenceCreate,
    ComplianceEvidenceRead,
    ComplianceFindingLinkCreate,
)
from backend.services.audit import record_event
from backend.services.compliance import compliance_assets as compliance_assets_service
from backend.services.compliance import compliance_summary

router = APIRouter(prefix="/compliance", tags=["compliance"])


def _validate_entity(entity: str | None) -> None:
    if entity is not None and entity not in {"Website", "Server"}:
        raise HTTPException(422, "entity must be Website or Server")


@router.get("/summary", response_model=ComplianceSummaryRead)
def summary(
    entity: str | None = None,
    target: int = Query(90, ge=1, le=100),
    user=Depends(current_user),
    session: Session = Depends(get_db),
):
    _validate_entity(entity)
    return compliance_summary(session, entity=entity, target=target)


@router.get("/assets", response_model=ComplianceAssetsRead)
def compliance_assets(
    entity: str | None = None,
    user=Depends(current_user),
    session: Session = Depends(get_db),
):
    _validate_entity(entity)
    return compliance_assets_service(session, entity=entity)


@router.get("/controls", response_model=ComplianceControlPage)
def list_controls(
    framework: str | None = Query(None, max_length=80),
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
    user=Depends(current_user),
    session: Session = Depends(get_db),
):
    statement = select(ComplianceControl)
    count_statement = select(func.count()).select_from(ComplianceControl)
    if framework:
        statement = statement.where(ComplianceControl.framework == framework)
        count_statement = count_statement.where(ComplianceControl.framework == framework)
    total = session.scalar(count_statement) or 0
    controls = session.scalars(
        statement.order_by(ComplianceControl.framework, ComplianceControl.control_id)
        .limit(limit)
        .offset(offset)
    ).all()
    items = []
    for control in controls:
        evidence = session.scalars(
            select(ComplianceEvidence)
            .where(ComplianceEvidence.control_id == control.id)
            .order_by(ComplianceEvidence.created_at.desc())
        ).all()
        linked_assets = session.execute(
            select(ComplianceControlAsset.asset_id, Asset.name)
            .join(Asset, Asset.id == ComplianceControlAsset.asset_id)
            .where(ComplianceControlAsset.control_id == control.id)
            .order_by(Asset.name, Asset.id)
        ).all()
        linked_findings = session.execute(
            select(ComplianceControlFinding.finding_id, Finding.title)
            .join(Finding, Finding.id == ComplianceControlFinding.finding_id)
            .where(ComplianceControlFinding.control_id == control.id)
            .order_by(ComplianceControlFinding.finding_id)
        ).all()
        items.append(
            {
                **{c.name: getattr(control, c.name) for c in control.__table__.columns},
                "evidence": evidence,
                "assets": [
                    {"asset_id": asset_id, "name": name} for asset_id, name in linked_assets
                ],
                "findings": [
                    {"finding_id": finding_id, "title": title}
                    for finding_id, title in linked_findings
                ],
            }
        )
    return {"items": items, "total": total, "limit": limit, "offset": offset}


@router.get("/controls/summary")
def controls_summary(user=Depends(current_user), session: Session = Depends(get_db)):
    rows = session.execute(
        select(ComplianceControl.status, func.count()).group_by(ComplianceControl.status)
    ).all()
    counts = {status: count for status, count in rows}
    evaluated = sum(
        count
        for status, count in counts.items()
        if status in {"compliant", "partial", "non_compliant"}
    )
    expired = (
        session.scalar(
            select(func.count())
            .select_from(ComplianceEvidence)
            .where(
                ComplianceEvidence.expires_at.is_not(None),
                ComplianceEvidence.expires_at < datetime.now(UTC).isoformat(),
            )
        )
        or 0
    )
    return {
        "byStatus": counts,
        "evaluatedControls": evaluated,
        "compliancePercent": None
        if evaluated == 0
        else round(100 * counts.get("compliant", 0) / evaluated, 1),
        "expiredEvidence": expired,
        "calculation": "Compliant / (compliant + partial + non-compliant); unassessed and not applicable excluded; null when no controls are assessed.",
    }


@router.post("/controls", status_code=201, response_model=ComplianceControlRead)
def create_control(
    body: ComplianceControlCreate,
    user=Depends(require_roles("admin", "security_admin", "analyst")),
    session: Session = Depends(get_db),
):
    timestamp = now()
    control = ComplianceControl(
        id=secrets.token_urlsafe(18),
        **body.model_dump(),
        updated_by=user["id"],
        created_at=timestamp,
        updated_at=timestamp,
    )
    session.add(control)
    try:
        session.flush()
    except IntegrityError:
        session.rollback()
        raise HTTPException(409, "Framework control already exists") from None
    record_event(
        session,
        user,
        "compliance.control.create",
        "compliance_control",
        control.id,
        body.model_dump(),
    )
    return control


@router.patch("/controls/{control_id}", response_model=ComplianceControlRead)
def update_control(
    control_id: str,
    body: ComplianceControlUpdate,
    user=Depends(require_roles("admin", "security_admin", "analyst")),
    session: Session = Depends(get_db),
):
    control = session.get(ComplianceControl, control_id)
    if control is None:
        raise HTTPException(404, "Compliance control not found")
    values = body.model_dump(exclude_unset=True)
    if not values:
        raise HTTPException(400, "No control fields supplied")
    for key, value in values.items():
        setattr(control, key, value)
    control.updated_by = user["id"]
    control.updated_at = now()
    record_event(
        session, user, "compliance.control.update", "compliance_control", control.id, values
    )
    return control


@router.post(
    "/controls/{control_id}/evidence", status_code=201, response_model=ComplianceEvidenceRead
)
def add_control_evidence(
    control_id: str,
    body: ComplianceEvidenceCreate,
    user=Depends(require_roles("admin", "security_admin", "analyst")),
    session: Session = Depends(get_db),
):
    if session.get(ComplianceControl, control_id) is None:
        raise HTTPException(404, "Compliance control not found")
    evidence = ComplianceEvidence(
        id=secrets.token_urlsafe(18),
        control_id=control_id,
        reference=body.reference,
        description=body.description,
        expires_at=body.expires_at,
        recorded_by=user["id"],
        created_at=now(),
    )
    session.add(evidence)
    record_event(
        session,
        user,
        "compliance.evidence.add",
        "compliance_evidence",
        evidence.id,
        {"control_id": control_id, **body.model_dump()},
    )
    return evidence


@router.post("/controls/{control_id}/assets", status_code=201)
def link_control_asset(
    control_id: str,
    body: ComplianceAssetLinkCreate,
    user=Depends(require_roles("admin", "security_admin", "analyst")),
    session: Session = Depends(get_db),
):
    if session.get(ComplianceControl, control_id) is None:
        raise HTTPException(404, "Compliance control not found")
    if session.get(Asset, body.asset_id) is None:
        raise HTTPException(404, "Asset not found")
    link = ComplianceControlAsset(
        control_id=control_id,
        asset_id=body.asset_id,
        linked_by=user["id"],
        created_at=now(),
    )
    session.add(link)
    try:
        session.flush()
    except IntegrityError:
        session.rollback()
        raise HTTPException(409, "Asset is already linked to this control") from None
    record_event(
        session,
        user,
        "compliance.control.link_asset",
        "compliance_control",
        control_id,
        {"asset_id": body.asset_id},
    )
    return {"control_id": control_id, "asset_id": body.asset_id, "created_at": link.created_at}


@router.post("/controls/{control_id}/findings", status_code=201)
def link_control_finding(
    control_id: str,
    body: ComplianceFindingLinkCreate,
    user=Depends(require_roles("admin", "security_admin", "analyst")),
    session: Session = Depends(get_db),
):
    if session.get(ComplianceControl, control_id) is None:
        raise HTTPException(404, "Compliance control not found")
    if session.get(Finding, body.finding_id) is None:
        raise HTTPException(404, "Finding not found")
    link = ComplianceControlFinding(
        control_id=control_id,
        finding_id=body.finding_id,
        linked_by=user["id"],
        created_at=now(),
    )
    session.add(link)
    try:
        session.flush()
    except IntegrityError:
        session.rollback()
        raise HTTPException(409, "Finding is already linked to this control") from None
    record_event(
        session,
        user,
        "compliance.control.link_finding",
        "compliance_control",
        control_id,
        {"finding_id": body.finding_id},
    )
    return {"control_id": control_id, "finding_id": body.finding_id, "created_at": link.created_at}
