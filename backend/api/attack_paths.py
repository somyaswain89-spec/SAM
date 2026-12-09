import secrets

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from backend.core.database import get_db
from backend.core.security import current_user, require_roles
from backend.core.util import now
from backend.db.models import Asset, AssetRelationship
from backend.schemas.analytics import (
    AssetRelationshipCreate,
    AssetRelationshipVerify,
    AttackPathsRead,
)
from backend.services.attack_paths import list_attack_paths
from backend.services.audit import record_event

router = APIRouter(prefix="/attack-paths", tags=["attack path analysis"])


@router.get("", response_model=AttackPathsRead)
def paths(user=Depends(current_user), session: Session = Depends(get_db)):
    return list_attack_paths(session)


@router.post("/relationships", status_code=201)
def create_relationship(
    body: AssetRelationshipCreate,
    user=Depends(require_roles("admin", "security_admin", "analyst")),
    session: Session = Depends(get_db),
):
    if body.from_asset_id == body.to_asset_id:
        raise HTTPException(422, "An asset cannot depend on itself")
    source = session.get(Asset, body.from_asset_id)
    target = session.get(Asset, body.to_asset_id)
    if source is None or target is None:
        raise HTTPException(404, "Both relationship assets must exist")
    relationship = AssetRelationship(
        id=secrets.token_urlsafe(18),
        from_asset_id=body.from_asset_id,
        to_asset_id=body.to_asset_id,
        relationship=body.relationship,
        provenance=body.provenance,
        confidence=body.confidence,
        evidence=body.evidence.strip(),
        created_by=user["id"],
        created_at=now(),
    )
    session.add(relationship)
    try:
        session.flush()
    except IntegrityError:
        session.rollback()
        raise HTTPException(409, "This relationship is already recorded") from None
    record_event(
        session,
        user,
        "attack_path.relationship.create",
        "asset_relationship",
        relationship.id,
        body.model_dump(),
    )
    return {"id": relationship.id, **body.model_dump(), "created_at": relationship.created_at}


@router.post("/relationships/{relationship_id}/verify")
def verify_relationship(
    relationship_id: str,
    body: AssetRelationshipVerify,
    user=Depends(require_roles("admin", "security_admin")),
    session: Session = Depends(get_db),
):
    relationship = session.get(AssetRelationship, relationship_id)
    if relationship is None:
        raise HTTPException(404, "Asset relationship not found")
    relationship.provenance = "verified"
    relationship.confidence = 1.0
    relationship.evidence = body.evidence.strip()
    relationship.verified_by = user["id"]
    relationship.verified_at = now()
    record_event(
        session,
        user,
        "attack_path.relationship.verify",
        "asset_relationship",
        relationship.id,
        {"evidence": relationship.evidence},
    )
    return {
        "id": relationship.id,
        "provenance": relationship.provenance,
        "confidence": relationship.confidence,
        "evidence": relationship.evidence,
        "verified_by": relationship.verified_by,
        "verified_at": relationship.verified_at,
    }
