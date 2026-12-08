from datetime import UTC, datetime, timedelta
from typing import Literal

from fastapi import APIRouter, Depends
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.core.database import get_db
from backend.core.security import current_user, require_roles
from backend.core.util import now
from backend.db.models import SlaPolicy
from backend.schemas.analytics import SLAForecastRead
from backend.services.audit import record_event
from backend.services.dashboard import prioritize_findings

router = APIRouter(prefix="/risk", tags=["risk and SLA"])


class SlaPolicyInput(BaseModel):
    remediation_days: int = Field(ge=1, le=3650)


@router.get("/sla-policies")
def list_sla_policies(user=Depends(current_user), session: Session = Depends(get_db)):
    return {
        "items": list(session.scalars(select(SlaPolicy).order_by(SlaPolicy.severity)).all()),
        "method": "Calendar days; no default policy is assumed.",
    }


@router.put("/sla-policies/{severity}")
def set_sla_policy(
    severity: Literal["Critical", "High", "Medium", "Low", "Informational"],
    body: SlaPolicyInput,
    user=Depends(require_roles("admin", "security_admin")),
    session: Session = Depends(get_db),
):
    policy = session.get(SlaPolicy, severity)
    if policy is None:
        policy = SlaPolicy(
            severity=severity,
            remediation_days=body.remediation_days,
            updated_by=user["id"],
            updated_at=now(),
        )
        session.add(policy)
    else:
        policy.remediation_days = body.remediation_days
        policy.updated_by = user["id"]
        policy.updated_at = now()
    record_event(
        session,
        user,
        "risk.sla_policy.update",
        "sla_policy",
        severity,
        {"remediation_days": body.remediation_days},
    )
    return policy


@router.get("/sla-forecast", response_model=SLAForecastRead)
def sla_forecast(user=Depends(current_user), session: Session = Depends(get_db)):
    items = prioritize_findings(session, limit=500)["items"]
    policies = {p.severity: p.remediation_days for p in session.scalars(select(SlaPolicy)).all()}
    breached = []
    at_risk = []
    for f in items:
        due = f.get("due_at")
        due_source = "finding due date"
        if not due and f["severity"] in policies:
            seen = datetime.fromisoformat(
                (f.get("first_seen") or f["created_at"]).replace("Z", "+00:00")
            )
            if seen.tzinfo is None:
                seen = seen.replace(tzinfo=UTC)
            due = (seen + timedelta(days=policies[f["severity"]])).isoformat()
            due_source = "severity policy; calendar days"
        if not due:
            continue
        try:
            days = (
                datetime.fromisoformat(due.replace("Z", "+00:00")) - datetime.now(UTC)
            ).total_seconds() / 86400
        except ValueError:
            continue
        row = {
            "findingId": f["id"],
            "title": f["title"],
            "assetId": f["asset_id"],
            "dueAt": due,
            "daysRemaining": round(days, 1),
            "dueSource": due_source,
        }
        if days < 0:
            breached.append(row)
        elif days <= 7:
            at_risk.append(row)
    return {
        "breached": breached,
        "atRiskNext7Days": at_risk,
        "evaluatedAt": now(),
        "forecastMethod": "Recorded due dates or configured severity policies; calendar-day deterministic forecast, not predictive.",
    }
