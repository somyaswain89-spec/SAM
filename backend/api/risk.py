"""Configurable risk scoring, assessment history, and versioned SLA workflows."""

import json
from datetime import UTC, datetime, timedelta
from typing import Literal
from uuid import uuid4

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import desc, select
from sqlalchemy.orm import Session

from backend.core.database import get_db
from backend.core.security import current_user, require_roles
from backend.core.util import now
from backend.db.models import (
    Asset,
    Finding,
    RiskScoreHistory,
    RiskScoringPolicyVersion,
    SlaPolicy,
    SlaPolicyHistory,
)
from backend.schemas.analytics import SLAForecastRead
from backend.schemas.risk import RiskScoringPolicyInput, SlaPolicyInput
from backend.services.audit import record_event
from backend.services.dashboard import (
    active_risk_policy,
    prioritize_findings,
    risk_policy_values,
)

router = APIRouter(prefix="/risk", tags=["risk and SLA"])
SEVERITY = Literal["Critical", "High", "Medium", "Low", "Informational"]


def _sla_history_row(policy: SlaPolicy, reason: str, actor_id: int | None) -> SlaPolicyHistory:
    return SlaPolicyHistory(
        id=str(uuid4()),
        severity=policy.severity,
        version=policy.version,
        remediation_days=policy.remediation_days,
        warning_days=policy.warning_days,
        escalation_days_json=policy.escalation_days_json,
        change_reason=reason,
        updated_by=actor_id,
        created_at=now(),
    )


def _serialize_sla_policy(policy: SlaPolicy) -> dict:
    try:
        escalation_days = json.loads(policy.escalation_days_json)
    except (TypeError, ValueError):
        escalation_days = []
    return {
        "severity": policy.severity,
        "remediation_days": policy.remediation_days,
        "warning_days": policy.warning_days,
        "escalation_days": escalation_days,
        "version": policy.version,
        "updated_by": policy.updated_by,
        "updated_at": policy.updated_at,
    }


def _serialize_policy_version(policy: RiskScoringPolicyVersion) -> dict:
    return {
        "model_name": policy.model_name,
        "version": policy.version,
        "severity_weights": json.loads(policy.severity_weights_json),
        "external_exposure_points": policy.external_exposure_points,
        "critical_asset_points": policy.critical_asset_points,
        "kev_points": policy.kev_points,
        "epss_max_points": policy.epss_max_points,
        "age_week_points": policy.age_week_points,
        "age_max_points": policy.age_max_points,
        "priority_p1_threshold": policy.priority_p1_threshold,
        "priority_p2_threshold": policy.priority_p2_threshold,
        "priority_p3_threshold": policy.priority_p3_threshold,
        "active": policy.active,
        "change_reason": policy.change_reason,
        "created_at": policy.created_at,
    }


def _parse_datetime(value: str) -> datetime | None:
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (AttributeError, ValueError):
        return None
    return parsed.replace(tzinfo=UTC) if parsed.tzinfo is None else parsed


@router.get("/sla-policies")
def list_sla_policies(user=Depends(current_user), session: Session = Depends(get_db)):
    policies = session.scalars(select(SlaPolicy).order_by(SlaPolicy.severity)).all()
    return {
        "items": [_serialize_sla_policy(policy) for policy in policies],
        "method": "Versioned calendar-day policies; dates assigned to findings remain fixed after policy changes.",
    }


@router.get("/sla-policies/{severity}/history")
def sla_policy_history(
    severity: SEVERITY,
    user=Depends(current_user),
    session: Session = Depends(get_db),
):
    rows = session.scalars(
        select(SlaPolicyHistory)
        .where(SlaPolicyHistory.severity == severity)
        .order_by(desc(SlaPolicyHistory.version))
    ).all()
    return {
        "items": [
            {
                "severity": row.severity,
                "version": row.version,
                "remediation_days": row.remediation_days,
                "warning_days": row.warning_days,
                "escalation_days": json.loads(row.escalation_days_json),
                "change_reason": row.change_reason,
                "updated_by": row.updated_by,
                "created_at": row.created_at,
            }
            for row in rows
        ]
    }


@router.put("/sla-policies/{severity}")
def set_sla_policy(
    severity: SEVERITY,
    body: SlaPolicyInput,
    user=Depends(require_roles("admin", "security_admin")),
    session: Session = Depends(get_db),
):
    policy = session.scalar(
        select(SlaPolicy).where(SlaPolicy.severity == severity).with_for_update()
    )
    before = _serialize_sla_policy(policy) if policy else None
    next_version = (policy.version + 1) if policy else 1
    values = {
        "remediation_days": body.remediation_days,
        "warning_days": body.warning_days,
        "escalation_days_json": json.dumps(body.escalation_days),
    }
    if policy and all(getattr(policy, key) == value for key, value in values.items()):
        return _serialize_sla_policy(policy)

    if policy:
        findings = session.scalars(
            select(Finding).where(
                Finding.severity == severity,
                Finding.state.in_(["Open", "In Progress"]),
                Finding.due_at.is_(None),
            )
        ).all()
        for finding in findings:
            seen = _parse_datetime(finding.first_seen or finding.created_at)
            if seen:
                finding.due_at = (seen + timedelta(days=policy.remediation_days)).isoformat()
                finding.sla_policy_version = policy.version
        policy.version = next_version
        for key, value in values.items():
            setattr(policy, key, value)
        policy.updated_by = user["id"]
        policy.updated_at = now()
    else:
        policy = SlaPolicy(
            severity=severity,
            **values,
            version=next_version,
            updated_by=user["id"],
            updated_at=now(),
        )
        session.add(policy)

    session.flush()
    session.add(_sla_history_row(policy, body.change_reason, user["id"]))
    after = _serialize_sla_policy(policy)
    record_event(
        session,
        user,
        "risk.sla_policy.update",
        "sla_policy",
        severity,
        {"before": before, "after": after, "change_reason": body.change_reason},
    )
    return after


@router.get("/scoring-policy")
def get_risk_scoring_policy(user=Depends(current_user), session: Session = Depends(get_db)):
    policy = active_risk_policy(session)
    if isinstance(policy, dict):
        return risk_policy_values(policy)
    return _serialize_policy_version(policy)


@router.get("/scoring-policy/history")
def risk_scoring_policy_history(user=Depends(current_user), session: Session = Depends(get_db)):
    policies = session.scalars(
        select(RiskScoringPolicyVersion).order_by(
            RiskScoringPolicyVersion.model_name,
            desc(RiskScoringPolicyVersion.version),
        )
    ).all()
    return {"items": [_serialize_policy_version(policy) for policy in policies]}


@router.put("/scoring-policy")
def update_risk_scoring_policy(
    body: RiskScoringPolicyInput,
    user=Depends(require_roles("admin", "security_admin")),
    session: Session = Depends(get_db),
):
    current = session.scalar(
        select(RiskScoringPolicyVersion)
        .where(RiskScoringPolicyVersion.active.is_(True))
        .with_for_update()
    )
    model_name = current.model_name if current else "sam-heuristic-v2"
    version = (current.version + 1) if current else 1
    if current:
        current.active = False
        session.flush()
    policy = RiskScoringPolicyVersion(
        id=str(uuid4()),
        model_name=model_name,
        version=version,
        severity_weights_json=json.dumps(body.severity_weights, sort_keys=True),
        external_exposure_points=body.external_exposure_points,
        critical_asset_points=body.critical_asset_points,
        kev_points=body.kev_points,
        epss_max_points=body.epss_max_points,
        age_week_points=body.age_week_points,
        age_max_points=body.age_max_points,
        priority_p1_threshold=body.priority_p1_threshold,
        priority_p2_threshold=body.priority_p2_threshold,
        priority_p3_threshold=body.priority_p3_threshold,
        active=True,
        change_reason=body.change_reason,
        updated_by=user["id"],
        created_at=now(),
    )
    session.add(policy)
    session.flush()
    record_event(
        session,
        user,
        "risk.scoring_policy.update",
        "risk_scoring_policy",
        f"{model_name}:v{version}",
        {
            "previous_version": current.version if current else None,
            "new_version": version,
            "change_reason": body.change_reason,
        },
    )
    return _serialize_policy_version(policy)


@router.get("/history/{finding_id}")
def risk_assessment_history(
    finding_id: str,
    user=Depends(current_user),
    session: Session = Depends(get_db),
):
    finding = session.get(Finding, finding_id)
    if finding is None:
        raise HTTPException(404, "Finding not found")
    if user["role"] == "application_owner":
        is_assigned = session.scalar(
            select(Asset.id).where(
                Asset.id == finding.asset_id,
                Asset.assigned_owner_user_id == user["id"],
            )
        )
        if not is_assigned:
            raise HTTPException(404, "Finding not found")
    rows = session.scalars(
        select(RiskScoreHistory)
        .where(RiskScoreHistory.finding_id == finding_id)
        .order_by(desc(RiskScoreHistory.observed_at))
    ).all()
    return {
        "items": [
            {
                "score": row.score,
                "priority": row.priority,
                "model_name": row.model_name,
                "policy_version": row.policy_version,
                "factors": json.loads(row.factors_json),
                "observed_at": row.observed_at,
            }
            for row in rows
        ]
    }


@router.get("/sla-forecast", response_model=SLAForecastRead)
def sla_forecast(user=Depends(current_user), session: Session = Depends(get_db)):
    items = prioritize_findings(session, limit=500)["items"]
    policy_rows = session.scalars(select(SlaPolicy)).all()
    policies = {policy.severity: policy for policy in policy_rows}
    history_rows = session.scalars(select(SlaPolicyHistory)).all()
    history = {(row.severity, row.version): row for row in history_rows}
    breached = []
    at_risk = []
    escalated = []
    current = datetime.now(UTC)
    for finding in items:
        due = finding.get("due_at")
        policy = policies.get(finding["severity"])
        policy_version = finding.get("sla_policy_version")
        due_source = (
            f"severity policy v{policy_version}; calendar days"
            if policy_version
            else "recorded finding due date"
        )
        if not due and policy:
            seen = _parse_datetime(finding.get("first_seen") or finding["created_at"])
            if seen:
                due = (seen + timedelta(days=policy.remediation_days)).isoformat()
                due_source = f"severity policy v{policy.version}; calendar days"
                policy_version = policy.version
        if not due:
            continue
        due_datetime = _parse_datetime(due)
        if due_datetime is None:
            continue
        if policy_version and (finding["severity"], policy_version) in history:
            policy_snapshot = history[(finding["severity"], policy_version)]
            warning_days = policy_snapshot.warning_days
            escalation_days = json.loads(policy_snapshot.escalation_days_json)
        elif policy:
            warning_days = policy.warning_days
            escalation_days = json.loads(policy.escalation_days_json)
        else:
            warning_days = 7
            escalation_days = []
        days = (due_datetime - current).total_seconds() / 86400
        overdue_days = max(0.0, -days)
        tier = sum(overdue_days >= threshold for threshold in escalation_days)
        row = {
            "findingId": finding["id"],
            "title": finding["title"],
            "assetId": finding["asset_id"],
            "dueAt": due_datetime.isoformat(),
            "daysRemaining": round(days, 1),
            "dueSource": due_source,
            "policyVersion": policy_version,
            "warningDays": warning_days,
            "escalationTier": tier,
        }
        if days < 0:
            breached.append(row)
            if tier:
                escalated.append(row)
        elif days <= warning_days:
            at_risk.append(row)
    return {
        "breached": breached,
        "atRiskNext7Days": at_risk,
        "escalated": escalated,
        "evaluatedAt": now(),
        "forecastMethod": "Recorded due dates or versioned severity policies; calendar-day warning and overdue escalation thresholds. Forecasts flag thresholds but do not send escalation messages.",
    }
