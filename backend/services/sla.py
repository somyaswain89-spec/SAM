"""Assign immutable severity-policy deadlines to newly created findings."""

from datetime import UTC, datetime, timedelta

from sqlalchemy.orm import Session

from backend.db.models import Finding, SlaPolicy


def apply_sla_policy(session: Session, finding: Finding) -> None:
    if finding.due_at:
        return
    policy = session.get(SlaPolicy, finding.severity)
    if policy is None:
        return
    raw_seen = finding.first_seen or finding.created_at
    try:
        seen = datetime.fromisoformat(raw_seen.replace("Z", "+00:00"))
    except (AttributeError, ValueError):
        seen = datetime.now(UTC)
    if seen.tzinfo is None:
        seen = seen.replace(tzinfo=UTC)
    finding.due_at = (seen + timedelta(days=policy.remediation_days)).isoformat()
    finding.sla_policy_version = policy.version
