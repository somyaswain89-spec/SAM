"""Persist changed risk assessments as an append-only per-finding history."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from uuid import uuid4

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from backend.db.models import RiskScoreHistory


def record_changed_assessments(session: Session, items: list[dict]) -> None:
    if not items:
        return
    finding_ids = [str(item["id"]) for item in items]
    latest_times = (
        select(
            RiskScoreHistory.finding_id,
            func.max(RiskScoreHistory.observed_at).label("observed_at"),
        )
        .where(RiskScoreHistory.finding_id.in_(finding_ids))
        .group_by(RiskScoreHistory.finding_id)
        .subquery()
    )
    latest_rows = session.scalars(
        select(RiskScoreHistory).join(
            latest_times,
            (RiskScoreHistory.finding_id == latest_times.c.finding_id)
            & (RiskScoreHistory.observed_at == latest_times.c.observed_at),
        )
    ).all()
    previous = {row.finding_id: row for row in latest_rows}
    observed_at = datetime.now(UTC).isoformat()
    for item in items:
        finding_id = str(item["id"])
        factors = item.get("riskFactors", {})
        factors_json = json.dumps(factors, sort_keys=True, separators=(",", ":"))
        row = previous.get(finding_id)
        if row and (
            row.score == item["riskScore"]
            and row.priority == item["priority"]
            and row.model_name == item["riskModel"]
            and row.policy_version == item["riskPolicyVersion"]
            and row.factors_json == factors_json
        ):
            continue
        session.add(
            RiskScoreHistory(
                id=str(uuid4()),
                finding_id=finding_id,
                score=item["riskScore"],
                priority=item["priority"],
                model_name=item["riskModel"],
                policy_version=item["riskPolicyVersion"],
                factors_json=factors_json,
                observed_at=observed_at,
            )
        )
