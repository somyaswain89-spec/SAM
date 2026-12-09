from datetime import UTC, datetime, timedelta

from backend.core.database import SessionLocal
from backend.db.models import Finding, RiskScoreHistory


def _create_finding(client, auth, *, finding_id: str, severity: str = "High"):
    asset_id = f"ASSET-{finding_id}"
    assert (
        client.post(
            "/api/v1/assets",
            json={"id": asset_id, "name": f"{finding_id.lower()}.example.test", "kind": "Website"},
            headers={**auth, "Idempotency-Key": f"asset-create-{finding_id}"},
        ).status_code
        == 201
    )
    response = client.post(
        "/api/v1/findings",
        json={
            "id": finding_id,
            "asset_id": asset_id,
            "title": f"Finding {finding_id}",
            "severity": severity,
        },
        headers={**auth, "Idempotency-Key": f"finding-create-{finding_id}"},
    )
    assert response.status_code == 201, response.text
    return response.json()


def test_risk_policy_update_versions_scoring_and_records_changed_assessments(client, auth):
    finding = _create_finding(client, auth, finding_id="RISK-VERSION-FINDING")
    first = client.post("/api/v1/risk/assessments?limit=500", headers=auth)
    assert first.status_code == 200, first.text
    initial = next(item for item in first.json()["items"] if item["id"] == finding["id"])
    repeated = client.post("/api/v1/risk/assessments?limit=500", headers=auth)
    assert repeated.status_code == 200
    with SessionLocal() as session:
        assert session.query(RiskScoreHistory).filter_by(finding_id=finding["id"]).count() == 1

    policy = client.get("/api/v1/risk/scoring-policy", headers=auth)
    assert policy.status_code == 200, policy.text
    values = policy.json()
    values["severity_weights"]["High"] = 80
    values["change_reason"] = "Increase High severity base weight for QA verification"
    updated = client.put("/api/v1/risk/scoring-policy", json=values, headers=auth)
    assert updated.status_code == 200, updated.text
    assert updated.json()["version"] == 2
    assert updated.json()["severity_weights"]["High"] == 80

    after = client.post("/api/v1/risk/assessments?limit=500", headers=auth)
    scored = next(item for item in after.json()["items"] if item["id"] == finding["id"])
    assert scored["riskPolicyVersion"] == 2
    assert scored["riskScore"] > initial["riskScore"]
    history = client.get(f"/api/v1/risk/history/{finding['id']}", headers=auth)
    assert history.status_code == 200, history.text
    assert [row["policy_version"] for row in history.json()["items"]] == [2, 1]


def test_sla_update_keeps_old_finding_deadline_and_applies_new_version_to_new_finding(client, auth):
    first_policy = client.put(
        "/api/v1/risk/sla-policies/High",
        json={
            "remediation_days": 30,
            "warning_days": 10,
            "escalation_days": [7, 14],
            "change_reason": "Initial High severity SLA for QA",
        },
        headers=auth,
    )
    assert first_policy.status_code == 200, first_policy.text
    old_finding = _create_finding(client, auth, finding_id="SLA-OLD-FINDING")
    old_due = old_finding["due_at"]
    assert old_finding["sla_policy_version"] == 1

    update = client.put(
        "/api/v1/risk/sla-policies/High",
        json={
            "remediation_days": 2,
            "warning_days": 1,
            "escalation_days": [1],
            "change_reason": "Shorten High severity remediation after review",
        },
        headers=auth,
    )
    assert update.status_code == 200, update.text
    assert update.json()["version"] == 2
    new_finding = _create_finding(client, auth, finding_id="SLA-NEW-FINDING")
    assert new_finding["sla_policy_version"] == 2
    assert new_finding["due_at"] != old_due

    with SessionLocal() as session:
        persisted_old = session.get(Finding, "SLA-OLD-FINDING")
        assert persisted_old is not None
        assert persisted_old.due_at == old_due
        assert persisted_old.sla_policy_version == 1
    history = client.get("/api/v1/risk/sla-policies/High/history", headers=auth)
    assert [row["version"] for row in history.json()["items"]] == [2, 1]


def test_sla_warning_and_escalation_forecast_uses_policy_snapshot(client, auth):
    first_seen = (datetime.now(UTC) - timedelta(days=3)).isoformat()
    asset_id = "SLA-ESCALATION-ASSET"
    assert (
        client.post(
            "/api/v1/assets",
            json={"id": asset_id, "name": "sla-escalation.example.test", "kind": "Website"},
            headers={**auth, "Idempotency-Key": "sla-escalation-asset-create-01"},
        ).status_code
        == 201
    )
    assert (
        client.put(
            "/api/v1/risk/sla-policies/High",
            json={
                "remediation_days": 1,
                "warning_days": 3,
                "escalation_days": [1, 7],
                "change_reason": "Configure overdue thresholds for QA",
            },
            headers=auth,
        ).status_code
        == 200
    )
    response = client.post(
        "/api/v1/findings",
        json={
            "id": "SLA-ESCALATION-FINDING",
            "asset_id": asset_id,
            "title": "Overdue escalation finding",
            "severity": "High",
            "first_seen": first_seen,
        },
        headers={**auth, "Idempotency-Key": "sla-escalation-finding-create-01"},
    )
    assert response.status_code == 201
    forecast = client.get("/api/v1/risk/sla-forecast", headers=auth)
    assert forecast.status_code == 200, forecast.text
    row = next(
        item for item in forecast.json()["escalated"] if item["findingId"] == response.json()["id"]
    )
    assert row["escalationTier"] == 1
    assert row["policyVersion"] == 1
    assert row["warningDays"] == 3
