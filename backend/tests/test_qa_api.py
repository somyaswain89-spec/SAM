import json
import secrets
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest
from conftest import QA_INVALID_PASSWORD, QA_PASSWORD, QA_ROTATED_PASSWORD
from sqlalchemy import select

from backend.app import app
from backend.core.database import SessionLocal
from backend.core.security import current_user, hash_password, token_digest
from backend.core.util import now
from backend.db.models import (
    Asset,
    AssetLifecycleEvent,
    AuditEvent,
    ComplianceControl,
    ComplianceEvidence,
    ContainmentAction,
    ExceptionRequest,
    Finding,
    ImportJob,
    LifecycleNotification,
    LifecycleNotificationAttempt,
    PasswordResetToken,
    ThreatIntelRecord,
    User,
    WorkflowRequest,
)


def test_auth_and_asset_paging(client, auth):
    assert client.get("/api/assets").status_code == 401


def test_asset_decommission_is_atomic_audited_and_idempotent(client, auth):
    asset_id = "LIFECYCLE-WEB-01"
    created = client.post(
        "/api/v1/assets",
        json={"id": asset_id, "name": "lifecycle.example.test", "kind": "Website"},
        headers={**auth, "Idempotency-Key": "lifecycle-asset-create-0001"},
    )
    assert created.status_code == 201

    url = f"/api/v1/assets/{asset_id}/lifecycle"
    headers = {**auth, "Idempotency-Key": "lifecycle-decommission-0001"}
    body = {"action": "decommission", "reason": "Service retired under approved change"}
    first = client.post(url, json=body, headers=headers)
    replay = client.post(url, json=body, headers=headers)
    assert first.status_code == 201
    assert replay.status_code == 201
    assert replay.json() == first.json()
    assert first.json()["previous_status"] == "Active"
    assert first.json()["new_status"] == "Retired"
    assert client.get(f"/api/v1/assets/{asset_id}", headers=auth).json()["status"] == "Retired"
    history = client.get(url, headers=auth).json()
    assert [event["action"] for event in history] == ["decommission", "create"]
    assert history[0] == first.json()
    assert (
        client.post(
            url, json=body, headers={**auth, "Idempotency-Key": "lifecycle-again-00001"}
        ).status_code
        == 409
    )

    with SessionLocal() as session:
        events = session.scalars(
            select(AssetLifecycleEvent).where(AssetLifecycleEvent.asset_id == asset_id)
        ).all()
        assert {event.action for event in events} == {"create", "decommission"}


def test_application_owner_is_read_only_and_scoped_to_assigned_assets(client, auth):
    with SessionLocal() as session:
        owner = User(
            email="owner-portal@sam.local",
            password_hash=hash_password(QA_PASSWORD),
            role="application_owner",
            active=True,
            created_at=now(),
        )
        session.add(owner)
        session.flush()
        owner_id = owner.id
        session.add_all(
            [
                Asset(
                    id="OWNED-WEB",
                    name="owned.example.test",
                    kind="Website",
                    assigned_owner_user_id=owner_id,
                    created_at=now(),
                    updated_at=now(),
                ),
                Asset(
                    id="OTHER-WEB",
                    name="other.example.test",
                    kind="Website",
                    created_at=now(),
                    updated_at=now(),
                ),
            ]
        )
        session.commit()

    login = client.post(
        "/api/v1/auth/login",
        json={"email": "owner-portal@sam.local", "password": QA_PASSWORD},
    )
    assert login.status_code == 200
    owner_auth = {"Authorization": "Bearer " + login.json()["access_token"]}
    dashboard = client.get("/api/v1/owner/dashboard", headers=owner_auth)
    assert dashboard.status_code == 200
    assert dashboard.json()["assignedAssetCount"] == 1
    assert [a["id"] for a in dashboard.json()["assets"]] == ["OWNED-WEB"]
    owner_inventory = client.get("/api/v1/owner/assets?limit=1", headers=owner_auth)
    assert owner_inventory.status_code == 200
    assert owner_inventory.json()["total"] == 1
    assert [a["id"] for a in owner_inventory.json()["items"]] == ["OWNED-WEB"]
    assert (
        client.get("/api/v1/owner/assets?q=other.example.test", headers=owner_auth).json()["total"]
        == 0
    )
    assert (
        client.get("/api/v1/owner/assets/OTHER-WEB/lifecycle", headers=owner_auth).status_code
        == 404
    )
    assert client.get("/api/v1/assets", headers=owner_auth).status_code == 403
    assert client.get("/api/v1/risk/priorities", headers=owner_auth).status_code == 403
    analyst_answer = client.post(
        "/api/v1/analyst/ask",
        json={"question": "How many assets are in scope?"},
        headers=owner_auth,
    )
    assert analyst_answer.status_code == 200
    assert analyst_answer.json()["scope"] == "Assigned assets"
    assert "1 assets" in analyst_answer.json()["answer"]
    assert client.post("/api/v1/owner/dashboard", headers=owner_auth).status_code == 405


def test_mandatory_threat_signals_force_p0_priority(client, auth):
    signals = {
        "malware": {"exploited_by_malware": True},
        "nessus": {"exploited_by_nessus": True},
        "news": {"in_the_news": True},
        "kev": {"kev": True},
        "epss": {"epss": 0.90},
    }
    with SessionLocal() as session:
        session.add(
            Asset(
                id="P0-TRIGGER-ASSET",
                name="p0.example.test",
                kind="Website",
                classification="Internal facing",
                criticality="Low",
                created_at=now(),
                updated_at=now(),
            )
        )
        for name, evidence in signals.items():
            session.add(
                Finding(
                    id=f"P0-{name}",
                    asset_id="P0-TRIGGER-ASSET",
                    title=f"P0 trigger {name}",
                    severity="Low",
                    state="Open",
                    evidence=json.dumps(evidence),
                    created_at=now(),
                    updated_at=now(),
                )
            )
        session.commit()

    response = client.get("/api/v1/risk/priorities?limit=500", headers=auth)
    assert response.status_code == 200
    rows = {item["id"]: item for item in response.json()["items"]}
    for name in signals:
        row = rows[f"P0-{name}"]
        assert row["priority"] == "P0"
        assert row["riskScore"] == 100
        assert row["riskFactors"]["p0Triggers"]
        assert "Emergency P0" in row["riskExplanation"]


def test_attack_path_endpoint_returns_evidence_scored_multihop_graph(client, auth):
    assets = [
        {
            "id": "PATH-ENTRY",
            "name": "public.example.test",
            "kind": "Website",
            "classification": "External facing",
        },
        {"id": "PATH-MIDDLE", "name": "gateway.internal.test", "kind": "Server"},
        {
            "id": "PATH-TARGET",
            "name": "payments.internal.test",
            "kind": "Server",
            "criticality": "Critical",
        },
    ]
    for index, body in enumerate(assets):
        created = client.post(
            "/api/v1/assets",
            json=body,
            headers={**auth, "Idempotency-Key": f"path-asset-create-{index:08d}"},
        )
        assert created.status_code == 201
    for source, target in (("PATH-ENTRY", "PATH-MIDDLE"), ("PATH-MIDDLE", "PATH-TARGET")):
        response = client.post(
            "/api/v1/attack-paths/relationships",
            json={
                "from_asset_id": source,
                "to_asset_id": target,
                "relationship": "depends_on",
                "provenance": "imported",
                "confidence": 0.8,
                "evidence": "Imported from approved dependency inventory",
            },
            headers=auth,
        )
        assert response.status_code == 201

    graph = client.get("/api/v1/attack-paths", headers=auth)
    assert graph.status_code == 200
    payload = graph.json()
    graph_node_ids = {node["id"] for node in payload["nodes"]}
    assert {"PATH-ENTRY", "PATH-MIDDLE", "PATH-TARGET"}.issubset(graph_node_ids)
    path = next(item for item in payload["attackPaths"] if item["targetAssetId"] == "PATH-TARGET")
    assert path["assetIds"] == ["PATH-ENTRY", "PATH-MIDDLE", "PATH-TARGET"]
    assert path["confidence"] == pytest.approx(0.64)
    assert "External facing" in path["explanation"] or "public.example.test" in path["explanation"]


def test_configured_sla_policy_is_persisted_and_used_for_missing_due_date(client, auth):
    policy = client.put(
        "/api/v1/risk/sla-policies/High",
        json={"remediation_days": 3},
        headers=auth,
    )
    assert policy.status_code == 200
    assert policy.json()["remediation_days"] == 3
    assert any(
        item["severity"] == "High" and item["remediation_days"] == 3
        for item in client.get("/api/v1/risk/sla-policies", headers=auth).json()["items"]
    )

    created = client.post(
        "/api/v1/assets",
        json={"id": "SLA-POLICY-WEB", "name": "sla.example.test", "kind": "Website"},
        headers={**auth, "Idempotency-Key": "sla-policy-asset-create-01"},
    )
    assert created.status_code == 201
    finding = client.post(
        "/api/v1/findings",
        json={
            "id": "SLA-POLICY-FINDING",
            "asset_id": "SLA-POLICY-WEB",
            "title": "Policy-backed SLA",
            "severity": "High",
        },
        headers={**auth, "Idempotency-Key": "sla-policy-finding-create-01"},
    )
    assert finding.status_code == 201
    forecast = client.get("/api/v1/risk/sla-forecast", headers=auth).json()
    item = next(x for x in forecast["atRiskNext7Days"] if x["findingId"] == "SLA-POLICY-FINDING")
    assert item["dueSource"] == "severity policy v1; calendar days"
    assert item["policyVersion"] == 1
    priorities = client.get("/api/v1/risk/priorities", headers=auth).json()
    score = next(x for x in priorities["items"] if x["id"] == "SLA-POLICY-FINDING")
    assert "EPSS" in score["riskFactors"]["unknownFactors"]


def test_attack_path_relationship_persists_provenance_and_never_promotes_imported_to_verified(
    client, auth
):
    for asset_id in ("PATH-SOURCE", "PATH-TARGET"):
        result = client.post(
            "/api/v1/assets",
            json={"id": asset_id, "name": f"{asset_id.lower()}.example.test", "kind": "Server"},
            headers={**auth, "Idempotency-Key": f"path-asset-create-{asset_id}"},
        )
        assert result.status_code == 201
    body = {
        "from_asset_id": "PATH-SOURCE",
        "to_asset_id": "PATH-TARGET",
        "relationship": "connects_to",
        "provenance": "imported",
        "confidence": 0.6,
        "evidence": "Imported CMDB dependency record",
    }
    created = client.post("/api/v1/attack-paths/relationships", json=body, headers=auth)
    assert created.status_code == 201
    edges = client.get("/api/v1/attack-paths", headers=auth).json()["items"]
    edge = next(x for x in edges if x["from"]["id"] == "PATH-SOURCE")
    assert edge["provenance"] == "imported"
    assert edge["verified"] is False
    assert edge["evidence"] == body["evidence"]
    assert (
        client.post("/api/v1/attack-paths/relationships", json=body, headers=auth).status_code
        == 409
    )
    assert (
        client.post(
            "/api/v1/attack-paths/relationships",
            json={**body, "from_asset_id": "PATH-TARGET", "to_asset_id": "PATH-TARGET"},
            headers=auth,
        ).status_code
        == 422
    )


def test_attack_path_verification_requires_separate_authorized_review(client, auth):
    for asset_id in ("VERIFY-SOURCE", "VERIFY-TARGET"):
        result = client.post(
            "/api/v1/assets",
            json={"id": asset_id, "name": f"{asset_id.lower()}.example.test", "kind": "Server"},
            headers={**auth, "Idempotency-Key": f"verify-asset-create-{asset_id}"},
        )
        assert result.status_code == 201
    body = {
        "from_asset_id": "VERIFY-SOURCE",
        "to_asset_id": "VERIFY-TARGET",
        "relationship": "depends_on",
        "provenance": "imported",
        "confidence": 0.7,
        "evidence": "Imported inventory relationship",
    }
    assert (
        client.post(
            "/api/v1/attack-paths/relationships",
            json={**body, "provenance": "verified"},
            headers=auth,
        ).status_code
        == 422
    )
    created = client.post("/api/v1/attack-paths/relationships", json=body, headers=auth)
    assert created.status_code == 201
    relationship_id = created.json()["id"]
    verified = client.post(
        f"/api/v1/attack-paths/relationships/{relationship_id}/verify",
        json={"evidence": "Reviewed approved network dependency record."},
        headers=auth,
    )
    assert verified.status_code == 200
    assert verified.json()["verified_by"] == 1
    assert verified.json()["verified_at"]
    assert verified.json()["confidence"] == 1.0
    edge = next(
        item
        for item in client.get("/api/v1/attack-paths", headers=auth).json()["items"]
        if item["from"]["id"] == "VERIFY-SOURCE"
    )
    assert edge["verified"] is True
    assert edge["provenance"] == "verified"


def test_compliance_controls_evidence_and_summary_are_persisted(client, auth):
    created = client.post(
        "/api/v1/compliance/controls",
        json={
            "framework": "NIST CSF 2.0",
            "control_id": "GV.OC-01",
            "title": "Understand organizational context",
            "owner": "Security",
        },
        headers=auth,
    )
    assert created.status_code == 201
    control_id = created.json()["id"]
    asset = client.post(
        "/api/v1/assets",
        json={"id": "COMPLIANCE-LINK-ASSET", "name": "control.example.test", "kind": "Website"},
        headers={**auth, "Idempotency-Key": "compliance-link-asset-0001"},
    )
    assert asset.status_code == 201
    finding = client.post(
        "/api/v1/findings",
        json={
            "id": "COMPLIANCE-LINK-FINDING",
            "asset_id": "COMPLIANCE-LINK-ASSET",
            "title": "Unpatched web server",
            "severity": "High",
        },
        headers={**auth, "Idempotency-Key": "compliance-link-finding-01"},
    )
    assert finding.status_code == 201
    assert (
        client.post(
            f"/api/v1/compliance/controls/{control_id}/assets",
            json={"asset_id": "COMPLIANCE-LINK-ASSET"},
            headers=auth,
        ).status_code
        == 201
    )
    assert (
        client.post(
            f"/api/v1/compliance/controls/{control_id}/findings",
            json={"finding_id": "COMPLIANCE-LINK-FINDING"},
            headers=auth,
        ).status_code
        == 201
    )
    changed = client.patch(
        f"/api/v1/compliance/controls/{control_id}", json={"status": "compliant"}, headers=auth
    )
    assert changed.status_code == 200
    evidence = client.post(
        f"/api/v1/compliance/controls/{control_id}/evidence",
        json={
            "reference": "https://evidence.example.test/control-1",
            "description": "Reviewed policy record",
        },
        headers=auth,
    )
    assert evidence.status_code == 201
    listing = client.get("/api/v1/compliance/controls?framework=NIST%20CSF%202.0", headers=auth)
    assert listing.status_code == 200
    persisted = next(item for item in listing.json()["items"] if item["id"] == control_id)
    assert persisted["status"] == "compliant"
    assert len(persisted["evidence"]) == 1
    assert persisted["assets"] == [
        {"asset_id": "COMPLIANCE-LINK-ASSET", "name": "control.example.test"}
    ]
    assert persisted["findings"] == [
        {"finding_id": "COMPLIANCE-LINK-FINDING", "title": "Unpatched web server"}
    ]
    summary = client.get("/api/v1/compliance/controls/summary", headers=auth).json()
    assert summary["byStatus"]["compliant"] >= 1
    assert summary["compliancePercent"] is not None
    with SessionLocal() as session:
        assert session.get(ComplianceControl, control_id) is not None
        assert (
            session.scalar(
                select(ComplianceEvidence).where(ComplianceEvidence.control_id == control_id)
            )
            is not None
        )


def test_lifecycle_transition_records_delivery_state_for_assigned_owner(client, auth, monkeypatch):
    import backend.services.lifecycle_notifications as lifecycle_notifications

    monkeypatch.setattr(lifecycle_notifications, "SMTP_HOST", "")
    monkeypatch.setattr(lifecycle_notifications, "SMTP_FROM", "")
    with SessionLocal() as session:
        owner = User(
            email="lifecycle-owner@sam.local",
            password_hash=hash_password(QA_PASSWORD),
            role="application_owner",
            active=True,
            created_at=now(),
        )
        session.add(owner)
        security_admin = User(
            email="security-admin-notification@sam.local",
            password_hash=hash_password(QA_PASSWORD),
            role="security_admin",
            active=True,
            created_at=now(),
        )
        session.add(security_admin)
        session.flush()
        owner_id = owner.id
        session.add(
            Asset(
                id="NOTIFY-ASSET",
                name="notify.example.test",
                kind="Website",
                assigned_owner_user_id=owner_id,
                created_at=now(),
                updated_at=now(),
            )
        )
        session.commit()
    result = client.post(
        "/api/v1/assets/NOTIFY-ASSET/lifecycle",
        json={"action": "decommission", "reason": "Approved retirement change"},
        headers={**auth, "Idempotency-Key": "lifecycle-notify-test-0001"},
    )
    assert result.status_code == 201
    notifications = client.get("/api/v1/assets/lifecycle-notifications", headers=auth)
    event_notifications = [
        item for item in notifications.json()["items"] if item["asset_id"] == "NOTIFY-ASSET"
    ]
    record = next(
        item for item in event_notifications if item["recipient"] == "lifecycle-owner@sam.local"
    )
    assert record["status"] == "awaiting_configuration"
    assert record["recipient"] == "lifecycle-owner@sam.local"
    assert {item["recipient"] for item in event_notifications} >= {
        "admin@sam.local",
        "security-admin-notification@sam.local",
        "lifecycle-owner@sam.local",
    }
    with SessionLocal() as session:
        assert session.get(LifecycleNotification, record["id"]) is not None


def test_lifecycle_notification_worker_records_successful_delivery(monkeypatch):
    from backend.workers import lifecycle_tasks

    with SessionLocal() as session:
        asset = Asset(
            id="WORKER-NOTIFY",
            name="worker.example.test",
            kind="Server",
            created_at=now(),
            updated_at=now(),
        )
        session.add(asset)
        event = AssetLifecycleEvent(
            id="WORKER-EVENT",
            asset_id=asset.id,
            action="decommission",
            previous_status="Active",
            new_status="Retired",
            reason="approved",
            actor_id=None,
            idempotency_key="worker-notify-event-key",
            created_at=now(),
        )
        session.add(event)
        notification = LifecycleNotification(
            id="WORKER-DELIVERY",
            event_id=event.id,
            asset_id=asset.id,
            recipient="owner@example.test",
            status="queued",
            created_at=now(),
        )
        session.add(notification)
        session.commit()
    deliveries = []
    monkeypatch.setattr(
        lifecycle_tasks, "send_lifecycle_alert", lambda *args: deliveries.append(args)
    )
    result = lifecycle_tasks.deliver_lifecycle_notification.run("WORKER-DELIVERY")
    assert result == {"status": "sent"}
    assert len(deliveries) == 1
    with SessionLocal() as session:
        record = session.get(LifecycleNotification, "WORKER-DELIVERY")
        assert record is not None
        assert record.status == "sent"
        assert record.attempt_count == 1
        assert record.sent_at is not None
        attempt = session.scalar(
            select(LifecycleNotificationAttempt).where(
                LifecycleNotificationAttempt.notification_id == record.id
            )
        )
        assert attempt is not None and attempt.status == "sent"
        audit_actions = session.scalars(
            select(AuditEvent.action).where(AuditEvent.object_id == "WORKER-DELIVERY")
        ).all()
        assert "lifecycle_notification.attempt_started" in audit_actions
        assert "lifecycle_notification.delivered" in audit_actions


def test_lifecycle_notification_worker_tracks_retry_without_claiming_delivery(monkeypatch):
    from backend.workers import lifecycle_tasks

    with SessionLocal() as session:
        asset = Asset(
            id="WORKER-RETRY",
            name="retry.example.test",
            kind="Server",
            created_at=now(),
            updated_at=now(),
        )
        session.add(asset)
        event = AssetLifecycleEvent(
            id="WORKER-RETRY-EVENT",
            asset_id=asset.id,
            action="onboard",
            previous_status="Discovered",
            new_status="Active",
            reason="approved",
            actor_id=None,
            idempotency_key="worker-retry-event-key",
            created_at=now(),
        )
        session.add(event)
        session.add(
            LifecycleNotification(
                id="WORKER-RETRY-DELIVERY",
                event_id=event.id,
                asset_id=asset.id,
                recipient="owner@example.test",
                status="queued",
                created_at=now(),
            )
        )
        session.commit()

    def fail_delivery(*args):
        raise OSError("SMTP unavailable")

    monkeypatch.setattr(lifecycle_tasks, "send_lifecycle_alert", fail_delivery)
    with pytest.raises(OSError):
        lifecycle_tasks.deliver_lifecycle_notification.run("WORKER-RETRY-DELIVERY")
    with SessionLocal() as session:
        record = session.get(LifecycleNotification, "WORKER-RETRY-DELIVERY")
        assert record is not None
        assert record.status == "retry_scheduled"
        assert record.attempt_count == 1
        assert record.sent_at is None
        assert record.last_error == "OSError: delivery failed"
        assert record.next_retry_at is not None
        attempt = session.scalar(
            select(LifecycleNotificationAttempt).where(
                LifecycleNotificationAttempt.notification_id == record.id
            )
        )
        assert attempt is not None and attempt.status == "failed"
        audit_actions = session.scalars(
            select(AuditEvent.action).where(AuditEvent.object_id == "WORKER-RETRY-DELIVERY")
        ).all()
        assert "lifecycle_notification.attempt_started" in audit_actions
        assert "lifecycle_notification.delivery_failed" in audit_actions


def test_asset_and_finding_mutations_replay_without_duplicate_audit(client, auth):
    asset_headers = {**auth, "Idempotency-Key": "qa-asset-create-replay-000001"}
    asset_body = {
        "id": "WEB-" + "A" * 116,
        "name": "replay.example.test",
        "kind": "Website",
    }
    asset_first = client.post("/api/v1/assets", json=asset_body, headers=asset_headers)
    asset_replay = client.post("/api/v1/assets", json=asset_body, headers=asset_headers)
    assert asset_first.status_code == asset_replay.status_code == 201
    assert asset_replay.json() == asset_first.json()
    assert (
        client.post(
            "/api/v1/assets",
            json={**asset_body, "name": "changed.example.test"},
            headers=asset_headers,
        ).status_code
        == 409
    )

    finding_headers = {**auth, "Idempotency-Key": "qa-finding-create-replay-0001"}
    finding_body = {
        "id": "FND-" + "F" * 146,
        "asset_id": asset_body["id"],
        "title": "Replay-safe finding",
        "severity": "High",
    }
    finding_first = client.post("/api/v1/findings", json=finding_body, headers=finding_headers)
    finding_replay = client.post("/api/v1/findings", json=finding_body, headers=finding_headers)
    assert finding_first.status_code == finding_replay.status_code == 201
    assert finding_replay.json() == finding_first.json()

    asset_update_headers = {**auth, "Idempotency-Key": "qa-asset-update-replay-0001"}
    update_body = {"owner": "QA Operations"}
    update_first = client.patch(
        f"/api/v1/assets/{asset_body['id']}", json=update_body, headers=asset_update_headers
    )
    update_replay = client.patch(
        f"/api/v1/assets/{asset_body['id']}", json=update_body, headers=asset_update_headers
    )
    assert update_first.status_code == update_replay.status_code == 200
    assert update_replay.json() == update_first.json()
    assert (
        client.patch(
            f"/api/v1/assets/{asset_body['id']}",
            json={"owner": "Different owner"},
            headers=asset_update_headers,
        ).status_code
        == 409
    )
    assert (
        client.patch(
            f"/api/v1/assets/{asset_body['id']}",
            json={"status": "Quarantined"},
            headers={**auth, "Idempotency-Key": "qa-bypass-containment-0001"},
        ).status_code
        == 422
    )

    state_headers = {**auth, "Idempotency-Key": "qa-finding-state-replay-0001"}
    state_first = client.patch(
        f"/api/v1/findings/{finding_body['id']}/state",
        json={"state": "In Progress"},
        headers=state_headers,
    )
    state_replay = client.patch(
        f"/api/v1/findings/{finding_body['id']}/state",
        json={"state": "In Progress"},
        headers=state_headers,
    )
    assert state_first.status_code == state_replay.status_code == 200
    assert state_replay.json() == state_first.json()
    assert (
        client.patch(
            f"/api/v1/findings/{finding_body['id']}/state",
            json={"state": "Resolved"},
            headers=state_headers,
        ).status_code
        == 409
    )

    with SessionLocal() as session:
        asset_events = session.scalars(
            select(AuditEvent).where(
                AuditEvent.action == "asset.create", AuditEvent.object_id == asset_body["id"]
            )
        ).all()
        finding_events = session.scalars(
            select(AuditEvent).where(
                AuditEvent.action == "finding.upsert", AuditEvent.object_id == finding_body["id"]
            )
        ).all()
        update_events = session.scalars(
            select(AuditEvent).where(
                AuditEvent.action == "asset.update", AuditEvent.object_id == asset_body["id"]
            )
        ).all()
        state_events = session.scalars(
            select(AuditEvent).where(
                AuditEvent.action == "finding.state", AuditEvent.object_id == finding_body["id"]
            )
        ).all()
        assert (
            len(asset_events) == len(finding_events) == len(update_events) == len(state_events) == 1
        )


def test_import_job_count_and_rows_are_scoped_to_the_requesting_user(client, auth):
    created = client.post(
        "/api/v1/auth/users",
        json={
            "email": "import-owner@sam.local",
            "password": QA_PASSWORD,
            "role": "analyst",
        },
        headers={**auth, "Idempotency-Key": "qa-create-import-owner-0001"},
    )
    assert created.status_code == 201
    token = client.post(
        "/api/v1/auth/login",
        json={"email": "import-owner@sam.local", "password": QA_PASSWORD},
    ).json()["access_token"]
    owner_auth = {"Authorization": "Bearer " + token}

    with SessionLocal() as session:
        admin = session.scalar(select(User).where(User.email == "admin@sam.local"))
        owner = session.scalar(select(User).where(User.email == "import-owner@sam.local"))
        assert admin is not None and owner is not None
        stamp = now()
        session.add_all(
            [
                ImportJob(
                    id="IMP-ADMIN-PRIVATE",
                    source="test",
                    status="completed",
                    filename="admin.csv",
                    created_by=admin.id,
                    created_at=stamp,
                    updated_at=stamp,
                ),
                ImportJob(
                    id="IMP-OWNER-PRIVATE",
                    source="test",
                    status="completed",
                    filename="owner.csv",
                    created_by=owner.id,
                    created_at=stamp,
                    updated_at=stamp,
                ),
            ]
        )
        session.commit()

    owner_page = client.get("/api/v1/imports/jobs", headers=owner_auth).json()
    assert owner_page["total"] == 1
    assert [job["id"] for job in owner_page["items"]] == ["IMP-OWNER-PRIVATE"]
    assert (
        client.get("/api/v1/imports/jobs/IMP-ADMIN-PRIVATE", headers=owner_auth).status_code == 404
    )

    admin_page = client.get("/api/v1/imports/jobs", headers=auth).json()
    assert admin_page["total"] == 2
    assert {job["id"] for job in admin_page["items"]} == {
        "IMP-ADMIN-PRIVATE",
        "IMP-OWNER-PRIVATE",
    }


def test_governance_lists_scope_private_requests_to_the_owner(client, auth):
    created = client.post(
        "/api/v1/auth/users",
        json={
            "email": "governance-owner@sam.local",
            "password": QA_PASSWORD,
            "role": "analyst",
        },
        headers={**auth, "Idempotency-Key": "qa-create-governance-owner-001"},
    )
    assert created.status_code == 201
    token = client.post(
        "/api/v1/auth/login",
        json={
            "email": "governance-owner@sam.local",
            "password": QA_PASSWORD,
        },
    ).json()["access_token"]
    owner_auth = {"Authorization": "Bearer " + token}

    with SessionLocal() as session:
        admin = session.scalar(select(User).where(User.email == "admin@sam.local"))
        owner = session.scalar(select(User).where(User.email == "governance-owner@sam.local"))
        assert admin is not None and owner is not None
        stamp = now()
        for item_id, requester_id in (
            ("EX-ADMIN-PRIVATE", admin.id),
            ("EX-OWNER-PRIVATE", owner.id),
        ):
            session.add(
                ExceptionRequest(
                    id=item_id,
                    asset_id="WEB-1042",
                    requested_by=requester_id,
                    reason=f"Private exception request {item_id}",
                    expires_at="2030-01-01T00:00:00+00:00",
                    status="Pending",
                    created_at=stamp,
                    updated_at=stamp,
                )
            )
        for item_id, requester_id in (
            ("WF-ADMIN-PRIVATE", admin.id),
            ("WF-OWNER-PRIVATE", owner.id),
        ):
            session.add(
                WorkflowRequest(
                    id=item_id,
                    kind="Rescan",
                    asset_id="WEB-1042",
                    status="Pending",
                    payload=json.dumps({"reason": f"Private workflow {item_id}"}),
                    requested_by=requester_id,
                    created_at=stamp,
                    updated_at=stamp,
                )
            )
        for item_id, requester_id in (
            ("CT-ADMIN-PRIVATE", admin.id),
            ("CT-OWNER-PRIVATE", owner.id),
        ):
            session.add(
                ContainmentAction(
                    id=item_id,
                    asset_id="WEB-1042",
                    action="Quarantine",
                    status="Approval required",
                    impact=f"Private impact {item_id}",
                    requested_by=requester_id,
                    created_at=stamp,
                    updated_at=stamp,
                )
            )
        session.commit()

    endpoints = (
        ("/api/v1/exceptions", "EX-ADMIN-PRIVATE", "EX-OWNER-PRIVATE"),
        ("/api/v1/workflows", "WF-ADMIN-PRIVATE", "WF-OWNER-PRIVATE"),
        ("/api/v1/containment/requests", "CT-ADMIN-PRIVATE", "CT-OWNER-PRIVATE"),
    )
    for endpoint, admin_item_id, owner_item_id in endpoints:
        owner_page = client.get(endpoint, headers=owner_auth).json()
        assert owner_page["total"] == 1
        assert [item["id"] for item in owner_page["items"]] == [owner_item_id]
        admin_page = client.get(endpoint, headers=auth).json()
        assert admin_page["total"] == 2
        assert {item["id"] for item in admin_page["items"]} == {admin_item_id, owner_item_id}
    assert client.get("/api/assets", headers=auth).status_code == 200
    assert client.get("/api/assets?entity=Website&limit=2", headers=auth).json()["total"] == 3
    page = client.get("/api/assets?entity=Server&limit=2&offset=1", headers=auth).json()
    assert len(page["items"]) == 2 and page["offset"] == 1
    assert client.get("/api/assets").status_code == 401


def test_openapi_includes_versioned_response_contracts(client):
    spec = client.get("/api/v1/openapi.json")
    assert spec.status_code == 200
    paths = spec.json()["paths"]
    assert "200" in paths["/api/v1/auth/login"]["post"]["responses"]
    assert "200" in paths["/api/v1/audit/verify"]["get"]["responses"]
    assert "200" in paths["/api/v1/analyst/ask"]["post"]["responses"]


def test_feature_apis_publish_typed_response_contracts(client):
    spec = client.get("/api/v1/openapi.json").json()
    documented = [
        ("/api/v1/dashboard", "get", "200"),
        ("/api/v1/risk/priorities", "get", "200"),
        ("/api/v1/risk/sla-forecast", "get", "200"),
        ("/api/v1/compliance/summary", "get", "200"),
        ("/api/v1/compliance/assets", "get", "200"),
        ("/api/v1/exposure/summary", "get", "200"),
        ("/api/v1/exposure/external-assets", "get", "200"),
        ("/api/v1/attack-paths", "get", "200"),
        ("/api/v1/threats/zero-day-signals", "get", "200"),
        ("/api/v1/reports/executive", "get", "200"),
        ("/api/v1/imports/jobs", "get", "200"),
        ("/api/v1/exceptions", "get", "200"),
        ("/api/v1/workflows", "get", "200"),
        ("/api/v1/containment/requests", "get", "200"),
    ]
    for path, method, status in documented:
        response = spec["paths"][path][method]["responses"][status]
        assert response["content"]["application/json"]["schema"], (path, method)
    download = spec["paths"]["/api/v1/imports/jobs/{job_id}/download"]["get"]["responses"]["200"]
    assert download["content"]["text/csv"]["schema"] == {
        "type": "string",
        "format": "binary",
    }

    previous_override = app.dependency_overrides.get(current_user)

    def qa_admin():
        return {"id": 1, "email": "admin@sam.local", "role": "admin"}

    app.dependency_overrides[current_user] = qa_admin
    try:
        for path in (
            "/api/dashboard",
            "/api/compliance/summary",
            "/api/compliance/assets",
            "/api/exposure/summary",
            "/api/exposure/external-assets",
            "/api/attack-paths",
            "/api/threats/zero-day-signals",
            "/api/reports/executive",
            "/api/imports/jobs",
            "/api/exceptions",
            "/api/workflows",
            "/api/containment/requests",
        ):
            assert client.get(path).status_code == 200, path
    finally:
        if previous_override is None:
            app.dependency_overrides.pop(current_user, None)
        else:
            app.dependency_overrides[current_user] = previous_override


def test_finding_sort_and_dashboard(client, auth):
    findings = client.get("/api/findings", headers=auth).json()["items"]
    assert [x["severity"] for x in findings[:2]] == ["Critical", "Critical"]
    dash = client.get("/api/dashboard", headers=auth).json()
    assert dash["assets"] == 6 and dash["openFindings"] == 4


def test_priority_sla_and_attack_paths(client, auth):
    priority = client.get("/api/risk/priorities", headers=auth).json()
    assert priority["items"][0]["riskScore"] >= priority["items"][-1]["riskScore"]
    assert client.get("/api/risk/sla-forecast", headers=auth).json()["breached"]
    assert len(client.get("/api/attack-paths", headers=auth).json()["items"]) == 2
    assert isinstance(priority["items"][0]["riskFactors"]["kev"], bool)


def test_threat_intelligence_enriches_findings_and_shows_impacted_assets(client, auth):
    with SessionLocal() as session:
        session.add(
            ThreatIntelRecord(
                cve="CVE-2026-1842",
                kev_listed=True,
                kev_catalog_version="2026.11.24",
                kev_date_added="2026-11-20",
                kev_due_date="2026-12-10",
                kev_vendor="Example Vendor",
                kev_product="Example Product",
                kev_required_action="Apply the current vendor patch.",
                kev_ransomware_use="Known",
                epss_score=0.92,
                epss_percentile=0.99,
                epss_date="2026-11-24",
                updated_at=now(),
            )
        )
        session.commit()

    page = client.get("/api/v1/threats/intelligence?kev_only=true", headers=auth)
    assert page.status_code == 200
    body = page.json()
    assert body["summary"]["kevImpactedFindings"] == 1
    assert body["total"] == 1
    impacted = body["items"][0]
    assert impacted["findingId"] == "FND-8012"
    assert impacted["assetId"] == "WEB-1042"
    assert impacted["kevListed"] is True
    assert impacted["epssScore"] == 0.92
    search = client.get("/api/v1/threats/intelligence?cve=cve-2026-1842&limit=1", headers=auth)
    assert search.status_code == 200
    assert search.json()["total"] == 1
    assert search.json()["items"][0]["cve"] == "CVE-2026-1842"

    priorities = client.get("/api/v1/risk/priorities", headers=auth).json()["items"]
    risk = next(item for item in priorities if item["id"] == "FND-8012")
    assert risk["riskFactors"]["kev"] is True
    assert risk["riskFactors"]["epss"] == 0.92
    assert risk["riskFactors"]["threatIntelSource"] == "CISA KEV / FIRST EPSS"


def test_multi_cve_findings_are_persisted_and_correlated(client, auth):
    with SessionLocal() as session:
        session.add(
            ThreatIntelRecord(
                cve="CVE-2026-91002",
                kev_listed=True,
                updated_at=now(),
            )
        )
        session.commit()

    created = client.post(
        "/api/v1/findings",
        headers={**auth, "Idempotency-Key": "qa-multicve-create-0000001"},
        json={
            "id": "FND-MULTI-CVE",
            "asset_id": "WEB-1042",
            "title": "One scanner detection references multiple CVEs",
            "severity": "High",
            "cve": "CVE-2026-91001",
            "cves": ["cve-2026-91002", "CVE-2026-91001"],
            "evidence": {"scanner": "Qualys"},
        },
    )
    assert created.status_code == 201
    assert created.json()["cve"] == "CVE-2026-91001"
    assert created.json()["cves"] == ["CVE-2026-91001", "CVE-2026-91002"]

    impacted = client.get(
        "/api/v1/threats/intelligence?cve=CVE-2026-91002&kev_only=true", headers=auth
    )
    assert impacted.status_code == 200
    assert impacted.json()["total"] == 1
    assert impacted.json()["items"][0]["findingId"] == "FND-MULTI-CVE"
    assert impacted.json()["items"][0]["assetId"] == "WEB-1042"

    sync = client.get("/api/v1/findings?asset_id=WEB-1042", headers=auth)
    persisted = next(item for item in sync.json()["items"] if item["id"] == "FND-MULTI-CVE")
    assert persisted["cves"] == ["CVE-2026-91001", "CVE-2026-91002"]


def test_governance_containment_is_simulated(client, auth):
    preview = client.get("/api/v1/containment/impact/SRV-2201?action=Quarantine", headers=auth)
    assert preview.status_code == 200
    preview_body = preview.json()
    assert preview_body["assetId"] == "SRV-2201"
    assert preview_body["action"] == "Quarantine"
    assert "may interrupt access" in preview_body["expectedEffect"]
    assert "customer-portal.acme.test" in preview_body["dependentAssets"]
    assert preview_body["impactBasis"] == "SAM asset and dependency records"

    release_preview = client.get("/api/v1/containment/impact/SRV-2201?action=Release", headers=auth)
    assert "restore access" in release_preview.json()["expectedEffect"]
    assert client.get("/api/v1/containment/impact/MISSING", headers=auth).status_code == 404

    body = {"asset_id": "WEB-1042", "action": "Quarantine", "acknowledge_impact": True}
    headers = {**auth, "Idempotency-Key": "qa-containment-key-00000001"}
    r = client.post("/api/containment/requests", json=body, headers=headers)
    assert r.status_code == 202 and r.json()["executionEnabled"] is False
    assert r.json()["status"] == "Approval required"
    integrations = client.get("/api/integrations/status", headers=auth).json()
    statuses = {item["id"]: item["status"] for item in integrations["connectors"]}
    assert statuses["qualys"] == "unconfigured"
    assert statuses["servicenow"] == "unconfigured"
    assert statuses["threat_intel"] == "configured"
    assert client.post("/api/integrations/qualys/sync", headers=auth).status_code == 503


def test_compliance_unknowns_and_analyst(client, auth):
    compliance = client.get("/api/compliance/summary", headers=auth).json()
    assert compliance["assetsEvaluated"] == 6
    answer = client.post(
        "/api/analyst/ask", json={"question": "How do I request a rescan?"}, headers=auth
    ).json()["answer"]
    assert "Rescan workflow" in answer


def test_analyst_uses_configured_model_for_arbitrary_questions(client, auth, monkeypatch):
    observed = {}

    class ConfiguredAnalyst:
        configured = True

        def answer(self, *, question, context, history):
            observed["question"] = question
            observed["context"] = context
            observed["history"] = history
            return "There are 6 assets in scope. [Asset WEB-1042]"

    monkeypatch.setattr("backend.services.analyst.AnalystModelAdapter", ConfiguredAnalyst)
    response = client.post(
        "/api/v1/analyst/ask",
        json={
            "question": "Explain that impact for the leadership team.",
            "history": [
                {"role": "user", "content": "What are the most critical findings?"},
                {"role": "assistant", "content": "Finding FND-8012 is critical."},
            ],
        },
        headers=auth,
    )

    assert response.status_code == 200
    body = response.json()
    assert body["answer"].startswith("There are 6 assets")
    assert body["mode"] == "ai-grounded"
    assert body["sources"] == ["SAM database", "AI analyst provider"]
    assert observed["question"].startswith("Explain that impact")
    assert observed["history"][0]["content"] == "What are the most critical findings?"
    assert observed["context"]["summary"]["totalAssets"] == 6
    assert observed["context"]["assetSampleLimit"] == 25
    assert "evidence" not in str(observed["context"]).lower()


def test_analyst_clearly_labels_rule_fallback_when_provider_fails(client, auth, monkeypatch):
    from backend.integrations.base import IntegrationError

    class UnavailableAnalyst:
        configured = True

        def answer(self, **_kwargs):
            raise IntegrationError("Provider request failed")

    monkeypatch.setattr("backend.services.analyst.AnalystModelAdapter", UnavailableAnalyst)
    response = client.post(
        "/api/v1/analyst/ask",
        json={"question": "How many assets are in the inventory?"},
        headers=auth,
    )

    assert response.status_code == 200
    assert response.json()["mode"] == "rule-based-fallback"
    assert "provider unavailable" in response.json()["warning"].lower()


def test_versioned_api_and_tamper_evident_asset_audit(client, auth):
    response = client.patch(
        "/api/v1/assets/WEB-1042",
        json={"compliance": 72},
        headers={**auth, "Idempotency-Key": "qa-asset-audit-patch-0001"},
    )
    assert response.status_code == 200
    events = client.get("/api/v1/audit", headers=auth).json()["items"]
    event = next(item for item in events if item["action"] == "asset.update")
    assert len(event["entry_hash"]) == 64
    assert event["previous_hash"] is not None
    assert client.get("/api/v1/audit/verify", headers=auth).json()["valid"] is True


def test_admin_user_creation_and_server_side_rbac(client, auth):
    rejected = client.post(
        "/api/v1/auth/users",
        json={"email": "viewer@sam.local", "password": QA_PASSWORD, "role": "viewer"},
        headers={**auth, "Idempotency-Key": "qa-create-viewer-account-00001"},
    )
    assert rejected.status_code == 422
    assert "viewer" not in {
        item["role"] for item in client.get("/api/v1/auth/users", headers=auth).json()["items"]
    }
    create_headers = {**auth, "Idempotency-Key": "qa-create-auditor-account-00001"}
    created = client.post(
        "/api/v1/auth/users",
        json={"email": "auditor-rbac@sam.local", "password": QA_PASSWORD, "role": "auditor"},
        headers=create_headers,
    )
    assert created.status_code == 201
    replay = client.post(
        "/api/v1/auth/users",
        json={"email": "auditor-rbac@sam.local", "password": QA_PASSWORD, "role": "auditor"},
        headers=create_headers,
    )
    assert replay.status_code == 201 and replay.json() == created.json()
    changed = client.post(
        "/api/v1/auth/users",
        json={"email": "different@sam.local", "password": QA_PASSWORD, "role": "auditor"},
        headers=create_headers,
    )
    assert changed.status_code == 409
    token = client.post(
        "/api/v1/auth/login", json={"email": "auditor-rbac@sam.local", "password": QA_PASSWORD}
    ).json()["access_token"]
    auditor = {"Authorization": "Bearer " + token}
    forbidden = client.post(
        "/api/v1/auth/users",
        json={"email": "other@sam.local", "password": QA_PASSWORD, "role": "admin"},
        headers={**auditor, "Idempotency-Key": "qa-forbidden-user-create-00001"},
    )
    assert forbidden.status_code == 403
    assert (
        client.post(
            "/api/v1/assets",
            json={"id": "WEB-9000", "name": "unauthorized.test", "kind": "Website"},
            headers=auditor,
        ).status_code
        == 403
    )
    assert client.get("/api/v1/containment/impact/SRV-2201", headers=auditor).status_code == 403
    assert client.get("/api/v1/audit", headers=auditor).status_code == 200
    assert client.get("/api/v1/containment/impact/SRV-2201").status_code == 401
    assert client.get("/api/v1/auth/users", headers=auditor).status_code == 403
    assert client.get("/api/v1/lifecycle-notifications", headers=auditor).status_code == 403
    auditor_id = next(
        item["id"]
        for item in client.get("/api/v1/auth/users?limit=200", headers=auth).json()["items"]
        if item["email"] == "auditor-rbac@sam.local"
    )
    assert (
        client.patch(
            f"/api/v1/auth/users/{auditor_id}/role",
            json={"role": "analyst"},
            headers={**auditor, "Idempotency-Key": "qa-auditor-role-update-denied-1"},
        ).status_code
        == 403
    )


def test_admin_user_access_management_lists_replays_and_revokes_sessions(client, auth):
    created = client.post(
        "/api/v1/auth/users",
        json={
            "email": "managed@sam.local",
            "password": QA_PASSWORD,
            "role": "auditor",
        },
        headers={**auth, "Idempotency-Key": "qa-create-managed-account-00001"},
    )
    assert created.status_code == 201
    login = client.post(
        "/api/v1/auth/login",
        json={"email": "managed@sam.local", "password": QA_PASSWORD},
    )
    assert login.status_code == 200
    managed_token = login.json()["access_token"]
    managed_auth = {"Authorization": "Bearer " + managed_token}

    page = client.get("/api/v1/auth/users?limit=1&offset=0", headers=auth)
    assert page.status_code == 200
    assert page.json()["total"] >= 2
    assert len(page.json()["items"]) == 1
    all_users = client.get("/api/v1/auth/users?limit=200&offset=0", headers=auth).json()
    managed = next(item for item in all_users["items"] if item["email"] == "managed@sam.local")

    headers = {**auth, "Idempotency-Key": "qa-user-deactivate-00000001"}
    disabled = client.patch(
        f"/api/v1/auth/users/{managed['id']}/active", json={"active": False}, headers=headers
    )
    replay = client.patch(
        f"/api/v1/auth/users/{managed['id']}/active", json={"active": False}, headers=headers
    )
    assert disabled.status_code == replay.status_code == 200
    assert disabled.json() == replay.json()
    assert disabled.json()["active"] is False
    assert client.get("/api/v1/auth/me", headers=managed_auth).status_code == 401
    assert (
        client.post(
            "/api/v1/auth/login",
            json={"email": "managed@sam.local", "password": QA_PASSWORD},
        ).status_code
        == 401
    )
    assert any(
        event["action"] == "user.active"
        for event in client.get("/api/v1/audit", headers=auth).json()["items"]
    )

    changed = client.patch(
        f"/api/v1/auth/users/{managed['id']}/active",
        json={"active": True},
        headers=headers,
    )
    assert changed.status_code == 409
    reactivated = client.patch(
        f"/api/v1/auth/users/{managed['id']}/active",
        json={"active": True},
        headers={**auth, "Idempotency-Key": "qa-user-reactivate-0000001"},
    )
    assert reactivated.status_code == 200
    assert reactivated.json()["active"] is True
    reactivated_login = client.post(
        "/api/v1/auth/login",
        json={"email": "managed@sam.local", "password": QA_PASSWORD},
    )
    assert reactivated_login.status_code == 200
    role_token = reactivated_login.json()["access_token"]
    role_headers = {"Authorization": "Bearer " + role_token}
    role_change_headers = {**auth, "Idempotency-Key": "qa-user-role-change-000001"}
    role_change = client.patch(
        f"/api/v1/auth/users/{managed['id']}/role",
        json={"role": "analyst"},
        headers=role_change_headers,
    )
    role_replay = client.patch(
        f"/api/v1/auth/users/{managed['id']}/role",
        json={"role": "analyst"},
        headers=role_change_headers,
    )
    assert role_change.status_code == role_replay.status_code == 200
    assert role_change.json() == role_replay.json()
    assert role_change.json()["role"] == "analyst"
    assert client.get("/api/v1/auth/me", headers=role_headers).status_code == 401
    assert (
        client.patch(
            f"/api/v1/auth/users/{managed['id']}/role",
            json={"role": "viewer"},
            headers=role_change_headers,
        ).status_code
        == 422
    )
    updated_login = client.post(
        "/api/v1/auth/login",
        json={"email": "managed@sam.local", "password": QA_PASSWORD},
    )
    assert updated_login.status_code == 200
    assert updated_login.json()["user"]["role"] == "analyst"

    current_user_id = client.get("/api/v1/auth/me", headers=auth).json()["id"]
    self_deactivation = client.patch(
        f"/api/v1/auth/users/{current_user_id}/active",
        json={"active": False},
        headers={**auth, "Idempotency-Key": "qa-self-deactivate-0000001"},
    )
    assert self_deactivation.status_code == 409
    self_role_change = client.patch(
        f"/api/v1/auth/users/{current_user_id}/role",
        json={"role": "viewer"},
        headers={**auth, "Idempotency-Key": "qa-self-role-change-000001"},
    )
    assert self_role_change.status_code == 422


def test_refresh_rotation_csrf_and_logout(client):
    login = client.post(
        "/api/v1/auth/login", json={"email": "admin@sam.local", "password": QA_PASSWORD}
    )
    assert login.status_code == 200
    assert "httponly" in login.headers.get("set-cookie", "").lower()
    csrf = login.cookies.get("sam_csrf")
    first_refresh = login.cookies.get("sam_refresh")
    denied = client.post("/api/v1/auth/refresh")
    assert denied.status_code == 401
    rotated = client.post("/api/v1/auth/refresh", headers={"X-CSRF-Token": csrf})
    assert rotated.status_code == 200
    assert rotated.cookies.get("sam_refresh") != first_refresh
    access = rotated.json()["access_token"]
    out = client.post("/api/v1/auth/logout", headers={"Authorization": "Bearer " + access})
    assert out.status_code == 200
    assert (
        client.get("/api/v1/auth/me", headers={"Authorization": "Bearer " + access}).status_code
        == 401
    )


def test_refresh_token_reuse_revokes_the_session_family(client):
    login = client.post(
        "/api/v1/auth/login", json={"email": "admin@sam.local", "password": QA_PASSWORD}
    )
    first_refresh = login.cookies["sam_refresh"]
    csrf = login.cookies["sam_csrf"]
    rotated = client.post("/api/v1/auth/refresh", headers={"X-CSRF-Token": csrf})
    assert rotated.status_code == 200
    rotated_refresh = rotated.cookies["sam_refresh"]

    client.cookies.set("sam_refresh", first_refresh)
    client.cookies.set("sam_csrf", csrf)
    replay = client.post("/api/v1/auth/refresh", headers={"X-CSRF-Token": csrf})
    assert replay.status_code == 401
    client.cookies.set("sam_refresh", rotated_refresh)
    client.cookies.set("sam_csrf", csrf)
    family_reuse = client.post("/api/v1/auth/refresh", headers={"X-CSRF-Token": csrf})
    assert family_reuse.status_code == 401


def test_failed_login_attempts_persist_and_lock_the_account(client):
    for _ in range(5):
        response = client.post(
            "/api/v1/auth/login",
            json={"email": "admin@sam.local", "password": QA_INVALID_PASSWORD},
        )
        assert response.status_code == 401
    locked = client.post(
        "/api/v1/auth/login", json={"email": "admin@sam.local", "password": QA_PASSWORD}
    )
    assert locked.status_code == 401
    with SessionLocal() as session:
        user = session.scalar(select(User).where(User.email == "admin@sam.local"))
        assert user is not None and user.failed_login_count == 5 and user.locked_until is not None


def test_containment_requires_independent_approval_and_never_claims_execution(client, auth):
    request = client.post(
        "/api/v1/containment/requests",
        json={"asset_id": "WEB-1042", "action": "Quarantine", "acknowledge_impact": True},
        headers={**auth, "Idempotency-Key": "qa-containment-approval-000001"},
    )
    assert request.status_code == 202
    action_id = request.json()["id"]
    self_review_headers = {**auth, "Idempotency-Key": "qa-containment-self-review-0001"}
    self_review = client.post(
        f"/api/v1/containment/requests/{action_id}/decision",
        json={"decision": "Approve", "note": "Not an independent reviewer"},
        headers=self_review_headers,
    )
    assert self_review.status_code == 409
    client.post(
        "/api/v1/auth/users",
        json={
            "email": "reviewer@sam.local",
            "password": QA_PASSWORD,
            "role": "security_admin",
        },
        headers={**auth, "Idempotency-Key": "qa-create-reviewer-account-0001"},
    )
    token = client.post(
        "/api/v1/auth/login",
        json={"email": "reviewer@sam.local", "password": QA_PASSWORD},
    ).json()["access_token"]
    approval_body = {"decision": "Approve", "note": "Approved pending configured connector"}
    reviewer_headers = {
        "Authorization": "Bearer " + token,
        "Idempotency-Key": "qa-containment-reviewer-approval-0001",
    }
    approval = client.post(
        f"/api/v1/containment/requests/{action_id}/decision",
        json=approval_body,
        headers=reviewer_headers,
    )
    replay = client.post(
        f"/api/v1/containment/requests/{action_id}/decision",
        json=approval_body,
        headers=reviewer_headers,
    )
    assert approval.status_code == 200
    assert replay.status_code == 200 and replay.json() == approval.json()
    assert approval.json()["externalActionExecuted"] is False
    assert approval.json()["executionStatus"] == "pending_connector"
    assert (
        client.post(
            f"/api/v1/containment/requests/{action_id}/decision",
            json={**approval_body, "note": "Different approval context"},
            headers=reviewer_headers,
        ).status_code
        == 409
    )
    assert client.get("/api/v1/assets/WEB-1042", headers=auth).json()["status"] == "Active"


def test_exception_review_is_idempotent_and_separate_from_the_requester(client, auth):
    created = client.post(
        "/api/v1/auth/users",
        json={
            "email": "exception-requester@sam.local",
            "password": QA_PASSWORD,
            "role": "analyst",
        },
        headers={**auth, "Idempotency-Key": "qa-create-exception-requester-1"},
    )
    assert created.status_code == 201
    token = client.post(
        "/api/v1/auth/login",
        json={
            "email": "exception-requester@sam.local",
            "password": QA_PASSWORD,
        },
    ).json()["access_token"]
    requester_headers = {
        "Authorization": "Bearer " + token,
        "Idempotency-Key": "qa-exception-request-0000001",
    }
    request = client.post(
        "/api/v1/exceptions",
        json={
            "asset_id": "WEB-1042",
            "reason": "Temporary patch validation exception for QA.",
            "expires_at": (datetime.now(UTC) + timedelta(days=14)).isoformat(),
        },
        headers=requester_headers,
    )
    assert request.status_code == 201
    exception_id = request.json()["id"]

    review_body = {"decision": "Approve", "note": "Approved with a bounded expiry"}
    reviewer_headers = {**auth, "Idempotency-Key": "qa-exception-review-0000001"}
    first = client.post(
        f"/api/v1/exceptions/{exception_id}/review", json=review_body, headers=reviewer_headers
    )
    replay = client.post(
        f"/api/v1/exceptions/{exception_id}/review", json=review_body, headers=reviewer_headers
    )
    assert first.status_code == replay.status_code == 200
    assert replay.json() == first.json()
    assert first.json()["status"] == "Approved"
    assert (
        client.post(
            f"/api/v1/exceptions/{exception_id}/review",
            json={**review_body, "decision": "Reject"},
            headers=reviewer_headers,
        ).status_code
        == 409
    )


def test_containment_idempotency_replays_without_duplicate_action(client, auth):
    body = {"asset_id": "WEB-1042", "action": "Quarantine", "acknowledge_impact": True}
    headers = {**auth, "Idempotency-Key": "qa-containment-retry-00000001"}

    first = client.post("/api/v1/containment/requests", json=body, headers=headers)
    replay = client.post("/api/v1/containment/requests", json=body, headers=headers)

    assert first.status_code == replay.status_code == 202
    assert first.json()["id"] == replay.json()["id"]
    assert client.get("/api/v1/containment/requests", headers=auth).json()["total"] == 1

    conflicting = client.post(
        "/api/v1/containment/requests",
        json={**body, "action": "Release"},
        headers=headers,
    )
    assert conflicting.status_code == 409


def test_workflow_idempotency_replays_and_releases_key_after_validation_failure(client, auth):
    headers = {**auth, "Idempotency-Key": "qa-workflow-retry-00000001"}
    invalid = client.post(
        "/api/v1/workflows",
        json={"kind": "Rescan", "asset_id": "UNKNOWN-ASSET", "payload": {"reason": "QA"}},
        headers=headers,
    )
    assert invalid.status_code == 404

    body = {
        "kind": "Rescan",
        "asset_id": "WEB-1042",
        "payload": {"reason": "Validate scanner refresh"},
    }
    first = client.post("/api/v1/workflows", json=body, headers=headers)
    replay = client.post("/api/v1/workflows", json=body, headers=headers)
    assert first.status_code == replay.status_code == 201
    assert first.json()["id"] == replay.json()["id"]

    changed = client.post(
        "/api/v1/workflows",
        json={**body, "payload": {"reason": "Different request"}},
        headers=headers,
    )
    assert changed.status_code == 409


def test_password_reset_requires_delivery_config_and_revokes_sessions(client):
    old = client.post(
        "/api/v1/auth/login", json={"email": "admin@sam.local", "password": QA_PASSWORD}
    ).json()["access_token"]
    assert (
        client.post(
            "/api/v1/auth/password-reset/request", json={"email": "admin@sam.local"}
        ).status_code
        == 503
    )
    reset = secrets.token_urlsafe(32)
    with SessionLocal() as session:
        user = session.scalar(select(User).where(User.email == "admin@sam.local"))
        assert user is not None
        session.add(
            PasswordResetToken(
                token_hash=token_digest(reset),
                user_id=user.id,
                expires_at=(datetime.now(UTC) + timedelta(minutes=20)).isoformat(),
                created_at=now(),
            )
        )
        session.commit()
    changed = client.post(
        "/api/v1/auth/password-reset/confirm",
        json={"token": reset, "new_password": QA_ROTATED_PASSWORD},
    )
    assert changed.status_code == 200
    assert (
        client.get("/api/v1/auth/me", headers={"Authorization": "Bearer " + old}).status_code == 401
    )
    assert (
        client.post(
            "/api/v1/auth/login",
            json={"email": "admin@sam.local", "password": QA_ROTATED_PASSWORD},
        ).status_code
        == 200
    )
    with SessionLocal() as session:
        user = session.scalar(select(User).where(User.email == "admin@sam.local"))
        assert user is not None
        user.password_hash = hash_password(QA_PASSWORD)
        user.failed_login_count = 0
        user.locked_until = None
        session.commit()


def test_asset_csv_import_is_queued_and_processed_with_row_errors(client, auth, monkeypatch):
    from backend.workers.import_tasks import process_asset_import

    queued_jobs = []

    def fake_delay(job_id):
        queued_jobs.append(job_id)
        return SimpleNamespace(id="unit-task-1")

    monkeypatch.setattr(process_asset_import, "delay", fake_delay)
    mapping = {
        "id": "Asset ID",
        "name": "Name",
        "kind": "Type",
        "classification": "Classification",
        "owner": "Owner",
        "compliance": "Compliance",
    }
    content = (
        b"Asset ID,Name,Type,Classification,Owner,Compliance\n"
        b"WEB-9901,imported.example,Website,External facing,QA,88\n"
        b"WEB-9901,duplicate.example,Website,External facing,QA,70\n"
        b"WEB-9902,invalid.example,Server,Internal facing,QA,not-a-number\n"
    )
    response = client.post(
        "/api/v1/imports/assets",
        headers={**auth, "Idempotency-Key": "qa-import-key-0000000001"},
        data={"column_mapping": json.dumps(mapping)},
        files={"file": ("inventory.csv", content, "text/csv")},
    )
    assert response.status_code == 202
    job_id = response.json()["job"]["id"]
    replay = client.post(
        "/api/v1/imports/assets",
        headers={**auth, "Idempotency-Key": "qa-import-key-0000000001"},
        data={"column_mapping": json.dumps(mapping)},
        files={"file": ("inventory.csv", content, "text/csv")},
    )
    assert replay.status_code == 202 and replay.json()["job"]["id"] == job_id
    assert queued_jobs == [job_id]
    with SessionLocal() as session:
        stored_job = session.get(ImportJob, job_id)
        assert stored_job is not None
        assert stored_job.idempotency_hash != "qa-import-key-0000000001"
        assert len(stored_job.idempotency_hash or "") == 64
        assert len(stored_job.request_hash or "") == 64
    conflicting = client.post(
        "/api/v1/imports/assets",
        headers={**auth, "Idempotency-Key": "qa-import-key-0000000001"},
        data={"column_mapping": json.dumps(mapping)},
        files={"file": ("inventory.csv", content.replace(b"not-a-number", b"91"), "text/csv")},
    )
    assert conflicting.status_code == 409
    processed = process_asset_import.run(job_id)
    assert (
        processed["status"] == "completed_with_errors"
        and processed["processed"] == 1
        and processed["rejected"] == 2
    )
    job = client.get(f"/api/v1/imports/jobs/{job_id}", headers=auth).json()
    assert job["processedRows"] == 3 and job["downloadAvailable"] is True
    assert client.get("/api/v1/assets/WEB-9901", headers=auth).status_code == 200
    import_lifecycle = client.get(
        "/api/v1/lifecycle-notifications?q=WEB-9901&action=create", headers=auth
    )
    assert import_lifecycle.status_code == 200
    assert import_lifecycle.json()["items"][0]["source_system"] == "SAM"
    assert "CSV import job" in import_lifecycle.json()["items"][0]["reason"]
    assert client.get(f"/api/v1/imports/jobs/{job_id}/download", headers=auth).status_code == 200


def test_import_worker_retry_resumes_committed_batch_without_duplicates(client, auth, monkeypatch):
    from backend.core.config import UPLOAD_DIR
    from backend.workers.import_tasks import process_asset_import

    monkeypatch.setattr(
        process_asset_import,
        "delay",
        lambda _job_id: SimpleNamespace(id="retryable-import-task"),
    )
    mapping = {"id": "Asset ID", "name": "Name", "kind": "Type"}
    rows = [
        {"Asset ID": f"WEB-RTRY-{index:04}", "Name": f"retry-{index}.example", "Type": "Website"}
        for index in range(101)
    ]
    csv_rows = "\n".join(f"{row['Asset ID']},{row['Name']},{row['Type']}" for row in rows)
    content = f"Asset ID,Name,Type\n{csv_rows}\n".encode()
    created = client.post(
        "/api/v1/imports/assets",
        headers={**auth, "Idempotency-Key": "qa-import-retry-00000001"},
        data={"column_mapping": json.dumps(mapping)},
        files={"file": ("retry.csv", content, "text/csv")},
    )
    assert created.status_code == 202
    job_id = created.json()["job"]["id"]

    calls = 0

    def fail_after_first_batch(_path):
        nonlocal calls
        calls += 1
        for line_number, row in enumerate(rows, start=2):
            if calls == 1 and line_number == 102:
                raise OSError("temporary file read failure")
            yield line_number, row

    monkeypatch.setattr("backend.workers.import_tasks.load_rows", fail_after_first_batch)
    with pytest.raises(OSError, match="temporary file read failure"):
        process_asset_import.run(job_id)

    with SessionLocal() as session:
        job = session.get(ImportJob, job_id)
        assert job is not None and job.status == "queued"
        assert job.input_path and Path(job.input_path).is_relative_to(UPLOAD_DIR)
        assert (
            session.scalar(select(Asset.id).where(Asset.source == f"file:{job_id}").limit(1))
            is not None
        )
        committed_count = len(
            session.scalars(select(Asset.id).where(Asset.source == f"file:{job_id}")).all()
        )
        assert committed_count == 100

    retried = process_asset_import.run(job_id)
    assert retried == {"status": "completed", "processed": 101, "rejected": 0}
    with SessionLocal() as session:
        job = session.get(ImportJob, job_id)
        imported_count = len(
            session.scalars(select(Asset.id).where(Asset.source == f"file:{job_id}")).all()
        )
        audit_events = session.scalars(
            select(AuditEvent).where(AuditEvent.action == "asset.import")
        ).all()
        assert job is not None and job.status == "completed" and job.input_path is None
        assert job.total_rows == job.processed_rows == imported_count == 101
        assert len(audit_events) == 101


def test_asset_export_runs_as_job_and_escapes_csv_formulas(client, auth, monkeypatch):
    from backend.workers.import_tasks import process_asset_export

    queued_jobs = []

    def fake_delay(job_id):
        queued_jobs.append(job_id)
        return SimpleNamespace(id="unit-export-1")

    monkeypatch.setattr(process_asset_export, "delay", fake_delay)
    created = client.post(
        "/api/v1/assets",
        json={"id": "WEB-9910", "name": "=1+1", "kind": "Website"},
        headers={**auth, "Idempotency-Key": "qa-asset-export-formula-0001"},
    )
    assert created.status_code == 201
    export_headers = {**auth, "Idempotency-Key": "qa-export-key-0000000001"}
    response = client.post("/api/v1/exports/assets", headers=export_headers)
    assert response.status_code == 202
    job_id = response.json()["job"]["id"]
    replay = client.post("/api/v1/exports/assets", headers=export_headers)
    assert replay.status_code == 202 and replay.json()["job"]["id"] == job_id
    assert queued_jobs == [job_id]
    assert process_asset_export.run(job_id)["status"] == "completed"
    download = client.get(f"/api/v1/imports/jobs/{job_id}/download", headers=auth)
    assert download.status_code == 200
    assert b"'=1+1" in download.content
