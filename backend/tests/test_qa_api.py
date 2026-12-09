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
        