from __future__ import annotations

import json
import stat
from pathlib import Path

import pytest
from conftest import QA_PASSWORD
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from backend.core.database import SessionLocal
from backend.core.security import hash_password
from backend.core.util import now
from backend.db.models import Asset, User
from backend.qa.accounts import QA_ROLES, provision_local_qa_accounts


def _create_user(client, admin_headers, email: str, role: str) -> dict:
    result = client.post(
        "/api/v1/auth/users",
        json={"email": email, "password": QA_PASSWORD, "role": role},
        headers={**admin_headers, "Idempotency-Key": f"notification-user-{role}-0001"},
    )
    assert result.status_code == 201
    login = client.post("/api/v1/auth/login", json={"email": email, "password": QA_PASSWORD})
    assert login.status_code == 200
    return {
        "id": login.json()["user"]["id"],
        "role": role,
        "headers": {"Authorization": "Bearer " + login.json()["access_token"]},
    }


def test_notification_center_access_filters_owner_scope_and_delivery_actions(client, auth):
    owner = _create_user(client, auth, "notification-owner@sam.local", "application_owner")
    analyst = _create_user(client, auth, "notification-analyst@sam.local", "analyst")
    auditor = _create_user(client, auth, "notification-auditor@sam.local", "auditor")
    security_admin = _create_user(
        client, auth, "notification-security-admin@sam.local", "security_admin"
    )

    created = client.post(
        "/api/v1/assets",
        json={
            "id": "QA-LIFECYCLE-001",
            "name": "notification.example.test",
            "kind": "Website",
            "classification": "External facing",
            "owner": "Digital Experience",
            "assigned_owner_user_id": owner["id"],
            "attributes": {"business_service": "Customer Portal"},
        },
        headers={**auth, "Idempotency-Key": "notification-asset-create-0001"},
    )
    assert created.status_code == 201

    filtered = client.get(
        "/api/v1/lifecycle-notifications?q=QA-LIFECYCLE-001&action=create&source_system=SAM",
        headers=auth,
    )
    assert filtered.status_code == 200
    items = filtered.json()["items"]
    owner_record = next(row for row in items if row["recipient"] == "notification-owner@sam.local")
    admin_record = next(row for row in items if row["recipient"] == "admin@sam.local")
    assert owner_record["event_action"] == "create"
    assert owner_record["previous_status"] == "Unregistered"
    assert owner_record["new_status"] == "Active"
    assert owner_record["source_system"] == "SAM"
    assert owner_record["business_service"] == "Customer Portal"
    assert owner_record["cmdb_sync_status"] == "awaiting_configuration"
    assert owner_record["status"] == "awaiting_configuration"
    assert owner_record["attempts"] == []
    assert owner_record["idempotency_key"]
    assert {row["recipient"] for row in items} >= {
        "admin@sam.local",
        "notification-security-admin@sam.local",
        "notification-owner@sam.local",
    }
    cmdb_pending = client.get(
        "/api/v1/lifecycle-notifications?q=QA-LIFECYCLE-001&cmdb_status=awaiting_configuration",
        headers=auth,
    )
    assert cmdb_pending.status_code == 200 and cmdb_pending.json()["total"] == len(items)
    no_cmdb_event = client.get(
        "/api/v1/lifecycle-notifications?q=QA-LIFECYCLE-001&cmdb_status=none", headers=auth
    )
    assert no_cmdb_event.status_code == 200 and no_cmdb_event.json()["total"] == 0

    analyst_feed = client.get(
        "/api/v1/lifecycle-notifications?q=QA-LIFECYCLE-001", headers=analyst["headers"]
    )
    assert analyst_feed.status_code == 200
    assert analyst_feed.json()["total"] == len(items)
    assert (
        client.get("/api/v1/lifecycle-notifications", headers=security_admin["headers"]).status_code
        == 200
    )
    assert (
        client.post(
            f"/api/v1/lifecycle-notifications/{owner_record['id']}/acknowledge",
            headers={**analyst["headers"], "Idempotency-Key": "analyst-no-ack-000001"},
        ).status_code
        == 403
    )
    assert (
        client.post(
            f"/api/v1/lifecycle-notifications/{owner_record['id']}/retry",
            headers={**analyst["headers"], "Idempotency-Key": "analyst-no-retry-00001"},
        ).status_code
        == 403
    )
    assert (
        client.get("/api/v1/lifecycle-notifications", headers=auditor["headers"]).status_code == 403
    )
    assert (
        client.get("/api/v1/lifecycle-notifications", headers=owner["headers"]).status_code == 403
    )
    assert (
        client.post(
            "/api/v1/assets/QA-LIFECYCLE-001/lifecycle",
            json={"action": "decommission", "reason": "Owner cannot change lifecycle"},
            headers={**owner["headers"], "Idempotency-Key": "owner-no-decommission-0001"},
        ).status_code
        == 403
    )

    owner_feed = client.get("/api/v1/owner/notifications", headers=owner["headers"])
    assert owner_feed.status_code == 200
    assert owner_feed.json()["total"] == 1
    assert owner_feed.json()["items"][0]["asset_id"] == "QA-LIFECYCLE-001"
    assert owner_feed.json()["items"][0]["recipient"] == "notification-owner@sam.local"

    acknowledged = client.post(
        f"/api/v1/lifecycle-notifications/{admin_record['id']}/acknowledge",
        headers={**auth, "Idempotency-Key": "admin-ack-notification-0001"},
    )
    assert acknowledged.status_code == 200
    assert acknowledged.json()["acknowledged_by"]
    assert (
        client.get(
            "/api/v1/lifecycle-notifications?status=awaiting_configuration&limit=1", headers=auth
        ).json()["total"]
        >= 1
    )

    # Retry remains disabled unless SMTP is configured; no false queued state is returned.
    import backend.api.lifecycle_notifications as notification_api

    assert (
        client.post(
            f"/api/v1/lifecycle-notifications/{admin_record['id']}/retry",
            headers={**auth, "Idempotency-Key": "admin-retry-unconfigured-0001"},
        ).status_code
        == 409
    )
    assert notification_api.SMTP_HOST == ""


def test_viewer_is_rejected_and_database_role_constraint_is_enforced(client, auth):
    unsupported = client.post(
        "/api/v1/auth/users",
        json={"email": "old-viewer@sam.local", "password": QA_PASSWORD, "role": "viewer"},
        headers={**auth, "Idempotency-Key": "unsupported-viewer-role-0001"},
    )
    assert unsupported.status_code == 422
    with SessionLocal() as session:
        session.add(
            User(
                email="raw-viewer@sam.local",
                password_hash=hash_password(QA_PASSWORD),
                role="viewer",
                active=True,
                created_at=now(),
            )
        )
        with pytest.raises(IntegrityError):
            session.commit()
        session.rollback()


def test_local_qa_role_provisioning_is_repeatable_and_private(tmp_path: Path, client):
    credential_path = tmp_path / "private" / "roles.json"
    first = provision_local_qa_accounts(credential_path, QA_PASSWORD)
    second = provision_local_qa_accounts(credential_path, QA_PASSWORD)
    assert first == second == [{"email": email, "role": role} for email, role in QA_ROLES]
    assert stat.S_IMODE(credential_path.stat().st_mode) == 0o600
    data = json.loads(credential_path.read_text())
    passwords = [item["password"] for item in data["accounts"]]
    assert len(passwords) == len(set(passwords)) == 5
    assert {item["role"] for item in data["accounts"]} == {
        "admin",
        "security_admin",
        "analyst",
        "auditor",
        "application_owner",
    }
    for account in data["accounts"]:
        login = client.post(
            "/api/v1/auth/login",
            json={"email": account["email"], "password": account["password"]},
        )
        assert login.status_code == 200
        assert login.json()["user"]["role"] == account["role"]
    with SessionLocal() as session:
        owner = session.scalar(select(User).where(User.email == "application-owner@sam.local"))
        assert owner is not None and owner.active and owner.role == "application_owner"
        assigned = session.scalars(
            select(Asset.id).where(Asset.assigned_owner_user_id == owner.id)
        ).all()
        assert set(assigned) >= {"WEB-1042", "WEB-1048", "SRV-2201", "SRV-2233"}


def test_staging_role_provisioning_is_explicit_repeatable_and_private(
    tmp_path: Path, monkeypatch, client
):
    import backend.qa.staging_accounts as staging_accounts

    monkeypatch.setattr(
        staging_accounts,
        "DATABASE_URL",
        "postgresql+psycopg://staging-user:masked@localhost/sam_staging",
    )
    local_path = tmp_path / "local" / "roles.json"
    provision_local_qa_accounts(local_path, QA_PASSWORD)
    with SessionLocal() as session:
        session.add(
            Asset(
                id="STAGING-OWNER-ASSET",
                name="staging-owner.example.test",
                kind="Website",
                created_at=now(),
                updated_at=now(),
            )
        )
        session.commit()
    credentials_path = tmp_path / "staging" / "roles.json"
    first = staging_accounts.provision_staging_accounts(
        credentials_path,
        owner_asset_ids=("STAGING-OWNER-ASSET",),
    )
    second = staging_accounts.provision_staging_accounts(credentials_path)
    assert (
        first
        == second
        == [{"email": email, "role": role} for email, role in staging_accounts.STAGING_ROLES]
    )
    assert stat.S_IMODE(credentials_path.stat().st_mode) == 0o600
    staging_passwords = [
        item["password"] for item in json.loads(credentials_path.read_text())["accounts"]
    ]
    staging_data = json.loads(credentials_path.read_text())["accounts"]
    assert len(staging_passwords) == len(set(staging_passwords)) == 5
    for account in staging_data:
        login = client.post(
            "/api/v1/auth/login",
            json={"email": account["email"], "password": account["password"]},
        )
        assert login.status_code == 200
        assert login.json()["user"]["role"] == account["role"]
    local_passwords = [item["password"] for item in json.loads(local_path.read_text())["accounts"]]
    assert set(staging_passwords).isdisjoint(local_passwords)
    with SessionLocal() as session:
        owner = session.scalar(
            select(User).where(User.email == "sam-application-owner@staging.local")
        )
        assert owner is not None and owner.role == "application_owner"
        assigned = session.scalars(
            select(Asset.id).where(Asset.assigned_owner_user_id == owner.id)
        ).all()
        assert set(assigned) == {"STAGING-OWNER-ASSET"}
