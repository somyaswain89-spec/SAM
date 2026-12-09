"""Contract tests for durable CMDB sync and authenticated inbound events."""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import time

from sqlalchemy import select

from backend.core.database import SessionLocal
from backend.db.models import Asset, AssetLifecycleEvent, CMDBSyncEvent, LifecycleNotification
from backend.workers.cmdb_tasks import deliver_cmdb_event


def _signed_headers(secret: str, payload: bytes) -> dict[str, str]:
    timestamp = str(int(time.time()))
    signature = hmac.new(
        secret.encode(), timestamp.encode() + b"." + payload, hashlib.sha256
    ).hexdigest()
    return {"X-CMDB-Timestamp": timestamp, "X-CMDB-Signature": f"sha256={signature}"}


def test_asset_change_creates_durable_unconfigured_cmdb_outbox(client, auth):
    response = client.post(
        "/api/v1/assets",
        json={"id": "CMDB-OUTBOX-1", "name": "cmdb-outbox.example.test", "kind": "Website"},
        headers={**auth, "Idempotency-Key": "cmdb-outbox-create-00001"},
    )
    assert response.status_code == 201

    with SessionLocal() as session:
        row = session.scalar(select(CMDBSyncEvent).where(CMDBSyncEvent.asset_id == "CMDB-OUTBOX-1"))
        assert row is not None
        assert row.direction == "outbound"
        assert row.event_type == "asset.created"
        assert row.status == "awaiting_configuration"
        assert json.loads(row.payload)["asset"]["id"] == "CMDB-OUTBOX-1"

    status = client.get("/api/v1/integrations/cmdb/status", headers=auth)
    assert status.status_code == 200
    assert status.json()["mode"] == "unconfigured"
    assert status.json()["counts"]["awaiting_configuration"] >= 1


def test_signed_cmdb_webhook_is_idempotent_and_updates_asset(client, auth, monkeypatch):
    import backend.api.integrations as integrations_api
    import backend.workers.cmdb_tasks as cmdb_tasks

    secret = secrets.token_urlsafe(48)
    monkeypatch.setattr(integrations_api, "CMDB_PROVIDER", "sandbox")
    monkeypatch.setattr(cmdb_tasks, "CMDB_PROVIDER", "sandbox")
    monkeypatch.setattr(cmdb_tasks.deliver_cmdb_event, "delay", lambda event_id: None)
    monkeypatch.setattr(integrations_api, "CMDB_INBOUND_ENABLED", True)
    monkeypatch.setattr(integrations_api, "CMDB_WEBHOOK_SECRET", secret)
    payload = json.dumps(
        {
            "event_id": "snow-change-0000001",
            "event_type": "asset.created",
            "external_id": "0123456789abcdef0123456789abcdef",
            "table": "cmdb_ci_server",
            "data": {
                "name": "CMDB imported server",
                "u_sam_asset_kind": "Server",
                "u_sam_classification": "internal",
                "business_criticality": "critical",
                "environment": "production",
                "owned_by": "Platform",
            },
        },
        separators=(",", ":"),
    ).encode()
    headers = _signed_headers(secret, payload)
    first = client.post("/api/v1/integrations/cmdb/webhook", content=payload, headers=headers)
    replay = client.post("/api/v1/integrations/cmdb/webhook", content=payload, headers=headers)
    assert first.status_code == 202
    assert replay.status_code == 202
    assert replay.json()["duplicate"] is True

    delivered = deliver_cmdb_event.run(first.json()["id"])
    assert delivered["status"] == "succeeded"
    with SessionLocal() as session:
        asset = session.scalar(
            select(Asset).where(Asset.source_id == "0123456789abcdef0123456789abcdef")
        )
        event = session.get(CMDBSyncEvent, first.json()["id"])
        lifecycle_events = session.scalars(select(AssetLifecycleEvent)).all()
        lifecycle_notifications = session.scalars(select(LifecycleNotification)).all()
        assert asset is not None
        assert asset.name == "CMDB imported server"
        assert asset.criticality == "Critical"
        assert event is not None and event.status == "succeeded"
        assert lifecycle_events, "inbound CMDB event should create lifecycle history"
        assert lifecycle_notifications, "inbound CMDB event should create recipient notifications"
    lifecycle_feed = client.get(
        "/api/v1/lifecycle-notifications?q=CMDB imported server", headers=auth
    )
    assert lifecycle_feed.status_code == 200
    cmdb_notice = next(
        row
        for row in lifecycle_feed.json()["items"]
        if row["asset_id"] == asset.id and row["source_system"] == "CMDB"
    )
    assert cmdb_notice["event_action"] == "created"
    assert cmdb_notice["cmdb_sync_status"] == "succeeded"
    assert cmdb_notice["cmdb_provider"] == "sandbox"

    # A one-sided provider change is applied when the field is CMDB-owned.
    update_payload = json.dumps(
        {
            "event_id": "snow-change-0000002",
            "event_type": "asset.updated",
            "external_id": "0123456789abcdef0123456789abcdef",
            "table": "cmdb_ci_server",
            "data": {
                "name": "CMDB server version two",
                "u_sam_asset_kind": "Server",
                "u_sam_classification": "internal",
                "business_criticality": "critical",
            },
        },
        separators=(",", ":"),
    ).encode()
    update = client.post(
        "/api/v1/integrations/cmdb/webhook",
        content=update_payload,
        headers=_signed_headers(secret, update_payload),
    )
    assert update.status_code == 202
    assert deliver_cmdb_event.run(update.json()["id"])["status"] == "succeeded"
    with SessionLocal() as session:
        asset = session.scalar(
            select(Asset).where(Asset.source_id == "0123456789abcdef0123456789abcdef")
        )
        assert asset is not None
        assert asset.name == "CMDB server version two"
        asset.name = "SAM independently changed name"
        session.commit()

    conflict_payload = json.dumps(
        {
            "event_id": "snow-change-0000003",
            "event_type": "asset.updated",
            "external_id": "0123456789abcdef0123456789abcdef",
            "table": "cmdb_ci_server",
            "data": {
                "name": "CMDB independently changed name",
                "u_sam_asset_kind": "Server",
                "u_sam_classification": "internal",
                "business_criticality": "critical",
            },
        },
        separators=(",", ":"),
    ).encode()
    conflict = client.post(
        "/api/v1/integrations/cmdb/webhook",
        content=conflict_payload,
        headers=_signed_headers(secret, conflict_payload),
    )
    assert conflict.status_code == 202
    assert deliver_cmdb_event.run(conflict.json()["id"])["status"] == "conflict"
    conflict_list = client.get(
        "/api/v1/integrations/cmdb/reconciliations?status=pending", headers=auth
    )
    assert conflict_list.status_code == 200
    conflict_item = next(
        item for item in conflict_list.json()["items"] if item["event_id"] == conflict.json()["id"]
    )
    assert conflict_item["conflicts"]["name"]["sam"] == "SAM independently changed name"
    resolved = client.post(
        f"/api/v1/integrations/cmdb/reconciliations/{conflict_item['id']}/resolve",
        json={"resolution": "use_cmdb", "note": "Approved source of truth review"},
        headers=auth,
    )
    assert resolved.status_code == 200
    with SessionLocal() as session:
        asset = session.scalar(
            select(Asset).where(Asset.source_id == "0123456789abcdef0123456789abcdef")
        )
        assert asset is not None
        assert asset.name == "CMDB independently changed name"

    for event_type, event_id, install_status, expected_action, expected_status in (
        ("asset.decommissioned", "snow-lifecycle-retire-01", "2", "decommission", "Retired"),
        ("asset.reactivated", "snow-lifecycle-reactivate-01", "1", "onboard", "Active"),
    ):
        lifecycle_payload = json.dumps(
            {
                "event_id": event_id,
                "event_type": event_type,
                "external_id": "0123456789abcdef0123456789abcdef",
                "table": "cmdb_ci_server",
                "data": {"install_status": install_status},
            },
            separators=(",", ":"),
        ).encode()
        accepted_event = client.post(
            "/api/v1/integrations/cmdb/webhook",
            content=lifecycle_payload,
            headers=_signed_headers(secret, lifecycle_payload),
        )
        assert accepted_event.status_code == 202
        assert deliver_cmdb_event.run(accepted_event.json()["id"])["status"] == "succeeded"
        with SessionLocal() as session:
            current_asset = session.scalar(
                select(Asset).where(Asset.source_id == "0123456789abcdef0123456789abcdef")
            )
            recorded = session.scalar(
                select(AssetLifecycleEvent).where(
                    AssetLifecycleEvent.idempotency_key == f"cmdb:{accepted_event.json()['id']}"
                )
            )
            assert current_asset is not None and current_asset.status == expected_status
            assert recorded is not None and recorded.action == expected_action
            assert recorded.source_system == "CMDB"
        lifecycle_history = client.get(
            f"/api/v1/lifecycle-notifications?q=CMDB independently changed name&action={expected_action}",
            headers=auth,
        )
        assert lifecycle_history.status_code == 200
        assert any(
            item["event_action"] == expected_action
            and item["source_system"] == "CMDB"
            and item["cmdb_sync_status"] == "succeeded"
            for item in lifecycle_history.json()["items"]
        )


def test_cmdb_webhook_rejects_invalid_signature_and_replayed_timestamp(client, monkeypatch):
    import backend.api.integrations as integrations_api

    monkeypatch.setattr(integrations_api, "CMDB_PROVIDER", "sandbox")
    monkeypatch.setattr(integrations_api, "CMDB_INBOUND_ENABLED", True)
    monkeypatch.setattr(integrations_api, "CMDB_WEBHOOK_SECRET", secrets.token_urlsafe(48))
    payload = (
        b'{"event_id":"snow-event-1","event_type":"asset.updated","external_id":"a","data":{}}'
    )
    response = client.post(
        "/api/v1/integrations/cmdb/webhook",
        content=payload,
        headers={"X-CMDB-Timestamp": str(int(time.time())), "X-CMDB-Signature": "sha256=bad"},
    )
    assert response.status_code == 401

    stale = str(int(time.time()) - 600)
    response = client.post(
        "/api/v1/integrations/cmdb/webhook",
        content=payload,
        headers={"X-CMDB-Timestamp": stale, "X-CMDB-Signature": "sha256=bad"},
    )
    assert response.status_code == 401
