"""Apply CMDB outbox and inbound records without silently overwriting conflicts."""

from __future__ import annotations

import hashlib
import json
import secrets

from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.core.config import CMDB_EXTERNAL_OWNED_FIELDS, CMDB_FIELD_MAPPING
from backend.core.util import now
from backend.db.models import (
    Asset,
    AssetLifecycleEvent,
    CMDBAssetLink,
    CMDBReconciliation,
    CMDBSyncEvent,
)
from backend.integrations.base import IntegrationError
from backend.integrations.cmdb import get_cmdb_adapter

FIELD_NAMES = {
    "id",
    "name",
    "kind",
    "classification",
    "owner",
    "environment",
    "criticality",
    "status",
    "source_id",
}


def _loads(value: str | None) -> dict:
    try:
        decoded = json.loads(value or "{}")
    except (TypeError, json.JSONDecodeError):
        return {}
    return decoded if isinstance(decoded, dict) else {}


def _provider_snapshot(asset: dict) -> dict:
    return {key: asset.get(key) for key in CMDB_FIELD_MAPPING if key in FIELD_NAMES}


def process_outbound(session: Session, event_row: CMDBSyncEvent) -> str:
    envelope = _loads(event_row.payload)
    asset = envelope.get("asset")
    if not isinstance(asset, dict):
        raise IntegrationError("CMDB event does not contain an asset snapshot")
    link = session.get(CMDBAssetLink, event_row.asset_id) if event_row.asset_id else None
    adapter = get_cmdb_adapter(session)
    if adapter.provider != event_row.provider:
        raise IntegrationError(
            "CMDB provider is not configured for this event; restore its original provider before retrying"
        )
    provider_reference = adapter.upsert_asset(
        asset=asset,
        correlation_id=f"sam:asset:{asset['id']}",
        external_id=link.external_id if link and link.provider == event_row.provider else None,
        external_table=link.external_table
        if link and link.provider == event_row.provider
        else None,
    )
    if link is None and event_row.asset_id:
        link = CMDBAssetLink(
            asset_id=event_row.asset_id,
            provider=event_row.provider,
            external_id=provider_reference,
            external_table=None,
            last_cmdb_snapshot=json.dumps(_provider_snapshot(asset), sort_keys=True),
            last_sam_snapshot=json.dumps(asset, sort_keys=True),
            last_synced_at=now(),
            updated_at=now(),
        )
        session.add(link)
    elif link is not None:
        link.external_id = provider_reference
        link.last_cmdb_snapshot = json.dumps(_provider_snapshot(asset), sort_keys=True)
        link.last_sam_snapshot = json.dumps(asset, sort_keys=True)
        link.last_synced_at = now()
        link.updated_at = now()
    return provider_reference


def _mapped_inbound(event_row: CMDBSyncEvent) -> dict:
    envelope = _loads(event_row.payload)
    raw = envelope.get("data")
    if not isinstance(raw, dict):
        raise IntegrationError("CMDB event data is invalid")
    reverse = {
        provider_field: sam_field for sam_field, provider_field in CMDB_FIELD_MAPPING.items()
    }
    values = {
        sam_field: raw[provider_field]
        for provider_field, sam_field in reverse.items()
        if provider_field in raw and sam_field in FIELD_NAMES
    }
    if "name" in values:
        values["name"] = str(values["name"]).strip()[:255]
        if not values["name"]:
            raise IntegrationError("CMDB asset name cannot be empty")
    if "status" in values:
        raw_status = str(values["status"]).strip().lower().replace("_", " ")
        status_map = {
            "1": "Active",
            "active": "Active",
            "in service": "Active",
            "2": "Retired",
            "retired": "Retired",
            "decommissioned": "Retired",
            "3": "Pending Verification",
            "pending verification": "Pending Verification",
            "4": "Discovered",
            "discovered": "Discovered",
            "5": "Monitored",
            "monitored": "Monitored",
        }
        if raw_status not in status_map:
            raise IntegrationError("CMDB asset status is not supported")
        values["status"] = status_map[raw_status]
    if "kind" in values and values["kind"] not in {"Website", "Server"}:
        values["kind"] = "Website" if "web" in str(values["kind"]).lower() else "Server"
    if "classification" in values:
        normalized = str(values["classification"]).strip().lower().replace("_", " ")
        values["classification"] = (
            "External facing"
            if normalized in {"external", "external facing", "internet facing", "true", "yes", "1"}
            else "Internal facing"
            if normalized in {"internal", "internal facing", "false", "no", "0"}
            else "Unknown"
        )
    if "criticality" in values:
        normalized = str(values["criticality"]).strip().lower()
        if normalized in {"1", "critical", "very high"}:
            values["criticality"] = "Critical"
        elif normalized in {"2", "high"}:
            values["criticality"] = "High"
        elif normalized in {"3", "medium", "moderate"}:
            values["criticality"] = "Medium"
        else:
            values["criticality"] = "Low" if normalized in {"4", "low"} else "Medium"
    if "environment" in values:
        values["environment"] = str(values["environment"]).strip()[:80] or "Unknown"
    if "owner" in values:
        values["owner"] = str(values["owner"]).strip()[:255]
    return values


def _new_asset_id(provider: str, external_id: str) -> str:
    suffix = hashlib.sha256(f"{provider}:{external_id}".encode()).hexdigest()[:40]
    return f"cmdb:{suffix}"


def _create_reconciliation(
    session: Session,
    event_row: CMDBSyncEvent,
    asset: Asset,
    conflicts: dict,
    incoming: dict,
) -> None:
    session.add(
        CMDBReconciliation(
            id=secrets.token_urlsafe(18),
            event_id=event_row.id,
            asset_id=asset.id,
            conflicts=json.dumps(conflicts, sort_keys=True),
            sam_snapshot=json.dumps(
                {field: getattr(asset, field) for field in incoming if hasattr(asset, field)},
                sort_keys=True,
            ),
            cmdb_snapshot=json.dumps(incoming, sort_keys=True),
            status="pending",
            created_at=now(),
        )
    )
    event_row.status = "conflict"
    event_row.last_error = "Incoming CMDB values conflict with changes made in SAM"
    event_row.completed_at = now()
    event_row.updated_at = now()


def process_inbound(session: Session, event_row: CMDBSyncEvent) -> str:
    values = _mapped_inbound(event_row)
    if not event_row.external_id:
        raise IntegrationError("CMDB event has no external record identifier")
    link = session.scalar(
        select(CMDBAssetLink).where(
            CMDBAssetLink.provider == event_row.provider,
            CMDBAssetLink.external_id == event_row.external_id,
        )
    )
    asset = session.get(Asset, link.asset_id) if link is not None else None
    if asset is None:
        asset = session.scalar(
            select(Asset).where(
                Asset.source == event_row.provider, Asset.source_id == event_row.external_id
            )
        )
    lifecycle_action = (
        "decommission"
        if event_row.event_type in {"asset.decommissioned", "asset.deleted"}
        else "onboard"
        if event_row.event_type == "asset.reactivated"
        else None
    )
    if asset is None:
        asset = Asset(
            id=_new_asset_id(event_row.provider, event_row.external_id),
            name=values.get("name") or f"Imported CMDB asset {event_row.external_id[:32]}",
            kind=values.get("kind", "Server"),
            classification=values.get("classification", "Unknown"),
            owner=values.get("owner", ""),
            environment=values.get("environment", "Unknown"),
        