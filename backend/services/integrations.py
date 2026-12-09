"""Connector reconciliation: map provider records into SAM-owned inventory and findings."""

from __future__ import annotations

import hashlib
import json
import logging
from datetime import UTC, datetime
from typing import cast

from sqlalchemy import select, update
from sqlalchemy.engine import CursorResult
from sqlalchemy.orm import Session

from backend.db.models import Asset, Finding, SyncRun, ThreatIntelRecord
from backend.integrations.base import IntegrationError
from backend.integrations.qualys import QualysAdapter, QualysDetection, QualysHost
from backend.integrations.servicenow import ServiceNowAdapter, ServiceNowCI
from backend.integrations.threat_intel import ThreatIntelAdapter
from backend.services.audit import record_event
from backend.services.finding_cves import all_finding_cves, normalize_cves, replace_finding_cves
from backend.services.lifecycle_notifications import record_lifecycle_event
from backend.services.sla import apply_sla_policy

SEVERITY_MAP = {
    "1": "Informational",
    "2": "Low",
    "3": "Medium",
    "4": "High",
    "5": "Critical",
    "informational": "Informational",
    "low": "Low",
    "medium": "Medium",
    "high": "High",
    "critical": "Critical",
}
logger = logging.getLogger(__name__)
CRITICALITY_MAP = {
    "1": "Critical",
    "critical": "Critical",
    "very high": "Critical",
    "2": "High",
    "high": "High",
    "3": "Medium",
    "medium": "Medium",
    "4": "Low",
    "low": "Low",
}


def _normalize_exposure(value: str | None) -> str:
    normalized = (value or "").strip().lower().replace("_", " ")
    if normalized in {"external", "external facing", "internet facing", "true", "yes", "1"}:
        return "External facing"
    if normalized in {"internal", "internal facing", "false", "no", "0"}:
        return "Internal facing"
    return "Unknown"


def _criticality(value: str | None) -> str:
    normalized = (value or "").strip().lower()
    for label in ("critical", "high", "medium", "low"):
        if (
            normalized == label
            or normalized.startswith(f"{label} ")
            or normalized.startswith(f"{label} -")
        ):
            return label.title()
    return CRITICALITY_MAP.get(normalized, "Medium")


def _upsert_asset(session: Session, values: dict) -> tuple[Asset, bool]:
    asset = session.scalar(
        select(Asset).where(
            Asset.source == values["source"], Asset.source_id == values["source_id"]
        )
    )
    created = asset is None
    if asset is None:
        asset = Asset(
            id=values["id"],
            name=values["name"],
            kind=values["kind"],
            source=values["source"],
            source_id=values["source_id"],
            created_at=values["updated_at"],
        )
        session.add(asset)
    for key, value in values.items():
        setattr(asset, key, value)
    return asset, created


def _qualys_asset_values(host: QualysHost, timestamp: str) -> dict:
    details = {
        "provider": "Qualys VMDR",
        "ip_address": host.ip,
        "dns": host.dns,
        "operating_system": host.os,
        "tracking_method": host.tracking_method,
        "last_activity": host.last_activity,
    }
    return {
        "id": f"qualys:{host.provider_id}",
        "name": host.name[:255],
        "kind": "Server",
        "classification": "Unknown",
        "owner": "",
        "environment": "Unknown",
        "criticality": "Medium",
        "compliance": None,
        "status": "Active",
        "waf": None,
        "source": "qualys",
        "source_id": host.provider_id,
        "attributes": json.dumps(details, sort_keys=True),
        "updated_at": timestamp,
    }


def _qualys_finding_values(host: Asset, detection: QualysDetection, timestamp: str) -> dict:
    source_ref = f"{detection.host_id}:{detection.qid}"
    state = "Resolved" if detection.status.strip().upper() == "FIXED" else "Open"
    cves = normalize_cves(detection.cves)
    return {
        "id": f"qualys:{source_ref}"[:150],
        "asset_id": host.id,
        "source": "qualys",
        "source_finding_id": source_ref,
        "title": detection.title[:500],
        "cve": cves[0] if cves else None,
        "cves": cves,
        "severity": SEVERITY_MAP.get(detection.severity.strip().lower(), "Medium"),
        "state": state,
        "first_seen": detection.first_seen,
        "last_seen": detection.last_seen,
        "due_at": None,
        "evidence": json.dumps(
            {"qid": detection.qid, "status": detection.status, "cves": cves},
            sort_keys=True,
        ),
        "updated_at": timestamp,
    }


def _save_progress(session: Session, run_id: str, records_read: int, records_written: int) -> None:
    run = session.get(SyncRun, run_id)
    if run:
        run.records_read = records_read
        run.records_written = records_written
        session.commit()


def _sync_qualys(session: Session, run_id: str) -> tuple[int, int]:
    adapter = QualysAdapter()
    timestamp = datetime.now(UTC).isoformat()
    records_read = 0
    records_written = 0
    batch_size = 500
    for host in adapter.iter_assets():
        asset, created = _upsert_asset(session, _qualys_asset_values(host, timestamp))
        if created:
            digest = hashlib.sha256(f"qualys:{host.provider_id}".encode()).hexdigest()
            record_lifecycle_event(
                session,
                asset=asset,
                action="create",
                source_system="SAM",
                previous_status="Unregistered",
                new_status=asset.status,
                reason="Asset added from a Qualys VMDR synchronization.",
                idempotency_key=f"asset:qualys:{digest}",
                correlation_id=f"sam:qualys:{digest[:40]}",
                created_at=timestamp,
            )
        records_read += 1
        records_written += 1
        if records_read % batch_size == 0:
            _save_progress(session, run_id, records_read, records_written)
    session.flush()
    session.commit()
    for detection in adapter.iter_detections():
        records_read += 1
        mapped_asset = session.get(Asset, f"qualys:{detection.host_id}")
        if mapped_asset is None:
            if records_read % batch_size == 0:
                _save_progress(session, run_id, records_read, records_written)
            continue
        values = _qualys_finding_values(mapped_asset, detection, timestamp)
        linked_cves = values.pop("cves")
        existing = session.scalar(
            select(Finding).where(
                Finding.source == "qualys",
                Finding.source_finding_id == values["source_finding_id"],
                Finding.asset_id == mapped_asset.id,
            )
        )
        if existing is None:
            finding = Finding(created_at=timestamp, **values)
            session.add(finding)
            apply_sla_policy(session, finding)
        else:
            finding = existing
            for key, value in values.items():
                if key == "due_at" and value is None and finding.due_at:
                    continue
                setattr(existing, key, value)
        replace_finding_cves(session, finding, linked_cves)
        records_written += 1
        if records_read % batch_size == 0:
            _save_progress(session, run_id, records_read, records_written)
    session.flush()
    _save_progress(session, run_id, records_read, records_written)
    return records_read, records_written


def _servicenow_asset_values(ci: ServiceNowCI, timestamp: str) -> dict:
    table_class = f"{ci.table} {ci.class_name or ''}".lower()
    kind = (
        "Website"
        if any(term in table_class for term in ("website", "web_application", "web app"))
        else "Server"
    )
    attributes = {
        "provider": "ServiceNow CMDB",
        "table": ci.table,
        "hostname": ci.hostname,
        "ip_address": ci.ip_address,
        "operating_system": ci.os,
        "manufacturer":