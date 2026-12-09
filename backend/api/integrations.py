"""Authenticated integration status, connection validation, and background sync APIs."""

from __future__ import annotations

import hashlib
import hmac
import json
import time
import uuid
from datetime import UTC, datetime

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from backend.core.config import (
    CMDB_INBOUND_ENABLED,
    CMDB_OUTBOUND_ENABLED,
    CMDB_PROVIDER,
    CMDB_WEBHOOK_SECRET,
    SERVICENOW_TABLES,
)
from backend.core.database import get_db
from backend.core.security import current_user, require_roles
from backend.db.models import CMDBReconciliation, CMDBSyncEvent, SyncRun
from backend.integrations.analyst_model import AnalystModelAdapter
from backend.integrations.base import IntegrationError
from backend.integrations.cmdb import get_cmdb_adapter
from backend.integrations.qualys import QualysAdapter
from backend.integrations.servicenow import ServiceNowAdapter
from backend.integrations.servicenow_tickets import ServiceNowTicketAdapter
from backend.integrations.threat_intel import ThreatIntelAdapter
from backend.schemas.cmdb import (
    CMDBReconciliationResolve,
    CMDBStatusRead,
    CMDBWebhookEvent,
)
from backend.schemas.integrations import (
    ConnectionTestRead,
    IntegrationStatusRead,
    SyncRunCreated,
    SyncRunPage,
)
from backend.schemas.tickets import ServiceNowTicketRequest, TicketLinkPage, TicketLinkRead
from backend.services.audit import record_event
from backend.services.cmdb_sync import resolve_reconciliation
from backend.services.tickets import (
    TicketConflict,
    TicketNotFound,
    TicketOutcomeUnknown,
    TicketProviderFailure,
    create_servicenow_ticket,
    list_tickets,
)
from backend.workers.integration_tasks import run_integration_sync

router = APIRouter(prefix="/integrations", tags=["integrations"])
CMDB_WRITERS = ("admin", "security_admin")
ADAPTERS = {
    "qualys": ("Qualys VMDR", QualysAdapter),
    "servicenow": ("ServiceNow CMDB", ServiceNowAdapter),
    "threat_intel": ("CISA KEV and FIRST EPSS", ThreatIntelAdapter),
}


def _run_payload(run: SyncRun) -> dict:
    return {
        "id": run.id,
        "source": run.source,
        "status": run.status,
        "started_at": run.started_at,
        "finished_at": run.finished_at,
        "records_read": run.records_read,
        "records_written": run.records_written,
        "error": run.error,
    }


def _cmdb_event_payload(row: CMDBSyncEvent) -> dict:
    return {
        "id": row.id,
        "direction": row.direction,
        "provider": row.provider,
        "event_type": row.event_type,
        "asset_id": row.asset_id,
        "external_id": row.external_id,
        "correlation_id": row.correlation_id,
        "source_system": row.source_system,
        "status": row.status,
        "attempt_count": row.attempt_count,
        "max_attempts": row.max_attempts,
        "last_attempt_at": row.last_attempt_at,
        "next_attempt_at": row.next_attempt_at,
        "provider_reference": row.provider_reference,
        "last_error": row.last_error,
        "created_at": row.created_at,
        "updated_at": row.updated_at,
        "completed_at": row.completed_at,
    }


@router.get("/cmdb/status", response_model=CMDBStatusRead)
def cmdb_status(user=Depends(require_roles(*CMDB_WRITERS)), session: Session = Depends(get_db)):
    counts_rows = session.execute(
        select(CMDBSyncEvent.status, func.count()).group_by(CMDBSyncEvent.status)
    ).all()
    counts = {status: count for status, count in counts_rows}
    last_success = session.scalar(
        select(func.max(CMDBSyncEvent.completed_at)).where(
            CMDBSyncEvent.status == "succeeded", CMDBSyncEvent.provider == CMDB_PROVIDER
        )
    )
    if CMDB_PROVIDER == "sandbox":
        mode = "sandbox"
        note = "Sandbox mode writes only to SAM's isolated CMDB sandbox table; this is not a live provider sync."
    elif CMDB_PROVIDER == "servicenow":
        from backend.integrations.cmdb import ServiceNowCMDBAdapter

        adapter = ServiceNowCMDBAdapter()
        mode = "live" if adapter.configured else "unconfigured"
        note = (
            "Provider credentials are configured; connection health still requires an explicit successful test."
            if adapter.configured
            else "ServiceNow CMDB write access is not configured. Events remain visible and await configuration."
        )
    else:
        mode = "unconfigured"
        note = "No CMDB provider is selected. Outbound asset events are retained and await provider configuration."
    return {
        "provider": CMDB_PROVIDER,
        "mode": mode,
        "inbound_enabled": CMDB_INBOUND_ENABLED,
        "outbound_enabled": CMDB_OUTBOUND_ENABLED,
        "counts": counts,
        "last_success_at": last_success,
        "note": note,
    }


@router.post("/cmdb/test")
def test_cmdb_connection(
    user=Depends(require_roles(*CMDB_WRITERS)), session: Session = Depends(get_db)
):
    try:
        return get_cmdb_adapter(session).check_connection()
    except IntegrationError as exc:
        status = 503 if "not configured" in str(exc).lower() else 502
        raise HTTPException(status, str(exc)) from None


@router.get("/cmdb/events")
def list_cmdb_events(
    status: str | None = None,
    direction: str | None = None,
    provider: str | None = None,
    asset_id: str | None = None,
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    user=Depends(require_roles(*CMDB_WRITERS)),
    session: Session = Depends(get_db),
):
    query = select(CMDBSyncEvent)
    conditions = []
    if status:
        conditions.append(CMDBSyncEvent.status == status)
    if direction:
        if direction not in {"inbound", "outbound"}:
            raise HTTPException(422, "direction must be inbound or outbound")
        conditions.append(CMDBSyncEvent.direction == direction)
    if provider:
        conditions.append(CMDBSyncEvent.provider == provider)
    if asset_id:
        conditions.append(CMDBSyncEvent.asset_id == asset_id)
    query = query.where(*conditions)
    total = session.scalar(select(func.count()).select_from(query.subquery())) or 0
    rows = session.scalars(
        query.order_by(CMDBSyncEvent.created_at.desc(), CMDBSyncEvent.id)
        .limit(limit)
        .offset(offset)
    ).all()
    return {
        "items": [_cmdb_event_payload(row) for row in rows],
        "total": total,
        "limit": limit,
        "offset": offset,
    }


@router.post("/cmdb/events/{event_id}/retry", status_code=202)
def retry_cmdb_event(
    event_id: str,
    user=Depends(require_roles(*CMDB_WRITERS)),
    session: Session = Depends(get_db),
):
    row = session.get(CMDBSyncEvent, event_id)
    if row is None:
        raise HTTPException(404, "CMDB synchronization event not found")
    if row.status not in {"failed", "dead_letter", "awaiting_configuration"}:
        raise HTTPException(409, "Only failed or unconfigured events can be retried")
    row.status = "queued"
    row.next_attempt_at = None
    row.last_error = None
    row.completed_at = None
    row.updated_at = datetime.now(UTC).isoformat()
    record_event(session, user, "cmdb.sync.retry_requested", "cmdb_sync_event", row.id, {})
    session.info.setdefault("cmdb_outbox_ids", []).append(row.id)
    return _cmdb_event_payload(row)


@router.get("/cmdb/reconciliations")
def list_cmdb_reconciliations(
    status: str | None = Query(None, pattern=r"^(pending|resolved|dismissed)$"),
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    user=Depends(require_roles(*CMDB_WRITERS)),
    session: Session = Depends(get_db),
):
    query = select(CMDBReconciliation)
    if status:
        query = query.where(CMDBReconciliation.status == status)
    total = session.scalar(select(func.count()).select_from(query.subquery())) or 0
    items = session.scalars(
        query.order_by(CMDBReconciliation.created_at.desc()).limit(limit).offset(offset)
    ).all()
    result = []
    for item in items:
        values = {column.name: getattr(item, column.name) for column in item.__table__.columns}
        values["conflicts"] = json.loads(item.conflicts)
        result.append(values)
    return {"items": result, "total": total, "limit": limit, "offset": offset}


@router.post("/cmdb/reconciliations/{reconciliation_id}/resolve")
def resolve_cmdb_conflict(
    reconciliation_id: str,
    body: CMDBReconciliationResolve,
    user=Depends(require_roles(*CMDB_WRITERS)),
    session: Session = Depends(get_db),
):
    reconciliation = session.get(CMDBReconciliation, reconciliation_id)
    if reconciliation is None:
        raise HTTPException(404, "CMDB reconciliation item not found")
    if reconciliation.status != "pending":
        raise HTTPException(409, "CMDB reconciliation item was already resolved")
    try:
        resolve_reconciliation(
            session,
            reconciliation,
            resolution=body.resolution,
            user_id=int(user["id"]),
        )
    except IntegrationError as exc:
        raise HTTPException(409, str(exc)) from None
    record_event(
        session,
        user,
        "cmdb.conflict.resolve",
        "cmdb_reconciliation",
        reconciliation.id,
        {"resolution": body.resolution, "note": body.note},
    )
    return {"id": reconciliation.id, "status": reconciliation.status, "resolution": body.resolution}


@router.post("/cmdb/webhook", status_code=202)
async def receive_cmdb_webhook(
    request: Request,
    x_cmdb_timestamp: str = Header("", alias="X-CMDB-Timestamp"),
    x_cmdb_signature: str = Header("", alias="X-CMDB-Signature"),
    session: Session = Depends(get_db),
):
    if not CMDB_INBOUND_ENABLED or len(CMDB_WEBHOOK_SECRET) < 32 or CMDB_PROVIDER == "none":
        raise HTTPException(503, "Authenticated CMDB inbound events are not configured")
    try:
        timestamp = int(x_cmdb_timestamp)
    except ValueError:
        raise HTTPException(401, "Invalid CMDB webhook authentication") from None
    if abs(time.time() - timestamp) > 300:
        raise HTTPException(401, "Invalid CMDB webhook authentication")
    content_length = request.headers.get("content-length")
    if content_length and (not content_length.isdigit() or int(content_length) > 1024 * 1024):
        raise HTTPException(413, "CMDB webhook payload exceeds the size limit")
    chunks = []
    size = 0
    async for chunk in request.stream():
        size += len(chunk)
        if size > 1024 * 1024:
            raise HTTPException(413, "CMDB webhook payload exceeds the size limit")
        chunks.append(chunk)
    raw = b"".join(chunks)
    signed = x_cmdb_timestamp.encode() + b"." + raw
    expected = (
        "sha256=" + hmac.new(CMDB_WEBHOOK_SECRET.encode(), signed, hashlib.sha256).hexdigest()
    )
    if not hmac.compare_digest(expected, x_cmdb_signature):
        raise HTTPException(401, "Invalid CMDB webhook authentication")
    try:
        body = CMDBWebhookEvent.model_validate_json(raw)
    except Exception:
        raise HTTPException(422, "CMDB webhook payload is invalid") from None
    key = "cmdb-webhook:" + hashlib.sha256(f"{CMDB_PROVIDER}:{body.event_id}".encode()).hexdigest()
    existing = session.scalar(select(CMDBSyncEvent).where(CMDBSyncEvent.idempotency_key == key))
    payload = {
        "event_id": body.event_id,
        "event_type": body.event_type,
        "external_id": body.external_id,
        "table": body.table,
        "occurred_at": body.occurred_at,
        "data": body.data,
    }
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    if existing:
        if existing.payload != encoded:
            raise HTTPException(409, "CMDB event ID was reused with different content")
        return {"id": existing.id, "status": existing.status, "duplicate": True}
    timestamp_now = datetime.now(UTC).isoformat()
    row = CMDBSyncEvent(
        id=str(uuid.uuid4()),
        direction="inbound",
        provider=CMDB_PROVIDER,
        event_type=body.event_type,
        asset_id=None,
        external_id=body.external_id,
        idempotency_key=key,
        correlation_id=(
            body.event_id
            if len(body.event_id) <= 80
            else "cmdb:" + hashlib.sha256(body.event_id.encode()).hexdigest()[:64]
        ),
        source_system=CMDB_PROVIDER,
        payload=encoded,
        status="queued",
        max_attempts=8,
        created_by=None,
        created_at=timestamp_now,
        updated_at=timestamp_now,
    )
    session.add(row)
    session.flush()
    session.info.setdefault("cmdb_outbox_ids", []).append(row.id)
    return {"id": row.id, "status": row.status, "duplicate": False}


@router.get("/status", response_model=IntegrationStatusRead)
def status(user=Depends(current_user), session: Session = Depends(get_db)):
    recent = session.scalars(select(SyncRun).order_by(SyncRun.started_at.desc()).limit(20)).all()
    qualys = QualysAdapter()
    servicenow = ServiceNowAdapter()
    threat_intel = ThreatIntelAdapter()
    ticket_adapter = ServiceNowTicketAdapter()
    analyst_adapter = AnalystModelAdapter()
    return {
        "connectors": [
            {
                "id": "qualys",
                "name": "Qualys VMDR",
                "status": "configured" if qualys.configured else "unconfigured",
                "configured": qualys.configured,
                "capabilities": ["connection_test", "asset_sync", "finding_sync"],
            },
            {
                "id": "servicenow",
                "name": "ServiceNow CMDB",
                "status": "configured" if servicenow.configured else "unconfigured",
                "configured": servicenow.configured,
                "tables": list(SERVICENOW_TABLES),
                "capabilities": ["connection_test", "asset_sync"]
                + (["ticket_write"] if ticket_adapter.configured else []),
            },
            {
                "id": "threat_intel",
                "name": "CISA KEV and FIRST EPSS",
                "status": "configured" if threat_intel.configured else "unconfigured",
                "configured": threat_intel.configured,
                "capabilities": ["connection_test", "asset_sync", "finding_enrichment"],
            },
        ],
        "recentRuns": [_run_payload(run) for run in recent],
        "note": "Scanner, CMDB, and public threat-feed syncs are read-only. ServiceNow incident creation is separate, explicit, and requires ticket write access to be enabled. Credentials are deployment-managed and never returned by this API.",
        "ticketWriteConfigured": ticket_adapter.configured,
        "aiAnalystConfigured": analyst_adapter.configured,
    }


@router.post("/servicenow/tickets", response_model=TicketLinkRead)
def create_ticket(
    body: ServiceNowTicketRequest,
    idempotency_key: str = Header(
        ..., alias="Idempotency-Key", min_length=16, max_length=128, pattern=r"^[A-Za-z0-9._:-]+$"
    ),
    user=Depends(require_roles("admin", "security_admin", "analyst")),
    session: Session = Depends(get_db),
):
    try:
        return create_servicenow_ticket(
            session,
            finding_id=body.finding_id,
            business_impact=body.business_impact,
            idempotency_key=idempotency_key,
            actor=user,
        )
    except TicketNotFound:
        raise HTTPException(404, "Finding or linked asset was not found") from None
    except TicketConflict as exc:
        raise HTTPException(409, str(exc)) from None
    except TicketOutcomeUnknown:
        raise HTTPException(
            409, "Provider outcome is uncertain; reconcile by SAM correlation ID before retrying"
        ) from None
    except TicketProviderFailure as exc:
        if exc.ambiguous:
            raise HTTPException(
                502, "Provider outcome is uncertain; use the same idempotency key to reconcile"
            ) from None
        if not exc.configured:
            raise HTTPException(503, "ServiceNow incident write access is not configured") from None
        raise HTTPException(502, "ServiceNow could not create or validate the incident") from None


@router.get("/servicenow/tickets", response_model=TicketLinkPage)
def service_now_tickets(
    finding_id: str = Query(min_length=1, max_length=150),
    limit: int = Query(100, ge=1, le=500),
    user=Depends(current_user),
    session: Session = Depends(get_db),
):
    return list_tickets(session, finding_id=finding_id, limit=limit)


@router.post("/{source}/test", response_model=ConnectionTestRead)
def test_connection(
    source: str,
    user=Depends(require_roles("admin", "security_admin")),
):
    adapter_entry = ADAPTERS.get(source)
    if not adapter_entry:
        raise HTTPException(404, "Unknown connector")
    try:
        return adapter_entry[1]().check_connection()
    except IntegrationError as exc:
        code = 503 if "not configured" in str(exc).lower() else 502
        raise HTTPException(code, str(exc)) from None


@router.post("/{source}/sync", status_code=202, response_model=SyncRunCreated)
def request_sync(
    source: str,
    user=Depends(require_roles("admin", "security_admin")),
    session: Session = Depends(get_db),
):
    adapter_entry = ADAPTERS.get(source)
    if not adapter_entry:
        raise HTTPException(404, "Unknown connector")
    adapter = adapter_entry[1]()
    if not adapter.configured:
        raise HTTPException(503, f"{adapter_entry[0]} is not configured")
    active_run = session.scalar(
        select(SyncRun.id)
        .where(SyncRun.source == source, SyncRun.status.in_(("queued", "running")))
        .limit(1)
    )
    if active_run:
        raise HTTPException(409, "A synchronization for this connector is already active")
    run = SyncRun(
        id=str(uuid.uuid4()),
        source=source,
        status="queued",
        started_at=datetime.now(UTC).isoformat(),
        records_read=0,
        records_written=0,
    )
    session.add(run)
    record_event(
        session, user, "integration.sync.requested", "sync_run", run.id, {"source": source}
    )
    try:
        session.commit()
    except IntegrityError:
        session.rollback()
        concurrent_run = session.scalar(
            select(SyncRun.id)
            .where(SyncRun.source == source, SyncRun.status.in_(("queued", "running")))
            .limit(1)
        )
        if concurrent_run:
            raise HTTPException(
                409, "A synchronization for this connector is already active"
            ) from None
        raise HTTPException(500, "Synchronization request could not be recorded") from None
    try:
        task = run_integration_sync.delay(source, run.id)
        return {**_run_payload(run), "task_id": task.id}
    except Exception:
        session.rollback()
        failed_run = session.get(SyncRun, run.id)
        if failed_run:
            failed_run.status = "failed"
            failed_run.finished_at = datetime.now(UTC).isoformat()
            failed_run.error = "Background queue unavailable; sync was not started"
            record_event(
                session,
                user,
                "integration.sync.failed",
                "sync_run",
                failed_run.id,
                {"source": source, "error": failed_run.error},
            )
            session.commit()
        raise HTTPException(503, "Background queue unavailable; sync was not started") from None


@router.get("/runs", response_model=SyncRunPage)
def list_runs(
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    user=Depends(current_user),
    session: Session = Depends(get_db),
):
    total = session.scalar(select(func.count()).select_from(SyncRun)) or 0
    rows = session.scalars(
        select(SyncRun).order_by(SyncRun.started_at.desc()).limit(limit).offset(offset)
    ).all()
    return {
        "items": [_run_payload(run) for run in rows],
        "total": total,
        "limit": limit,
        "offset": offset,
    }
