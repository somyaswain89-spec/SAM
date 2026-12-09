"""Business rules for authorized passive external-asset discovery."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import uuid
from collections.abc import Iterable, Sequence
from datetime import UTC, datetime
from typing import Any, Protocol

from sqlalchemy.orm import Session

from backend.db.models import (
    Asset,
    DiscoveredExternalAsset,
    ExternalDiscoveryRun,
    ExternalDiscoveryTarget,
)
from backend.integrations.base import IntegrationError
from backend.integrations.certspotter import CertificateIssuance, CertSpotterAdapter
from backend.repositories.external_discovery import ExternalDiscoveryRepository
from backend.schemas.exposure import normalize_domain
from backend.services.audit import record_event
from backend.services.lifecycle_notifications import record_lifecycle_event


class DiscoveryNotFound(Exception):
    pass


class DiscoveryConflict(Exception):
    pass


class IssuancePageSource(Protocol):
    def iter_issuance_pages(self, domain: str) -> Iterable[Sequence[CertificateIssuance]]: ...


def _stamp() -> str:
    return datetime.now(UTC).isoformat()


def _serialize(model: Any) -> dict[str, Any]:
    return {column.name: getattr(model, column.name) for column in model.__table__.columns}


def _domain_scope(hostname: str, domain: str) -> str | None:
    candidate = hostname.strip().rstrip(".").lower()
    wildcard = candidate.startswith("*.")
    if candidate.startswith("*."):
        candidate = candidate[2:]
    try:
        candidate = candidate.encode("idna").decode("ascii")
        normalize_domain(candidate)
    except ValueError:
        return None
    try:
        ipaddress.ip_address(candidate)
    except ValueError:
        pass
    else:
        return None
    if candidate == domain or candidate.endswith("." + domain):
        return "*." + candidate if wildcard else candidate
    return None


def create_target(session: Session, body, actor: dict[str, Any]) -> dict[str, Any]:
    domain = normalize_domain(body.domain)
    repository = ExternalDiscoveryRepository(session)
    if repository.target_for_domain(domain) is not None:
        raise DiscoveryConflict("A discovery target already exists for this domain")
    timestamp = _stamp()
    target = ExternalDiscoveryTarget(
        id="EDT-" + uuid.uuid4().hex[:20].upper(),
        domain=domain,
        active=True,
        authorization_note=body.authorization_note,
        authorized_by=int(actor["id"]),
        created_at=timestamp,
        updated_at=timestamp,
    )
    session.add(target)
    session.flush()
    record_event(
        session,
        actor,
        "exposure.discovery.target.create",
        "external_discovery_target",
        target.id,
        {"domain": domain, "authorization_note": body.authorization_note},
    )
    return _serialize(target)


def set_target_active(
    session: Session,
    target_id: str,
    active: bool,
    actor: dict[str, Any],
    authorization_note: str | None = None,
    authorization_confirmed: bool = False,
) -> dict[str, Any]:
    target = ExternalDiscoveryRepository(session).get_target(target_id)
    if target is None:
        raise DiscoveryNotFound("Discovery target not found")
    active_run = ExternalDiscoveryRepository(session).active_run(target.id)
    if not active and active_run:
        raise DiscoveryConflict("A target cannot be disabled while discovery is running")
    if target.active == active:
        return _serialize(target)
    if active:
        if not authorization_confirmed or not authorization_note or len(authorization_note) < 20:
            raise DiscoveryConflict(
                "Reactivation requires renewed domain authorization attestation"
            )
        target.authorization_note = authorization_note
        target.authorized_by = int(actor["id"])
    target.active = active
    target.updated_at = _stamp()
    record_event(
        session,
        actor,
        "exposure.discovery.target.enabled" if active else "exposure.discovery.target.disabled",
        "external_discovery_target",
        target.id,
        {"domain": target.domain, "authorization_note": authorization_note},
    )
    session.flush()
    return _serialize(target)


def create_run(
    session: Session, target_id: str, actor: dict[str, Any] | None, trigger: str = "manual"
) -> dict[str, Any]:
    repository = ExternalDiscoveryRepository(session)
    target = repository.get_target(target_id)
    if target is None or not target.active:
        raise DiscoveryNotFound("Active discovery target not found")
    if repository.active_run(target_id):
        raise DiscoveryConflict("Discovery is already running for this domain")
    run = ExternalDiscoveryRun(
        id="EDR-" + uuid.uuid4().hex[:20].upper(),
        target_id=target.id,
        status="queued",
        started_at=_stamp(),
        pages_read=0,
        records_read=0,
        candidates_created=0,
        candidates_updated=0,
        requested_by=int(actor["id"]) if actor else None,
    )
    session.add(run)
    record_event(
        session,
        actor,
        "exposure.discovery.run.requested",
        "external_discovery_run",
        run.id,
        {"target_id": target.id, "domain": target.domain, "trigger": trigger},
    )
    session.flush()
    return {**_serialize(run), "domain": target.domain}


def _candidate_evidence(issuance: CertificateIssuance) -> str:
    return json.dumps(
        {
            "provider": "SSLMate Cert Spotter",
            "issuance_id": issuance.issuance_id,
            "certificate_sha256": issuance.cert_sha256,
            "not_before": issuance.not_before,
            "not_after": issuance.not_after,
            "revoked": issuance.revoked,
            "issuer": issuance.issuer,
            "discovery_method": "passive_certificate_transparency",
        },
        sort_keys=True,
    )


def _upsert_candidate(
    session: Session,
    *,
    target: ExternalDiscoveryTarget,
    run: ExternalDiscoveryRun,
    hostname: str,
    issuance: CertificateIssuance,
    timestamp: str,
) -> bool:
    repository = ExternalDiscoveryRepository(session)
    candidate = repository.candidate_for_hostname(target.id, hostname)
    if candidate is None:
        candidate = DiscoveredExternalAsset(
            id="EDA-" + uuid.uuid4().hex[:20].upper(),
            target_id=target.id,
            hostname=hostname,
            status="pending_review",
            first_seen_at=timestamp,
            last_seen_at=timestamp,
            evidence=_candidate_evidence(issuance),
            last_run_id=run.id,
        )
        session.add(candidate)
        session.flush()
        return True
    candidate.last_seen_at = timestamp
    candidate.last_run_id = run.id
    candidate.evidence = _candidate_evidence(issuance)
    return False


def run_discovery(
    session: Session,
    run_id: str,
    adapter: IssuancePageSource | None = None,
) -> dict[str, Any]:
    repository = ExternalDiscoveryRepository(session)
    run = repository.get_run(run_id)
    if run is None:
        return {"status": "missing", "run_id": run_id}
    if run.status == "completed":
        return {"status": "completed", "run_id": run.id}
    target = repository.get_target(run.target_id)
    if target is None:
        run.status = "failed"
        run.finished_at = _stamp()
        run.error = "Discovery target no longer exists"
        session.commit()
        return {"status": run.status, "run_id": run.id}
    if not target.active:
        run.status = "failed"
        run.finished_at = _stamp()
        run.error = "Discovery target is inactive"
        session.commit()
        return {"status": run.status, "run_id": run.id}
    run.status = "running"
    run.error = None
    session.commit()
    timestamp = _stamp()
    adapter = adapter or CertSpotterAdapter()
    try:
        for page in adapter.iter_issuance_pages(target.domain):
            run.pages_read += 1
            run.records_read +=