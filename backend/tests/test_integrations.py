import json
import secrets
from datetime import UTC, datetime
from types import SimpleNamespace

import pytest
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from backend.api import integrations as integration_api
from backend.core.database import SessionLocal
from backend.db.models import Asset, AssetLifecycleEvent, Finding, SyncRun, ThreatIntelRecord
from backend.integrations.analyst_model import AnalystModelAdapter
from backend.integrations.base import IntegrationError
from backend.integrations.qualys import QualysAdapter
from backend.integrations.servicenow import ServiceNowAdapter
from backend.integrations.servicenow_tickets import ServiceNowIncident, ServiceNowTicketAdapter
from backend.integrations.threat_intel import EpssRecord, KevRecord, ThreatIntelSnapshot
from backend.services import integrations as integration_service
from backend.services import tickets as ticket_service
from backend.workers import threat_intel_tasks

QUALYS_HOSTS = b"""<?xml version="1.0"?><!DOCTYPE HOST_LIST_OUTPUT SYSTEM "https://bad.example/external.dtd"><HOST_LIST_OUTPUT><RESPONSE><HOST_LIST><HOST><ID>1234</ID><IP>192.0.2.10</IP><DNS>qa.example.test</DNS><OS>Linux</OS><TRACKING_METHOD>Cloud Agent</TRACKING_METHOD></HOST></HOST_LIST></RESPONSE></HOST_LIST_OUTPUT>"""
QUALYS_DETECTIONS = b"""<HOST_LIST_VM_DETECTION_OUTPUT><RESPONSE><HOST_LIST><HOST><ID>1234</ID><DETECTION_LIST><DETECTION><QID>98765</QID><TITLE>Sample vulnerability</TITLE><SEVERITY>5</SEVERITY><STATUS>ACTIVE</STATUS><FIRST_FOUND_DATETIME>2026-01-01T00:00:00Z</FIRST_FOUND_DATETIME><LAST_FOUND_DATETIME>2026-01-02T00:00:00Z</LAST_FOUND_DATETIME><CVE_LIST><CVE>CVE-2026-1234</CVE></CVE_LIST></DETECTION></DETECTION_LIST></HOST></HOST_LIST></RESPONSE></HOST_LIST_VM_DETECTION_OUTPUT>"""


def test_qualys_adapter_parses_host_and_detection_without_resolving_dtd(monkeypatch):
    requested = []
    scanner_password = secrets.token_urlsafe(32)

    def fake_request(url, **kwargs):
        requested.append((url, kwargs["headers"]))
        return QUALYS_DETECTIONS if "vm/detection" in url else QUALYS_HOSTS

    monkeypatch.setattr("backend.integrations.qualys.request_bytes", fake_request)
    adapter = QualysAdapter(
        "https://qualys.example", f"scanner-{secrets.token_hex(4)}", scanner_password
    )
    hosts, detections = adapter.fetch()

    assert hosts[0].provider_id == "1234"
    assert hosts[0].name == "qa.example.test"
    assert detections[0].qid == "98765"
    assert detections[0].cves == ("CVE-2026-1234",)
    assert all(item[1]["X-Requested-With"] == "SAM Security Platform" for item in requested)
    assert all(item[1]["Authorization"].startswith("Basic ") for item in requested)


def test_qualys_rejects_non_https_endpoint():
    adapter = QualysAdapter(
        "http://127.0.0.1", f"scanner-{secrets.token_hex(4)}", secrets.token_urlsafe(32)
    )
    try:
        adapter.check_connection()
    except Exception as exc:
        assert "HTTPS" in str(exc)
    else:
        raise AssertionError("HTTP provider endpoint should be rejected")


def test_cisa_and_epss_adapter_validates_and_normalizes_public_feed_records(monkeypatch):
    requests = []
    kev_payload = {
        "catalogVersion": "2026.11.24",
        "dateReleased": "2026-11-24T12:00:00Z",
        "count": 1,
        "vulnerabilities": [
            {
                "cveID": "CVE-2026-1234",
                "vendorProject": "Example Vendor",
                "product": "Example Product",
                "vulnerabilityName": "Remote code execution",
                "dateAdded": "2026-11-22",
                "shortDescription": "A test vulnerability",
                "requiredAction": "Apply the vendor patch.",
                "dueDate": "2026-12-01",
                "knownRansomwareCampaignUse": "Unknown",
            }
        ],
    }
    epss_payload = {
        "status": "OK",
        "status-code": 200,
        "total": 1,
        "data": [
            {"cve": "CVE-2026-1234", "epss": "0.72", "percentile": "0.96", "date": "2026-11-24"}
        ],
    }

    def fake_request(url, **kwargs):
        requests.append((url, kwargs))
        payload = kev_payload if url.endswith("/kev.json") else epss_payload
        return json.dumps(payload).encode()

    monkeypatch.setattr("backend.integrations.threat_intel.request_bytes", fake_request)
    adapter = integration_service.ThreatIntelAdapter(
        "https://feeds.example/kev.json", "https://feeds.example/epss"
    )
    snapshot = adapter.fetch(["cve-2026-1234"])

    assert snapshot.catalog_version == "2026.11.24"
    assert snapshot.kev[0].cve == "CVE-2026-1234"
    assert snapshot.epss[0].score == 0.72
    assert len(requests) == 2
    assert all(item[1].get("method", "GET") == "GET" for item in requests)
    assert "CVE-2026-1234" in requests[1][0]


def test_threat_intel_adapter_rejects_incomplete_kev_catalog(monkeypatch):
    monkeypatch.setattr(
        "backend.integrations.threat_intel.request_bytes",
        lambda *_args,
        **_kwargs: b'{"catalogVersion":"v1","dateReleased":"today","count":2,"vulnerabilities":[]}',
    )
    adapter = integration_service.ThreatIntelAdapter(
        "https://feeds.example/kev.json", "https://feeds.example/epss"
    )
    try:
        adapter.fetch([])
    except IntegrationError as exc:
        assert "completeness" in str(exc)
    else:
        raise AssertionError("Incomplete feed must not replace the stored snapshot")


def test_threat_intel_sync_persists_snapshot_and_replaces_stale_values(monkeypatch):
    kev = KevRecord(
        cve="CVE-2026-1842",
        vendor="Example Vendor",
        product="Example Product",
        vulnerability_name="Known exploit",
        short_description="Observed exploitation",
        date_added="2026-11-20",
        due_date="2026-12-10",
        required_action="Apply the patch.",
        ransomware_use="Known",
    )

    class FakeThreatIntelAdapter:
        configured = True

        def fetch(self, cves):
            assert "CVE-2026-1842" in cves
            return ThreatIntelSnapshot(
                "2026.11.24",
                "2026-11-24T12:00:00Z",
                (kev,),
                (EpssRecord("CVE-2026-1842", 0.88, 0.99, "2026-11-24"),),
            )

    monkeypatch.setattr(integration_service, "ThreatIntelAdapter", FakeThreatIntelAdapter)
    with SessionLocal() as session:
        current_time = datetime.now(UTC).isoformat()
        asset = Asset(
            id="THREAT-TEST-ASSET",
            name="threat-test.internal",
            kind="Server",
            created_at=current_time,
            updated_at=current_time,
        )
        session.add(asset)
        session.add_all(
            [
                Finding(
                    id="FND-THREAT-CURRENT",
                    asset_id=asset.id,
                    title="Known exploit candidate",
                    cve="CVE-2026-1842",
                    severity="Critical",
                    created_at=current_time,
                    updated_at=current_time,
                    evidence="{}",
                ),
                Finding(
                    id="FND-THREAT-STALE",
                    asset_id=asset.id,
                    title="Previously listed exploit",
                    cve="CVE-2026-2031",
                    severity="High",
                    created_at=current_time,
                    updated_at=current_time,
                    evidence="{}",
                ),
            ]
        )
        stale = ThreatIntelRecord(
            cve="CVE-2026-2031",
            kev_listed=True,
            kev_catalog_version="old",
            epss_score=0.99,
            epss_percentile=0.99,
            epss_date="2026-01-01",
            updated_at="2026-01-01T00:00:00Z",
        )
        run = SyncRun(
            id="threat-intel-sync-test",
            source="threat_intel",
            status="queued",
            started_at=datetime.now(UTC).isoformat(),
     