"""Business rules for dashboard aggregates and risk-ranked findings."""

from __future__ import annotations

import json
import logging
import math
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.core.util import now
from backend.db.models import Finding, RiskScoringPolicyVersion
from backend.repositories.dashboard import DashboardRepository
from backend.repositories.threat_intel import ThreatIntelRepository
from backend.services.finding_cves import cves_by_finding_id

logger = logging.getLogger("sam.dashboard")
DEFAULT_SEVERITY_WEIGHTS = {"Critical": 40, "High": 25, "Medium": 12, "Low": 5, "Informational": 1}
DEFAULT_POLICY = {
    "model_name": "sam-heuristic-v2",
    "version": 1,
    "severity_weights_json": json.dumps(DEFAULT_SEVERITY_WEIGHTS),
    "external_exposure_points": 20,
    "critical_asset_points": 15,
    "kev_points": 10,
    "epss_max_points": 10,
    "age_week_points": 1,
    "age_max_points": 15,
    "priority_p1_threshold": 70,
    "priority_p2_threshold": 45,
    "priority_p3_threshold": 20,
}


def dashboard_summary(session: Session, entity: str | None = None) -> dict:
    return {**DashboardRepository(session).summary(entity), "generatedAt": now()}


def _age_points(value: str | None) -> int:
    if not value:
        return 0
    try:
        seen = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if seen.tzinfo is None:
            seen = seen.replace(tzinfo=UTC)
        return max(0, min(15, (datetime.now(UTC) - seen).days // 7))
    except (ValueError, TypeError):
        return 0


def _evidence(value: str, finding_id: str) -> dict:
    try:
        decoded = json.loads(value or "{}")
        return decoded if isinstance(decoded, dict) else {}
    except (json.JSONDecodeError, TypeError):
        logger.warning("finding_evidence_invalid_json", extra={"finding_id": finding_id})
        return {}


def active_risk_policy(session: Session) -> RiskScoringPolicyVersion | dict:
    return (
        session.scalar(
            select(RiskScoringPolicyVersion).where(RiskScoringPolicyVersion.active.is_(True))
        )
        or DEFAULT_POLICY
    )


def risk_policy_values(policy: RiskScoringPolicyVersion | dict) -> dict:
    values = (
        dict(policy)
        if isinstance(policy, dict)
        else {key: getattr(policy, key) for key in DEFAULT_POLICY}
    )
    values["severity_weights"] = json.loads(values.pop("severity_weights_json"))
    return values


def prioritize_findings(
    session: Session,
    *,
    entity: str | None = None,
    limit: int = 100,
    offset: int = 0,
    owner_id: int | None = None,
    asset_id: str | None = None,
) -> dict:
    scored = []
    policy = risk_policy_values(active_risk_policy(session))
    priority_rows = DashboardRepository(session).priority_rows(
        entity, owner_id=owner_id, asset_id=asset_id
    )
    linked_cves = cves_by_finding_id(session, (finding.id for finding, _asset in priority_rows))
    intel_by_cve = ThreatIntelRepository(session).records_for_cves(
        {cve for finding, _asset in priority_rows for cve in linked_cves.get(finding.id, [])}
    )
    for finding, asset in priority_rows:
        evidence = _evidence(finding.evidence, finding.id)
        cves = linked_cves.get(finding.id, [])
        intel_candidates = [intel_by_cve[cve] for cve in cves if cve in intel_by_cve]
        intel = max(
            intel_candidates,
            key=lambda item: (bool(item.kev_listed), item.epss_score or 0),
            default=None,
        )
        evidence_cves = evidence.get("cves")
        if not cves and isinstance(evidence_cves, list):
            cves = [cve for cve in evidence_cves if isinstance(cve, str)]
        epss_value = intel.epss_score if intel else evidence.get("epss")
        epss: float | None = None
        try:
            parsed_epss = float(epss_value) if epss_value is not None else None
            epss_points = (
                int(min(1.0, max(0.0, parsed_epss)) * 10)
                if parsed_epss is not None and math.isfinite(parsed_epss)
                else None
            )
            epss = parsed_epss if parsed_epss is not None and math.isfinite(parsed_epss) else None
        except (ValueError, TypeError, OverflowError):
            epss = None
            epss_points = None
        evidence_kev = evidence.get("kev")
        kev = (
            bool(intel.kev_listed)
            if intel
            else (evidence_kev if isinstance(evidence_kev, bool) else None)
        )
        kev_points = 10 if kev is True else (0 if kev is False else None)
        malware = evidence.get("exploited_by_malware") is True
        nessus = evidence.get("exploited_by_nessus") is True
        in_the_news = evidence.get("in_the_news") is True
        p0_triggers = []
        if malware:
            p0_triggers.append("Exploit reported in malware")
        if nessus:
            p0_triggers.append("Nessus exploitation indicator")
        if in_the_news:
            p0_triggers.append("Exploitation reported in the news")
        if kev is True:
            p0_triggers.append("CISA Known Exploited Vulnerability")
        if epss is not None and epss >= 0.90:
            p0_triggers.append("EPSS at or above 0.90")
        exposure_known = asset.classification in {"Internal facing", "External facing"}
        criticality_known = bool(asset.criticality)
        severity_points = policy["severity_weights"].get(finding.severity, 0)
        exposure_points = (
            policy["external_exposure_points"]
            if exposure_known and asset.classification == "External facing"
            else 0
        )
        criticality_points = (
            policy["critical_asset_points"]
            if criticality_known and asset.criticality == "Critical"
            else 0
        )
        kev_points = policy["kev_points"] if kev is True else (0 if kev is False else None)
        epss_points = (
            int(min(1.0, max(0.0, epss)) * policy["epss_max_points"]) if epss is not None else None
        )
        age_points = min(
            policy["age_max_points"],
            _age_points(finding.first_seen or finding.created_at) * policy["age_week_points"],
        )
        contributions = {
            "severity": severity_points,
            "externalExposure": exposure_points,
            "criticalAsset": criticality_points,
            "kev": kev_points or 0,
            "epss": epss_points or 0,
            "age": age_points,
        }
        score = sum(contributions.values())
        row = {column.name: getattr(finding, column.name) for column in Finding.__table__.columns}
        row["evidence"] = evidence
        row.update(
            {
                "cves": cves,
                "asset_name": asset.name,
                "asset_kind": asset.kind,
                "criticality": asset.criticality,
                "classification": asset.classification,
                "compliance": asset.compliance,
                "riskScore": 100 if p0_triggers else min(score, 100),
                "riskModel": policy["model_name"],
                "riskPolicyVersion": policy["version"],
                "riskContributions": contributions,
                "priority": (
                    "P0"
                    if p0_triggers
                    else "P1"
                    if score >= policy["priority_p1_threshold"]
                    else "P2"
                    if score >= policy["priority_p2_threshold"]
                    else "P3"
                    if score >= policy["priority_p3_threshold"]
                    else "P4"
                ),
                "kev": kev,
                "epss": epss,
                "threatIntelSource": (
                    "CISA KEV / FIRST EPSS"
                    if intel
                    else ("finding evidence" if "kev" in evidence or "epss" in evidence else None)
                ),
                "riskFactors": {
                    "severity": finding.severity,
                    "externalFacing": asset.classification == "External facing",
                    "criticalAsset": asset.criticality == "Critical",
                    "kev": kev,
                    "epss": epss,
                    "epssPoints": epss_points,
                    "kevPoints": kev_points,
                    "p0Triggers": p0_triggers,
                    "unknownFactors": [
                        name
                        for name, value in (
                            ("KEV", kev),
                            ("EPSS", epss),
                            ("Exposure classification", exposure_known),
                            ("Asset criticality", criticality_known),
                        )
                        if value is None or value is False
                    ],
                    "threatIntelSource": (
                        "CISA KEV / FIRST EPSS"
                        if intel
                        else (
                            "finding evidence" if "kev" in evidence or "epss" in evidence else None
                        )
                    ),
                },
                "riskExplanation": (
                    ("Emergency P0: " + "; ".join(p0_triggers) + ". ") if p0_triggers else ""
                )
                + (
                    f"Severity {finding.severity} +{severity_points}; "
                    f"{'external exposure +' + str(exposure_points) + '; ' if exposure_points else ''}"
                    f"{'critical asset +' + str(criticality_points) + '; ' if criticality_points else ''}"
                    f"{('KEV +' + str(kev_points) + '; ' if kev is True else 'KEV not listed; ' if kev is False else 'KEV unknown; ')}"
                    f"{('EPSS +' + str(epss_points) + '; ') if epss_points is not None else 'EPSS unknown; '}"
                    f"age contribution {age_points}"
                ),
            }
        )
        scored.append(row)
    sorted_rows = sorted(
        scored, key=lambda item: (-item["riskScore"], item["due_at"] or "9999", item["id"])
    )
    total = len(sorted_rows)
    items = sorted_rows[offset : offset + limit]
    return {
        "items": items,
        "total": total,
        "sortRule": "riskScore desc, due date asc, finding ID asc",
        "scoreModel": (
            f"{policy['model_name']} v{policy['version']}: known factors only; missing "
            "EPSS/KEV and asset attributes are reported unknown and contribute no points; "
            "not a calibrated probability"
        ),
    }
