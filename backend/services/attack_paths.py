"""Construct paths only from explicit, recorded asset dependency relationships."""

import json
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.db.models import AssetRelationship
from backend.repositories.attack_paths import AttackPathRepository


def _path_sort_key(item: dict[str, object]) -> tuple[int, str, str]:
    source = item.get("from")
    target = item.get("to")
    source_id = source.get("id", "") if isinstance(source, dict) else ""
    target_id = target.get("id", "") if isinstance(target, dict) else ""
    score = item.get("riskScore", 0)
    score_value = score if isinstance(score, int) else 0
    return (-score_value, str(source_id), str(target_id))


def list_attack_paths(session: Session) -> dict:
    repository = AttackPathRepository(session)
    assets = repository.active_assets()
    critical_counts = repository.open_risk_counts()
    by_id = {asset.id: asset for asset in assets}
    paths: list[dict[str, Any]] = []
    for asset in assets:
        try:
            attributes = json.loads(asset.attributes or "{}")
        except (ValueError, TypeError):
            attributes = {}
        targets = attributes.get("depends_on", []) if isinstance(attributes, dict) else []
        if not isinstance(targets, list):
            continue
        for target_id in targets:
            if not isinstance(target_id, str):
                continue
            target = by_id.get(target_id)
            if target is None:
                continue
            paths.append(
                {
                    "from": {"id": asset.id, "name": asset.name},
                    "to": {"id": target.id, "name": target.name},
                    "relationship": "depends_on",
                    "source": "asset attributes",
                    "verified": False,
                    "provenance": "imported",
                    "confidence": 0.5,
                    "evidence": "Legacy depends_on asset attribute; provenance not independently verified.",
                    "riskScore": (critical_counts.get(asset.id, 0) * 25)
                    + (20 if asset.classification == "External facing" else 0)
                    + (20 if target.criticality == "Critical" else 0),
                }
            )
    for relation in session.scalars(select(AssetRelationship)).all():
        source = by_id.get(relation.from_asset_id)
        target = by_id.get(relation.to_asset_id)
        if source is None or target is None:
            continue
        has_verification_record = bool(relation.verified_by and relation.verified_at)
        is_verified = relation.provenance == "verified" and has_verification_record
        provenance = (
            "legacy-unsubstantiated"
            if relation.provenance == "verified" and not has_verification_record
            else relation.provenance
        )
        paths.append(
            {
                "id": relation.id,
                "from": {"id": source.id, "name": source.name},
                "to": {"id": target.id, "name": target.name},
                "relationship": relation.relationship,
                "source": provenance,
                "verified": is_verified,
                "provenance": provenance,
                "confidence": relation.confidence,
                "evidence": relation.evidence,
                "verifiedBy": relation.verified_by if is_verified else None,
                "verifiedAt": relation.verified_at if is_verified else None,
                "riskScore": (critical_counts.get(source.id, 0) * 25)
                + (20 if source.classification == "External facing" else 0)
                + (20 if target.criticality == "Critical" else 0),
            }
        )
    ordered = sorted(paths, key=_path_sort_key)
    connected_ids = {str(edge[direction]["id"]) for edge in ordered for direction in ("from", "to")}
    path_nodes = {
        asset_id: {
            "id": asset.id,
            "name": asset.name,
            "kind": asset.kind,
            "classification": asset.classification,
            "criticality": asset.criticality,
            "openCriticalFindings": critical_counts.get(asset_id, 0),
        }
        for asset_id, asset in by_id.items()
        if asset_id in connected_ids
    }
    adjacency: dict[str, list[dict[str, Any]]] = {}
    for edge in ordered:
        source = edge["from"]["id"]
        adjacency.setdefault(str(source), []).append(edge)
    sequences: list[dict[str, Any]] = []

    def walk(entry_id: str, current_id: str, trail: list[str], edges: list[dict[str, Any]]) -> None:
        if len(edges) >= 5:
            return
        for edge in adjacency.get(current_id, []):
            target_id = str(edge["to"]["id"])
            if target_id in trail:
                continue
            next_trail = [*trail, target_id]
            next_edges = [*edges, edge]
            target = by_id.get(target_id)
            if target is None:
                continue
            is_business_target = target.criticality in {"Critical", "High"}
            if is_business_target and (len(next_edges) > 1 or entry_id != target_id):
                confidence = 1.0
                risk = 0.0
                provenance = []
                for path_edge in next_edges:
                    confidence *= float(path_edge["confidence"])
                    risk += float(path_edge["riskScore"])
                    provenance.append(str(path_edge["provenance"]))
                risk_score = min(100, round(risk * confidence))
                entry = by_id[entry_id]
                if entry.classification == "External facing":
                    risk_score = min(100, risk_score + 20)
                names = [by_id[asset_id].name for asset_id in next_trail]
                sequences.append(
                    {
                        "assetIds": next_trail,
                        "assetNames": names,
                        "entryAssetId": entry_id,
                        "targetAssetId": target_id,
                        "riskScore": risk_score,
                        "confidence": round(confidence, 4),
                        "provenance": provenance,
                        "explanation": (
                            f"Reachable over {len(next_edges)} recorded relationship(s) from "
                            f"{entry.name}; target criticality is {target.criticality}. "
                            f"Path confidence is {round(confidence * 100)}%; evidence provenance "
                            f"is {', '.join(provenance)}."
                        ),
                    }
                )
            walk(entry_id, target_id, next_trail, next_edges)

    for asset in assets:
        if asset.classification == "External facing":
            walk(asset.id, asset.id, [asset.id], [])
    sequences = sorted(
        sequences,
        key=lambda item: (
            -int(item["riskScore"]),
            str(item["entryAssetId"]),
            str(item["targetAssetId"]),
        ),
    )[:200]
    return {
        "items": ordered,
        "total": len(ordered),
        "nodes": list(path_nodes.values()),
        "attackPaths": sequences,
        "note": "Paths traverse recorded relationships only. External-facing assets are potential entry points; Critical and High assets are business targets. Path scores combine edge risk with relationship confidence; they are prioritization scores, not calibrated probabilities.",
    }
