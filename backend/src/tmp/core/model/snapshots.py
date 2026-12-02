"""Read-only model version snapshot serializer for Vulnerability Context (FR-X-4, FR-X-14).

Reads canonical model tables strictly via SQLAlchemy `select` queries and never writes
to core model tables. Uses `mypy` strict typing throughout `tmp.core.*`.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from tmp.core.common.exceptions import NotFoundError
from tmp.core.model.orm import (
    ControlAppliedORM,
    EdgeORM,
    EvidenceORM,
    FactORM,
    ModelVersionORM,
    NodeORM,
    ProjectORM,
    ThreatORM,
    ThreatTargetORM,
)


@dataclass(frozen=True, slots=True)
class FrozenModelSnapshotData:
    """Self-contained immutable model snapshot bundle extracted via read-only queries."""

    project_id: uuid.UUID
    version_id: uuid.UUID
    otm: dict[str, Any]


def _normalize_ref_path(raw: str) -> str:
    cleaned = raw.strip().replace("\\", "/")
    if "#" in cleaned:
        cleaned = cleaned.split("#", 1)[0]
    parts = [p for p in PurePosixPath(cleaned).parts if p not in {".", "/", ""}]
    if parts and len(parts[0]) == 2 and parts[0].endswith(":"):
        parts = parts[1:]
    return "/".join(parts).lower()


def _extract_pkg_tokens(val: Any) -> list[str]:
    tokens: list[str] = []
    if isinstance(val, str):
        items: list[Any] = [val]
    elif isinstance(val, list):
        items = list(val)
    else:
        return tokens
    for item in items:
        raw = str(item).strip().lower()
        if not raw:
            continue
        if raw.startswith("pkg:"):
            body = raw[4:].split("?", 1)[0].split("#", 1)[0].split("@", 1)[0]
            raw = body.rsplit("/", 1)[-1]
        elif "@" in raw and not raw.startswith("@"):
            raw = raw.split("@", 1)[0]
        elif "@" in raw and raw.count("@") >= 2:
            raw = raw.rsplit("@", 1)[0]
        if ":" in raw:
            raw = raw.rsplit(":", 1)[-1]
        if raw and raw not in tokens:
            tokens.append(raw)
    return tokens


def read_model_version_snapshot(
    session: Session,
    *,
    version_id: uuid.UUID,
) -> FrozenModelSnapshotData:
    """Serialize one `ModelVersionORM` and its graph/facts/threats into an immutable OTM bundle."""
    ver = session.scalar(select(ModelVersionORM).where(ModelVersionORM.id == version_id))
    if ver is None:
        raise NotFoundError(f"Model version {version_id} was not found")

    proj = session.scalar(select(ProjectORM).where(ProjectORM.id == ver.project_id))
    proj_name = proj.name if proj is not None else str(ver.project_id)

    nodes = list(
        session.scalars(
            select(NodeORM).where(NodeORM.version_id == ver.id).order_by(NodeORM.stable_key)
        ).all()
    )
    edges = list(
        session.scalars(
            select(EdgeORM).where(EdgeORM.version_id == ver.id).order_by(EdgeORM.stable_key)
        ).all()
    )
    facts = list(
        session.scalars(
            select(FactORM).where(FactORM.version_id == ver.id).order_by(FactORM.key, FactORM.id)
        ).all()
    )
    threats = list(
        session.scalars(
            select(ThreatORM).where(ThreatORM.version_id == ver.id).order_by(ThreatORM.threat_key)
        ).all()
    )

    node_by_id: dict[uuid.UUID, NodeORM] = {n.id: n for n in nodes}
    node_facts: dict[uuid.UUID, list[FactORM]] = {}
    edge_facts: dict[uuid.UUID, list[FactORM]] = {}
    fact_ids: list[uuid.UUID] = []
    for f in facts:
        fact_ids.append(f.id)
        if f.subject_kind == "node":
            node_facts.setdefault(f.subject_id, []).append(f)
        elif f.subject_kind == "edge":
            edge_facts.setdefault(f.subject_id, []).append(f)

    owner_ids: list[uuid.UUID] = [n.id for n in nodes] + [e.id for e in edges] + fact_ids
    ev_by_owner: dict[uuid.UUID, list[EvidenceORM]] = {}
    if owner_ids:
        for ev in session.scalars(
            select(EvidenceORM).where(EvidenceORM.owner_id.in_(owner_ids))
        ).all():
            ev_by_owner.setdefault(ev.owner_id, []).append(ev)

    threat_ids = [t.id for t in threats]
    targets_by_threat: dict[uuid.UUID, list[str]] = {}
    controls_by_threat: dict[uuid.UUID, list[dict[str, Any]]] = {}
    controls_by_node_id: dict[uuid.UUID, list[dict[str, Any]]] = {}
    if threat_ids:
        threat_by_id = {t.id: t for t in threats}
        raw_target_ids: dict[uuid.UUID, list[uuid.UUID]] = {}
        for tgt in session.scalars(
            select(ThreatTargetORM).where(ThreatTargetORM.threat_id.in_(threat_ids))
        ).all():
            if tgt.target_kind == "node" and tgt.target_id in node_by_id:
                targets_by_threat.setdefault(tgt.threat_id, []).append(
                    node_by_id[tgt.target_id].stable_key
                )
                raw_target_ids.setdefault(tgt.threat_id, []).append(tgt.target_id)

        for ctrl in session.scalars(
            select(ControlAppliedORM).where(ControlAppliedORM.threat_id.in_(threat_ids))
        ).all():
            th_obj = threat_by_id.get(ctrl.threat_id)
            ctrl_entry: dict[str, Any] = {
                "control_key": ctrl.control_id,
                "status": ctrl.status,
                "verified": ctrl.status == "verified" or ctrl.evidence_fact_id is not None,
                "evidence_fact_id": str(ctrl.evidence_fact_id) if ctrl.evidence_fact_id else None,
                "threat_key": th_obj.threat_key if th_obj is not None else None,
                "weakness_class": th_obj.weakness_class if th_obj is not None else None,
            }
            controls_by_threat.setdefault(ctrl.threat_id, []).append(ctrl_entry)
            for nid in raw_target_ids.get(ctrl.threat_id, []):
                controls_by_node_id.setdefault(nid, []).append(ctrl_entry)

    trust_zones: list[dict[str, Any]] = []
    assets: list[dict[str, Any]] = []
    components: list[dict[str, Any]] = []

    for node in nodes:
        n_attrs = dict(node.attrs or {})
        n_facts = node_facts.get(node.id, [])
        file_paths: list[str] = []
        urls: list[str] = []
        packages: list[str] = []
        resources: list[str] = []

        for key_name in ("file", "source_file", "path", "files", "source_files"):
            raw_v = n_attrs.get(key_name)
            if isinstance(raw_v, str) and raw_v.strip():
                norm = _normalize_ref_path(raw_v)
                if norm and norm not in file_paths:
                    file_paths.append(norm)
            elif isinstance(raw_v, list):
                for item in raw_v:
                    norm = _normalize_ref_path(str(item))
                    if norm and norm not in file_paths:
                        file_paths.append(norm)

        for ev in ev_by_owner.get(node.id, []):
            norm = _normalize_ref_path(ev.ref)
            if norm and norm not in file_paths:
                file_paths.append(norm)
        for nf in n_facts:
            for ev in ev_by_owner.get(nf.id, []):
                norm = _normalize_ref_path(ev.ref)
                if norm and norm not in file_paths:
                    file_paths.append(norm)
            if nf.key in {"runtime.packages", "supply_chain.packages", "dependencies"}:
                for p in _extract_pkg_tokens(nf.value):
                    if p not in packages:
                        packages.append(p)

        for p_key in ("packages", "dependencies"):
            for p in _extract_pkg_tokens(n_attrs.get(p_key)):
                if p not in packages:
                    packages.append(p)

        if node.type in {"app.http_endpoint", "entry_point", "entry_point.graphql"}:
            method = str(n_attrs.get("method") or "").strip().upper()
            path = str(n_attrs.get("path") or n_attrs.get("url") or "").strip()
            if method and path:
                urls.append(f"{method} {path}")
            elif path:
                urls.append(path)
            if node.name:
                urls.append(node.name)

        if node.type == "env_item" or "resource" in n_attrs or "resources" in n_attrs:
            res_raw = n_attrs.get("resource") or n_attrs.get("resources")
            if isinstance(res_raw, str) and res_raw.strip():
                resources.append(res_raw.strip().lower())
            elif isinstance(res_raw, list):
                resources.extend(str(r).strip().lower() for r in res_raw if str(r).strip())
            if node.stable_key.startswith("env_item:"):
                resources.append(node.stable_key.split(":", 1)[1].strip().lower())
            elif node.name:
                resources.append(node.name.strip().lower())

        serialized_facts = [
            {
                "id": str(nf.id),
                "key": nf.key,
                "value": nf.value,
                "status": nf.status.value,
                "confidence": float(nf.confidence),
                "source_type": nf.source_type.value,
                "evidence_refs": [e.ref for e in ev_by_owner.get(nf.id, [])],
            }
            for nf in n_facts
        ]

        tmp_meta: dict[str, Any] = {
            "node_id": str(node.id),
            "stable_key": node.stable_key,
            "node_type": node.type,
            "layer": node.layer.value if node.layer else None,
            "content_hash": node.content_hash,
            "attrs": n_attrs,
            "file_paths": sorted(set(file_paths)),
            "urls": sorted(set(urls)),
            "packages": sorted(set(packages)),
            "resources": sorted(set(resources)),
            "facts": serialized_facts,
            "controls": controls_by_node_id.get(node.id, []),
        }

        if node.type == "trust_boundary":
            trust_zones.append(
                {
                    "id": node.stable_key,
                    "name": node.name,
                    "attributes": {"tmp": tmp_meta},
                }
            )
        elif node.type == "data_asset":
            assets.append(
                {
                    "id": node.stable_key,
                    "name": node.name,
                    "attributes": {"tmp": tmp_meta},
                }
            )
        else:
            comp_obj: dict[str, Any] = {
                "id": node.stable_key,
                "name": node.name,
                "type": node.type,
                "attributes": {"tmp": tmp_meta},
            }
            if node.parent_node_id and node.parent_node_id in node_by_id:
                parent_node = node_by_id[node.parent_node_id]
                p_kind = "trustZone" if parent_node.type == "trust_boundary" else "component"
                comp_obj["parent"] = {p_kind: parent_node.stable_key}
            components.append(comp_obj)

    dataflows: list[dict[str, Any]] = []
    for edge in edges:
        src_n = node_by_id.get(edge.src_node_id)
        dst_n = node_by_id.get(edge.dst_node_id)
        if src_n is None or dst_n is None:
            continue
        ef_list = [
            {
                "id": str(ef.id),
                "key": ef.key,
                "value": ef.value,
                "status": ef.status.value,
                "confidence": float(ef.confidence),
            }
            for ef in edge_facts.get(edge.id, [])
        ]
        dataflows.append(
            {
                "id": edge.stable_key,
                "name": str((edge.attrs or {}).get("label") or edge.stable_key),
                "source": src_n.stable_key,
                "destination": dst_n.stable_key,
                "attributes": {
                    "tmp": {
                        "edge_id": str(edge.id),
                        "stable_key": edge.stable_key,
                        "edge_type": edge.type,
                        "attrs": dict(edge.attrs or {}),
                        "facts": ef_list,
                    }
                },
            }
        )

    serialized_threats: list[dict[str, Any]] = []
    for th in threats:
        serialized_threats.append(
            {
                "id": th.threat_key,
                "name": th.title,
                "state": th.state.value,
                "attributes": {
                    "tmp": {
                        "threat_id": str(th.id),
                        "threat_key": th.threat_key,
                        "layer": th.layer.value,
                        "verification": th.verification.value,
                        "confidence": float(th.confidence),
                        "weakness_class": th.weakness_class,
                        "risk_level": th.risk_level.value if th.risk_level else None,
                        "residual_risk": th.residual_risk.value if th.residual_risk else None,
                        "target_node_keys": sorted(set(targets_by_threat.get(th.id, []))),
                        "controls": controls_by_threat.get(th.id, []),
                    }
                },
            }
        )

    otm_bundle: dict[str, Any] = {
        "otmVersion": "0.2.0",
        "project": {"id": str(ver.project_id), "name": proj_name},
        "trustZones": trust_zones,
        "components": components,
        "assets": assets,
        "dataflows": dataflows,
        "threats": serialized_threats,
        "attributes": {
            "tmp": {
                "snapshot_source": "platform_model",
                "model_version_id": str(ver.id),
                "project_id": str(ver.project_id),
                "version_label": ver.label,
                "is_confirmed": ver.is_confirmed,
                "completeness": dict(ver.completeness or {}),
            }
        },
    }
    return FrozenModelSnapshotData(
        project_id=ver.project_id,
        version_id=ver.id,
        otm=otm_bundle,
    )
