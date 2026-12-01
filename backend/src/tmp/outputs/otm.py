"""Open Threat Model (OTM) 0.2.0 exporter preserving provenance in `attributes.tmp` (FR-O-2).

Requirements: FR-O-2, FR-O-9, AGENTS.md Rules 1, 7.
"""

from __future__ import annotations

import json
import re
from typing import Any

import yaml
from pydantic import BaseModel, ConfigDict, Field

from tmp.core.common.redaction import Redactor
from tmp.outputs.dfd import DfdGraphInput, DfdNodeInput
from tmp.outputs.exporters import ExportBundleMetadata, ExportThreatRow

_OTM_REDACTOR = Redactor()
_ID_SAFE_RE = re.compile(r"[^A-Za-z0-9_.:-]+")

# Maps canonical node types to OTM component tokens recognized deterministically by otm_parser.
_OTM_TYPE_FOR_CANONICAL: dict[str, str] = {
    "actor": "actor",
    "datastore": "datastore",
    "queue": "queue",
    "external_system": "external_system",
    "control": "control",
    "system": "system",
    "component": "component",
    "env_item": "deployment_node",
    "app.http_endpoint": "api",
    "entry_point.graphql": "api",
    "entry_point": "api",
}


class OtmThreatInput(BaseModel):
    """Enriched threat payload exported inside OTM `threats` + `attributes.tmp`."""

    model_config = ConfigDict(frozen=True)

    threat_key: str
    title: str
    scenario: str
    layer: str
    state: str
    verification: str
    confidence: float
    risk_score: float | None = None
    risk_level: str | None = None
    residual_risk: str | None = None
    unconfirmed_model: bool = False
    weakness_class: str | None = None
    controls: list[str] = Field(default_factory=list)
    tags: list[str] = Field(default_factory=list)
    evidence_refs: list[str] = Field(default_factory=list)
    target_keys: list[str] = Field(default_factory=list)

    @classmethod
    def from_row(
        cls,
        row: ExportThreatRow,
        *,
        target_keys: list[str] | None = None,
        weakness_class: str | None = None,
    ) -> OtmThreatInput:
        return cls(
            threat_key=row.threat_key,
            title=row.title,
            scenario=row.scenario,
            layer=row.layer.value,
            state=row.state.value,
            verification=row.verification.value,
            confidence=row.confidence,
            risk_score=row.risk_score,
            risk_level=row.risk_level.value if row.risk_level else None,
            residual_risk=row.residual_risk.value if row.residual_risk else None,
            unconfirmed_model=row.unconfirmed_model,
            weakness_class=weakness_class,
            controls=list(row.controls),
            tags=list(row.tags),
            evidence_refs=list(row.evidence_refs),
            target_keys=list(target_keys or []),
        )


class OtmGraphInput(BaseModel):
    """Complete model + threat bundle serialized to OTM YAML/JSON."""

    model_config = ConfigDict(frozen=True)

    meta: ExportBundleMetadata
    graph: DfdGraphInput
    threats: list[OtmThreatInput] = Field(default_factory=list)


def _clean_str(val: str) -> str:
    return _OTM_REDACTOR.redact(val).text


def _clean_obj(obj: Any) -> Any:
    if isinstance(obj, str):
        return _clean_str(obj)
    if isinstance(obj, list):
        return [_clean_obj(v) for v in obj]
    if isinstance(obj, dict):
        return {str(k): _clean_obj(v) for k, v in obj.items()}
    return obj


def _otm_id_for_node(node: DfdNodeInput, used: set[str]) -> str:
    explicit = str(node.attrs.get("element_id") or "").strip()
    raw = explicit or node.stable_key
    cand = _ID_SAFE_RE.sub("_", raw).strip("_") or f"node_{node.id.hex[:8]}"
    base = cand
    idx = 2
    while cand in used:
        cand = f"{base}_{idx}"
        idx += 1
    used.add(cand)
    return cand


def render_otm_export(
    bundle: OtmGraphInput,
    *,
    otm_format: str = "yaml",
) -> tuple[bytes, str, str]:
    """Render Open Threat Model 0.2.0 preserving full provenance in `attributes.tmp` (FR-O-2)."""
    meta = bundle.meta
    graph = bundle.graph
    used_ids: set[str] = set()
    otm_id_by_key: dict[str, str] = {}
    node_by_id = {n.id: n for n in graph.nodes}
    node_by_key = {n.stable_key: n for n in graph.nodes}

    for n in sorted(graph.nodes, key=lambda x: x.stable_key):
        otm_id_by_key[n.stable_key] = _otm_id_for_node(n, used_ids)

    contains_parent_key: dict[str, str] = {}
    for n in graph.nodes:
        if n.parent_node_id is not None and n.parent_node_id in node_by_id:
            contains_parent_key[n.stable_key] = node_by_id[n.parent_node_id].stable_key
    for edge in graph.edges:
        if edge.edge_type == "contains" and edge.dst_stable_key not in contains_parent_key:
            contains_parent_key[edge.dst_stable_key] = edge.src_stable_key

    def _parent_ref(stable_key: str) -> dict[str, str] | None:
        pkey = contains_parent_key.get(stable_key)
        if not pkey or pkey not in otm_id_by_key:
            return None
        pnode = node_by_key[pkey]
        if pnode.node_type == "trust_boundary":
            return {"trustZone": otm_id_by_key[pkey]}
        return {"component": otm_id_by_key[pkey]}

    def _node_provenance(node: DfdNodeInput) -> dict[str, Any]:
        cleaned = _clean_obj(
            {
                "stable_key": node.stable_key,
                "node_type": node.node_type,
                "layer": node.layer.value if node.layer else None,
                "content_hash": node.content_hash,
                "evidence": node.evidence_refs,
                "facts": node.facts,
                "threat_count": node.threat_count,
            }
        )
        return dict(cleaned) if isinstance(cleaned, dict) else {}

    trust_zones: list[dict[str, Any]] = []
    assets: list[dict[str, Any]] = []
    components: list[dict[str, Any]] = []

    for node in sorted(graph.nodes, key=lambda x: x.stable_key):
        oid = otm_id_by_key[node.stable_key]
        parent = _parent_ref(node.stable_key)
        prov = _node_provenance(node)

        if node.node_type == "trust_boundary":
            entry: dict[str, Any] = {
                "id": oid,
                "name": _clean_str(node.name),
                "risk": {"trustRating": 5},
                "attributes": {"tmp": prov},
            }
            if parent:
                entry["parent"] = parent
            trust_zones.append(entry)
        elif node.node_type == "data_asset":
            data_classes: list[str] = []
            for f in node.facts:
                if f.get("key") == "data.classes" and isinstance(f.get("value"), list):
                    data_classes.extend(str(v) for v in f["value"])
            assets.append(
                {
                    "id": oid,
                    "name": _clean_str(node.name),
                    "attributes": {
                        "dataClasses": _clean_obj(sorted(set(data_classes))),
                        "tmp": prov,
                    },
                }
            )
        else:
            otm_type = _OTM_TYPE_FOR_CANONICAL.get(node.node_type.lower(), "component")
            comp: dict[str, Any] = {
                "id": oid,
                "name": _clean_str(node.name),
                "type": otm_type,
                "tags": [node.node_type],
                "attributes": {"tmp": prov},
            }
            if parent:
                comp["parent"] = parent
            components.append(comp)

    dataflows: list[dict[str, Any]] = []
    for edge in sorted(graph.edges, key=lambda x: x.stable_key):
        if edge.edge_type == "contains":
            continue
        src_oid = otm_id_by_key.get(edge.src_stable_key)
        dst_oid = otm_id_by_key.get(edge.dst_stable_key)
        if not src_oid or not dst_oid:
            continue
        df_id = str(edge.attrs.get("element_id") or "").strip() or _ID_SAFE_RE.sub(
            "_", edge.stable_key
        ).strip("_")
        df_attrs: dict[str, Any] = {
            "tmp": _clean_obj(
                {
                    "stable_key": edge.stable_key,
                    "edge_type": edge.edge_type,
                    "content_hash": edge.content_hash,
                    "evidence": edge.evidence_refs,
                    "facts": edge.facts,
                }
            )
        }
        if "protocol" in edge.attrs:
            df_attrs["protocol"] = _clean_str(str(edge.attrs["protocol"]))
        if "encrypted" in edge.attrs:
            df_attrs["encrypted"] = bool(edge.attrs["encrypted"])
        dataflows.append(
            {
                "id": df_id,
                "name": _clean_str(str(edge.attrs.get("label") or edge.stable_key)),
                "source": src_oid,
                "destination": dst_oid,
                "bidirectional": bool(edge.attrs.get("bidirectional", False)),
                "attributes": df_attrs,
            }
        )

    threats_out: list[dict[str, Any]] = []
    for th in bundle.threats:
        threats_out.append(
            {
                "id": th.threat_key,
                "name": _clean_str(th.title),
                "description": _clean_str(th.scenario),
                "categories": _clean_obj(th.tags),
                "state": th.state,
                "attributes": {
                    "tmp": _clean_obj(
                        {
                            "threat_key": th.threat_key,
                            "layer": th.layer,
                            "verification": th.verification,
                            "confidence": th.confidence,
                            "risk_score": th.risk_score,
                            "risk_level": th.risk_level,
                            "residual_risk": th.residual_risk,
                            "unconfirmed_model": th.unconfirmed_model,
                            "weakness_class": th.weakness_class,
                            "controls": th.controls,
                            "evidence": th.evidence_refs,
                            "targets": [otm_id_by_key.get(k, k) for k in th.target_keys],
                        }
                    )
                },
            }
        )

    doc: dict[str, Any] = {
        "otmVersion": "0.2.0",
        "project": {
            "id": str(meta.project_id),
            "name": _clean_str(meta.project_name),
            "attributes": {
                "tmp": {
                    "model_version_id": str(meta.version_id),
                    "version_label": _clean_str(meta.version_label) if meta.version_label else None,
                    "run_id": str(meta.run_id) if meta.run_id else None,
                    "is_confirmed": meta.is_confirmed,
                    "unconfirmed_model": meta.unconfirmed_model,
                    "completeness_score": round(meta.completeness_score, 4),
                    "assessed_layers": meta.assessed_layers,
                    "total_layers": meta.total_layers,
                    "confidence_summary": {
                        "min": meta.min_confidence,
                        "avg": meta.avg_confidence,
                        "max": meta.max_confidence,
                        "verified": meta.verified_count,
                        "plausible": meta.plausible_count,
                        "needs_info": meta.needs_info_count,
                    },
                }
            },
        },
        "trustZones": trust_zones,
        "assets": assets,
        "components": components,
        "dataflows": dataflows,
        "threats": threats_out,
    }

    if otm_format.strip().lower() == "json":
        return json.dumps(doc, indent=2).encode("utf-8"), "application/json", "otm.json"
    rendered = yaml.safe_dump(doc, sort_keys=False, allow_unicode=True)
    return rendered.encode("utf-8"), "application/x-yaml; charset=utf-8", "otm"
