"""Open Threat Model (OTM) YAML/JSON parser (FR-D-1).

Requirements: FR-D-1, FR-M-1, FR-M-2, AGENTS.md Rules 1, 2.
"""

from __future__ import annotations

import json
from typing import Any

import yaml

from tmp.core.common.exceptions import ValidationError
from tmp.core.model.enums import FactStatus, Layer, SourceType
from tmp.ingestion.artifacts.models import (
    ArtifactEvidenceSpec,
    ArtifactParseResult,
    ParsedArtifactEdge,
    ParsedArtifactFact,
    ParsedArtifactNode,
    UnresolvedArtifactShape,
    classify_known_element_token,
    extract_flow_attributes,
    layer_for_node_type,
    make_unresolved_node_and_fact,
    sort_parse_result,
)


def _load_otm_mapping(*, filename: str, content: str) -> dict[str, Any]:
    stripped = content.lstrip()
    try:
        loaded = json.loads(content) if stripped.startswith("{") else yaml.safe_load(content)
    except (json.JSONDecodeError, yaml.YAMLError) as exc:
        raise ValidationError(f"Malformed OTM document '{filename}'") from exc
    if not isinstance(loaded, dict):
        raise ValidationError(f"OTM file '{filename}' must parse to a top-level mapping")
    if "otmVersion" not in loaded or not isinstance(loaded.get("project"), dict):
        raise ValidationError(
            f"OTM file '{filename}' must declare 'otmVersion' and a 'project' object"
        )
    return loaded


def _extract_parent(item: dict[str, Any]) -> str | None:
    parent = item.get("parent")
    if not isinstance(parent, dict):
        return None
    for key in ("trustZone", "component", "trust_zone"):
        val = parent.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    return None


def parse_otm_document(*, filename: str, content: str) -> ArtifactParseResult:
    """Parse an Open Threat Model (OTM) YAML/JSON document into canonical graph records."""
    doc = _load_otm_mapping(filename=filename, content=content)

    nodes: list[ParsedArtifactNode] = []
    edges: list[ParsedArtifactEdge] = []
    facts: list[ParsedArtifactFact] = []
    unresolved: list[UnresolvedArtifactShape] = []
    node_type_by_id: dict[str, str] = {}

    # 1. Trust zones
    raw_tzs = doc.get("trustZones") or []
    if not isinstance(raw_tzs, list):
        raise ValidationError(f"OTM 'trustZones' in '{filename}' must be a list")

    pending_parents: list[tuple[str, str, str, ArtifactEvidenceSpec]] = []

    for tz in raw_tzs:
        if not isinstance(tz, dict) or not tz.get("id"):
            continue
        tz_id = str(tz["id"]).strip()
        tz_name = str(tz.get("name") or tz_id).strip()
        attrs: dict[str, Any] = {"element_id": tz_id, "diagram_format": "otm"}
        if isinstance(tz.get("risk"), dict):
            attrs["otm_risk"] = dict(tz["risk"])
        if isinstance(tz.get("attributes"), dict) and "tmp" in tz["attributes"]:
            attrs["tmp_provenance"] = tz["attributes"]["tmp"]
        ev = ArtifactEvidenceSpec(
            kind="diagram",
            ref=f"{filename}#{tz_id}",
            element_id=tz_id,
            excerpt=f"OTM trustZone {tz_id}: {tz_name}",
        )
        parent_id = _extract_parent(tz)
        nodes.append(
            ParsedArtifactNode(
                stable_identity=tz_id,
                node_type="trust_boundary",
                name=tz_name,
                parent_identity=parent_id,
                layer=Layer.DEPLOYMENT_ENV,
                attrs=attrs,
                evidence=ev,
                confidence=0.95,
            )
        )
        node_type_by_id[tz_id] = "trust_boundary"
        if parent_id:
            pending_parents.append((parent_id, "trust_boundary", tz_id, ev))

    # 2. Data assets
    raw_assets = doc.get("assets") or []
    if isinstance(raw_assets, list):
        for asset in raw_assets:
            if not isinstance(asset, dict) or not asset.get("id"):
                continue
            aid = str(asset["id"]).strip()
            aname = str(asset.get("name") or aid).strip()
            a_attrs: dict[str, Any] = {"element_id": aid, "diagram_format": "otm"}
            if isinstance(asset.get("risk"), dict):
                a_attrs["otm_risk"] = dict(asset["risk"])
            asset_extra = asset.get("attributes")
            if isinstance(asset_extra, dict) and "tmp" in asset_extra:
                a_attrs["tmp_provenance"] = asset_extra["tmp"]
            ev = ArtifactEvidenceSpec(
                kind="diagram",
                ref=f"{filename}#{aid}",
                element_id=aid,
                excerpt=f"OTM asset {aid}: {aname}",
            )
            nodes.append(
                ParsedArtifactNode(
                    stable_identity=aid,
                    node_type="data_asset",
                    name=aname,
                    layer=Layer.DATA,
                    attrs=a_attrs,
                    evidence=ev,
                    confidence=0.95,
                )
            )
            node_type_by_id[aid] = "data_asset"
            asset_extra = asset.get("attributes")
            if isinstance(asset_extra, dict) and isinstance(asset_extra.get("dataClasses"), list):
                facts.append(
                    ParsedArtifactFact(
                        subject_kind="node",
                        subject_node_type="data_asset",
                        subject_identity=aid,
                        key="data.classes",
                        value=[str(v) for v in asset_extra["dataClasses"]],
                        status=FactStatus.PROPOSED,
                        confidence=0.95,
                        source_type=SourceType.DETERMINISTIC,
                        extractor="artifact:otm",
                        layer=Layer.DATA,
                        evidence=(ev,),
                    )
                )

    # 3. Components
    raw_comps = doc.get("components") or []
    if not isinstance(raw_comps, list):
        raise ValidationError(f"OTM 'components' in '{filename}' must be a list")

    for comp in raw_comps:
        if not isinstance(comp, dict) or not comp.get("id"):
            continue
        cid = str(comp["id"]).strip()
        cname = str(comp.get("name") or cid).strip()
        raw_type = str(comp.get("type") or "").strip()
        parent_id = _extract_parent(comp)
        comp_attrs_raw = comp.get("attributes")
        node_type = classify_known_element_token(raw_type) if raw_type else None

        if node_type is None:
            unk, unk_node, unk_fact = make_unresolved_node_and_fact(
                filename=filename,
                element_id=cid,
                label=cname,
                raw_shape=f"otm:{raw_type or 'unspecified'}",
                reason=f"Unrecognized OTM component type '{raw_type or 'unspecified'}'",
                extractor="artifact:otm",
                searched=("otm.component.type", "otm.component.tags"),
                parent_identity=parent_id,
                excerpt=f"OTM component id={cid} type={raw_type!r} name={cname!r}",
            )
            unresolved.append(unk)
            nodes.append(unk_node)
            facts.append(unk_fact)
            node_type_by_id[cid] = unk_node.node_type
            if parent_id:
                pending_parents.append((parent_id, unk_node.node_type, cid, unk_node.evidence))
            continue

        c_attrs: dict[str, Any] = {
            "element_id": cid,
            "raw_shape": f"otm:{raw_type}",
            "diagram_format": "otm",
        }
        if isinstance(comp_attrs_raw, dict) and "tmp" in comp_attrs_raw:
            c_attrs["tmp_provenance"] = comp_attrs_raw["tmp"]
        if isinstance(comp.get("tags"), list):
            c_attrs["tags"] = [str(t) for t in comp["tags"]]

        ev = ArtifactEvidenceSpec(
            kind="diagram",
            ref=f"{filename}#{cid}",
            element_id=cid,
            excerpt=f"OTM component {cid} ({raw_type}): {cname}",
        )
        nodes.append(
            ParsedArtifactNode(
                stable_identity=cid,
                node_type=node_type,
                name=cname,
                parent_identity=parent_id,
                layer=layer_for_node_type(node_type),
                attrs=c_attrs,
                evidence=ev,
                confidence=0.95,
            )
        )
        node_type_by_id[cid] = node_type
        if parent_id:
            pending_parents.append((parent_id, node_type, cid, ev))

    resolved_nodes: list[ParsedArtifactNode] = []
    for node in nodes:
        if node.parent_identity and node.parent_identity in node_type_by_id:
            resolved_nodes.append(
                node.model_copy(update={"parent_node_type": node_type_by_id[node.parent_identity]})
            )
        else:
            resolved_nodes.append(node.model_copy(update={"parent_identity": None}))

    for parent_id, child_type, child_id, ev in pending_parents:
        parent_type = node_type_by_id.get(parent_id)
        if parent_type is None:
            continue
        edges.append(
            ParsedArtifactEdge(
                edge_type="contains",
                src_node_type=parent_type,
                src_identity=parent_id,
                dst_node_type=child_type,
                dst_identity=child_id,
                attrs={"element_id": child_id},
                evidence=ev,
                confidence=0.95,
            )
        )

    # 4. Dataflows
    raw_flows = doc.get("dataflows") or []
    if not isinstance(raw_flows, list):
        raise ValidationError(f"OTM 'dataflows' in '{filename}' must be a list")

    for df in raw_flows:
        if not isinstance(df, dict):
            continue
        src = str(df.get("source") or "").strip()
        dst = str(df.get("destination") or "").strip()
        if not src or not dst or src not in node_type_by_id or dst not in node_type_by_id:
            continue
        df_id = str(df.get("id") or f"{src}->{dst}").strip()
        df_name = str(df.get("name") or "").strip()
        flow_attrs: dict[str, Any] = {
            "element_id": df_id,
            "diagram_format": "otm",
            "bidirectional": bool(df.get("bidirectional", False)),
        }
        flow_attrs.update(extract_flow_attributes(df_name))
        df_extra = df.get("attributes")
        if isinstance(df_extra, dict):
            if "protocol" in df_extra:
                flow_attrs["protocol"] = str(df_extra["protocol"])
            if "encrypted" in df_extra:
                flow_attrs["encrypted"] = bool(df_extra["encrypted"])
            if "tmp" in df_extra:
                flow_attrs["tmp_provenance"] = df_extra["tmp"]
        if isinstance(df.get("assets"), list):
            flow_attrs["assets"] = [str(a) for a in df["assets"]]

        ev = ArtifactEvidenceSpec(
            kind="diagram",
            ref=f"{filename}#{df_id}",
            element_id=df_id,
            excerpt=f"OTM dataflow {df_id}: {src} -> {dst}",
        )
        edges.append(
            ParsedArtifactEdge(
                edge_type="data_flow",
                src_node_type=node_type_by_id[src],
                src_identity=src,
                dst_node_type=node_type_by_id[dst],
                dst_identity=dst,
                attrs=flow_attrs,
                evidence=ev,
                confidence=0.95,
            )
        )
        if "encrypted" in flow_attrs:
            facts.append(
                ParsedArtifactFact(
                    subject_kind="edge",
                    edge_type="data_flow",
                    edge_src_type=node_type_by_id[src],
                    edge_src_identity=src,
                    edge_dst_type=node_type_by_id[dst],
                    edge_dst_identity=dst,
                    key="transport.encrypted",
                    value=bool(flow_attrs["encrypted"]),
                    status=FactStatus.PROPOSED,
                    confidence=0.9,
                    source_type=SourceType.DETERMINISTIC,
                    extractor="artifact:otm",
                    layer=Layer.APIS_INTEGRATIONS,
                    evidence=(ev,),
                )
            )

    return sort_parse_result(
        fmt="otm",
        filename=filename,
        nodes=resolved_nodes,
        edges=edges,
        facts=facts,
        unresolved=unresolved,
    )
