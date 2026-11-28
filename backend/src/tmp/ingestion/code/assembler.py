"""Canonical model persistence bridging pure inventory/adapters into ModelService.

Requirements: FR-C-3, FR-C-5, FR-C-8, FR-M-1, FR-M-2, FR-M-5.
"""

from __future__ import annotations

import uuid
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from tmp.core.common.db import require_tenant_id
from tmp.core.common.ids import uuid7
from tmp.core.llm.redaction import Redactor
from tmp.core.model.entities import Fact, Node, ProvenanceEnvelope, ProvenanceSource
from tmp.core.model.enums import FactStatus, Layer, SourceType
from tmp.core.model.environment import sync_environment_gap_questions
from tmp.core.model.orm import (
    EdgeORM,
    EvidenceORM,
    FactORM,
    GapQuestionORM,
    GateItemORM,
    ModelVersionORM,
    NodeORM,
    RunORM,
)
from tmp.core.model.provenance import EvidenceInput, EvidenceKind
from tmp.core.model.service import ModelService
from tmp.ingestion.code.cross_source import CrossSourceReport
from tmp.ingestion.code.deploy_artifacts import DeploymentArtifactsResult
from tmp.ingestion.code.gap_fill import GapFillRunResult, GapQuestionCandidate
from tmp.ingestion.code.models import (
    AdapterExtractionResult,
    CodeEvidence,
    ExtractedEntryPoint,
    ExtractedFactSpec,
    RepoInventory,
)

_BASELINE_ZONES = (
    ("internet", "Internet Zone", Layer.DEPLOYMENT_ENV),
    ("app-zone", "Application Zone", Layer.DEPLOYMENT_ENV),
    ("data-zone", "Data Zone", Layer.DEPLOYMENT_ENV),
    ("external", "External Services Zone", Layer.DEPLOYMENT_ENV),
)
_REDACTOR = Redactor()


def _redact_json_value(value: Any) -> Any:
    if isinstance(value, str):
        return _REDACTOR.redact(value).text
    if isinstance(value, list):
        return [_redact_json_value(item) for item in value]
    if isinstance(value, dict):
        return {k: _redact_json_value(v) for k, v in value.items()}
    return value


def _to_evidence_inputs(items: tuple[CodeEvidence, ...]) -> list[EvidenceInput]:
    out: list[EvidenceInput] = []
    for item in items:
        redacted = _REDACTOR.redact(item.excerpt).text if item.excerpt else None
        out.append(
            EvidenceInput(
                kind="file",
                ref=item.ref,
                range={"start_line": item.start_line, "end_line": item.end_line},
                excerpt_redacted=redacted,
            )
        )
    return out


def _carry_parent_locked_facts(*, svc: ModelService, version: ModelVersionORM) -> int:
    """Carry forward locked human facts from parent version prior to stage fact upserts."""
    if version.parent_id is None:
        return 0
    return svc.carry_forward_locked_facts(
        parent_version_id=version.parent_id,
        new_version_id=version.id,
    )


def ensure_run_draft_version(
    *,
    session: Session,
    run: RunORM,
    label: str = "code-ingestion-draft",
) -> ModelVersionORM:
    """Return mutable draft ModelVersionORM attached to a run, creating one if absent."""
    svc = ModelService(session)
    if run.result_version_id is not None:
        existing = session.scalar(
            select(ModelVersionORM).where(ModelVersionORM.id == run.result_version_id)
        )
        if existing is not None and not existing.is_confirmed:
            return existing

    parent_id = run.baseline_version_id
    if parent_id is None:
        parent_id = session.scalar(
            select(ModelVersionORM.id)
            .where(
                ModelVersionORM.project_id == run.project_id,
                ModelVersionORM.run_id != run.id,
            )
            .order_by(ModelVersionORM.created_at.desc())
        )

    created = svc.create_version(
        project_id=run.project_id,
        run_id=run.id,
        parent_id=parent_id,
        label=label,
    )
    run.result_version_id = created.id
    session.flush()
    return created


def _ensure_baseline_skeleton(
    *,
    svc: ModelService,
    version_id: uuid.UUID,
    node_ids: dict[str, uuid.UUID],
    edge_ids: dict[str, uuid.UUID],
) -> None:
    system_node = svc.upsert_node(
        version_id=version_id,
        node_type="system",
        identity="application",
        name="Application System",
        layer=Layer.BUSINESS_CONTEXT,
    )
    node_ids[system_node.stable_key] = system_node.id

    app_node = svc.upsert_node(
        version_id=version_id,
        node_type="component",
        identity="application",
        name="Application Component",
        parent_node_id=system_node.id,
        layer=Layer.DESIGN_CODE,
    )
    node_ids[app_node.stable_key] = app_node.id

    sys_app_edge = svc.upsert_edge(
        version_id=version_id,
        edge_type="contains",
        src_node_id=system_node.id,
        dst_node_id=app_node.id,
    )
    edge_ids[sys_app_edge.stable_key] = sys_app_edge.id

    for zone_id, zone_name, layer in _BASELINE_ZONES:
        zone_node = svc.upsert_node(
            version_id=version_id,
            node_type="trust_boundary",
            identity=zone_id,
            name=zone_name,
            parent_node_id=system_node.id,
            layer=layer,
        )
        node_ids[zone_node.stable_key] = zone_node.id
        z_edge = svc.upsert_edge(
            version_id=version_id,
            edge_type="contains",
            src_node_id=system_node.id,
            dst_node_id=zone_node.id,
        )
        edge_ids[z_edge.stable_key] = z_edge.id

    app_zone_edge = svc.upsert_edge(
        version_id=version_id,
        edge_type="contains",
        src_node_id=node_ids["trust_boundary:app-zone"],
        dst_node_id=app_node.id,
    )
    edge_ids[app_zone_edge.stable_key] = app_zone_edge.id


def persist_inventory(
    *,
    session: Session,
    run: RunORM,
    inventory: RepoInventory,
) -> tuple[ModelVersionORM, dict[str, int]]:
    """Persist inventory summary, manifests, and pinned dependency graph nodes (FR-C-3, FR-C-8)."""
    version = ensure_run_draft_version(session=session, run=run)
    svc = ModelService(session)
    node_ids: dict[str, uuid.UUID] = {}
    edge_ids: dict[str, uuid.UUID] = {}
    _ensure_baseline_skeleton(svc=svc, version_id=version.id, node_ids=node_ids, edge_ids=edge_ids)

    app_id = node_ids["component:application"]
    dep_count = 0
    for dep in inventory.dependencies:
        dep_ev = _to_evidence_inputs((dep.evidence,))
        dep_node = svc.upsert_node(
            version_id=version.id,
            node_type="dependency",
            identity=f"{dep.ecosystem}/{dep.name}",
            name=dep.name,
            layer=Layer.SUPPLY_CHAIN,
            attrs={
                "ecosystem": dep.ecosystem,
                "version_spec": dep.version_spec,
                "pinned": dep.pinned,
                "source_file": dep.source_file,
            },
            evidence=dep_ev,
        )
        node_ids[dep_node.stable_key] = dep_node.id
        dep_edge = svc.upsert_edge(
            version_id=version.id,
            edge_type="depends_on",
            src_node_id=app_id,
            dst_node_id=dep_node.id,
            evidence=dep_ev,
        )
        edge_ids[dep_edge.stable_key] = dep_edge.id
        dep_count += 1

    _carry_parent_locked_facts(svc=svc, version=version)

    if inventory.dependencies:
        all_pinned = all(d.pinned for d in inventory.dependencies)
        dep_evs = [
            ev for d in inventory.dependencies[:10] for ev in _to_evidence_inputs((d.evidence,))
        ]
        svc.upsert_fact(
            version_id=version.id,
            subject_kind="node",
            subject_id=app_id,
            key="deps.pinned",
            value=all_pinned,
            source_type=SourceType.DETERMINISTIC,
            confidence=0.95,
            status=FactStatus.PROPOSED,
            evidence=dep_evs,
            searched=None if all_pinned else ["pyproject.toml", "requirements", "lockfiles"],
            layer=Layer.SUPPLY_CHAIN,
            extractor="inventory:manifests",
            extractor_version="1.0",
        )

    svc.refresh_completeness(version_id=version.id)
    return version, {
        "languages": len(inventory.languages),
        "manifests": len(inventory.manifests),
        "dependencies": dep_count,
        "tree_sitter_files": inventory.tree_sitter_parsed_files,
    }


def _upsert_entry_point_graph(
    *,
    svc: ModelService,
    version_id: uuid.UUID,
    app_id: uuid.UUID,
    internet_id: uuid.UUID,
    ep: ExtractedEntryPoint,
    extraction_tier: str,
    node_ids: dict[str, uuid.UUID],
    edge_ids: dict[str, uuid.UUID],
) -> None:
    ep_ev = _to_evidence_inputs((ep.evidence,))
    identity = (
        ep.stable_key.split(":", 1)[1]
        if ep.node_type == "entry_point.port" and ":" in ep.stable_key
        else f"{ep.method} {ep.path}"
    )
    attrs: dict[str, Any] = {
        "method": ep.method,
        "path": ep.path,
        "handler": ep.handler_name,
        "framework": ep.framework,
        "has_object_id_param": ep.has_object_id_param,
        "extraction_tier": extraction_tier,
    }
    if ep.meta.get("source_kind"):
        attrs["source_kind"] = str(ep.meta["source_kind"])

    ep_node = svc.upsert_node(
        version_id=version_id,
        node_type=ep.node_type,
        identity=identity,
        name=f"{ep.method} {ep.path}",
        parent_node_id=app_id,
        layer=Layer.APIS_INTEGRATIONS,
        attrs=attrs,
        evidence=ep_ev,
    )
    node_ids[ep_node.stable_key] = ep_node.id
    if ep.node_type != "entry_point.port":
        svc.upsert_fact(
            version_id=version_id,
            subject_kind="node",
            subject_id=ep_node.id,
            key="input.object_id_param",
            value=bool(ep.has_object_id_param),
            source_type=SourceType.DETERMINISTIC,
            confidence=0.95,
            status=FactStatus.PROPOSED,
            evidence=ep_ev,
            searched=None if ep.has_object_id_param else ["route_path", "handler_params"],
            layer=Layer.DESIGN_CODE,
            extractor=f"{extraction_tier}:{ep.framework}",
            extractor_version="1.0",
        )

    c_edge = svc.upsert_edge(
        version_id=version_id,
        edge_type="contains",
        src_node_id=app_id,
        dst_node_id=ep_node.id,
        evidence=ep_ev,
    )
    edge_ids[c_edge.stable_key] = c_edge.id
    i_edge = svc.upsert_edge(
        version_id=version_id,
        edge_type="data_flow",
        src_node_id=internet_id,
        dst_node_id=ep_node.id,
        attrs={"protocol": "http"},
        evidence=ep_ev,
    )
    edge_ids[i_edge.stable_key] = i_edge.id


def persist_adapter_results(
    *,
    session: Session,
    run: RunORM,
    results: list[AdapterExtractionResult],
    generic_result: AdapterExtractionResult | None = None,
    cross_source: CrossSourceReport | None = None,
) -> tuple[ModelVersionORM, dict[str, int]]:
    """Persist adapter, generic-tier, and cross-source mismatch outputs cleanly."""
    version = ensure_run_draft_version(session=session, run=run)
    svc = ModelService(session)
    node_ids: dict[str, uuid.UUID] = {}
    edge_ids: dict[str, uuid.UUID] = {}
    _ensure_baseline_skeleton(svc=svc, version_id=version.id, node_ids=node_ids, edge_ids=edge_ids)

    app_id = node_ids["component:application"]
    internet_id = node_ids["trust_boundary:internet"]

    adapter_ep_keys: set[str] = set()
    generic_ep_keys: set[str] = set()
    total_nodes = 0
    total_edges = 0
    total_facts = 0

    for res in results:
        for ep in res.entry_points:
            _upsert_entry_point_graph(
                svc=svc,
                version_id=version.id,
                app_id=app_id,
                internet_id=internet_id,
                ep=ep,
                extraction_tier="adapter",
                node_ids=node_ids,
                edge_ids=edge_ids,
            )
            adapter_ep_keys.add(ep.stable_key)
            total_nodes += 1
            total_edges += 2

    if generic_result is not None:
        for ep in generic_result.entry_points:
            if ep.stable_key in adapter_ep_keys:
                continue
            _upsert_entry_point_graph(
                svc=svc,
                version_id=version.id,
                app_id=app_id,
                internet_id=internet_id,
                ep=ep,
                extraction_tier="generic",
                node_ids=node_ids,
                edge_ids=edge_ids,
            )
            generic_ep_keys.add(ep.stable_key)
            total_nodes += 1
            total_edges += 2

    all_bundles = list(results)
    if generic_result is not None:
        all_bundles.append(generic_result)

    for bundle in all_bundles:
        for spec in bundle.nodes:
            spec_ev = _to_evidence_inputs(spec.evidence)
            zone_id = node_ids.get(spec.trust_zone_key or "")
            created_node = svc.upsert_node(
                version_id=version.id,
                node_type=spec.node_type,
                identity=spec.identity,
                name=spec.name,
                parent_node_id=zone_id,
                layer=spec.layer,
                attrs=dict(spec.attrs),
                evidence=spec_ev,
            )
            node_ids[created_node.stable_key] = created_node.id
            total_nodes += 1
            if zone_id is not None:
                z_edge = svc.upsert_edge(
                    version_id=version.id,
                    edge_type="contains",
                    src_node_id=zone_id,
                    dst_node_id=created_node.id,
                    evidence=spec_ev,
                )
                edge_ids[z_edge.stable_key] = z_edge.id
                total_edges += 1

        for edge_spec in bundle.edges:
            src_id = node_ids.get(edge_spec.src_stable_key)
            dst_id = node_ids.get(edge_spec.dst_stable_key)
            if src_id is None or dst_id is None:
                continue
            edge_row = svc.upsert_edge(
                version_id=version.id,
                edge_type=edge_spec.edge_type,
                src_node_id=src_id,
                dst_node_id=dst_id,
                attrs=dict(edge_spec.attrs),
                evidence=_to_evidence_inputs(edge_spec.evidence),
            )
            edge_ids[edge_row.stable_key] = edge_row.id
            total_edges += 1

        _carry_parent_locked_facts(svc=svc, version=version)

        for fact_spec in bundle.facts:
            # Skip generic endpoint facts on endpoints already covered by code adapters
            if bundle.adapter == "generic" and fact_spec.subject_stable_key in adapter_ep_keys:
                continue
            subject_id = (
                edge_ids.get(fact_spec.subject_stable_key)
                if fact_spec.subject_kind == "edge"
                else (
                    run.project_id
                    if fact_spec.subject_kind == "project"
                    else node_ids.get(fact_spec.subject_stable_key)
                )
            )
            if subject_id is None:
                continue
            svc.upsert_fact(
                version_id=version.id,
                subject_kind=fact_spec.subject_kind,
                subject_id=subject_id,
                key=fact_spec.key,
                value=fact_spec.value,
                source_type=SourceType.DETERMINISTIC,
                confidence=fact_spec.confidence,
                status=fact_spec.status,
                evidence=_to_evidence_inputs(fact_spec.evidence),
                searched=fact_spec.searched,
                layer=fact_spec.layer,
                extractor=fact_spec.extractor,
                extractor_version=fact_spec.extractor_version,
            )
            total_facts += 1

    gate_items_created = 0
    if cross_source is not None:
        mismatch_by_key = {(m.subject_stable_key, str(m.kind)): m for m in cross_source.mismatches}
        for fact_spec in cross_source.candidate_facts:
            subject_id = node_ids.get(fact_spec.subject_stable_key)
            if subject_id is None:
                continue
            up_res = svc.upsert_fact(
                version_id=version.id,
                subject_kind=fact_spec.subject_kind,
                subject_id=subject_id,
                key=fact_spec.key,
                value=fact_spec.value,
                source_type=SourceType.DETERMINISTIC,
                confidence=fact_spec.confidence,
                status=fact_spec.status,
                evidence=_to_evidence_inputs(fact_spec.evidence),
                searched=fact_spec.searched,
                layer=fact_spec.layer,
                extractor=fact_spec.extractor,
                extractor_version=fact_spec.extractor_version,
            )
            total_facts += 1
            existing_gate = session.scalar(
                select(GateItemORM).where(
                    GateItemORM.version_id == version.id,
                    GateItemORM.fact_id == up_res.fact.id,
                    GateItemORM.state == "open",
                )
            )
            if existing_gate is None:
                kind_str = str(fact_spec.value.get("kind", ""))
                mm = mismatch_by_key.get((fact_spec.subject_stable_key, kind_str))
                session.add(
                    GateItemORM(
                        id=uuid7(),
                        tenant_id=run.tenant_id,
                        run_id=run.id,
                        version_id=version.id,
                        fact_id=up_res.fact.id,
                        node_id=subject_id,
                        reason=mm.reason if mm else str(fact_spec.value.get("reason", "")),
                        priority=mm.priority if mm else 0.75,
                        state="open",
                    )
                )
                gate_items_created += 1

    total_eps = len(adapter_ep_keys) + len(generic_ep_keys)
    adapter_pct = round((len(adapter_ep_keys) / total_eps) * 100.0, 2) if total_eps else 0.0
    generic_pct = round((len(generic_ep_keys) / total_eps) * 100.0, 2) if total_eps else 0.0
    cov_payload: dict[str, Any] = {
        "adapter_pct": adapter_pct,
        "generic_pct": generic_pct,
        "llm_pct": 0.0,
        "unresolved_pct": 0.0 if total_eps > 0 else 100.0,
        "total_entry_points": total_eps,
        "adapters": [r.adapter for r in results],
        "cross_source_mismatches": len(cross_source.mismatches) if cross_source else 0,
    }
    version.coverage_report = cov_payload
    session.flush()
    svc.refresh_completeness(version_id=version.id)
    return version, {
        "adapters_matched": len(results),
        "entry_points": total_eps,
        "generic_entry_points": len(generic_ep_keys),
        "nodes": total_nodes,
        "edges": total_edges,
        "facts": total_facts,
        "gate_items": gate_items_created,
    }


def persist_security_facts(
    *,
    session: Session,
    run: RunORM,
    facts: list[ExtractedFactSpec] | tuple[ExtractedFactSpec, ...],
) -> tuple[ModelVersionORM, dict[str, int]]:
    """Persist Semgrep-style security facts and redacted secret scan findings (FR-C-7, FR-C-13)."""
    version = ensure_run_draft_version(session=session, run=run, label="security_facts")
    svc = ModelService(session)

    node_rows = session.scalars(select(NodeORM).where(NodeORM.version_id == version.id)).all()
    edge_rows = session.scalars(select(EdgeORM).where(EdgeORM.version_id == version.id)).all()
    node_ids: dict[str, uuid.UUID] = {row.stable_key: row.id for row in node_rows}
    edge_ids: dict[str, uuid.UUID] = {row.stable_key: row.id for row in edge_rows}

    if "component:application" not in node_ids:
        _ensure_baseline_skeleton(
            svc=svc, version_id=version.id, node_ids=node_ids, edge_ids=edge_ids
        )

    app_id = node_ids["component:application"]
    _carry_parent_locked_facts(svc=svc, version=version)
    facts_persisted = 0
    secrets_detected = 0
    sink_subjects = 0

    for spec in facts:
        subject_id: uuid.UUID | None
        if spec.subject_kind == "node":
            subject_id = node_ids.get(spec.subject_stable_key, app_id)
        elif spec.subject_kind == "edge":
            subject_id = edge_ids.get(spec.subject_stable_key)
        else:
            subject_id = run.project_id

        if subject_id is None:
            continue

        ev_inputs = _to_evidence_inputs(spec.evidence)
        safe_value = _redact_json_value(spec.value)
        res = svc.upsert_fact(
            version_id=version.id,
            subject_kind=spec.subject_kind,
            subject_id=subject_id,
            key=spec.key,
            value=safe_value,
            source_type=SourceType.DETERMINISTIC,
            confidence=spec.confidence,
            status=spec.status,
            evidence=ev_inputs,
            searched=spec.searched,
            layer=spec.layer,
            extractor=spec.extractor,
            extractor_version=spec.extractor_version,
        )
        if not res.skipped_locked:
            facts_persisted += 1
        if spec.key == "input.reaches_sink":
            sink_subjects += 1
        if spec.key == "secrets.hardcoded" and isinstance(safe_value, list):
            secrets_detected += len(safe_value)

    svc.refresh_completeness(version_id=version.id)
    session.flush()
    return version, {
        "facts": facts_persisted,
        "secrets_detected": secrets_detected,
        "sink_subjects": sink_subjects,
    }


def persist_deployment_artifacts(
    *,
    session: Session,
    run: RunORM,
    extracted: DeploymentArtifactsResult,
) -> tuple[ModelVersionORM, dict[str, int]]:
    """Persist env_item nodes, deployment/build/secrets facts, and sync env gap questions."""
    version = ensure_run_draft_version(session=session, run=run, label="deployment_artifacts")
    svc = ModelService(session)

    node_rows = session.scalars(select(NodeORM).where(NodeORM.version_id == version.id)).all()
    edge_rows = session.scalars(select(EdgeORM).where(EdgeORM.version_id == version.id)).all()
    node_ids: dict[str, uuid.UUID] = {row.stable_key: row.id for row in node_rows}
    edge_ids: dict[str, uuid.UUID] = {row.stable_key: row.id for row in edge_rows}

    if "component:application" not in node_ids:
        _ensure_baseline_skeleton(
            svc=svc, version_id=version.id, node_ids=node_ids, edge_ids=edge_ids
        )

    env_items_persisted = 0
    edges_persisted = 0
    facts_persisted = 0

    for node_spec in extracted.nodes:
        parent_id = (
            node_ids.get(node_spec.parent_stable_key)
            if node_spec.parent_stable_key
            else node_ids.get("trust_boundary:app-zone")
        )
        safe_attrs = _redact_json_value(node_spec.attrs)
        node = svc.upsert_node(
            version_id=version.id,
            node_type=node_spec.node_type,
            identity=node_spec.identity,
            name=node_spec.name,
            parent_node_id=parent_id,
            layer=node_spec.layer,
            attrs=safe_attrs if isinstance(safe_attrs, dict) else {},
            evidence=_to_evidence_inputs(node_spec.evidence),
        )
        node_ids[node.stable_key] = node.id
        env_items_persisted += 1

    for edge_spec in extracted.edges:
        src_id = node_ids.get(edge_spec.src_stable_key)
        dst_id = node_ids.get(edge_spec.dst_stable_key)
        if src_id is None or dst_id is None:
            continue
        safe_edge_attrs = _redact_json_value(edge_spec.attrs)
        edge = svc.upsert_edge(
            version_id=version.id,
            edge_type=edge_spec.edge_type,
            src_node_id=src_id,
            dst_node_id=dst_id,
            attrs=safe_edge_attrs if isinstance(safe_edge_attrs, dict) else {},
            evidence=_to_evidence_inputs(edge_spec.evidence),
        )
        edge_ids[edge.stable_key] = edge.id
        edges_persisted += 1

    app_id = node_ids["component:application"]
    _carry_parent_locked_facts(svc=svc, version=version)
    for fact_spec in extracted.facts:
        if fact_spec.subject_kind == "node":
            subject_id: uuid.UUID | None = node_ids.get(fact_spec.subject_stable_key, app_id)
        elif fact_spec.subject_kind == "edge":
            subject_id = edge_ids.get(fact_spec.subject_stable_key)
        else:
            subject_id = run.project_id
        if subject_id is None:
            continue

        res = svc.upsert_fact(
            version_id=version.id,
            subject_kind=fact_spec.subject_kind,
            subject_id=subject_id,
            key=fact_spec.key,
            value=_redact_json_value(fact_spec.value),
            source_type=SourceType.DETERMINISTIC,
            confidence=fact_spec.confidence,
            status=fact_spec.status,
            evidence=_to_evidence_inputs(fact_spec.evidence),
            searched=fact_spec.searched,
            layer=fact_spec.layer,
            extractor=fact_spec.extractor,
            extractor_version=fact_spec.extractor_version,
        )
        if not res.skipped_locked:
            facts_persisted += 1

    gap_created, profile = sync_environment_gap_questions(
        session=session,
        project_id=run.project_id,
        version_id=version.id,
        node_ids_by_stable_key=node_ids,
    )
    svc.refresh_completeness(version_id=version.id)
    session.flush()
    return version, {
        "env_items": env_items_persisted,
        "edges": edges_persisted,
        "facts": facts_persisted,
        "profile_fields_populated": profile.populated_fields,
        "profile_fields_total": profile.total_fields,
        "gap_questions_created": gap_created,
    }


def load_version_graph_inputs(
    *,
    session: Session,
    run: RunORM,
    label: str = "gap_fill",
) -> tuple[ModelVersionORM, list[Node], list[Fact], dict[uuid.UUID, list[EvidenceInput]]]:
    """Load current draft version nodes, facts, and node/fact evidence safely."""
    version = ensure_run_draft_version(session=session, run=run, label=label)
    node_orms = list(session.scalars(select(NodeORM).where(NodeORM.version_id == version.id)).all())
    if not node_orms:
        svc = ModelService(session)
        node_ids: dict[str, uuid.UUID] = {}
        edge_ids: dict[str, uuid.UUID] = {}
        _ensure_baseline_skeleton(
            svc=svc, version_id=version.id, node_ids=node_ids, edge_ids=edge_ids
        )
        node_orms = list(
            session.scalars(select(NodeORM).where(NodeORM.version_id == version.id)).all()
        )

    fact_orms = list(session.scalars(select(FactORM).where(FactORM.version_id == version.id)).all())
    node_ids_set = [n.id for n in node_orms]
    fact_ids_set = [f.id for f in fact_orms]

    ev_by_node: dict[uuid.UUID, list[EvidenceInput]] = {}
    ev_by_fact: dict[uuid.UUID, list[EvidenceInput]] = {}
    if node_ids_set or fact_ids_set:
        ev_rows = session.scalars(
            select(EvidenceORM).where(
                EvidenceORM.tenant_id == run.tenant_id,
                EvidenceORM.owner_kind.in_(["node", "fact"]),
            )
        ).all()
        node_id_lookup = set(node_ids_set)
        fact_id_lookup = set(fact_ids_set)
        for row in ev_rows:
            kind_lit: EvidenceKind = row.kind  # type: ignore[assignment]
            ev_obj = EvidenceInput(
                kind=kind_lit,
                ref=row.ref,
                range=row.range,
                input_id=row.input_id,
                content_hash=row.content_hash,
                excerpt_redacted=row.excerpt_redacted,
            )
            if row.owner_kind == "node" and row.owner_id in node_id_lookup:
                ev_by_node.setdefault(row.owner_id, []).append(ev_obj)
            elif row.owner_kind == "fact" and row.owner_id in fact_id_lookup:
                ev_by_fact.setdefault(row.owner_id, []).append(ev_obj)

    domain_nodes = [
        Node(
            id=n.id,
            version_id=n.version_id,
            stable_key=n.stable_key,
            type=n.type,
            name=n.name,
            parent_node_id=n.parent_node_id,
            attrs=dict(n.attrs),
            content_hash=n.content_hash,
            layer=n.layer,
        )
        for n in node_orms
    ]
    domain_facts = [
        Fact(
            id=f.id,
            version_id=f.version_id,
            subject_kind=f.subject_kind,  # type: ignore[arg-type]
            subject_id=f.subject_id,
            key=f.key,
            value=f.value,
            layer=f.layer,
            locked=f.locked,
            provenance=ProvenanceEnvelope(
                source=ProvenanceSource(
                    type=f.source_type,
                    extractor=f.extractor,
                    extractor_version=f.extractor_version,
                ),
                evidence=ev_by_fact.get(f.id, []),
                confidence=float(f.confidence),
                status=f.status,
                searched=f.searched,
                first_seen_version=f.first_seen_version,
                last_seen_version=f.last_seen_version,
            ),
        )
        for f in fact_orms
    ]
    return version, domain_nodes, domain_facts, ev_by_node


def persist_gap_fill_results(
    *,
    session: Session,
    run: RunORM,
    result: GapFillRunResult,
) -> tuple[ModelVersionORM, dict[str, int]]:
    """Persist validated LLM gap-fill facts (FR-C-10, FR-C-12) without altering locked facts."""
    version = ensure_run_draft_version(session=session, run=run, label="gap_fill")
    svc = ModelService(session)

    resolved_count = 0
    unknown_count = 0
    verified_absent_count = 0

    for item in result.facts:
        searched_arg = list(item.searched) if item.searched else None
        upsert_res = svc.upsert_fact(
            version_id=version.id,
            subject_kind="node",
            subject_id=item.subject_id,
            key=item.fact_key,
            value=_redact_json_value(item.value),
            source_type=SourceType.LLM,
            confidence=item.confidence,
            status=item.status,
            evidence=_to_evidence_inputs(item.evidence),
            searched=searched_arg,
            layer=item.layer,
            extractor=item.extractor,
            extractor_version="v1",
        )
        if not upsert_res.skipped_locked:
            if item.status == FactStatus.UNKNOWN:
                unknown_count += 1
            else:
                resolved_count += 1
                if item.value is False:
                    verified_absent_count += 1

    svc.refresh_completeness(version_id=version.id)
    session.flush()
    return version, {
        "slices_processed": result.slices_processed,
        "facts_resolved": resolved_count,
        "facts_unknown": unknown_count,
        "verified_absent_facts": verified_absent_count,
    }


def persist_generated_gap_questions(
    *,
    session: Session,
    run: RunORM,
    candidates: tuple[GapQuestionCandidate, ...],
) -> tuple[ModelVersionORM, dict[str, int]]:
    """Persist non-duplicate GapQuestionORM rows generated by P-GAP-QUESTIONS (FR-P-6)."""
    version = ensure_run_draft_version(session=session, run=run, label="gap_questions")
    tid = require_tenant_id(session)

    existing_rows = session.scalars(
        select(GapQuestionORM).where(GapQuestionORM.project_id == run.project_id)
    ).all()
    existing_pairs: set[tuple[str, uuid.UUID | None]] = {
        (q.maps_to_fact_key, q.subject_id)
        for q in existing_rows
        if q.status in {"open", "answered"}
    }

    created = 0
    for item in candidates:
        pair = (item.maps_to_fact_key, item.subject_id)
        if pair in existing_pairs:
            continue
        existing_pairs.add(pair)
        session.add(
            GapQuestionORM(
                id=uuid7(),
                tenant_id=tid,
                project_id=run.project_id,
                version_id=version.id,
                question_text=item.text,
                answer_type=item.answer_type,
                choices=list(item.choices),
                maps_to_fact_key=item.maps_to_fact_key,
                subject_kind=item.subject_kind,
                subject_id=item.subject_id,
                status="open",
            )
        )
        created += 1

    session.flush()
    return version, {"questions_generated": created}
