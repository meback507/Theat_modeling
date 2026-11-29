"""Artifact parser dispatch and canonical model stage persistence (`parse_artifacts`).

Requirements: FR-D-1, FR-D-2, FR-M-1, FR-M-2, NFR-6.
"""

from __future__ import annotations

import uuid
from collections.abc import Mapping, Sequence

from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from tmp.core.common.config import AppSettings
from tmp.core.common.db import tenant_session
from tmp.core.common.exceptions import NotFoundError, ValidationError
from tmp.core.common.storage import ArtifactStore
from tmp.core.model.gate_service import ensure_gate_queue_in_session
from tmp.core.model.keys import make_node_stable_key
from tmp.core.model.orm import InputORM, ModelVersionORM, NodeORM, RunInputORM, RunORM
from tmp.core.model.provenance import EvidenceInput
from tmp.core.model.run_service import StageExecutionOutcome, StageExecutionResult
from tmp.core.model.service import ModelService
from tmp.ingestion.artifacts.drawio import parse_drawio_xml
from tmp.ingestion.artifacts.mermaid import parse_mermaid_diagram
from tmp.ingestion.artifacts.models import (
    DEFAULT_MAX_ARTIFACT_BYTES,
    ArtifactParseResult,
    content_sha256,
    detect_artifact_format,
    validate_artifact_bytes,
)
from tmp.ingestion.artifacts.openapi_graphql import parse_graphql_sdl, parse_openapi_spec
from tmp.ingestion.artifacts.otm_parser import parse_otm_document
from tmp.ingestion.artifacts.plantuml import parse_plantuml_diagram
from tmp.ingestion.artifacts.structurizr import parse_structurizr_dsl
from tmp.ingestion.code.assembler import ensure_run_draft_version

_BINARY_DEFERRED_SUFFIXES = (".png", ".jpg", ".jpeg", ".pdf", ".vsdx", ".vdx", ".docx")


def parse_artifact_bytes(
    *,
    filename: str,
    content: bytes,
    kind: str | None = None,
    max_bytes: int = DEFAULT_MAX_ARTIFACT_BYTES,
) -> ArtifactParseResult:
    """Validate and parse structured artifact bytes using format autodetection."""
    text = validate_artifact_bytes(content, filename=filename, max_bytes=max_bytes)
    fmt = detect_artifact_format(filename, text, kind=kind)
    if fmt is None:
        raise ValidationError(
            f"Unsupported or unrecognized structured artifact format for '{filename}'"
        )
    if fmt == "drawio":
        return parse_drawio_xml(filename=filename, content=text)
    if fmt == "mermaid":
        return parse_mermaid_diagram(filename=filename, content=text)
    if fmt == "plantuml":
        return parse_plantuml_diagram(filename=filename, content=text)
    if fmt == "structurizr":
        return parse_structurizr_dsl(filename=filename, content=text)
    if fmt == "otm":
        return parse_otm_document(filename=filename, content=text)
    if fmt == "openapi":
        return parse_openapi_spec(filename=filename, content=text)
    return parse_graphql_sdl(filename=filename, content=text)


def persist_artifact_parse_results(
    *,
    session: Session,
    run: RunORM,
    results: Sequence[ArtifactParseResult],
    input_ids_by_filename: Mapping[str, uuid.UUID] = {},
    hashes_by_filename: Mapping[str, str] = {},
) -> tuple[ModelVersionORM, dict[str, int]]:
    """Persist structured artifact nodes, edges, facts, evidence, and gate items idempotently."""
    version = ensure_run_draft_version(session=session, run=run, label="parse_artifacts")
    svc = ModelService(session)

    node_ids_by_key: dict[str, uuid.UUID] = {}
    existing_nodes = list(
        session.scalars(select(NodeORM).where(NodeORM.version_id == version.id)).all()
    )
    for row in existing_nodes:
        node_ids_by_key[row.stable_key] = row.id

    nodes_count = 0
    edges_count = 0
    facts_count = 0
    unresolved_count = 0

    for res in results:
        inp_id = input_ids_by_filename.get(res.filename)
        c_hash = hashes_by_filename.get(res.filename)

        # Pass 1: Upsert nodes so parents exist before child linking
        for node in res.nodes:
            ev = node.evidence.to_evidence_input(input_id=inp_id, content_hash=c_hash)
            row = svc.upsert_node(
                version_id=version.id,
                node_type=node.node_type,
                identity=node.stable_identity,
                name=node.name,
                parent_node_id=None,
                attrs=node.attrs,
                layer=node.layer,
                evidence=(ev,),
            )
            node_ids_by_key[row.stable_key] = row.id
            nodes_count += 1

        # Pass 2: Attach parent_node_id once all sibling nodes exist in version
        for node in res.nodes:
            if not node.parent_identity or not node.parent_node_type:
                continue
            parent_key = make_node_stable_key(node.parent_node_type, node.parent_identity)
            parent_uuid = node_ids_by_key.get(parent_key)
            if parent_uuid is None:
                continue
            ev = node.evidence.to_evidence_input(input_id=inp_id, content_hash=c_hash)
            row = svc.upsert_node(
                version_id=version.id,
                node_type=node.node_type,
                identity=node.stable_identity,
                name=node.name,
                parent_node_id=parent_uuid,
                attrs=node.attrs,
                layer=node.layer,
                evidence=(ev,),
            )
            node_ids_by_key[row.stable_key] = row.id

        # Pass 3: Upsert edges and record edge IDs by tuple
        edge_ids_by_spec: dict[tuple[str, str, str, str, str], uuid.UUID] = {}
        for edge in res.edges:
            src_key = make_node_stable_key(edge.src_node_type, edge.src_identity)
            dst_key = make_node_stable_key(edge.dst_node_type, edge.dst_identity)
            src_uuid = node_ids_by_key.get(src_key)
            dst_uuid = node_ids_by_key.get(dst_key)
            if src_uuid is None or dst_uuid is None:
                continue
            ev = edge.evidence.to_evidence_input(input_id=inp_id, content_hash=c_hash)
            erow = svc.upsert_edge(
                version_id=version.id,
                edge_type=edge.edge_type,
                src_node_id=src_uuid,
                dst_node_id=dst_uuid,
                attrs=edge.attrs,
                evidence=(ev,),
            )
            edge_ids_by_spec[
                (
                    edge.edge_type,
                    edge.src_node_type,
                    edge.src_identity,
                    edge.dst_node_type,
                    edge.dst_identity,
                )
            ] = erow.id
            edges_count += 1

        # Pass 4: Upsert facts with full provenance & searched metadata
        for fact in res.facts:
            subj_uuid: uuid.UUID | None = None
            if fact.subject_kind == "node" and fact.subject_node_type and fact.subject_identity:
                skey = make_node_stable_key(fact.subject_node_type, fact.subject_identity)
                subj_uuid = node_ids_by_key.get(skey)
            elif (
                fact.subject_kind == "edge"
                and fact.edge_type
                and fact.edge_src_type
                and fact.edge_src_identity
                and fact.edge_dst_type
                and fact.edge_dst_identity
            ):
                subj_uuid = edge_ids_by_spec.get(
                    (
                        fact.edge_type,
                        fact.edge_src_type,
                        fact.edge_src_identity,
                        fact.edge_dst_type,
                        fact.edge_dst_identity,
                    )
                )
            elif fact.subject_kind == "project":
                subj_uuid = run.project_id

            if subj_uuid is None:
                continue

            evs: tuple[EvidenceInput, ...] = tuple(
                ev_spec.to_evidence_input(input_id=inp_id, content_hash=c_hash)
                for ev_spec in fact.evidence
            )
            svc.upsert_fact(
                version_id=version.id,
                subject_kind=fact.subject_kind,
                subject_id=subj_uuid,
                key=fact.key,
                value=fact.value,
                source_type=fact.source_type,
                confidence=fact.confidence,
                status=fact.status,
                evidence=evs,
                searched=fact.searched,
                layer=fact.layer,
                extractor=fact.extractor,
                extractor_version="1.0",
            )
            facts_count += 1

        unresolved_count += len(res.unresolved)

    svc.refresh_completeness(version_id=version.id)
    gate_items = ensure_gate_queue_in_session(
        session=session,
        version_id=version.id,
        run_id=run.id,
    )
    return version, {
        "artifacts_parsed": len(results),
        "nodes": nodes_count,
        "edges": edges_count,
        "facts": facts_count,
        "unresolved_shapes": unresolved_count,
        "gate_items": gate_items,
    }


def execute_parse_artifacts_stage(
    *,
    session_factory: sessionmaker[Session],
    artifact_store: ArtifactStore,
    settings: AppSettings,
    tenant_id: uuid.UUID,
    run_id: uuid.UUID,
    input_hash: str,
) -> StageExecutionResult:
    """Execute the Approach 2 / Shared `parse_artifacts` pipeline stage (FR-D-1, FR-D-2)."""
    _ = input_hash
    max_bytes = max(1, settings.ingest_limits.max_size_mb) * 1024 * 1024
    warnings: list[str] = []

    with tenant_session(session_factory, tenant_id) as session:
        run = session.scalar(select(RunORM).where(RunORM.id == run_id))
        if run is None:
            raise NotFoundError(f"Run {run_id} was not found")

        input_rows = list(
            session.scalars(
                select(InputORM)
                .join(RunInputORM, RunInputORM.input_id == InputORM.id)
                .where(RunInputORM.run_id == run_id)
                .order_by(InputORM.created_at.asc())
            ).all()
        )
        if not input_rows:
            input_rows = list(
                session.scalars(
                    select(InputORM)
                    .where(InputORM.project_id == run.project_id)
                    .order_by(InputORM.created_at.asc())
                ).all()
            )

        parsed_results: list[ArtifactParseResult] = []
        input_ids_by_filename: dict[str, uuid.UUID] = {}
        hashes_by_filename: dict[str, str] = {}

        for inp in input_rows:
            if inp.kind not in {"diagram", "openapi", "document"}:
                continue
            filename = str((inp.meta or {}).get("filename", f"artifact-{inp.id}")).strip()
            if not artifact_store.exists(inp.storage_uri):
                warnings.append(f"Missing artifact blob for '{filename}'")
                continue

            payload = artifact_store.get_bytes(inp.storage_uri)
            if filename.lower().endswith(_BINARY_DEFERRED_SUFFIXES):
                warnings.append(
                    f"Deferred non-text artifact '{filename}' left for document/vision stage"
                )
                continue

            try:
                text = validate_artifact_bytes(payload, filename=filename, max_bytes=max_bytes)
            except ValidationError as exc:
                return StageExecutionResult(
                    outcome=StageExecutionOutcome.FAILED,
                    error_code="invalid_artifact_payload",
                    error_message=str(exc),
                )

            fmt = detect_artifact_format(filename, text, kind=inp.kind)
            if fmt is None:
                if inp.kind == "document":
                    # Prose documents belong to Step 22 (`extract_documents`)
                    continue
                return StageExecutionResult(
                    outcome=StageExecutionOutcome.FAILED,
                    error_code="unrecognized_artifact_format",
                    error_message=f"Could not detect structured artifact format for '{filename}'",
                )

            try:
                res = parse_artifact_bytes(
                    filename=filename,
                    content=payload,
                    kind=inp.kind,
                    max_bytes=max_bytes,
                )
            except ValidationError as exc:
                return StageExecutionResult(
                    outcome=StageExecutionOutcome.FAILED,
                    error_code="artifact_parse_error",
                    error_message=str(exc),
                )

            parsed_results.append(res)
            input_ids_by_filename[filename] = inp.id
            hashes_by_filename[filename] = inp.sha256 or content_sha256(text)
            warnings.extend(res.warnings)

        version, counts = persist_artifact_parse_results(
            session=session,
            run=run,
            results=parsed_results,
            input_ids_by_filename=input_ids_by_filename,
            hashes_by_filename=hashes_by_filename,
        )
        version_id = version.id
        session.commit()

    return StageExecutionResult(
        outcome=StageExecutionOutcome.COMPLETED,
        counts=counts,
        result_version_id=version_id,
        warnings=warnings,
    )
