"""Artifact parser dispatch and canonical model stage persistence.

Covers `parse_artifacts` (FR-D-1, FR-D-2), `extract_documents` (FR-D-3),
and `normalize_model` (FR-D-6, FR-D-7).
"""

from __future__ import annotations

import hashlib
import uuid
from collections.abc import Mapping, Sequence

from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from tmp.core.common.capabilities import compute_rules_only_capabilities
from tmp.core.common.config import AppSettings
from tmp.core.common.db import tenant_session
from tmp.core.common.exceptions import NotFoundError, ValidationError
from tmp.core.common.storage import ArtifactStore
from tmp.core.llm.gateway import LLMGateway
from tmp.core.llm.providers import LLMProvider
from tmp.core.model.entities import Edge
from tmp.core.model.gate_service import ensure_gate_queue_in_session
from tmp.core.model.keys import make_node_stable_key
from tmp.core.model.orm import (
    EdgeORM,
    EvidenceORM,
    InputORM,
    ModelVersionORM,
    NodeORM,
    RunInputORM,
    RunORM,
)
from tmp.core.model.provenance import EvidenceInput, EvidenceKind
from tmp.core.model.repos_identity import PlatformRepository
from tmp.core.model.run_service import StageExecutionOutcome, StageExecutionResult
from tmp.core.model.service import ModelService
from tmp.ingestion.artifacts.documents import (
    DocumentExtractionResult,
    extract_document_passages,
    run_document_extraction,
)
from tmp.ingestion.artifacts.drawio import parse_drawio_xml
from tmp.ingestion.artifacts.lucidchart import parse_lucidchart_bytes
from tmp.ingestion.artifacts.mermaid import parse_mermaid_diagram
from tmp.ingestion.artifacts.models import (
    DEFAULT_MAX_ARTIFACT_BYTES,
    ArtifactParseResult,
    ParsedArtifactEdge,
    ParsedArtifactFact,
    ParsedArtifactNode,
    content_sha256,
    detect_artifact_format,
    validate_artifact_bytes,
)
from tmp.ingestion.artifacts.normalizer import (
    evaluate_mvm,
    persist_normalizer_and_mvm,
    plan_normalizer_proposals,
)
from tmp.ingestion.artifacts.openapi_graphql import parse_graphql_sdl, parse_openapi_spec
from tmp.ingestion.artifacts.otm_parser import parse_otm_document
from tmp.ingestion.artifacts.plantuml import parse_plantuml_diagram
from tmp.ingestion.artifacts.structurizr import parse_structurizr_dsl
from tmp.ingestion.artifacts.visio import parse_visio_bytes
from tmp.ingestion.artifacts.vision import (
    is_vision_image_filename,
    run_vision_diagram_extraction,
)
from tmp.ingestion.code.assembler import ensure_run_draft_version, load_version_graph_inputs

_BINARY_DEFERRED_SUFFIXES = (".png", ".jpg", ".jpeg", ".pdf", ".docx")
_DOCUMENT_NON_TEXT_SUFFIXES = (".png", ".jpg", ".jpeg")
_DOCUMENT_TEXT_SUFFIXES = (".md", ".markdown", ".txt", ".docx", ".pdf", ".rst", ".adoc")
_ARCHIVE_DIAGRAM_SUFFIXES = (".vsdx", ".lucid")


def _is_archive_diagram(filename: str) -> bool:
    return filename.lower().endswith(_ARCHIVE_DIAGRAM_SUFFIXES)


def parse_artifact_bytes(
    *,
    filename: str,
    content: bytes,
    kind: str | None = None,
    max_bytes: int = DEFAULT_MAX_ARTIFACT_BYTES,
) -> ArtifactParseResult:
    """Validate and parse structured artifact bytes using format autodetection."""
    lowered = filename.lower()
    if lowered.endswith(".vsdx"):
        return parse_visio_bytes(filename=filename, content=content, max_bytes=max_bytes)
    if lowered.endswith(".lucid"):
        return parse_lucidchart_bytes(filename=filename, content=content, max_bytes=max_bytes)

    text = validate_artifact_bytes(content, filename=filename, max_bytes=max_bytes)
    fmt = detect_artifact_format(filename, text, kind=kind)
    if fmt is None:
        raise ValidationError(
            f"Unsupported or unrecognized structured artifact format for '{filename}'"
        )
    if fmt == "visio":
        return parse_visio_bytes(filename=filename, content=content, max_bytes=max_bytes)
    if fmt == "lucidchart":
        return parse_lucidchart_bytes(filename=filename, content=content, max_bytes=max_bytes)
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
            if _is_archive_diagram(filename):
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
                hashes_by_filename[filename] = inp.sha256 or hashlib.sha256(payload).hexdigest()
                warnings.extend(res.warnings)
                continue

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


def _load_run_input_rows(session: Session, run: RunORM) -> list[InputORM]:
    rows = list(
        session.scalars(
            select(InputORM)
            .join(RunInputORM, RunInputORM.input_id == InputORM.id)
            .where(RunInputORM.run_id == run.id)
            .order_by(InputORM.created_at.asc())
        ).all()
    )
    if rows:
        return rows
    return list(
        session.scalars(
            select(InputORM)
            .where(InputORM.project_id == run.project_id)
            .order_by(InputORM.created_at.asc())
        ).all()
    )


def _upsert_bundle_items(
    *,
    session: Session,
    run: RunORM,
    version: ModelVersionORM,
    svc: ModelService,
    filename: str,
    nodes: Sequence[ParsedArtifactNode],
    edges: Sequence[ParsedArtifactEdge],
    facts: Sequence[ParsedArtifactFact],
    input_id: uuid.UUID | None,
    content_hash: str | None,
    merge_by_name: bool,
) -> tuple[int, int, int]:
    existing_rows = list(
        session.scalars(select(NodeORM).where(NodeORM.version_id == version.id)).all()
    )
    node_ids_by_key = {row.stable_key: row.id for row in existing_rows}
    by_name: dict[str, tuple[str, str]] = {}
    for row in existing_rows:
        _, _, raw_ident = row.stable_key.partition(":")
        by_name[row.name.strip().lower()] = (row.type, raw_ident or row.name)

    alias_map: dict[tuple[str, str], tuple[str, str]] = {}
    nodes_count = 0
    edges_count = 0
    facts_count = 0

    for node in nodes:
        resolved_type, resolved_ident = node.node_type, node.stable_identity
        if merge_by_name and node.name.strip().lower() in by_name:
            resolved_type, resolved_ident = by_name[node.name.strip().lower()]
        alias_map[(node.node_type, node.stable_identity)] = (resolved_type, resolved_ident)

        ev = node.evidence.to_evidence_input(input_id=input_id, content_hash=content_hash)
        skey = make_node_stable_key(resolved_type, resolved_ident)
        if skey in node_ids_by_key and merge_by_name:
            # Preserve existing diagram node attrs and attach new document evidence
            existing_row = next(r for r in existing_rows if r.stable_key == skey)
            merged_attrs = {**node.attrs, **existing_row.attrs}
            row = svc.upsert_node(
                version_id=version.id,
                node_type=resolved_type,
                identity=resolved_ident,
                name=existing_row.name,
                parent_node_id=existing_row.parent_node_id,
                attrs=merged_attrs,
                layer=existing_row.layer or node.layer,
                evidence=(ev,),
            )
        else:
            row = svc.upsert_node(
                version_id=version.id,
                node_type=resolved_type,
                identity=resolved_ident,
                name=node.name,
                parent_node_id=None,
                attrs=node.attrs,
                layer=node.layer,
                evidence=(ev,),
            )
        node_ids_by_key[row.stable_key] = row.id
        by_name[row.name.strip().lower()] = (resolved_type, resolved_ident)
        nodes_count += 1

    edge_ids_by_spec: dict[tuple[str, str, str, str, str], uuid.UUID] = {}
    for edge in edges:
        src_t, src_i = alias_map.get(
            (edge.src_node_type, edge.src_identity), (edge.src_node_type, edge.src_identity)
        )
        dst_t, dst_i = alias_map.get(
            (edge.dst_node_type, edge.dst_identity), (edge.dst_node_type, edge.dst_identity)
        )
        src_uuid = node_ids_by_key.get(make_node_stable_key(src_t, src_i))
        dst_uuid = node_ids_by_key.get(make_node_stable_key(dst_t, dst_i))
        if src_uuid is None or dst_uuid is None:
            continue
        ev = edge.evidence.to_evidence_input(input_id=input_id, content_hash=content_hash)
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

    for fact in facts:
        subj_uuid: uuid.UUID | None = None
        if fact.subject_kind == "node" and fact.subject_node_type and fact.subject_identity:
            resolved_nt, resolved_ni = alias_map.get(
                (fact.subject_node_type, fact.subject_identity),
                (fact.subject_node_type, fact.subject_identity),
            )
            subj_uuid = node_ids_by_key.get(make_node_stable_key(resolved_nt, resolved_ni))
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

        evs = tuple(
            ev_spec.to_evidence_input(input_id=input_id, content_hash=content_hash)
            for ev_spec in fact.evidence
        )
        res = svc.upsert_fact(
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
            extractor_version="v1",
        )
        if not res.skipped_locked:
            facts_count += 1

    _ = filename
    return nodes_count, edges_count, facts_count


def _process_vision_input(
    *,
    session: Session,
    run: RunORM,
    version: ModelVersionORM,
    svc: ModelService,
    inp: InputORM,
    filename: str,
    payload: bytes,
    settings: AppSettings,
    gateway: LLMGateway,
) -> tuple[int, int, int, int, int, int, float, list[str]]:
    vis_res = run_vision_diagram_extraction(
        filename=filename,
        content=payload,
        settings=settings,
        gateway=gateway,
        session=session,
        run_id=run.id,
    )
    n_cnt, e_cnt, f_cnt = _upsert_bundle_items(
        session=session,
        run=run,
        version=version,
        svc=svc,
        filename=filename,
        nodes=vis_res.nodes,
        edges=vis_res.edges,
        facts=vis_res.facts,
        input_id=inp.id,
        content_hash=inp.sha256,
        merge_by_name=False,
    )
    return (
        n_cnt,
        e_cnt,
        f_cnt,
        len(vis_res.unresolved),
        vis_res.tokens_in,
        vis_res.tokens_out,
        vis_res.cost_usd,
        list(vis_res.warnings),
    )


def execute_extract_documents_stage(
    *,
    session_factory: sessionmaker[Session],
    artifact_store: ArtifactStore,
    settings: AppSettings,
    tenant_id: uuid.UUID,
    run_id: uuid.UUID,
    input_hash: str,
    llm_gateway: LLMGateway | None = None,
    llm_provider: LLMProvider | None = None,
) -> StageExecutionResult:
    """Execute Step 22 `extract_documents` pipeline stage via P-DOC-EXTRACT (FR-D-3)."""
    _ = input_hash
    max_bytes = max(1, settings.ingest_limits.max_size_mb) * 1024 * 1024
    warnings: list[str] = []
    tokens_in = 0
    tokens_out = 0
    cost_usd = 0.0
    docs_processed = 0
    nodes_total = 0
    edges_total = 0
    facts_total = 0
    unresolved_total = 0

    with tenant_session(session_factory, tenant_id) as session:
        run = session.scalar(select(RunORM).where(RunORM.id == run_id))
        if run is None:
            raise NotFoundError(f"Run {run_id} was not found")

        version = ensure_run_draft_version(session=session, run=run, label="extract_documents")
        svc = ModelService(session)
        llm_setting_row = PlatformRepository(session).get_setting("llm")
        db_llm_cfg = (
            dict(llm_setting_row.value)
            if llm_setting_row is not None and isinstance(llm_setting_row.value, dict)
            else None
        )
        rules_cap = compute_rules_only_capabilities(
            settings,
            db_llm_config=db_llm_cfg,
            provider_override=llm_gateway or llm_provider,
        )
        gateway = (
            None
            if rules_cap.rules_only_mode
            else (llm_gateway or LLMGateway(settings=settings, provider=llm_provider))
        )
        if gateway is None:
            warnings.append("llm_unavailable_deterministic_only")
            warnings.append("rules_only_mode")
            cfg = dict(run.config)
            cfg["rules_only"] = rules_cap.model_dump()
            run.config = cfg

        for inp in _load_run_input_rows(session, run):
            if inp.kind not in {"document", "diagram"}:
                continue
            filename = str((inp.meta or {}).get("filename", f"doc-{inp.id}")).strip()
            lower_fn = filename.lower()
            if not artifact_store.exists(inp.storage_uri):
                warnings.append(f"Missing document blob for '{filename}'")
                continue
            payload = artifact_store.get_bytes(inp.storage_uri)

            is_vision_pdf = lower_fn.endswith(".pdf") and inp.kind == "diagram"
            if is_vision_image_filename(lower_fn) or is_vision_pdf:
                if not settings.features.vision_input:
                    warnings.append("vision_input_feature_disabled")
                    continue
                if gateway is None:
                    docs_processed += 1
                    continue
                try:
                    n_cnt, e_cnt, f_cnt, unres, tin, tout, c_usd, vwarn = _process_vision_input(
                        session=session,
                        run=run,
                        version=version,
                        svc=svc,
                        inp=inp,
                        filename=filename,
                        payload=payload,
                        settings=settings,
                        gateway=gateway,
                    )
                except ValidationError as exc:
                    return StageExecutionResult(
                        outcome=StageExecutionOutcome.FAILED,
                        error_code="invalid_vision_diagram",
                        error_message=str(exc),
                    )
                docs_processed += 1
                nodes_total += n_cnt
                edges_total += e_cnt
                facts_total += f_cnt
                unresolved_total += unres
                tokens_in += tin
                tokens_out += tout
                cost_usd += c_usd
                warnings.extend(vwarn)
                continue

            if lower_fn.endswith(_DOCUMENT_NON_TEXT_SUFFIXES):
                continue

            if not lower_fn.endswith((".docx", ".pdf")):
                try:
                    decoded = validate_artifact_bytes(
                        payload, filename=filename, max_bytes=max_bytes
                    )
                except ValidationError:
                    continue
                if detect_artifact_format(filename, decoded, kind=inp.kind) is not None:
                    # Structured diagrams/specs already processed in `parse_artifacts`
                    continue
                if inp.kind != "document" and not lower_fn.endswith(_DOCUMENT_TEXT_SUFFIXES):
                    continue

            try:
                passages = extract_document_passages(
                    filename=filename, content=payload, max_bytes=max_bytes
                )
            except ValidationError as exc:
                return StageExecutionResult(
                    outcome=StageExecutionOutcome.FAILED,
                    error_code="invalid_document_payload",
                    error_message=str(exc),
                )

            if not passages:
                if (
                    lower_fn.endswith(".pdf")
                    and settings.features.vision_input
                    and gateway is not None
                ):
                    n_cnt, e_cnt, f_cnt, unres, tin, tout, c_usd, vwarn = _process_vision_input(
                        session=session,
                        run=run,
                        version=version,
                        svc=svc,
                        inp=inp,
                        filename=filename,
                        payload=payload,
                        settings=settings,
                        gateway=gateway,
                    )
                    docs_processed += 1
                    nodes_total += n_cnt
                    edges_total += e_cnt
                    facts_total += f_cnt
                    unresolved_total += unres
                    tokens_in += tin
                    tokens_out += tout
                    cost_usd += c_usd
                    warnings.extend(vwarn)
                    continue
                warnings.append(f"Document '{filename}' yielded no extractable text passages")
                continue

            if gateway is None:
                docs_processed += 1
                continue

            ext_res: DocumentExtractionResult = run_document_extraction(
                filename=filename,
                passages=passages,
                settings=settings,
                gateway=gateway,
                session=session,
                run_id=run.id,
            )
            n_cnt, e_cnt, f_cnt = _upsert_bundle_items(
                session=session,
                run=run,
                version=version,
                svc=svc,
                filename=filename,
                nodes=ext_res.nodes,
                edges=ext_res.edges,
                facts=ext_res.facts,
                input_id=inp.id,
                content_hash=inp.sha256,
                merge_by_name=True,
            )
            docs_processed += 1
            nodes_total += n_cnt
            edges_total += e_cnt
            facts_total += f_cnt
            unresolved_total += len(ext_res.unresolved)
            tokens_in += ext_res.tokens_in
            tokens_out += ext_res.tokens_out
            cost_usd += ext_res.cost_usd
            warnings.extend(ext_res.warnings)

        svc.refresh_completeness(version_id=version.id)
        gate_items = ensure_gate_queue_in_session(
            session=session, version_id=version.id, run_id=run.id
        )
        version_id = version.id
        session.commit()

    return StageExecutionResult(
        outcome=StageExecutionOutcome.COMPLETED,
        counts={
            "documents_processed": docs_processed,
            "nodes": nodes_total,
            "edges": edges_total,
            "facts": facts_total,
            "unresolved_items": unresolved_total,
            "gate_items": gate_items,
        },
        tokens_in=tokens_in,
        tokens_out=tokens_out,
        cost_usd=round(cost_usd, 6),
        result_version_id=version_id,
        warnings=warnings,
    )


def execute_normalize_model_stage(
    *,
    session_factory: sessionmaker[Session],
    settings: AppSettings,
    tenant_id: uuid.UUID,
    run_id: uuid.UUID,
    input_hash: str,
) -> StageExecutionResult:
    """Execute Step 22 `normalize_model` stage (FR-D-6 assumptions & FR-D-7 MVM check)."""
    _ = (settings, input_hash)
    warnings: list[str] = []

    with tenant_session(session_factory, tenant_id) as session:
        run = session.scalar(select(RunORM).where(RunORM.id == run_id))
        if run is None:
            raise NotFoundError(f"Run {run_id} was not found")

        version, domain_nodes, domain_facts, node_ev = load_version_graph_inputs(
            session=session, run=run, label="normalize_model"
        )
        edge_orms = list(
            session.scalars(select(EdgeORM).where(EdgeORM.version_id == version.id)).all()
        )
        domain_edges = [
            Edge(
                id=e.id,
                version_id=e.version_id,
                stable_key=e.stable_key,
                type=e.type,
                src_node_id=e.src_node_id,
                dst_node_id=e.dst_node_id,
                attrs=dict(e.attrs),
                content_hash=e.content_hash,
            )
            for e in edge_orms
        ]
        edge_ev: dict[uuid.UUID, list[EvidenceInput]] = {}
        edge_id_set = {e.id for e in edge_orms}
        if edge_id_set:
            ev_rows = session.scalars(
                select(EvidenceORM).where(
                    EvidenceORM.tenant_id == run.tenant_id,
                    EvidenceORM.owner_kind == "edge",
                )
            ).all()
            for row in ev_rows:
                if row.owner_id in edge_id_set:
                    kind_lit: EvidenceKind = row.kind  # type: ignore[assignment]
                    edge_ev.setdefault(row.owner_id, []).append(
                        EvidenceInput(
                            kind=kind_lit,
                            ref=row.ref,
                            range=row.range,
                            input_id=row.input_id,
                            content_hash=row.content_hash,
                            excerpt_redacted=row.excerpt_redacted,
                        )
                    )

        plan = plan_normalizer_proposals(
            nodes=domain_nodes,
            edges=domain_edges,
            facts=domain_facts,
            node_evidence=node_ev,
            edge_evidence=edge_ev,
        )
        mvm = evaluate_mvm(
            nodes=domain_nodes,
            edges=domain_edges,
            facts=domain_facts,
            project_id=run.project_id,
        )
        if not mvm.passed:
            warnings.append(
                "Minimum viable model incomplete; missing: " + ", ".join(mvm.missing_categories)
            )
        counts = persist_normalizer_and_mvm(
            session=session,
            run=run,
            version=version,
            plan=plan,
            mvm=mvm,
        )
        version_id = version.id
        session.commit()

    return StageExecutionResult(
        outcome=StageExecutionOutcome.COMPLETED,
        counts=counts,
        result_version_id=version_id,
        warnings=warnings,
    )
