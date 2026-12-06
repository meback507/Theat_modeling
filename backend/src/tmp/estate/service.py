"""Feature-flagged IT Estate application service (FR-IT-1..FR-IT-3, FR-IT-6, FR-IT-7)."""

from __future__ import annotations

import datetime as dt
import uuid
from collections.abc import Mapping
from typing import Any

from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from tmp.core.common.config import AppSettings
from tmp.core.common.db import tenant_session
from tmp.core.common.exceptions import NotFoundError, ServiceUnavailableError, ValidationError
from tmp.core.common.ids import uuid7
from tmp.core.common.storage import ArtifactStore, FilesystemArtifactStore
from tmp.core.model.enums import FactStatus, Role, RunStatus
from tmp.core.model.graph_queries import GraphQueryService
from tmp.core.model.orm import (
    EdgeORM,
    EvidenceORM,
    ExportORM,
    FactORM,
    InputORM,
    ModelVersionORM,
    NodeORM,
    ProjectORM,
)
from tmp.core.model.project_service import ProjectDTO, ProjectService
from tmp.core.model.provenance import EvidenceInput, EvidenceKind
from tmp.core.model.repos_identity import PlatformRepository
from tmp.core.model.repos_project import ProjectRepository, RunRepository
from tmp.core.model.service import ModelService
from tmp.estate.catalog import (
    ESTATE_EDGE_TYPES,
    ESTATE_NODE_TYPES,
    OPAQUE_APP_DISCLAIMER,
    PROVENANCE_ORIGINS,
    EstateOriginConflict,
    EstateScope,
    ProvenanceOrigin,
)
from tmp.estate.coverage import (
    EstateAttackCoverageItem,
    EstateAttackCoverageMap,
    build_estate_attack_coverage_map,
)
from tmp.estate.exports import render_estate_export
from tmp.estate.ingestors import (
    EstateFactRecord,
    EstateIngestResult,
    merge_estate_ingestions,
    parse_estate_source,
)
from tmp.estate.links import (
    ESTATE_APP_LINK_KEY_PREFIX,
    EstateAppLinkRecord,
    EstateAppLinkView,
    resolve_estate_link_inheritance,
)
from tmp.estate.paths import (
    ESTATE_ATTACK_EDGE_TYPES,
    EstateGraphEdge,
    EstateGraphFact,
    EstateGraphNode,
    RankedAttackPath,
    identify_crown_jewel_nodes,
    identify_entry_nodes,
    score_cte_estate_paths,
)

_STORAGE_INPUT_KIND: dict[str, str] = {
    "firewall": "iac",
    "iac": "iac",
    "cloud_snapshot": "iac",
    "ad_entra": "document",
    "cmdb": "document",
    "flow_log": "document",
}


class EstateCatalogDTO(BaseModel):
    """Canonical IT Estate taxonomy, node/edge types, provenance origins, and disclaimer."""

    node_types: list[str]
    edge_types: list[str]
    provenance_origins: list[str]
    opaque_app_notice: str


class EstateProjectDTO(BaseModel):
    """Serialized IT Estate project aggregate with validated EstateScope and opaque-app notice."""

    id: uuid.UUID
    tenant_id: uuid.UUID
    kind: str
    name: str
    purpose: str | None
    estate_scope: EstateScope
    approach: str
    exposure: str | None
    data_sensitivity: list[str]
    threat_actors: list[str]
    compliance: list[str]
    methodology: str | None
    taxonomies: list[str]
    risk_method: str
    archived: bool
    created_by: uuid.UUID | None
    created_at: Any
    etag: str
    opaque_app_notice: str = OPAQUE_APP_DISCLAIMER


class EstateProjectListDTO(BaseModel):
    """Paginated list of IT Estate projects."""

    items: list[EstateProjectDTO] = Field(default_factory=list)
    next_cursor: str | None = None
    total: int | None = None
    opaque_app_notice: str = OPAQUE_APP_DISCLAIMER


class EstateSourceDTO(BaseModel):
    """Registered IT Estate input artifact descriptor (FR-IT-2)."""

    id: uuid.UUID
    project_id: uuid.UUID
    source_kind: str
    origin: ProvenanceOrigin
    filename: str
    sha256: str
    size_bytes: int | None
    summary: dict[str, Any] = Field(default_factory=dict)
    created_by: uuid.UUID | None
    created_at: dt.datetime


class EstateRunResultDTO(BaseModel):
    """Summary returned after executing static multi-source IT Estate ingestion."""

    run_id: uuid.UUID
    version_id: uuid.UUID
    project_id: uuid.UUID
    sources_processed: int
    nodes_count: int
    edges_count: int
    facts_count: int
    opaque_app_count: int
    conflicts: list[EstateOriginConflict] = Field(default_factory=list)
    opaque_app_notice: str = OPAQUE_APP_DISCLAIMER


class EstateAttackPathsDTO(BaseModel):
    """Ranked SQL recursive-CTE attack paths response for an estate project."""

    project_id: uuid.UUID
    version_id: uuid.UUID
    engine: str = "postgresql_recursive_cte"
    total: int
    crown_jewel_targets: list[str]
    opaque_app_count: int
    opaque_app_notice: str = OPAQUE_APP_DISCLAIMER
    items: list[RankedAttackPath] = Field(default_factory=list)


class EstateGraphNodeViewDTO(BaseModel):
    id: uuid.UUID
    stable_key: str
    node_type: str
    name: str
    layer: str | None
    attrs: dict[str, Any] = Field(default_factory=dict)
    evidence_refs: list[str] = Field(default_factory=list)


class EstateGraphEdgeViewDTO(BaseModel):
    id: uuid.UUID
    stable_key: str
    edge_type: str
    src_node_id: uuid.UUID
    dst_node_id: uuid.UUID
    src_key: str
    dst_key: str
    attrs: dict[str, Any] = Field(default_factory=dict)
    evidence_refs: list[str] = Field(default_factory=list)


class EstateGraphFactViewDTO(BaseModel):
    id: uuid.UUID
    subject_key: str
    key: str
    value: Any
    status: str
    searched: list[str] | None = None
    evidence_refs: list[str] = Field(default_factory=list)


class EstateGraphViewDTO(BaseModel):
    project_id: uuid.UUID
    version_id: uuid.UUID
    nodes: list[EstateGraphNodeViewDTO] = Field(default_factory=list)
    edges: list[EstateGraphEdgeViewDTO] = Field(default_factory=list)
    facts: list[EstateGraphFactViewDTO] = Field(default_factory=list)
    conflicts: list[EstateOriginConflict] = Field(default_factory=list)
    opaque_app_count: int = 0
    opaque_app_notice: str = OPAQUE_APP_DISCLAIMER


class EstateThreatItemDTO(BaseModel):
    path_id: str
    rank: int
    primary_output_kind: str = "attack_path"
    title: str
    summary: str
    severity: str
    score: float
    hop_count: int
    path_keys: list[str]
    attack_techniques: list[str]
    evidence_refs: list[str]
    verified_controls_count: int
    unknown_controls_count: int


class EstateThreatListDTO(BaseModel):
    project_id: uuid.UUID
    version_id: uuid.UUID
    items: list[EstateThreatItemDTO] = Field(default_factory=list)
    total: int
    opaque_app_notice: str = OPAQUE_APP_DISCLAIMER


class EstateCoverageMapDTO(BaseModel):
    project_id: uuid.UUID
    version_id: uuid.UUID
    total_techniques: int
    covered_count: int
    partial_count: int
    gap_count: int
    unknown_count: int
    opaque_app_count: int
    opaque_app_notice: str = OPAQUE_APP_DISCLAIMER
    items: list[EstateAttackCoverageItem] = Field(default_factory=list)


class EstateExportDTO(BaseModel):
    export_id: uuid.UUID
    project_id: uuid.UUID
    version_id: uuid.UUID
    format: str
    filename: str
    media_type: str
    sha256: str
    size_bytes: int
    download_url: str
    content: str
    opaque_app_notice: str = OPAQUE_APP_DISCLAIMER


class EstateExportDownloadDTO(BaseModel):
    export_id: uuid.UUID
    project_id: uuid.UUID
    version_id: uuid.UUID
    format: str
    filename: str
    media_type: str
    content: bytes


class EstateService:
    """Service managing IT Estate projects, sources, and runs behind `features.estate`."""

    def __init__(
        self,
        *,
        settings: AppSettings,
        session_factory: sessionmaker[Session] | None = None,
        artifact_store: ArtifactStore | None = None,
        project_service: ProjectService | None = None,
    ) -> None:
        self._settings = settings
        self._session_factory = session_factory
        self._artifact_store = artifact_store or FilesystemArtifactStore(
            artifact_uri=settings.artifact_uri
        )
        self._project_service = project_service

    def _require_enabled(self) -> None:
        if not self._settings.features.estate:
            raise NotFoundError("IT Estate module is disabled by feature flag")

    def _require_factory(self) -> sessionmaker[Session]:
        if self._session_factory is None:
            raise ServiceUnavailableError("Database is not configured")
        return self._session_factory

    def _projects(self) -> ProjectService:
        if self._project_service is not None:
            return self._project_service
        return ProjectService(
            session_factory=self._require_factory(),
            artifact_store=self._artifact_store,
            settings=self._settings,
        )

    @staticmethod
    def _require_estate_row(session: Session, project_id: uuid.UUID) -> ProjectORM:
        row = ProjectRepository(session).get_project(project_id)
        if row is None or row.kind != "estate":
            raise NotFoundError(f"Estate project {project_id} was not found")
        return row

    @staticmethod
    def _persist_estate_fact(
        *,
        model_svc: ModelService,
        version_id: uuid.UUID,
        subj_id: uuid.UUID,
        store_key: str,
        primary_key: str,
        fact_item: EstateFactRecord,
        conflict: EstateOriginConflict | None,
    ) -> None:
        if fact_item.status == FactStatus.UNKNOWN:
            payload: Any = {
                "unknown": True,
                "origin": fact_item.origin,
                "source_kind": fact_item.source_kind,
            }
        else:
            payload = {
                "value": fact_item.value,
                "origin": fact_item.origin,
                "source_kind": fact_item.source_kind,
            }
            if conflict is not None and store_key == primary_key:
                payload["conflict"] = True
                payload["design_value"] = conflict.design_value
        model_svc.upsert_fact(
            version_id=version_id,
            subject_kind="node",
            subject_id=subj_id,
            key=store_key,
            value=payload,
            source_type=fact_item.source_type,
            confidence=fact_item.confidence,
            status=fact_item.status,
            evidence=fact_item.evidence,
            searched=fact_item.searched,
            layer=fact_item.layer,
            extractor=fact_item.extractor,
            extractor_version="1.0",
        )

    @staticmethod
    def _to_estate_dto(dto: ProjectDTO) -> EstateProjectDTO:
        scope = EstateScope.model_validate(dict(dto.scope))
        return EstateProjectDTO(
            id=dto.id,
            tenant_id=dto.tenant_id,
            kind=dto.kind,
            name=dto.name,
            purpose=dto.purpose,
            estate_scope=scope,
            approach=dto.approach,
            exposure=dto.exposure,
            data_sensitivity=list(dto.data_sensitivity),
            threat_actors=list(dto.threat_actors),
            compliance=list(dto.compliance),
            methodology=dto.methodology,
            taxonomies=list(dto.taxonomies),
            risk_method=dto.risk_method,
            archived=dto.archived,
            created_by=dto.created_by,
            created_at=dto.created_at,
            etag=dto.etag,
            opaque_app_notice=OPAQUE_APP_DISCLAIMER,
        )

    @staticmethod
    def _to_source_dto(row: InputORM) -> EstateSourceDTO:
        meta = dict(row.meta)
        raw_origin = str(meta.get("origin", "observed"))
        origin: ProvenanceOrigin = "design" if raw_origin == "design" else "observed"
        return EstateSourceDTO(
            id=row.id,
            project_id=row.project_id,
            source_kind=str(meta.get("estate_source_kind", row.kind)),
            origin=origin,
            filename=str(meta.get("filename", "source")),
            sha256=row.sha256,
            size_bytes=row.size_bytes,
            summary=dict(meta.get("summary") or {}),
            created_by=row.created_by,
            created_at=row.created_at,
        )

    def get_catalog(self) -> EstateCatalogDTO:
        """Return canonical FR-IT-3 node/edge types, FR-IT-7 origins, and FR-IT-6 notice."""
        self._require_enabled()
        return EstateCatalogDTO(
            node_types=list(ESTATE_NODE_TYPES),
            edge_types=list(ESTATE_EDGE_TYPES),
            provenance_origins=list(PROVENANCE_ORIGINS),
            opaque_app_notice=OPAQUE_APP_DISCLAIMER,
        )

    def create_estate_project(
        self,
        *,
        tenant_id: uuid.UUID,
        created_by: uuid.UUID,
        creator_role: Role,
        name: str,
        purpose: str | None = None,
        scope: Mapping[str, Any],
        exposure: str | None = None,
        threat_actors: list[str] | None = None,
        compliance: list[str] | None = None,
        taxonomies: list[str] | None = None,
    ) -> EstateProjectDTO:
        """Validate IT Estate scope & crown jewels and persist a `kind='estate'` project."""
        self._require_enabled()
        validated_scope = EstateScope.parse_and_validate(scope)
        dto = self._projects().create_project(
            tenant_id=tenant_id,
            created_by=created_by,
            creator_role=creator_role,
            kind="estate",
            name=name,
            purpose=purpose,
            scope=validated_scope.model_dump(mode="json"),
            approach="shared",
            exposure=exposure or validated_scope.environment_type,
            data_sensitivity=validated_scope.data_classes,
            threat_actors=threat_actors,
            compliance=compliance,
            methodology="estate",
            taxonomies=taxonomies or ["ATT&CK", "ATT&CK-Cloud", "CIS"],
        )
        return self._to_estate_dto(dto)

    def list_estate_projects(
        self,
        *,
        tenant_id: uuid.UUID,
        include_archived: bool = False,
        limit: int = 50,
        cursor: str | None = None,
    ) -> EstateProjectListDTO:
        """List only `kind='estate'` projects within the caller tenant."""
        self._require_enabled()
        page = self._projects().list_projects(
            tenant_id=tenant_id,
            include_archived=include_archived,
            kind="estate",
            limit=limit,
            cursor=cursor,
        )
        return EstateProjectListDTO(
            items=[self._to_estate_dto(item) for item in page.items],
            next_cursor=page.next_cursor,
            total=page.total,
            opaque_app_notice=OPAQUE_APP_DISCLAIMER,
        )

    def get_estate_project(
        self,
        *,
        tenant_id: uuid.UUID,
        project_id: uuid.UUID,
    ) -> EstateProjectDTO:
        """Fetch an estate project by ID; application projects return NotFoundError."""
        self._require_enabled()
        dto = self._projects().get_project(tenant_id=tenant_id, project_id=project_id)
        if dto.kind != "estate":
            raise NotFoundError(f"Estate project {project_id} was not found")
        return self._to_estate_dto(dto)

    def register_estate_source(
        self,
        *,
        tenant_id: uuid.UUID,
        project_id: uuid.UUID,
        source_kind: str,
        filename: str,
        content: bytes,
        created_by: uuid.UUID,
        origin: ProvenanceOrigin | None = None,
    ) -> EstateSourceDTO:
        """Validate, store, and register an IT Estate source artifact (`FR-IT-2`)."""
        self._require_enabled()
        max_bytes = self._settings.ingest_limits.max_size_mb * 1024 * 1024
        if len(content) > max_bytes:
            limit_mb = self._settings.ingest_limits.max_size_mb
            raise ValidationError(f"Uploaded estate source exceeds {limit_mb} MB limit")

        parsed = parse_estate_source(
            source_kind=source_kind,
            filename=filename,
            content=content,
            origin=origin,
        )
        storage_kind = _STORAGE_INPUT_KIND[parsed.source_kind]
        stored = self._artifact_store.put_bytes(tenant_id=tenant_id, content=content)
        summary = {
            "nodes": len(parsed.nodes),
            "edges": len(parsed.edges),
            "facts": len(parsed.facts),
        }

        with tenant_session(self._require_factory(), tenant_id) as session:
            self._require_estate_row(session, project_id)
            row = ProjectRepository(session).create_input(
                project_id=project_id,
                kind=storage_kind,
                approach="shared",
                sha256=stored.sha256,
                size_bytes=stored.size_bytes,
                storage_uri=stored.storage_uri,
                meta={
                    "estate_source": True,
                    "estate_source_kind": parsed.source_kind,
                    "origin": parsed.origin,
                    "filename": parsed.filename,
                    "summary": summary,
                },
                created_by=created_by,
            )
            session.commit()
            return self._to_source_dto(row)

    def list_estate_sources(
        self,
        *,
        tenant_id: uuid.UUID,
        project_id: uuid.UUID,
    ) -> list[EstateSourceDTO]:
        """List registered IT Estate source artifacts for a tenant project."""
        self._require_enabled()
        with tenant_session(self._require_factory(), tenant_id) as session:
            self._require_estate_row(session, project_id)
            rows = list(
                session.scalars(
                    select(InputORM)
                    .where(InputORM.project_id == project_id)
                    .order_by(InputORM.created_at.asc(), InputORM.id.asc())
                ).all()
            )
            return [
                self._to_source_dto(row)
                for row in rows
                if isinstance(row.meta, Mapping) and row.meta.get("estate_source")
            ]

    def run_estate_analysis(
        self,
        *,
        tenant_id: uuid.UUID,
        project_id: uuid.UUID,
        triggered_by: uuid.UUID,
        label: str | None = None,
    ) -> EstateRunResultDTO:
        """Ingest registered sources, detect design-vs-observed conflicts, and persist graph."""
        self._require_enabled()
        with tenant_session(self._require_factory(), tenant_id) as session:
            proj = self._require_estate_row(session, project_id)
            scope = EstateScope.model_validate(dict(proj.scope))
            crown_keys = {cj.asset_key: cj for cj in scope.crown_jewels}

            src_rows = [
                row
                for row in session.scalars(
                    select(InputORM)
                    .where(InputORM.project_id == project_id)
                    .order_by(InputORM.created_at.asc(), InputORM.id.asc())
                ).all()
                if isinstance(row.meta, Mapping) and row.meta.get("estate_source")
            ]
            if not src_rows:
                raise ValidationError(
                    "Register at least one estate source before running IT Estate analysis"
                )

            parsed_list: list[EstateIngestResult] = []
            for row in src_rows:
                meta = dict(row.meta)
                raw_origin = str(meta.get("origin", "observed"))
                origin_val: ProvenanceOrigin = "design" if raw_origin == "design" else "observed"
                raw_bytes = self._artifact_store.get_bytes(row.storage_uri)
                parsed_list.append(
                    parse_estate_source(
                        source_kind=str(meta["estate_source_kind"]),
                        filename=str(meta.get("filename", "source")),
                        content=raw_bytes,
                        origin=origin_val,
                    )
                )

            merged = merge_estate_ingestions(parsed_list)
            run_repo = RunRepository(session)
            run = run_repo.create_run(
                project_id=project_id,
                approach="shared",
                status=RunStatus.INGESTING,
                config={
                    "kind": "estate",
                    "sources_count": len(src_rows),
                    "environment_type": scope.environment_type,
                },
                created_by=triggered_by,
            )
            for row in src_rows:
                run_repo.attach_input(run_id=run.id, input_id=row.id)

            model_svc = ModelService(session)
            version = model_svc.create_version(
                project_id=project_id,
                run_id=run.id,
                label=label or "estate-baseline",
            )

            node_id_by_key: dict[str, uuid.UUID] = {}
            for node in merged.nodes:
                attrs = dict(node.attrs)
                if node.stable_key in crown_keys:
                    attrs["crown_jewel"] = True
                    attrs.setdefault("criticality", crown_keys[node.stable_key].criticality)
                upserted = model_svc.upsert_node(
                    version_id=version.id,
                    node_type=node.node_type,
                    identity=node.identity,
                    name=node.name,
                    attrs=attrs,
                    layer=node.layer,
                    evidence=[node.evidence],
                )
                node_id_by_key[node.stable_key] = upserted.id

            persisted_edges = 0
            for edge in merged.edges:
                src_id = node_id_by_key.get(edge.src_key)
                dst_id = node_id_by_key.get(edge.dst_key)
                if src_id is None or dst_id is None:
                    continue
                model_svc.upsert_edge(
                    version_id=version.id,
                    edge_type=edge.edge_type,
                    src_node_id=src_id,
                    dst_node_id=dst_id,
                    attrs=edge.attrs,
                    evidence=[edge.evidence],
                )
                persisted_edges += 1

            conflict_lookup = {(c.subject_key, c.fact_key): c for c in merged.conflicts}
            grouped_facts: dict[tuple[str, str], list[EstateFactRecord]] = {}
            for fact in merged.facts:
                grouped_facts.setdefault((fact.subject_key, fact.key), []).append(fact)

            persisted_facts = 0
            for (subj_key, fkey), items in sorted(grouped_facts.items()):
                subj_id = node_id_by_key.get(subj_key)
                if subj_id is None:
                    continue
                # Prefer observed telemetry as primary value while preserving any design value
                observed_item = next((i for i in items if i.origin == "observed"), None)
                design_item = next((i for i in items if i.origin == "design"), None)
                primary = observed_item or design_item or items[0]
                conflict = conflict_lookup.get((subj_key, fkey))

                self._persist_estate_fact(
                    model_svc=model_svc,
                    version_id=version.id,
                    subj_id=subj_id,
                    store_key=fkey,
                    primary_key=fkey,
                    fact_item=primary,
                    conflict=conflict,
                )
                persisted_facts += 1
                if observed_item is not None and design_item is not None:
                    self._persist_estate_fact(
                        model_svc=model_svc,
                        version_id=version.id,
                        subj_id=subj_id,
                        store_key=f"estate.design.{fkey}",
                        primary_key=fkey,
                        fact_item=design_item,
                        conflict=conflict,
                    )
                    persisted_facts += 1

            version.coverage_report = {
                "estate": {
                    "sources_processed": len(src_rows),
                    "opaque_app_count": merged.opaque_app_count,
                    "opaque_app_notice": OPAQUE_APP_DISCLAIMER,
                    "conflicts": [c.model_dump(mode="json") for c in merged.conflicts],
                }
            }
            stage = run_repo.create_stage(
                run_id=run.id,
                stage="estate_ingest",
                status="completed",
                input_hash=None,
            )
            stage.counts = {
                "nodes": len(node_id_by_key),
                "edges": persisted_edges,
                "facts": persisted_facts,
                "conflicts": len(merged.conflicts),
                "opaque_apps": merged.opaque_app_count,
            }
            run.status = RunStatus.COMPLETED
            run.result_version_id = version.id
            run.finished_at = dt.datetime.now(dt.UTC)
            session.commit()

            return EstateRunResultDTO(
                run_id=run.id,
                version_id=version.id,
                project_id=project_id,
                sources_processed=len(src_rows),
                nodes_count=len(node_id_by_key),
                edges_count=persisted_edges,
                facts_count=persisted_facts,
                opaque_app_count=merged.opaque_app_count,
                conflicts=list(merged.conflicts),
                opaque_app_notice=OPAQUE_APP_DISCLAIMER,
            )

    @staticmethod
    def _load_version_snapshot(
        session: Session,
        *,
        project_id: uuid.UUID,
        version_id: uuid.UUID | None,
    ) -> tuple[
        EstateScope,
        ModelVersionORM,
        list[NodeORM],
        list[EdgeORM],
        list[FactORM],
        dict[uuid.UUID, list[EvidenceInput]],
    ]:
        proj = EstateService._require_estate_row(session, project_id)
        scope = EstateScope.model_validate(dict(proj.scope))
        if version_id is not None:
            version = session.scalar(
                select(ModelVersionORM).where(
                    ModelVersionORM.id == version_id,
                    ModelVersionORM.project_id == project_id,
                )
            )
        else:
            version = session.scalar(
                select(ModelVersionORM)
                .where(ModelVersionORM.project_id == project_id)
                .order_by(ModelVersionORM.created_at.desc(), ModelVersionORM.id.desc())
            )
        if version is None:
            raise NotFoundError(f"No analyzed estate version exists for project {project_id}")

        node_rows = list(
            session.scalars(
                select(NodeORM)
                .where(NodeORM.version_id == version.id)
                .order_by(NodeORM.stable_key.asc())
            ).all()
        )
        edge_rows = list(
            session.scalars(
                select(EdgeORM)
                .where(EdgeORM.version_id == version.id)
                .order_by(EdgeORM.stable_key.asc())
            ).all()
        )
        fact_rows = list(
            session.scalars(select(FactORM).where(FactORM.version_id == version.id)).all()
        )
        owner_ids = (
            {n.id for n in node_rows} | {e.id for e in edge_rows} | {f.id for f in fact_rows}
        )
        ev_by_owner: dict[uuid.UUID, list[EvidenceInput]] = {}
        if owner_ids:
            ev_rows = session.scalars(
                select(EvidenceORM).where(
                    EvidenceORM.tenant_id == proj.tenant_id,
                    EvidenceORM.owner_kind.in_(["node", "edge", "fact"]),
                )
            ).all()
            for row in ev_rows:
                if row.owner_id not in owner_ids:
                    continue
                kind_lit: EvidenceKind = row.kind  # type: ignore[assignment]
                ev_by_owner.setdefault(row.owner_id, []).append(
                    EvidenceInput(
                        kind=kind_lit,
                        ref=row.ref,
                        range=row.range,
                        input_id=row.input_id,
                        content_hash=row.content_hash,
                        excerpt_redacted=row.excerpt_redacted,
                    )
                )
        return scope, version, node_rows, edge_rows, fact_rows, ev_by_owner

    @staticmethod
    def _compute_snapshot_paths(
        session: Session,
        *,
        project_id: uuid.UUID,
        version_id: uuid.UUID | None,
        max_depth: int = 8,
        limit: int = 50,
    ) -> tuple[
        ProjectORM,
        EstateScope,
        ModelVersionORM,
        list[EstateGraphNode],
        list[EstateGraphEdge],
        list[EstateGraphFact],
        list[EstateGraphNode],
        list[RankedAttackPath],
        list[EstateOriginConflict],
    ]:
        proj = EstateService._require_estate_row(session, project_id)
        scope, version, node_rows, edge_rows, fact_rows, ev_by_owner = (
            EstateService._load_version_snapshot(
                session, project_id=project_id, version_id=version_id
            )
        )
        g_nodes = [
            EstateGraphNode(
                id=n.id,
                stable_key=n.stable_key,
                node_type=n.type,
                name=n.name,
                layer=n.layer,
                attrs=dict(n.attrs),
                evidence=tuple(ev_by_owner.get(n.id, ())),
            )
            for n in node_rows
        ]
        g_edges = [
            EstateGraphEdge(
                id=e.id,
                edge_type=e.type,
                src_id=e.src_node_id,
                dst_id=e.dst_node_id,
                attrs=dict(e.attrs),
                evidence=tuple(ev_by_owner.get(e.id, ())),
            )
            for e in edge_rows
        ]
        g_facts = [
            EstateGraphFact(
                subject_id=f.subject_id,
                key=f.key,
                value=f.value,
                status=f.status,
                searched=tuple(f.searched) if f.searched is not None else None,
            )
            for f in fact_rows
        ]

        crown_keys = {cj.asset_key for cj in scope.crown_jewels}
        entries = identify_entry_nodes(g_nodes, g_edges)
        targets = identify_crown_jewel_nodes(g_nodes, crown_jewel_keys=crown_keys)

        raw_paths = GraphQueryService(session).find_estate_attack_paths(
            version_id=version.id,
            source_node_ids=[n.id for n in entries],
            target_node_ids=[n.id for n in targets],
            edge_types=list(ESTATE_ATTACK_EDGE_TYPES),
            max_depth=max(1, min(16, max_depth)),
            limit=max(limit, 50) * 2,
        )
        ranked = score_cte_estate_paths(
            raw_paths=raw_paths,
            nodes=g_nodes,
            edges=g_edges,
            facts=g_facts,
        )[:limit]

        cov = dict(version.coverage_report or {})
        estate_meta = dict(cov.get("estate") or {})
        raw_conflicts = estate_meta.get("conflicts") or []
        conflicts = [EstateOriginConflict.model_validate(c) for c in raw_conflicts]
        return proj, scope, version, g_nodes, g_edges, g_facts, targets, ranked, conflicts

    def list_attack_paths(
        self,
        *,
        tenant_id: uuid.UUID,
        project_id: uuid.UUID,
        version_id: uuid.UUID | None = None,
        max_depth: int = 8,
        limit: int = 50,
    ) -> EstateAttackPathsDTO:
        """Traverse estate graph via SQL recursive CTE and rank attack paths (FR-IT-4/8)."""
        self._require_enabled()
        with tenant_session(self._require_factory(), tenant_id) as session:
            _, _, version, g_nodes, _, _, targets, ranked, _ = self._compute_snapshot_paths(
                session,
                project_id=project_id,
                version_id=version_id,
                max_depth=max_depth,
                limit=limit,
            )
            opaque_count = sum(1 for n in g_nodes if n.node_type == "application_asset")
            return EstateAttackPathsDTO(
                project_id=project_id,
                version_id=version.id,
                engine="postgresql_recursive_cte",
                total=len(ranked),
                crown_jewel_targets=[n.stable_key for n in targets],
                opaque_app_count=opaque_count,
                opaque_app_notice=OPAQUE_APP_DISCLAIMER,
                items=ranked,
            )

    def get_estate_graph(
        self,
        *,
        tenant_id: uuid.UUID,
        project_id: uuid.UUID,
        version_id: uuid.UUID | None = None,
    ) -> EstateGraphViewDTO:
        """Return versioned estate nodes, edges, provenance facts, and opaque markers."""
        self._require_enabled()
        with tenant_session(self._require_factory(), tenant_id) as session:
            _, version, node_rows, edge_rows, fact_rows, ev_by_owner = self._load_version_snapshot(
                session, project_id=project_id, version_id=version_id
            )
            key_by_id = {n.id: n.stable_key for n in node_rows}
            cov = dict(version.coverage_report or {})
            estate_meta = dict(cov.get("estate") or {})
            raw_conflicts = estate_meta.get("conflicts") or []
            conflicts = [EstateOriginConflict.model_validate(c) for c in raw_conflicts]
            return EstateGraphViewDTO(
                project_id=project_id,
                version_id=version.id,
                nodes=[
                    EstateGraphNodeViewDTO(
                        id=n.id,
                        stable_key=n.stable_key,
                        node_type=n.type,
                        name=n.name,
                        layer=n.layer.value if n.layer is not None else None,
                        attrs=dict(n.attrs),
                        evidence_refs=[ev.ref for ev in ev_by_owner.get(n.id, ())],
                    )
                    for n in node_rows
                ],
                edges=[
                    EstateGraphEdgeViewDTO(
                        id=e.id,
                        stable_key=e.stable_key,
                        edge_type=e.type,
                        src_node_id=e.src_node_id,
                        dst_node_id=e.dst_node_id,
                        src_key=key_by_id.get(e.src_node_id, str(e.src_node_id)),
                        dst_key=key_by_id.get(e.dst_node_id, str(e.dst_node_id)),
                        attrs=dict(e.attrs),
                        evidence_refs=[ev.ref for ev in ev_by_owner.get(e.id, ())],
                    )
                    for e in edge_rows
                ],
                facts=[
                    EstateGraphFactViewDTO(
                        id=f.id,
                        subject_key=key_by_id.get(f.subject_id, str(f.subject_id)),
                        key=f.key,
                        value=f.value,
                        status=f.status.value,
                        searched=list(f.searched) if f.searched is not None else None,
                        evidence_refs=[ev.ref for ev in ev_by_owner.get(f.id, ())],
                    )
                    for f in fact_rows
                ],
                conflicts=conflicts,
                opaque_app_count=sum(1 for n in node_rows if n.type == "application_asset"),
                opaque_app_notice=OPAQUE_APP_DISCLAIMER,
            )

    def list_estate_threats(
        self,
        *,
        tenant_id: uuid.UUID,
        project_id: uuid.UUID,
        version_id: uuid.UUID | None = None,
    ) -> EstateThreatListDTO:
        """Expose ranked attack paths as primary threat outputs per FR-IT-8."""
        paths_res = self.list_attack_paths(
            tenant_id=tenant_id,
            project_id=project_id,
            version_id=version_id,
        )
        items = [
            EstateThreatItemDTO(
                path_id=p.path_id,
                rank=p.rank,
                primary_output_kind="attack_path",
                title=f"Crown-jewel attack path to {p.target_name}",
                summary=p.summary,
                severity=p.severity,
                score=p.score,
                hop_count=p.hop_count,
                path_keys=list(p.path_keys),
                attack_techniques=list(p.attack_techniques),
                evidence_refs=sorted({ref for h in p.hops for ref in h.evidence_refs}),
                verified_controls_count=p.verified_controls_count,
                unknown_controls_count=p.unknown_controls_count,
            )
            for p in paths_res.items
        ]
        return EstateThreatListDTO(
            project_id=project_id,
            version_id=paths_res.version_id,
            items=items,
            total=len(items),
            opaque_app_notice=OPAQUE_APP_DISCLAIMER,
        )

    def get_coverage_map(
        self,
        *,
        tenant_id: uuid.UUID,
        project_id: uuid.UUID,
        version_id: uuid.UUID | None = None,
    ) -> EstateCoverageMapDTO:
        """Compute ATT&CK technique vs control coverage map for estate version (FR-IT-5)."""
        self._require_enabled()
        with tenant_session(self._require_factory(), tenant_id) as session:
            _, _, version, g_nodes, _, g_facts, _, ranked, _ = self._compute_snapshot_paths(
                session,
                project_id=project_id,
                version_id=version_id,
            )
            cov_map: EstateAttackCoverageMap = build_estate_attack_coverage_map(
                paths=ranked,
                nodes=g_nodes,
                facts=g_facts,
            )
            return EstateCoverageMapDTO(
                project_id=project_id,
                version_id=version.id,
                total_techniques=cov_map.total_techniques,
                covered_count=cov_map.covered_count,
                partial_count=cov_map.partial_count,
                gap_count=cov_map.gap_count,
                unknown_count=cov_map.unknown_count,
                opaque_app_count=cov_map.opaque_app_count,
                opaque_app_notice=cov_map.opaque_app_notice,
                items=list(cov_map.items),
            )

    def create_export(
        self,
        *,
        tenant_id: uuid.UUID,
        project_id: uuid.UUID,
        fmt: str,
        version_id: uuid.UUID | None = None,
        actor_user_id: uuid.UUID | None = None,
    ) -> EstateExportDTO:
        """Render & store ranked attack-path-first export with opaque disclaimer (FR-IT-6/8)."""
        self._require_enabled()
        with tenant_session(self._require_factory(), tenant_id) as session:
            proj, scope, version, g_nodes, _, g_facts, _, ranked, conflicts = (
                self._compute_snapshot_paths(
                    session,
                    project_id=project_id,
                    version_id=version_id,
                )
            )
            cov_map = build_estate_attack_coverage_map(
                paths=ranked,
                nodes=g_nodes,
                facts=g_facts,
            )
            rendered = render_estate_export(
                fmt=fmt,
                project_name=proj.name,
                version_label=version.label or str(version.id)[:8],
                scope=scope,
                paths=ranked,
                coverage=cov_map,
                conflicts=conflicts,
            )
            stored = self._artifact_store.put_bytes(
                tenant_id=tenant_id,
                content=rendered.content_bytes,
            )
            export_id = uuid7()
            now = dt.datetime.now(dt.UTC)
            filename = f"estate-attack-paths-{version.id}.{rendered.extension}"

            exp_row = ExportORM(
                id=export_id,
                tenant_id=tenant_id,
                project_id=proj.id,
                version_id=version.id,
                run_id=version.run_id,
                format=rendered.format,
                status="completed",
                options={"kind": "estate", "primary_output_kind": "attack_path"},
                filename=filename,
                media_type=rendered.media_type,
                sha256=stored.sha256,
                size_bytes=stored.size_bytes,
                storage_uri=stored.storage_uri,
                created_by=actor_user_id,
                created_at=now,
                completed_at=now,
            )
            session.add(exp_row)
            session.commit()

            return EstateExportDTO(
                export_id=export_id,
                project_id=proj.id,
                version_id=version.id,
                format=rendered.format,
                filename=filename,
                media_type=rendered.media_type,
                sha256=stored.sha256,
                size_bytes=stored.size_bytes,
                download_url=f"/api/v1/estate/projects/{proj.id}/exports/{export_id}/download",
                content=rendered.content_bytes.decode("utf-8"),
                opaque_app_notice=OPAQUE_APP_DISCLAIMER,
            )

    def download_export(
        self,
        *,
        tenant_id: uuid.UUID,
        project_id: uuid.UUID,
        export_id: uuid.UUID,
    ) -> EstateExportDownloadDTO:
        """Fetch persisted estate export bytes from ArtifactStore under tenant RLS."""
        self._require_enabled()
        with tenant_session(self._require_factory(), tenant_id) as session:
            self._require_estate_row(session, project_id)
            row = session.scalar(
                select(ExportORM).where(
                    ExportORM.id == export_id,
                    ExportORM.project_id == project_id,
                )
            )
            if row is None:
                raise NotFoundError(f"Estate export {export_id} was not found")
            if not self._artifact_store.exists(row.storage_uri):
                raise ValidationError(f"Export artifact blob missing for {export_id}")
            content = self._artifact_store.get_bytes(row.storage_uri)
            return EstateExportDownloadDTO(
                export_id=row.id,
                project_id=row.project_id,
                version_id=row.version_id,
                format=row.format,
                filename=row.filename,
                media_type=row.media_type,
                content=content,
            )

    def _resolve_link_view(
        self,
        session: Session,
        *,
        app_project_id: uuid.UUID,
        estate_project_id: uuid.UUID,
        estate_node_key: str,
    ) -> EstateAppLinkView:
        estate_proj, _, _, g_nodes, _, g_facts, _, ranked, _ = self._compute_snapshot_paths(
            session,
            project_id=estate_project_id,
            version_id=None,
        )
        node_match = next((n for n in g_nodes if n.stable_key == estate_node_key), None)
        if node_match is None:
            raise ValidationError(
                f"Estate node '{estate_node_key}' does not exist in estate project "
                f"{estate_project_id}"
            )
        cov = build_estate_attack_coverage_map(paths=ranked, nodes=g_nodes, facts=g_facts)
        gaps = [
            f"{item.technique_id}: {', '.join(item.controls_gaps)}"
            for item in cov.items
            if item.controls_gaps
        ]
        return resolve_estate_link_inheritance(
            estate_project_id=estate_proj.id,
            estate_project_name=estate_proj.name,
            estate_node=node_match,
            ranked_paths=ranked,
            coverage_gaps=gaps,
            app_project_id=app_project_id,
        )

    def link_application_to_estate(
        self,
        *,
        tenant_id: uuid.UUID,
        estate_project_id: uuid.UUID,
        app_project_id: uuid.UUID,
        estate_node_key: str,
    ) -> EstateAppLinkView:
        """Bind an application project by reference to an IT Estate node read-only (FR-E-4)."""
        self._require_enabled()
        clean_key = estate_node_key.strip()
        if not clean_key:
            raise ValidationError("estate_node_key must not be empty")
        with tenant_session(self._require_factory(), tenant_id) as session:
            app_proj = ProjectRepository(session).get_project(app_project_id)
            if app_proj is None or app_proj.kind != "application":
                raise NotFoundError(f"Application project {app_project_id} was not found")
            self._require_estate_row(session, estate_project_id)
            view = self._resolve_link_view(
                session,
                app_project_id=app_project_id,
                estate_project_id=estate_project_id,
                estate_node_key=clean_key,
            )
            record = EstateAppLinkRecord(
                app_project_id=app_project_id,
                estate_project_id=estate_project_id,
                estate_node_key=clean_key,
            )
            PlatformRepository(session).set_setting(
                key=f"{ESTATE_APP_LINK_KEY_PREFIX}{app_project_id}",
                value=record.model_dump(mode="json"),
            )
            session.commit()
            return view

    def get_application_estate_link(
        self,
        *,
        tenant_id: uuid.UUID,
        app_project_id: uuid.UUID,
    ) -> EstateAppLinkView:
        """Resolve an application project's linked IT Estate posture read-only (FR-E-4)."""
        self._require_enabled()
        with tenant_session(self._require_factory(), tenant_id) as session:
            app_proj = ProjectRepository(session).get_project(app_project_id)
            if app_proj is None or app_proj.kind != "application":
                raise NotFoundError(f"Application project {app_project_id} was not found")
            row = PlatformRepository(session).get_setting(
                f"{ESTATE_APP_LINK_KEY_PREFIX}{app_project_id}"
            )
            if row is None or not isinstance(row.value, Mapping):
                return EstateAppLinkView(
                    linked=False,
                    app_project_id=app_project_id,
                    opaque_app_notice=OPAQUE_APP_DISCLAIMER,
                )
            record = EstateAppLinkRecord.model_validate(dict(row.value))
            if not record.linked:
                return EstateAppLinkView(
                    linked=False,
                    app_project_id=app_project_id,
                    opaque_app_notice=OPAQUE_APP_DISCLAIMER,
                )
            return self._resolve_link_view(
                session,
                app_project_id=app_project_id,
                estate_project_id=record.estate_project_id,
                estate_node_key=record.estate_node_key,
            )

    def unlink_application_from_estate(
        self,
        *,
        tenant_id: uuid.UUID,
        app_project_id: uuid.UUID,
    ) -> EstateAppLinkView:
        """Remove an application project's linked IT Estate reference (FR-E-4)."""
        self._require_enabled()
        with tenant_session(self._require_factory(), tenant_id) as session:
            app_proj = ProjectRepository(session).get_project(app_project_id)
            if app_proj is None or app_proj.kind != "application":
                raise NotFoundError(f"Application project {app_project_id} was not found")
            PlatformRepository(session).delete_setting(
                f"{ESTATE_APP_LINK_KEY_PREFIX}{app_project_id}"
            )
            session.commit()
            return EstateAppLinkView(
                linked=False,
                app_project_id=app_project_id,
                opaque_app_notice=OPAQUE_APP_DISCLAIMER,
            )
