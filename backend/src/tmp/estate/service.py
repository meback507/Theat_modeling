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
from tmp.core.common.storage import ArtifactStore, FilesystemArtifactStore
from tmp.core.model.enums import FactStatus, Role, RunStatus
from tmp.core.model.orm import InputORM, ProjectORM
from tmp.core.model.project_service import ProjectDTO, ProjectService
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
from tmp.estate.ingestors import (
    EstateFactRecord,
    EstateIngestResult,
    merge_estate_ingestions,
    parse_estate_source,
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
