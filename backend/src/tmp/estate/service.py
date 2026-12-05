"""Feature-flagged IT Estate application service (FR-IT-1, FR-IT-3, FR-IT-6, FR-IT-7)."""

from __future__ import annotations

import uuid
from collections.abc import Mapping
from typing import Any

from pydantic import BaseModel, Field
from sqlalchemy.orm import Session, sessionmaker

from tmp.core.common.config import AppSettings
from tmp.core.common.exceptions import NotFoundError, ServiceUnavailableError
from tmp.core.common.storage import ArtifactStore, FilesystemArtifactStore
from tmp.core.model.enums import Role
from tmp.core.model.project_service import ProjectDTO, ProjectService
from tmp.estate.catalog import (
    ESTATE_EDGE_TYPES,
    ESTATE_NODE_TYPES,
    OPAQUE_APP_DISCLAIMER,
    PROVENANCE_ORIGINS,
    EstateScope,
)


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


class EstateService:
    """Service managing IT Estate projects cleanly behind `features.estate`."""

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

    def _projects(self) -> ProjectService:
        if self._project_service is not None:
            return self._project_service
        if self._session_factory is None:
            raise ServiceUnavailableError("Database is not configured")
        return ProjectService(
            session_factory=self._session_factory,
            artifact_store=self._artifact_store,
            settings=self._settings,
        )

    @staticmethod
    def _to_estate_dto(dto: ProjectDTO) -> EstateProjectDTO:
        raw_scope = dict(dto.scope)
        scope = EstateScope.model_validate(raw_scope)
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
        scope_payload = validated_scope.model_dump(mode="json")
        dto = self._projects().create_project(
            tenant_id=tenant_id,
            created_by=created_by,
            creator_role=creator_role,
            kind="estate",
            name=name,
            purpose=purpose,
            scope=scope_payload,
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
