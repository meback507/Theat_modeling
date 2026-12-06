"""Transactional application service for projects, members, inputs, rules, assumptions, questions.

Keeps SQLAlchemy isolated in core/model while returning typed DTOs to the API layer.
Requirements: FR-P-1, FR-P-2, FR-P-3, FR-P-4, FR-P-5, FR-P-6, FR-P-8, FR-A-6.
"""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import uuid
from typing import Any
from urllib.parse import urlparse

from pydantic import BaseModel, Field
from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session, sessionmaker

from tmp.core.common.config import AppSettings
from tmp.core.common.db import tenant_session
from tmp.core.common.exceptions import (
    ConflictError,
    NotFoundError,
    PreconditionFailedError,
    ServiceUnavailableError,
    ValidationError,
)
from tmp.core.common.ids import uuid7
from tmp.core.common.storage import ArtifactStore
from tmp.core.model.completeness import LayerCompleteness, calculate_completeness
from tmp.core.model.completeness_policy import (
    InputRequirementStatus,
    MissingInputItem,
    evaluate_input_requirements,
    validate_business_rules_list,
)
from tmp.core.model.enums import (
    FactStatus,
    Layer,
    Role,
    SourceType,
    confidence_band_for,
)
from tmp.core.model.environment import (
    EnvironmentProfileDTO,
    load_environment_profile_for_version,
)
from tmp.core.model.hashing import canonical_json
from tmp.core.model.orm import (
    AssumptionORM,
    EvidenceORM,
    FactORM,
    GapQuestionORM,
    InputORM,
    ModelVersionORM,
    ProjectMemberORM,
    ProjectORM,
    UserORM,
)
from tmp.core.model.provenance import EvidenceInput
from tmp.core.model.repos_project import ProjectRepository
from tmp.core.model.service import ModelService

ALLOWED_INPUT_KINDS = frozenset(
    {"repo", "zip", "diagram", "document", "openapi", "iac", "answer", "findings"}
)
ALLOWED_APPROACHES = frozenset({"code", "artifact", "shared"})
ALLOWED_PROJECT_KINDS = frozenset({"application", "estate"})
ALLOWED_REPO_SCHEMES = frozenset({"https", "http", "ssh", "git"})


class ProjectDTO(BaseModel):
    """Serialized project aggregate including computed mandatory-input readiness."""

    id: uuid.UUID
    tenant_id: uuid.UUID
    kind: str
    name: str
    purpose: str | None
    scope: dict[str, Any]
    approach: str
    exposure: str | None
    data_sensitivity: list[str]
    threat_actors: list[str]
    compliance: list[str]
    methodology: str | None
    taxonomies: list[str]
    risk_method: str
    business_rules: list[str]
    archived: bool
    created_by: uuid.UUID | None
    created_at: dt.datetime
    etag: str
    missing_mandatory: list[MissingInputItem] = Field(default_factory=list)
    ready_to_run: bool = False


class ProjectListDTO(BaseModel):
    """Cursor-paginated list of projects."""

    items: list[ProjectDTO]
    next_cursor: str | None = None
    total: int


class ProjectMemberDTO(BaseModel):
    """Project member assignment joined with user profile."""

    project_id: uuid.UUID
    user_id: uuid.UUID
    email: str | None = None
    name: str | None = None
    role: Role


class InputDTO(BaseModel):
    """Registered content-addressed input descriptor."""

    id: uuid.UUID
    project_id: uuid.UUID
    kind: str
    approach: str | None
    sha256: str
    size_bytes: int | None
    storage_uri: str
    meta: dict[str, Any]
    created_by: uuid.UUID | None
    created_at: dt.datetime
    deduplicated: bool = False


class ProjectCompletenessDTO(BaseModel):
    """Combined input-checklist readiness and 9-layer completeness matrix (FR-P-2, FR-P-5)."""

    project_id: uuid.UUID
    approach: str
    ready_to_run: bool
    mandatory: list[InputRequirementStatus]
    recommended: list[InputRequirementStatus]
    missing_mandatory: list[MissingInputItem]
    assessed_layers: int
    total_evidence: int
    layers: list[LayerCompleteness]


class GapQuestionDTO(BaseModel):
    """Open or answered gap question mapped to a target fact key (FR-P-6)."""

    id: uuid.UUID
    project_id: uuid.UUID
    version_id: uuid.UUID | None
    question_text: str
    answer_type: str
    choices: list[Any]
    maps_to_fact_key: str
    subject_kind: str
    subject_id: uuid.UUID | None
    status: str
    answer_value: Any | None
    fact_id: uuid.UUID | None
    created_at: dt.datetime
    answered_at: dt.datetime | None


class RulePackPinDTO(BaseModel):
    """Per-project pinned rule pack combined hash and version mapping (`FR-K-3`)."""

    project_id: uuid.UUID
    pinned_combined_hash: str | None = None
    pinned_packs: dict[str, str] = Field(default_factory=dict)


class AssumptionDTO(BaseModel):
    """Assumption register entry joined with backing inferred/confirmed fact (FR-P-8)."""

    id: uuid.UUID
    version_id: uuid.UUID
    fact_id: uuid.UUID
    key: str
    value: Any
    confidence: float
    status: FactStatus
    source_type: SourceType
    reason: str
    confirmed_by: uuid.UUID | None
    confirmed_at: dt.datetime | None


def _project_etag(row: ProjectORM) -> str:
    payload = {
        "id": str(row.id),
        "kind": row.kind,
        "name": row.name,
        "purpose": row.purpose,
        "scope": row.scope,
        "exposure": row.exposure,
        "data_sensitivity": row.data_sensitivity or [],
        "threat_actors": row.threat_actors or [],
        "compliance": row.compliance or [],
        "methodology": row.methodology,
        "taxonomies": row.taxonomies or [],
        "risk_method": row.risk_method,
        "business_rules": row.business_rules,
        "archived": row.archived,
    }
    digest = hashlib.sha256(canonical_json(payload).encode("utf-8")).hexdigest()
    return f'"{digest[:16]}"'


def _normalize_etag(raw: str) -> str:
    cleaned = raw.strip()
    if cleaned.startswith("W/"):
        cleaned = cleaned[2:].strip()
    return cleaned.strip('"')


def _project_approach(row: ProjectORM) -> str:
    raw = row.scope.get("approach")
    if isinstance(raw, str) and raw in ALLOWED_APPROACHES:
        return raw
    return "shared" if row.kind == "estate" else "code"


def _layer_for_fact_key(fact_key: str) -> Layer:
    lowered = fact_key.lower()
    if lowered == "secrets.hardcoded":
        return Layer.SUPPLY_CHAIN
    prefix = lowered.split(".", 1)[0]
    mapping = {
        "authn": Layer.IDENTITY_ACCESS,
        "authz": Layer.IDENTITY_ACCESS,
        "identity": Layer.IDENTITY_ACCESS,
        "session": Layer.IDENTITY_ACCESS,
        "token": Layer.IDENTITY_ACCESS,
        "data": Layer.DATA,
        "transport": Layer.DATA,
        "crypto": Layer.DESIGN_CODE,
        "input": Layer.DESIGN_CODE,
        "output": Layer.DESIGN_CODE,
        "api": Layer.APIS_INTEGRATIONS,
        "deps": Layer.SUPPLY_CHAIN,
        "build": Layer.SUPPLY_CHAIN,
        "env": Layer.DEPLOYMENT_ENV,
        "deploy": Layer.DEPLOYMENT_ENV,
        "secrets": Layer.DEPLOYMENT_ENV,
        "http": Layer.DEPLOYMENT_ENV,
        "ops": Layer.OPERATIONS,
        "rate_limit": Layer.OPERATIONS,
        "ai": Layer.AI_COMPONENTS,
        "genai": Layer.AI_COMPONENTS,
    }
    return mapping.get(prefix, Layer.BUSINESS_CONTEXT)


def _encode_cursor(offset: int) -> str:
    return base64.urlsafe_b64encode(str(offset).encode("ascii")).decode("ascii")


def _decode_cursor(cursor: str | None) -> int:
    if not cursor:
        return 0
    try:
        offset = int(base64.urlsafe_b64decode(cursor.encode("ascii")).decode("ascii"))
    except (ValueError, UnicodeDecodeError) as exc:
        raise ValidationError("Invalid pagination cursor") from exc
    if offset < 0:
        raise ValidationError("Invalid pagination cursor")
    return offset


class ProjectService:
    """Application service for Step 6 project lifecycle, input registry, and review endpoints."""

    def __init__(
        self,
        *,
        session_factory: sessionmaker[Session] | None,
        artifact_store: ArtifactStore,
        settings: AppSettings,
    ) -> None:
        self._session_factory = session_factory
        self._artifact_store = artifact_store
        self._settings = settings

    def _require_factory(self) -> sessionmaker[Session]:
        if self._session_factory is None:
            raise ServiceUnavailableError("Database is not configured")
        return self._session_factory

    def _get_project_row(self, session: Session, project_id: uuid.UUID) -> ProjectORM:
        row = ProjectRepository(session).get_project(project_id)
        if row is None:
            raise NotFoundError(f"Project {project_id} was not found")
        return row

    def _present_input_kinds(
        self, session: Session, project_id: uuid.UUID
    ) -> dict[str, list[uuid.UUID]]:
        rows = session.execute(
            select(InputORM.kind, InputORM.id).where(InputORM.project_id == project_id)
        ).all()
        grouped: dict[str, list[uuid.UUID]] = {}
        for kind, input_id in rows:
            grouped.setdefault(str(kind), []).append(input_id)
        return grouped

    def _to_project_dto(self, session: Session, row: ProjectORM) -> ProjectDTO:
        approach = _project_approach(row)
        eval_res = evaluate_input_requirements(
            approach=approach,
            present_kinds=self._present_input_kinds(session, row.id),
            policy=self._settings.project_inputs,
        )
        return ProjectDTO(
            id=row.id,
            tenant_id=row.tenant_id,
            kind=row.kind,
            name=row.name,
            purpose=row.purpose,
            scope=dict(row.scope),
            approach=approach,
            exposure=row.exposure,
            data_sensitivity=list(row.data_sensitivity or []),
            threat_actors=list(row.threat_actors or []),
            compliance=list(row.compliance or []),
            methodology=row.methodology,
            taxonomies=list(row.taxonomies or []),
            risk_method=row.risk_method,
            business_rules=[str(r) for r in row.business_rules],
            archived=row.archived,
            created_by=row.created_by,
            created_at=row.created_at,
            etag=_project_etag(row),
            missing_mandatory=eval_res.missing_mandatory,
            ready_to_run=eval_res.ready_to_run,
        )

    @staticmethod
    def _to_input_dto(row: InputORM, *, deduplicated: bool = False) -> InputDTO:
        return InputDTO(
            id=row.id,
            project_id=row.project_id,
            kind=row.kind,
            approach=row.approach,
            sha256=row.sha256,
            size_bytes=row.size_bytes,
            storage_uri=row.storage_uri,
            meta=dict(row.meta),
            created_by=row.created_by,
            created_at=row.created_at,
            deduplicated=deduplicated,
        )

    def create_project(
        self,
        *,
        tenant_id: uuid.UUID,
        created_by: uuid.UUID,
        creator_role: Role,
        kind: str,
        name: str,
        purpose: str | None = None,
        scope: dict[str, Any] | None = None,
        approach: str | None = None,
        exposure: str | None = None,
        data_sensitivity: list[str] | None = None,
        threat_actors: list[str] | None = None,
        compliance: list[str] | None = None,
        methodology: str | None = None,
        taxonomies: list[str] | None = None,
        risk_method: str = "qualitative_matrix",
        business_rules: list[str] | None = None,
    ) -> ProjectDTO:
        if kind not in ALLOWED_PROJECT_KINDS:
            raise ValidationError(
                "Project kind must be 'application' or 'estate'",
                details=[{"field": "kind", "issue": "invalid_choice"}],
            )
        scope_dict = dict(scope or {})
        effective_approach = approach or scope_dict.get("approach")
        if effective_approach is None:
            effective_approach = "shared" if kind == "estate" else "code"
        if effective_approach not in ALLOWED_APPROACHES:
            raise ValidationError(
                "Approach must be 'code', 'artifact', or 'shared'",
                details=[{"field": "approach", "issue": "invalid_choice"}],
            )
        scope_dict["approach"] = effective_approach
        validated_rules = validate_business_rules_list(
            business_rules or [], policy=self._settings.project_inputs
        )

        with tenant_session(self._require_factory(), tenant_id) as session:
            project = ProjectORM(
                id=uuid7(),
                tenant_id=tenant_id,
                kind=kind,
                name=name.strip(),
                purpose=purpose,
                scope=scope_dict,
                exposure=exposure,
                data_sensitivity=data_sensitivity,
                threat_actors=threat_actors,
                compliance=compliance,
                methodology=methodology,
                taxonomies=taxonomies,
                risk_method=risk_method,
                business_rules=validated_rules,
                created_by=created_by,
            )
            session.add(project)
            session.flush()
            session.add(
                ProjectMemberORM(
                    tenant_id=tenant_id,
                    project_id=project.id,
                    user_id=created_by,
                    role=creator_role,
                )
            )
            session.flush()
            dto = self._to_project_dto(session, project)
            session.commit()
            return dto

    def list_projects(
        self,
        *,
        tenant_id: uuid.UUID,
        include_archived: bool = False,
        kind: str | None = None,
        limit: int = 50,
        cursor: str | None = None,
    ) -> ProjectListDTO:
        offset = _decode_cursor(cursor)
        clamped_limit = max(1, min(200, limit))
        with tenant_session(self._require_factory(), tenant_id) as session:
            stmt = select(ProjectORM)
            count_stmt = select(func.count()).select_from(ProjectORM)
            if kind is not None:
                stmt = stmt.where(ProjectORM.kind == kind)
                count_stmt = count_stmt.where(ProjectORM.kind == kind)
            if not include_archived:
                stmt = stmt.where(ProjectORM.archived.is_(False))
                count_stmt = count_stmt.where(ProjectORM.archived.is_(False))
            total = int(session.scalar(count_stmt) or 0)
            rows = list(
                session.scalars(
                    stmt.order_by(ProjectORM.created_at.desc(), ProjectORM.id.desc())
                    .offset(offset)
                    .limit(clamped_limit + 1)
                ).all()
            )
            has_more = len(rows) > clamped_limit
            page_rows = rows[:clamped_limit]
            items = [self._to_project_dto(session, row) for row in page_rows]
            next_cursor = _encode_cursor(offset + clamped_limit) if has_more else None
            return ProjectListDTO(items=items, next_cursor=next_cursor, total=total)

    def get_project(self, *, tenant_id: uuid.UUID, project_id: uuid.UUID) -> ProjectDTO:
        with tenant_session(self._require_factory(), tenant_id) as session:
            row = self._get_project_row(session, project_id)
            return self._to_project_dto(session, row)

    def update_project(
        self,
        *,
        tenant_id: uuid.UUID,
        project_id: uuid.UUID,
        updates: dict[str, Any],
        if_match: str | None = None,
    ) -> tuple[ProjectDTO, dict[str, Any]]:
        with tenant_session(self._require_factory(), tenant_id) as session:
            row = self._get_project_row(session, project_id)
            if if_match is not None and _normalize_etag(if_match) != _normalize_etag(
                _project_etag(row)
            ):
                raise PreconditionFailedError("Project ETag mismatch; refresh and retry")

            changed: dict[str, Any] = {}
            approach = updates.pop("approach", None)
            if approach is not None:
                if approach not in ALLOWED_APPROACHES:
                    raise ValidationError("Invalid approach")
                new_scope = dict(updates.get("scope", row.scope))
                new_scope["approach"] = approach
                updates["scope"] = new_scope

            if "business_rules" in updates and updates["business_rules"] is not None:
                updates["business_rules"] = validate_business_rules_list(
                    updates["business_rules"], policy=self._settings.project_inputs
                )

            for field_name, val in updates.items():
                if hasattr(row, field_name):
                    setattr(row, field_name, val)
                    changed[field_name] = True

            session.flush()
            dto = self._to_project_dto(session, row)
            session.commit()
            return dto, {"updated_fields": sorted(changed.keys())}

    def archive_project(self, *, tenant_id: uuid.UUID, project_id: uuid.UUID) -> ProjectDTO:
        with tenant_session(self._require_factory(), tenant_id) as session:
            row = self._get_project_row(session, project_id)
            row.archived = True
            session.flush()
            dto = self._to_project_dto(session, row)
            session.commit()
            return dto

    def get_members(self, *, tenant_id: uuid.UUID, project_id: uuid.UUID) -> list[ProjectMemberDTO]:
        with tenant_session(self._require_factory(), tenant_id) as session:
            self._get_project_row(session, project_id)
            stmt = (
                select(ProjectMemberORM, UserORM)
                .outerjoin(UserORM, ProjectMemberORM.user_id == UserORM.id)
                .where(ProjectMemberORM.project_id == project_id)
                .order_by(ProjectMemberORM.user_id.asc())
            )
            results = session.execute(stmt).all()
            return [
                ProjectMemberDTO(
                    project_id=pm.project_id,
                    user_id=pm.user_id,
                    email=user.email if user else None,
                    name=user.name if user else None,
                    role=pm.role,
                )
                for pm, user in results
            ]

    def replace_members(
        self,
        *,
        tenant_id: uuid.UUID,
        project_id: uuid.UUID,
        members: list[tuple[uuid.UUID, Role]],
    ) -> list[ProjectMemberDTO]:
        with tenant_session(self._require_factory(), tenant_id) as session:
            self._get_project_row(session, project_id)
            requested_ids = {uid for uid, _ in members}
            if requested_ids:
                users = list(
                    session.scalars(select(UserORM).where(UserORM.id.in_(requested_ids))).all()
                )
                user_map = {u.id: u for u in users}
                missing = [str(uid) for uid in requested_ids if uid not in user_map]
                if missing:
                    raise ValidationError(
                        "One or more member user_ids do not exist in this tenant",
                        details=[
                            {"field": "members", "issue": f"unknown_user:{m}"} for m in missing
                        ],
                    )

            session.execute(
                delete(ProjectMemberORM).where(ProjectMemberORM.project_id == project_id)
            )
            seen: set[uuid.UUID] = set()
            for uid, role in members:
                if uid in seen:
                    continue
                seen.add(uid)
                session.add(
                    ProjectMemberORM(
                        tenant_id=tenant_id,
                        project_id=project_id,
                        user_id=uid,
                        role=role,
                    )
                )
            session.flush()
            session.commit()
        return self.get_members(tenant_id=tenant_id, project_id=project_id)

    def register_file_input(
        self,
        *,
        tenant_id: uuid.UUID,
        project_id: uuid.UUID,
        kind: str,
        approach: str | None,
        filename: str,
        content_type: str | None,
        content: bytes,
        created_by: uuid.UUID,
    ) -> InputDTO:
        if kind not in ALLOWED_INPUT_KINDS or kind == "repo":
            raise ValidationError(f"Unsupported upload input kind '{kind}'")
        if approach is not None and approach not in ALLOWED_APPROACHES:
            raise ValidationError(f"Invalid approach '{approach}'")
        max_bytes = self._settings.ingest_limits.max_size_mb * 1024 * 1024
        if len(content) > max_bytes:
            limit_mb = self._settings.ingest_limits.max_size_mb
            raise ValidationError(f"Uploaded input exceeds configured limit of {limit_mb} MB")

        stored = self._artifact_store.put_bytes(tenant_id=tenant_id, content=content)
        with tenant_session(self._require_factory(), tenant_id) as session:
            self._get_project_row(session, project_id)
            existing = session.scalar(
                select(InputORM).where(
                    InputORM.project_id == project_id,
                    InputORM.kind == kind,
                    InputORM.sha256 == stored.sha256,
                )
            )
            if existing is not None:
                return self._to_input_dto(existing, deduplicated=True)

            created = ProjectRepository(session).create_input(
                project_id=project_id,
                kind=kind,
                approach=approach,
                sha256=stored.sha256,
                size_bytes=stored.size_bytes,
                storage_uri=stored.storage_uri,
                meta={
                    "filename": filename,
                    "content_type": content_type or "application/octet-stream",
                },
                created_by=created_by,
            )
            session.commit()
            return self._to_input_dto(created, deduplicated=stored.deduplicated)

    def register_repo_input(
        self,
        *,
        tenant_id: uuid.UUID,
        project_id: uuid.UUID,
        url: str,
        ref: str,
        token_ref: str | None,
        approach: str | None,
        created_by: uuid.UUID,
    ) -> InputDTO:
        parsed = urlparse(url.strip())
        if parsed.scheme.lower() not in ALLOWED_REPO_SCHEMES or not parsed.netloc:
            raise ValidationError("Repository URL must use an explicit network git scheme")
        if self._settings.git_allowlist:
            host = (parsed.hostname or "").lower()
            allowed = {h.lower() for h in self._settings.git_allowlist}
            if host not in allowed:
                raise ValidationError(
                    f"Repository host '{host}' is not in configured git_allowlist"
                )
        if approach is not None and approach not in ALLOWED_APPROACHES:
            raise ValidationError(f"Invalid approach '{approach}'")

        descriptor = canonical_json(
            {"kind": "repo", "url": url.strip(), "ref": ref.strip(), "token_ref": token_ref}
        ).encode("utf-8")
        stored = self._artifact_store.put_bytes(tenant_id=tenant_id, content=descriptor)

        with tenant_session(self._require_factory(), tenant_id) as session:
            self._get_project_row(session, project_id)
            existing = session.scalar(
                select(InputORM).where(
                    InputORM.project_id == project_id,
                    InputORM.kind == "repo",
                    InputORM.sha256 == stored.sha256,
                )
            )
            if existing is not None:
                return self._to_input_dto(existing, deduplicated=True)

            created = ProjectRepository(session).create_input(
                project_id=project_id,
                kind="repo",
                approach=approach or "code",
                sha256=stored.sha256,
                size_bytes=stored.size_bytes,
                storage_uri=stored.storage_uri,
                meta={"url": url.strip(), "ref": ref.strip(), "has_token_ref": bool(token_ref)},
                created_by=created_by,
            )
            session.commit()
            return self._to_input_dto(created, deduplicated=stored.deduplicated)

    def list_inputs(self, *, tenant_id: uuid.UUID, project_id: uuid.UUID) -> list[InputDTO]:
        with tenant_session(self._require_factory(), tenant_id) as session:
            self._get_project_row(session, project_id)
            rows = list(
                session.scalars(
                    select(InputORM)
                    .where(InputORM.project_id == project_id)
                    .order_by(InputORM.created_at.desc())
                ).all()
            )
            return [self._to_input_dto(r) for r in rows]

    def delete_input(
        self, *, tenant_id: uuid.UUID, project_id: uuid.UUID, input_id: uuid.UUID
    ) -> dict[str, str]:
        storage_uri: str | None = None
        summary: dict[str, str] = {}
        with tenant_session(self._require_factory(), tenant_id) as session:
            self._get_project_row(session, project_id)
            row = session.scalar(
                select(InputORM).where(InputORM.project_id == project_id, InputORM.id == input_id)
            )
            if row is None:
                raise NotFoundError(f"Input {input_id} not found in project {project_id}")
            storage_uri = row.storage_uri
            summary = {"kind": row.kind, "sha256": row.sha256}
            session.delete(row)
            session.flush()
            remaining = int(
                session.scalar(
                    select(func.count())
                    .select_from(InputORM)
                    .where(InputORM.storage_uri == storage_uri)
                )
                or 0
            )
            session.commit()

        if storage_uri and remaining == 0:
            self._artifact_store.delete(storage_uri)
        return summary

    def get_business_rules(
        self, *, tenant_id: uuid.UUID, project_id: uuid.UUID
    ) -> tuple[list[str], str]:
        with tenant_session(self._require_factory(), tenant_id) as session:
            row = self._get_project_row(session, project_id)
            return [str(r) for r in row.business_rules], _project_etag(row)

    def put_business_rules(
        self,
        *,
        tenant_id: uuid.UUID,
        project_id: uuid.UUID,
        rules: list[str],
        if_match: str | None = None,
    ) -> tuple[list[str], str]:
        validated = validate_business_rules_list(rules, policy=self._settings.project_inputs)
        with tenant_session(self._require_factory(), tenant_id) as session:
            row = self._get_project_row(session, project_id)
            if if_match is not None and _normalize_etag(if_match) != _normalize_etag(
                _project_etag(row)
            ):
                raise PreconditionFailedError("Project ETag mismatch; refresh and retry")
            row.business_rules = validated
            session.flush()
            etag = _project_etag(row)
            session.commit()
            return validated, etag

    def get_completeness(
        self, *, tenant_id: uuid.UUID, project_id: uuid.UUID
    ) -> ProjectCompletenessDTO:
        with tenant_session(self._require_factory(), tenant_id) as session:
            project = self._get_project_row(session, project_id)
            approach = _project_approach(project)
            eval_res = evaluate_input_requirements(
                approach=approach,
                present_kinds=self._present_input_kinds(session, project_id),
                policy=self._settings.project_inputs,
            )

            latest_ver = session.scalar(
                select(ModelVersionORM)
                .where(ModelVersionORM.project_id == project_id)
                .order_by(ModelVersionORM.created_at.desc())
                .limit(1)
            )
            if latest_ver is not None and latest_ver.completeness:
                raw_layers = latest_ver.completeness.get("layers", {})
                layers_list = [
                    LayerCompleteness.model_validate(raw_layers[layer.value])
                    if layer.value in raw_layers
                    else LayerCompleteness(
                        layer=layer,
                        score=0.0,
                        evidence_count=0,
                        assessed=False,
                        status="not_assessed",
                    )
                    for layer in Layer
                ]
                assessed_layers = int(latest_ver.completeness.get("assessed_layers", 0))
                total_evidence = int(latest_ver.completeness.get("total_evidence", 0))
            else:
                empty_report = calculate_completeness(facts=[], evidence=[])
                layers_list = [empty_report.layers[layer] for layer in Layer]
                assessed_layers = empty_report.assessed_layers
                total_evidence = empty_report.total_evidence

            return ProjectCompletenessDTO(
                project_id=project_id,
                approach=approach,
                ready_to_run=eval_res.ready_to_run,
                mandatory=eval_res.mandatory,
                recommended=eval_res.recommended,
                missing_mandatory=eval_res.missing_mandatory,
                assessed_layers=assessed_layers,
                total_evidence=total_evidence,
                layers=layers_list,
            )

    def list_questions(
        self,
        *,
        tenant_id: uuid.UUID,
        project_id: uuid.UUID,
        status: str = "open",
    ) -> list[GapQuestionDTO]:
        with tenant_session(self._require_factory(), tenant_id) as session:
            self._get_project_row(session, project_id)
            stmt = select(GapQuestionORM).where(GapQuestionORM.project_id == project_id)
            if status != "all":
                stmt = stmt.where(GapQuestionORM.status == status)
            rows = list(session.scalars(stmt.order_by(GapQuestionORM.created_at.asc())).all())
            return [
                GapQuestionDTO(
                    id=q.id,
                    project_id=q.project_id,
                    version_id=q.version_id,
                    question_text=q.question_text,
                    answer_type=q.answer_type,
                    choices=list(q.choices),
                    maps_to_fact_key=q.maps_to_fact_key,
                    subject_kind=q.subject_kind,
                    subject_id=q.subject_id,
                    status=q.status,
                    answer_value=q.answer_value,
                    fact_id=q.fact_id,
                    created_at=q.created_at,
                    answered_at=q.answered_at,
                )
                for q in rows
            ]

    def answer_question(
        self,
        *,
        tenant_id: uuid.UUID,
        project_id: uuid.UUID,
        question_id: uuid.UUID,
        answer: Any,
        actor_user_id: uuid.UUID,
    ) -> GapQuestionDTO:
        _ = actor_user_id
        with tenant_session(self._require_factory(), tenant_id) as session:
            self._get_project_row(session, project_id)
            question = session.scalar(
                select(GapQuestionORM).where(
                    GapQuestionORM.project_id == project_id,
                    GapQuestionORM.id == question_id,
                )
            )
            if question is None:
                raise NotFoundError(f"Question {question_id} not found in project {project_id}")

            model_svc = ModelService(session)
            target_version: ModelVersionORM | None = None
            if question.version_id is not None:
                target_version = session.scalar(
                    select(ModelVersionORM).where(ModelVersionORM.id == question.version_id)
                )
            if target_version is None:
                target_version = session.scalar(
                    select(ModelVersionORM)
                    .where(ModelVersionORM.project_id == project_id)
                    .order_by(ModelVersionORM.created_at.desc())
                    .limit(1)
                )
            if target_version is None or target_version.is_confirmed:
                parent_id = target_version.id if target_version is not None else None
                target_version = model_svc.create_version(
                    project_id=project_id, parent_id=parent_id, label="human-answers"
                )

            searched = [f"question:{question.id}"] if answer is False else None
            upsert_res = model_svc.upsert_fact(
                version_id=target_version.id,
                subject_kind=question.subject_kind,
                subject_id=question.subject_id or project_id,
                key=question.maps_to_fact_key,
                value=answer,
                source_type=SourceType.HUMAN,
                confidence=1.0,
                status=FactStatus.CONFIRMED,
                evidence=[EvidenceInput(kind="answer", ref=f"question:{question.id}")],
                searched=searched,
                layer=_layer_for_fact_key(question.maps_to_fact_key),
                extractor="gap_questionnaire",
                extractor_version="v1",
                lock=True,
            )
            model_svc.refresh_completeness(version_id=target_version.id)

            question.version_id = target_version.id
            question.status = "answered"
            question.answer_value = answer
            question.fact_id = upsert_res.fact.id
            question.answered_at = dt.datetime.now(dt.UTC)
            session.flush()
            dto = GapQuestionDTO(
                id=question.id,
                project_id=question.project_id,
                version_id=question.version_id,
                question_text=question.question_text,
                answer_type=question.answer_type,
                choices=list(question.choices),
                maps_to_fact_key=question.maps_to_fact_key,
                subject_kind=question.subject_kind,
                subject_id=question.subject_id,
                status=question.status,
                answer_value=question.answer_value,
                fact_id=question.fact_id,
                created_at=question.created_at,
                answered_at=question.answered_at,
            )
            session.commit()
            return dto

    def list_assumptions(
        self,
        *,
        tenant_id: uuid.UUID,
        project_id: uuid.UUID,
        version_id: uuid.UUID | None = None,
    ) -> list[AssumptionDTO]:
        with tenant_session(self._require_factory(), tenant_id) as session:
            self._get_project_row(session, project_id)
            target_vid = version_id
            if target_vid is None:
                latest = session.scalar(
                    select(ModelVersionORM)
                    .where(ModelVersionORM.project_id == project_id)
                    .order_by(ModelVersionORM.created_at.desc())
                    .limit(1)
                )
                if latest is None:
                    return []
                target_vid = latest.id

            stmt = (
                select(AssumptionORM, FactORM)
                .join(FactORM, AssumptionORM.fact_id == FactORM.id)
                .join(ModelVersionORM, AssumptionORM.version_id == ModelVersionORM.id)
                .where(
                    ModelVersionORM.project_id == project_id,
                    AssumptionORM.version_id == target_vid,
                )
                .order_by(AssumptionORM.id.asc())
            )
            rows = session.execute(stmt).all()
            return [
                AssumptionDTO(
                    id=a.id,
                    version_id=a.version_id,
                    fact_id=a.fact_id,
                    key=f.key,
                    value=f.value,
                    confidence=float(f.confidence),
                    status=f.status,
                    source_type=f.source_type,
                    reason=a.reason,
                    confirmed_by=a.confirmed_by,
                    confirmed_at=a.confirmed_at,
                )
                for a, f in rows
            ]

    def confirm_assumption(
        self,
        *,
        tenant_id: uuid.UUID,
        project_id: uuid.UUID,
        assumption_id: uuid.UUID,
        actor_user_id: uuid.UUID,
    ) -> AssumptionDTO:
        with tenant_session(self._require_factory(), tenant_id) as session:
            self._get_project_row(session, project_id)
            row = session.execute(
                select(AssumptionORM, FactORM, ModelVersionORM)
                .join(FactORM, AssumptionORM.fact_id == FactORM.id)
                .join(ModelVersionORM, AssumptionORM.version_id == ModelVersionORM.id)
                .where(
                    ModelVersionORM.project_id == project_id,
                    AssumptionORM.id == assumption_id,
                )
            ).first()
            if row is None:
                raise NotFoundError(f"Assumption {assumption_id} not found in project {project_id}")

            assumption, fact, version = row
            if version.is_confirmed:
                raise ConflictError(
                    f"Model version {version.id} is already confirmed and immutable"
                )

            session.add(
                EvidenceORM(
                    id=uuid7(),
                    tenant_id=tenant_id,
                    owner_kind="fact",
                    owner_id=fact.id,
                    kind="answer",
                    ref=f"assumption:{assumption.id}",
                )
            )
            fact.source_type = SourceType.HUMAN
            fact.status = FactStatus.CONFIRMED
            fact.confidence = 1.0
            fact.band = confidence_band_for(1.0)
            fact.locked = True
            if fact.value is False and not fact.searched:
                fact.searched = [f"assumption:{assumption.id}"]

            assumption.confirmed_by = actor_user_id
            assumption.confirmed_at = dt.datetime.now(dt.UTC)
            session.flush()
            ModelService(session).refresh_completeness(version_id=version.id)
            dto = AssumptionDTO(
                id=assumption.id,
                version_id=assumption.version_id,
                fact_id=assumption.fact_id,
                key=fact.key,
                value=fact.value,
                confidence=float(fact.confidence),
                status=fact.status,
                source_type=fact.source_type,
                reason=assumption.reason,
                confirmed_by=assumption.confirmed_by,
                confirmed_at=assumption.confirmed_at,
            )
            session.commit()
            return dto

    def get_environment_profile(
        self,
        *,
        tenant_id: uuid.UUID,
        version_id: uuid.UUID,
    ) -> EnvironmentProfileDTO:
        """Assemble the standalone FR-E-1 Environment Profile for a model version."""
        with tenant_session(self._require_factory(), tenant_id) as session:
            return load_environment_profile_for_version(
                session=session,
                version_id=version_id,
            )

    def get_rule_pack_pin(
        self,
        *,
        tenant_id: uuid.UUID,
        project_id: uuid.UUID,
    ) -> RulePackPinDTO:
        """Return project's pinned rule pack hash and pack version map (`FR-K-3`)."""
        with tenant_session(self._require_factory(), tenant_id) as session:
            row = self._get_project_row(session, project_id)
            pin_cfg = dict(row.settings.get("rule_pack_pin") or {}) if row.settings else {}
            raw_hash = pin_cfg.get("pinned_combined_hash")
            raw_packs = pin_cfg.get("pinned_packs")
            return RulePackPinDTO(
                project_id=row.id,
                pinned_combined_hash=str(raw_hash) if raw_hash else None,
                pinned_packs={str(k): str(v) for k, v in raw_packs.items()}
                if isinstance(raw_packs, dict)
                else {},
            )

    def set_rule_pack_pin(
        self,
        *,
        tenant_id: uuid.UUID,
        project_id: uuid.UUID,
        pinned_combined_hash: str | None,
        pinned_packs: dict[str, str],
    ) -> RulePackPinDTO:
        """Pin rule pack combined hash and/or per-pack versions on project (`FR-K-3`)."""
        clean_hash = (
            pinned_combined_hash.strip()
            if isinstance(pinned_combined_hash, str) and pinned_combined_hash.strip()
            else None
        )
        clean_packs = {
            str(k).strip(): str(v).strip()
            for k, v in pinned_packs.items()
            if str(k).strip() and str(v).strip()
        }
        with tenant_session(self._require_factory(), tenant_id) as session:
            row = self._get_project_row(session, project_id)
            updated = dict(row.settings or {})
            updated["rule_pack_pin"] = {
                "pinned_combined_hash": clean_hash,
                "pinned_packs": clean_packs,
            }
            row.settings = updated
            session.commit()
            return RulePackPinDTO(
                project_id=row.id,
                pinned_combined_hash=clean_hash,
                pinned_packs=clean_packs,
            )
