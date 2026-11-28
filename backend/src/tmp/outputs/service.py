"""Application service managing threat register exports & downloads (FR-O-1, FR-O-9).

Requirements: FR-O-1, FR-O-9, FR-A-5, FR-A-6.
"""

from __future__ import annotations

import datetime as dt
import uuid

from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, sessionmaker

from tmp.core.common.config import AppSettings
from tmp.core.common.db import require_tenant_id, tenant_session
from tmp.core.common.exceptions import NotFoundError, ServiceUnavailableError, ValidationError
from tmp.core.common.ids import uuid7
from tmp.core.common.storage import ArtifactStore
from tmp.core.model.enums import VerificationState
from tmp.core.model.orm import (
    ControlAppliedORM,
    EvidenceORM,
    ExportORM,
    ModelVersionORM,
    ProjectORM,
    ThreatORM,
    ThreatTagORM,
)
from tmp.outputs.exporters import (
    ExportBundleMetadata,
    ExportThreatRow,
    render_export_bytes,
)


class ExportJobDTO(BaseModel):
    job_id: uuid.UUID
    status_url: str
    status: str
    format: str


class ExportStatusDTO(BaseModel):
    id: uuid.UUID
    project_id: uuid.UUID
    version_id: uuid.UUID
    run_id: uuid.UUID | None = None
    format: str
    status: str
    filename: str
    media_type: str
    sha256: str
    size_bytes: int
    download_url: str
    created_at: dt.datetime
    completed_at: dt.datetime | None = None


class ExportDownloadDTO(BaseModel):
    export_id: uuid.UUID
    project_id: uuid.UUID
    version_id: uuid.UUID
    format: str
    filename: str
    media_type: str
    content: bytes


def _extract_completeness_summary(comp: dict[str, object]) -> tuple[float, int, int]:
    raw_layers = comp.get("layers")
    raw_assessed = comp.get("assessed_layers")
    assessed = (
        int(raw_assessed)
        if isinstance(raw_assessed, (int, float)) and not isinstance(raw_assessed, bool)
        else 0
    )
    if isinstance(raw_layers, dict) and raw_layers:
        total_layers = len(raw_layers)
        scores = [
            float(entry.get("score", 0.0) or 0.0)
            for entry in raw_layers.values()
            if isinstance(entry, dict)
        ]
        avg_score = round(sum(scores) / max(1, len(scores)), 4) if scores else 0.0
        return avg_score, assessed, total_layers
    total_layers = 9
    return round(min(1.0, assessed / total_layers), 4), assessed, total_layers


class OutputsService:
    """Service generating and serving versioned register exports stored in ArtifactStore."""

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
            raise ServiceUnavailableError("Database session factory is not configured")
        return self._session_factory

    def create_export(
        self,
        *,
        tenant_id: uuid.UUID,
        version_id: uuid.UUID,
        fmt: str,
        options: dict[str, object] | None = None,
        idempotency_key: str | None = None,
        actor_user_id: uuid.UUID | None = None,
    ) -> ExportJobDTO:
        """Render and persist an export artifact idempotently for a version (FR-O-1, FR-O-9)."""
        clean_fmt = fmt.strip().lower()
        clean_idem = (
            idempotency_key.strip() if idempotency_key and idempotency_key.strip() else None
        )

        with tenant_session(self._require_factory(), tenant_id) as session:
            tid = require_tenant_id(session)
            if clean_idem is not None:
                existing = session.scalar(
                    select(ExportORM).where(
                        ExportORM.version_id == version_id,
                        ExportORM.idempotency_key == clean_idem,
                    )
                )
                if existing is not None:
                    return ExportJobDTO(
                        job_id=existing.id,
                        status_url=f"/api/v1/exports/{existing.id}",
                        status=existing.status,
                        format=existing.format,
                    )

            version = session.scalar(
                select(ModelVersionORM).where(ModelVersionORM.id == version_id)
            )
            if version is None:
                raise NotFoundError(f"Model version {version_id} was not found")

            project = session.scalar(select(ProjectORM).where(ProjectORM.id == version.project_id))
            if project is None:
                raise NotFoundError(f"Project {version.project_id} was not found")

            threats = list(
                session.scalars(
                    select(ThreatORM)
                    .where(ThreatORM.version_id == version.id)
                    .order_by(ThreatORM.risk_score.desc().nulls_last(), ThreatORM.threat_key.asc())
                ).all()
            )
            threat_ids = [t.id for t in threats]
            tags_by_t: dict[uuid.UUID, list[str]] = {}
            ctrls_by_t: dict[uuid.UUID, list[str]] = {}
            evs_by_t: dict[uuid.UUID, list[str]] = {}
            if threat_ids:
                for tag_row in session.scalars(
                    select(ThreatTagORM).where(ThreatTagORM.threat_id.in_(threat_ids))
                ).all():
                    tags_by_t.setdefault(tag_row.threat_id, []).append(
                        f"{tag_row.scheme}:{tag_row.code}"
                    )
                for ctrl_row in session.scalars(
                    select(ControlAppliedORM).where(ControlAppliedORM.threat_id.in_(threat_ids))
                ).all():
                    ctrls_by_t.setdefault(ctrl_row.threat_id, []).append(
                        f"{ctrl_row.control_id}:{ctrl_row.status or 'proposed'}"
                    )
                for ev_row in session.scalars(
                    select(EvidenceORM).where(
                        EvidenceORM.owner_kind == "threat",
                        EvidenceORM.owner_id.in_(threat_ids),
                    )
                ).all():
                    rng = ""
                    if isinstance(ev_row.range, dict) and "start_line" in ev_row.range:
                        s = ev_row.range.get("start_line")
                        e = ev_row.range.get("end_line", s)
                        rng = f":{s}-{e}"
                    evs_by_t.setdefault(ev_row.owner_id, []).append(
                        f"{ev_row.kind}:{ev_row.ref}{rng}"
                    )

            export_rows: list[ExportThreatRow] = []
            confs: list[float] = []
            ver_cnt = 0
            plaus_cnt = 0
            needs_cnt = 0
            any_unconfirmed = not version.is_confirmed
            for th in threats:
                conf_val = float(th.confidence)
                confs.append(conf_val)
                if th.unconfirmed_model:
                    any_unconfirmed = True
                if th.verification == VerificationState.VERIFIED:
                    ver_cnt += 1
                elif th.verification == VerificationState.PLAUSIBLE:
                    plaus_cnt += 1
                else:
                    needs_cnt += 1
                export_rows.append(
                    ExportThreatRow(
                        threat_key=th.threat_key,
                        title=th.title,
                        scenario=th.scenario,
                        layer=th.layer,
                        state=th.state,
                        verification=th.verification,
                        confidence=conf_val,
                        risk_score=float(th.risk_score) if th.risk_score is not None else None,
                        risk_level=th.risk_level,
                        residual_risk=th.residual_risk,
                        unconfirmed_model=th.unconfirmed_model,
                        controls=sorted(ctrls_by_t.get(th.id, ())),
                        tags=sorted(tags_by_t.get(th.id, ())),
                        evidence_refs=evs_by_t.get(th.id, []),
                        assignee=th.assignee,
                        due_date=th.due_date,
                    )
                )

            comp_score, assessed_layers, total_layers = _extract_completeness_summary(
                dict(version.completeness or {})
            )
            meta = ExportBundleMetadata(
                project_id=project.id,
                project_name=project.name,
                version_id=version.id,
                version_label=version.label,
                run_id=version.run_id,
                is_confirmed=version.is_confirmed,
                unconfirmed_model=any_unconfirmed,
                completeness_score=comp_score,
                assessed_layers=assessed_layers,
                total_layers=total_layers,
                min_confidence=round(min(confs), 2) if confs else None,
                avg_confidence=round(sum(confs) / len(confs), 2) if confs else None,
                max_confidence=round(max(confs), 2) if confs else None,
                verified_count=ver_cnt,
                plausible_count=plaus_cnt,
                needs_info_count=needs_cnt,
            )

            payload_bytes, media_type, ext = render_export_bytes(
                fmt=clean_fmt,
                meta=meta,
                rows=export_rows,
            )
            stored = self._artifact_store.put_bytes(tenant_id=tid, content=payload_bytes)
            export_id = uuid7()
            now = dt.datetime.now(dt.UTC)
            filename = f"threat-register-{version.id}.{ext}"

            exp_row = ExportORM(
                id=export_id,
                tenant_id=tid,
                project_id=project.id,
                version_id=version.id,
                run_id=version.run_id,
                format=clean_fmt,
                status="completed",
                options=dict(options or {}),
                filename=filename,
                media_type=media_type,
                sha256=stored.sha256,
                size_bytes=stored.size_bytes,
                storage_uri=stored.storage_uri,
                idempotency_key=clean_idem,
                created_by=actor_user_id,
                created_at=now,
                completed_at=now,
            )
            session.add(exp_row)
            try:
                session.commit()
            except IntegrityError:
                session.rollback()
                if clean_idem is not None:
                    replay = session.scalar(
                        select(ExportORM).where(
                            ExportORM.version_id == version_id,
                            ExportORM.idempotency_key == clean_idem,
                        )
                    )
                    if replay is not None:
                        return ExportJobDTO(
                            job_id=replay.id,
                            status_url=f"/api/v1/exports/{replay.id}",
                            status=replay.status,
                            format=replay.format,
                        )
                raise

            return ExportJobDTO(
                job_id=exp_row.id,
                status_url=f"/api/v1/exports/{exp_row.id}",
                status=exp_row.status,
                format=exp_row.format,
            )

    def get_export(self, *, tenant_id: uuid.UUID, export_id: uuid.UUID) -> ExportStatusDTO:
        """Return export status metadata and download URL (`08-API-SPEC.md` §7)."""
        with tenant_session(self._require_factory(), tenant_id) as session:
            row = session.scalar(select(ExportORM).where(ExportORM.id == export_id))
            if row is None:
                raise NotFoundError(f"Export {export_id} was not found")
            return ExportStatusDTO(
                id=row.id,
                project_id=row.project_id,
                version_id=row.version_id,
                run_id=row.run_id,
                format=row.format,
                status=row.status,
                filename=row.filename,
                media_type=row.media_type,
                sha256=row.sha256,
                size_bytes=row.size_bytes,
                download_url=f"/api/v1/exports/{row.id}/download",
                created_at=row.created_at,
                completed_at=row.completed_at,
            )

    def download_export(self, *, tenant_id: uuid.UUID, export_id: uuid.UUID) -> ExportDownloadDTO:
        """Read stored export artifact bytes cleanly from ArtifactStore."""
        with tenant_session(self._require_factory(), tenant_id) as session:
            row = session.scalar(select(ExportORM).where(ExportORM.id == export_id))
            if row is None:
                raise NotFoundError(f"Export {export_id} was not found")
            if not self._artifact_store.exists(row.storage_uri):
                raise ValidationError(f"Export artifact blob missing for {export_id}")
            content = self._artifact_store.get_bytes(row.storage_uri)
            return ExportDownloadDTO(
                export_id=row.id,
                project_id=row.project_id,
                version_id=row.version_id,
                format=row.format,
                filename=row.filename,
                media_type=row.media_type,
                content=content,
            )
