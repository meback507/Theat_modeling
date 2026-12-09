"""Application service managing exports, reports, diagrams & test bundles (FR-O-1..6, FR-T-8).

Requirements: FR-O-1, FR-O-2, FR-O-3, FR-O-4, FR-O-5, FR-O-6, FR-O-9, FR-T-8, FR-A-5, FR-A-6.
"""

from __future__ import annotations

import datetime as dt
import uuid
from typing import Any

from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, sessionmaker

from tmp.core.common.capabilities import compute_rules_only_capabilities
from tmp.core.common.config import AppSettings
from tmp.core.common.db import require_tenant_id, tenant_session
from tmp.core.common.exceptions import NotFoundError, ServiceUnavailableError, ValidationError
from tmp.core.common.ids import uuid7
from tmp.core.common.storage import ArtifactStore
from tmp.core.llm.gateway import LLMGateway
from tmp.core.llm.providers import LLMProvider
from tmp.core.model.enums import Layer, VerificationState
from tmp.core.model.orm import (
    AssumptionORM,
    ControlAppliedORM,
    EdgeORM,
    EvidenceORM,
    ExportORM,
    FactORM,
    ModelVersionORM,
    NodeORM,
    ProjectORM,
    TestCaseORM,
    ThreatORM,
    ThreatTagORM,
    ThreatTargetORM,
)
from tmp.core.model.platform_settings import (
    BRANDING_SETTINGS_KEY,
    ReportBrandingSettingsPayload,
    load_effective_llm_settings,
)
from tmp.core.model.repos_identity import PlatformRepository
from tmp.outputs.dfd import (
    DfdEdgeInput,
    DfdGraphInput,
    DfdNodeInput,
    render_drawio_dfd,
    render_mermaid_dfd,
    render_svg_dfd,
)
from tmp.outputs.exporters import (
    ExportBundleMetadata,
    ExportThreatRow,
    render_export_bytes,
)
from tmp.outputs.otm import OtmGraphInput, OtmThreatInput, render_otm_export
from tmp.outputs.reports import (
    AssumptionSummaryRow,
    CoverageLayerEntry,
    ReportBranding,
    ReportBundle,
    generate_report_summary_with_gateway,
    render_docx_report,
    render_pdf_report,
    render_rich_markdown_report,
)
from tmp.outputs.req_tests import (
    VersionReqTestsResult,
    generate_requirements_and_tests_for_version,
    render_test_case_zip_export,
)
from tmp.outputs.sarif import render_sarif_export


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


def _build_coverage_entries(
    *,
    completeness: dict[str, Any],
    coverage_report: dict[str, Any],
    threats: list[ThreatORM],
) -> list[CoverageLayerEntry]:
    comp_layers = completeness.get("layers") if isinstance(completeness.get("layers"), dict) else {}
    lm = (
        coverage_report.get("layer_matrix")
        if isinstance(coverage_report.get("layer_matrix"), dict)
        else {}
    )
    lm_cells: dict[str, dict[str, Any]] = {}
    if isinstance(lm, dict):
        for c in lm.get("layers") or []:
            if isinstance(c, dict) and c.get("layer"):
                lm_cells[str(c["layer"])] = c
    threats_by_layer: dict[Layer, int] = {}
    for th in threats:
        threats_by_layer[th.layer] = threats_by_layer.get(th.layer, 0) + 1

    entries: list[CoverageLayerEntry] = []
    for layer in Layer:
        t_cnt = threats_by_layer.get(layer, 0)
        c_entry = comp_layers.get(layer.value) if isinstance(comp_layers, dict) else None
        ev_cnt = int(c_entry.get("evidence_count", 0) or 0) if isinstance(c_entry, dict) else 0
        c_score = float(c_entry.get("score", 0.0) or 0.0) if isinstance(c_entry, dict) else 0.0
        lm_entry = lm_cells.get(layer.value)
        lm_status = str(lm_entry.get("status") or "") if isinstance(lm_entry, dict) else ""

        if lm_status in {"covered", "partial", "not_assessed"}:
            status = lm_status
        elif c_score >= 0.7 or (ev_cnt > 0 and t_cnt > 0):
            status = "covered"
        elif ev_cnt > 0 or t_cnt > 0 or c_score > 0.0:
            status = "partial"
        else:
            status = "not_assessed"

        entries.append(
            CoverageLayerEntry(
                layer=layer,
                status=status,
                threat_count=t_cnt,
                evidence_count=ev_cnt,
            )
        )
    return entries


def _export_filename(version_id: uuid.UUID, fmt: str, ext: str) -> str:
    if fmt == "otm":
        return f"threat-model-{version_id}.{ext}"
    if fmt in {"mermaid", "svg", "drawio"}:
        return f"dfd-{version_id}.{ext}"
    if fmt in {"pdf", "docx"}:
        return f"threat-report-{version_id}.{ext}"
    if fmt == "sarif":
        return f"threats-{version_id}.{ext}"
    if fmt == "tests":
        return f"test-cases-{version_id}.{ext}"
    return f"threat-register-{version_id}.{ext}"


class OutputsService:
    """Service generating and serving versioned register, diagram, report & test exports."""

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

    def generate_req_tests(
        self,
        *,
        tenant_id: uuid.UUID,
        version_id: uuid.UUID,
        provider: LLMProvider | None = None,
    ) -> VersionReqTestsResult:
        """Generate requirements & test cases for all threats in a version (FR-T-8)."""
        with tenant_session(self._require_factory(), tenant_id) as session:
            version = session.scalar(
                select(ModelVersionORM).where(ModelVersionORM.id == version_id)
            )
            if version is None:
                raise NotFoundError(f"Model version {version_id} was not found")

            eff_settings, db_llm_cfg = load_effective_llm_settings(session, self._settings)
            rules_cap = compute_rules_only_capabilities(
                eff_settings,
                db_llm_config=db_llm_cfg,
                provider_override=provider,
            )
            gw = (
                LLMGateway(settings=eff_settings, provider=provider)
                if not rules_cap.rules_only_mode
                else None
            )
            res = generate_requirements_and_tests_for_version(
                session=session,
                tenant_id=tenant_id,
                version_id=version.id,
                project_id=version.project_id,
                run_id=version.run_id,
                gateway=gw,
            )
            session.commit()
            return res

    def create_export(
        self,
        *,
        tenant_id: uuid.UUID,
        version_id: uuid.UUID,
        fmt: str,
        options: dict[str, object] | None = None,
        idempotency_key: str | None = None,
        actor_user_id: uuid.UUID | None = None,
        provider: LLMProvider | None = None,
    ) -> ExportJobDTO:
        """Render and persist an export artifact idempotently for a version (FR-O-1..6, FR-O-9)."""
        clean_fmt = fmt.strip().lower()
        clean_idem = (
            idempotency_key.strip() if idempotency_key and idempotency_key.strip() else None
        )
        opts = dict(options or {})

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

            if clean_fmt in {"csv", "json"}:
                payload_bytes, media_type, ext = render_export_bytes(
                    fmt=clean_fmt,
                    meta=meta,
                    rows=export_rows,
                )
            elif clean_fmt == "sarif":
                payload_bytes, media_type, ext = render_sarif_export(meta, export_rows)
            elif clean_fmt in {"md", "docx", "pdf"}:
                cov_entries = _build_coverage_entries(
                    completeness=dict(version.completeness or {}),
                    coverage_report=dict(version.coverage_report or {}),
                    threats=threats,
                )
                asm_rows = list(
                    session.scalars(
                        select(AssumptionORM).where(AssumptionORM.version_id == version.id)
                    ).all()
                )
                asm_summaries = [
                    AssumptionSummaryRow(
                        text=a.reason,
                        status="confirmed" if a.confirmed_at is not None else "proposed",
                    )
                    for a in asm_rows
                ]
                eff_settings, db_llm_cfg = load_effective_llm_settings(session, self._settings)
                rules_cap = compute_rules_only_capabilities(
                    eff_settings,
                    db_llm_config=db_llm_cfg,
                    provider_override=provider,
                )
                use_llm_sum = (
                    bool(opts.get("use_llm_summary", True)) and not rules_cap.rules_only_mode
                )
                gw = LLMGateway(settings=eff_settings, provider=provider) if use_llm_sum else None
                summary = generate_report_summary_with_gateway(
                    meta=meta,
                    rows=export_rows,
                    coverage_layers=cov_entries,
                    assumptions=asm_summaries,
                    gateway=gw,
                    run_id=version.run_id,
                    session=session,
                )
                brand_row = PlatformRepository(session).get_setting(BRANDING_SETTINGS_KEY)
                branding: ReportBranding | None = None
                if brand_row is not None and isinstance(brand_row.value, dict):
                    brand_cfg = ReportBrandingSettingsPayload.model_validate(brand_row.value)
                    branding = ReportBranding(**brand_cfg.model_dump())
                bundle = ReportBundle(
                    meta=meta,
                    summary=summary,
                    coverage_layers=cov_entries,
                    assumptions=asm_summaries,
                    threats=export_rows,
                    branding=branding,
                )
                if clean_fmt == "md":
                    payload_bytes, media_type, ext = render_rich_markdown_report(bundle)
                elif clean_fmt == "docx":
                    payload_bytes, media_type, ext = render_docx_report(bundle)
                else:
                    payload_bytes, media_type, ext = render_pdf_report(bundle)
            elif clean_fmt in {"otm", "mermaid", "svg", "drawio"}:
                node_rows = list(
                    session.scalars(select(NodeORM).where(NodeORM.version_id == version.id)).all()
                )
                edge_rows = list(
                    session.scalars(select(EdgeORM).where(EdgeORM.version_id == version.id)).all()
                )
                fact_rows = list(
                    session.scalars(select(FactORM).where(FactORM.version_id == version.id)).all()
                )
                node_by_id = {n.id: n for n in node_rows}
                edge_by_id = {e.id: e for e in edge_rows}

                threat_counts: dict[uuid.UUID, int] = {}
                target_keys_by_t: dict[uuid.UUID, list[str]] = {}
                if threat_ids:
                    for tgt in session.scalars(
                        select(ThreatTargetORM).where(ThreatTargetORM.threat_id.in_(threat_ids))
                    ).all():
                        if tgt.target_kind == "node":
                            threat_counts[tgt.target_id] = threat_counts.get(tgt.target_id, 0) + 1
                            n_obj = node_by_id.get(tgt.target_id)
                            if n_obj is not None:
                                target_keys_by_t.setdefault(tgt.threat_id, []).append(
                                    n_obj.stable_key
                                )
                        elif tgt.target_kind == "edge":
                            e_obj = edge_by_id.get(tgt.target_id)
                            if e_obj is not None:
                                target_keys_by_t.setdefault(tgt.threat_id, []).append(
                                    e_obj.stable_key
                                )

                node_evs: dict[uuid.UUID, list[str]] = {}
                edge_evs: dict[uuid.UUID, list[str]] = {}
                if node_rows or edge_rows:
                    owner_ids = [n.id for n in node_rows] + [e.id for e in edge_rows]
                    for ev in session.scalars(
                        select(EvidenceORM).where(
                            EvidenceORM.owner_kind.in_(["node", "edge"]),
                            EvidenceORM.owner_id.in_(owner_ids),
                        )
                    ).all():
                        ref_txt = f"{ev.kind}:{ev.ref}"
                        if ev.owner_kind == "node":
                            node_evs.setdefault(ev.owner_id, []).append(ref_txt)
                        else:
                            edge_evs.setdefault(ev.owner_id, []).append(ref_txt)

                node_facts: dict[uuid.UUID, list[dict[str, Any]]] = {}
                edge_facts: dict[uuid.UUID, list[dict[str, Any]]] = {}
                for f in fact_rows:
                    f_dict = {
                        "key": f.key,
                        "value": f.value,
                        "status": f.status.value,
                        "confidence": float(f.confidence),
                        "source_type": f.source_type.value,
                    }
                    if f.subject_kind == "node":
                        node_facts.setdefault(f.subject_id, []).append(f_dict)
                    elif f.subject_kind == "edge":
                        edge_facts.setdefault(f.subject_id, []).append(f_dict)

                dfd_graph = DfdGraphInput(
                    nodes=[
                        DfdNodeInput(
                            id=n.id,
                            stable_key=n.stable_key,
                            node_type=n.type,
                            name=n.name,
                            parent_node_id=n.parent_node_id,
                            layer=n.layer,
                            attrs=dict(n.attrs or {}),
                            content_hash=n.content_hash,
                            threat_count=threat_counts.get(n.id, 0),
                            evidence_refs=node_evs.get(n.id, []),
                            facts=node_facts.get(n.id, []),
                        )
                        for n in node_rows
                    ],
                    edges=[
                        DfdEdgeInput(
                            stable_key=e.stable_key,
                            edge_type=e.type,
                            src_stable_key=node_by_id[e.src_node_id].stable_key,
                            dst_stable_key=node_by_id[e.dst_node_id].stable_key,
                            attrs=dict(e.attrs or {}),
                            content_hash=e.content_hash,
                            evidence_refs=edge_evs.get(e.id, []),
                            facts=edge_facts.get(e.id, []),
                        )
                        for e in edge_rows
                        if e.src_node_id in node_by_id and e.dst_node_id in node_by_id
                    ],
                )
                if clean_fmt == "otm":
                    otm_threats = [
                        OtmThreatInput.from_row(
                            row,
                            target_keys=target_keys_by_t.get(th.id, []),
                            weakness_class=th.weakness_class,
                        )
                        for th, row in zip(threats, export_rows, strict=True)
                    ]
                    payload_bytes, media_type, ext = render_otm_export(
                        OtmGraphInput(meta=meta, graph=dfd_graph, threats=otm_threats),
                        otm_format=str(opts.get("otm_format", "yaml")),
                    )
                elif clean_fmt == "mermaid":
                    payload_bytes, media_type, ext = render_mermaid_dfd(meta=meta, graph=dfd_graph)
                elif clean_fmt == "svg":
                    payload_bytes, media_type, ext = render_svg_dfd(meta=meta, graph=dfd_graph)
                else:
                    payload_bytes, media_type, ext = render_drawio_dfd(meta=meta, graph=dfd_graph)
            elif clean_fmt == "tests":
                tc_rows = (
                    list(
                        session.scalars(
                            select(TestCaseORM)
                            .where(TestCaseORM.threat_id.in_(threat_ids))
                            .order_by(TestCaseORM.id.asc())
                        ).all()
                    )
                    if threat_ids
                    else []
                )
                if not tc_rows and threat_ids and bool(opts.get("auto_generate", True)):
                    generate_requirements_and_tests_for_version(
                        session=session,
                        tenant_id=tid,
                        version_id=version.id,
                        project_id=project.id,
                        run_id=version.run_id,
                        gateway=None,
                    )
                    tc_rows = list(
                        session.scalars(
                            select(TestCaseORM)
                            .where(TestCaseORM.threat_id.in_(threat_ids))
                            .order_by(TestCaseORM.id.asc())
                        ).all()
                    )
                tkey_by_id = {th.id: th.threat_key for th in threats}
                payload_bytes, media_type, ext = render_test_case_zip_export(
                    meta=meta,
                    threat_key_by_id=tkey_by_id,
                    test_cases=[
                        (tc.threat_id, tc.kind, tc.title, dict(tc.spec or {})) for tc in tc_rows
                    ],
                )
            else:
                raise ValidationError(
                    f"Unsupported or unimplemented export format '{fmt}' "
                    "(use csv, json, md, otm, sarif, mermaid, svg, drawio, pdf, docx, tests)"
                )

            stored = self._artifact_store.put_bytes(tenant_id=tid, content=payload_bytes)
            export_id = uuid7()
            now = dt.datetime.now(dt.UTC)
            filename = _export_filename(version.id, clean_fmt, ext)

            exp_row = ExportORM(
                id=export_id,
                tenant_id=tid,
                project_id=project.id,
                version_id=version.id,
                run_id=version.run_id,
                format=clean_fmt,
                status="completed",
                options=opts,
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
