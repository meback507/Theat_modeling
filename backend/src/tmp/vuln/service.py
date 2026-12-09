"""Application service for isolated Vulnerability Context operations (FR-X-1..3).

Operates strictly against `vuln_*` tables via `VulnRepository` and read-only
storage; never writes to canonical model tables (FR-X-14).
"""

from __future__ import annotations

import datetime as dt
import json
import uuid
from collections.abc import Callable
from contextlib import AbstractContextManager
from typing import Any

from sqlalchemy.orm import Session, sessionmaker

from tmp.core.common.capabilities import compute_rules_only_capabilities, merge_llm_settings
from tmp.core.common.config import AppSettings
from tmp.core.common.db import require_tenant_id, tenant_session
from tmp.core.common.exceptions import (
    ConflictError,
    ForbiddenError,
    NotFoundError,
    ServiceUnavailableError,
    ValidationError,
)
from tmp.core.common.ids import uuid7
from tmp.core.common.storage import ArtifactStore
from tmp.core.llm.gateway import LLMGateway
from tmp.core.llm.providers import LLMProvider
from tmp.core.model.enums import Role, Severity
from tmp.core.model.snapshots import read_model_version_snapshot
from tmp.vuln.assessor import (
    ExploitIntelRecord,
    compute_deterministic_tier,
    draft_tier_explanation,
    evaluate_finding_factors,
    extract_cves_from_findings,
)
from tmp.vuln.dedupe import assign_root_cause_keys, code_group_prefix_and_line
from tmp.vuln.exports import (
    VulnExportGroupInput,
    VulnExportSnapshotInput,
    render_vuln_export,
)
from tmp.vuln.guard import (
    TIER_ORDER,
    VALID_TIERS,
    VerifiedControlRecord,
    canonicalize_attack_class,
    validate_control_effectiveness_item,
    validate_downgrade_proposal,
)
from tmp.vuln.intel import parse_epss_payload, parse_kev_payload
from tmp.vuln.mapper import SnapshotNodeCandidate, extract_snapshot_nodes, resolve_group_mapping
from tmp.vuln.models import (
    NormalizedFinding,
    ParsedFindingsFile,
    VulnAssessmentDTO,
    VulnAssessmentListPageDTO,
    VulnControlEffectivenessDTO,
    VulnControlEffectivenessListDTO,
    VulnDecisionDTO,
    VulnExportFileDTO,
    VulnFindingDTO,
    VulnGroupDetailDTO,
    VulnGroupListPageDTO,
    VulnGroupSummaryDTO,
    VulnImportBatchResultDTO,
    VulnImportDTO,
    VulnImportListPageDTO,
    VulnIntelUploadDTO,
    VulnSnapshotDTO,
    VulnSnapshotListPageDTO,
)
from tmp.vuln.orm import (
    VulnAssessmentORM,
    VulnControlEffectivenessORM,
    VulnDecisionORM,
    VulnFindingORM,
    VulnGroupORM,
    VulnImportORM,
    VulnSnapshotORM,
)
from tmp.vuln.parsers import parse_findings_file
from tmp.vuln.repositories import VulnRepository
from tmp.vuln.snapshots import build_none_snapshot, compute_snapshot_hash, parse_otm_snapshot

_SEV_RANK: dict[Severity, int] = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


def _highest_severity(findings: list[VulnFindingORM]) -> Severity:
    best = Severity.INFO
    for f in findings:
        if f.severity is not None and _SEV_RANK[f.severity] > _SEV_RANK[best]:
            best = f.severity
    return best


def _decode_cursor(cursor: str | None) -> int:
    if not cursor or not cursor.strip():
        return 0
    try:
        offset = int(cursor.strip())
    except ValueError as exc:
        raise ValidationError("Invalid pagination cursor") from exc
    if offset < 0:
        raise ValidationError("Invalid negative pagination cursor")
    return offset


def _import_to_dto(row: VulnImportORM) -> VulnImportDTO:
    counts = dict(row.counts or {})
    return VulnImportDTO(
        id=row.id,
        tenant_id=row.tenant_id,
        snapshot_id=row.snapshot_id,
        filename=str(counts.get("filename") or f"{row.tool or 'scan'}.{row.format or 'json'}"),
        tool=str(row.tool or "unknown"),
        format=str(row.format or "unknown"),
        sha256=row.sha256,
        storage_uri=row.storage_uri,
        counts=counts,
        imported_by=row.imported_by,
        imported_at=row.imported_at,
    )


def _finding_to_dto(row: VulnFindingORM) -> VulnFindingDTO:
    raw = dict(row.raw or {})
    loc = dict(row.location or {})
    ev_raw = raw.get("evidence")
    evidence = (
        dict(ev_raw)
        if isinstance(ev_raw, dict)
        else {
            "kind": f"scanner_{row.tool or 'unknown'}",
            "ref": str(loc.get("file") or loc.get("url") or loc.get("package") or row.fingerprint),
        }
    )
    return VulnFindingDTO(
        id=row.id,
        import_id=row.import_id,
        group_id=row.group_id,
        tool=str(row.tool or "unknown"),
        rule_id=str(row.rule_id or ""),
        cwe=list(row.cwe or []),
        title=str(row.title or ""),
        description=str(row.description or ""),
        severity=row.severity or Severity.INFO,
        location=loc,
        evidence=evidence,
        fingerprint=row.fingerprint,
    )


def _control_to_record(row: VulnControlEffectivenessORM) -> VerifiedControlRecord:
    return VerifiedControlRecord(
        control_key=row.control_key,
        attack_class=row.attack_class,
        effectiveness=str(row.effectiveness or "none"),
        verified=bool(row.verified),
        evidence=dict(row.evidence or {}),
    )


def _control_to_dto(row: VulnControlEffectivenessORM) -> VulnControlEffectivenessDTO:
    eff: Any = row.effectiveness or "none"
    return VulnControlEffectivenessDTO(
        snapshot_id=row.snapshot_id,
        control_key=row.control_key,
        attack_class=row.attack_class,
        effectiveness=eff,
        verified=bool(row.verified),
        evidence=dict(row.evidence or {}),
    )


def _decision_to_dto(
    row: VulnDecisionORM,
    pending_meta: dict[str, Any] | None = None,
) -> VulnDecisionDTO:
    meta = dict(pending_meta or {})
    action_val: Any = row.action
    target_tier = meta.get("target_tier")
    raw_eids = meta.get("evidence_ids")
    eids = [str(e) for e in raw_eids] if isinstance(raw_eids, list) else []
    return VulnDecisionDTO(
        id=row.id,
        assessment_id=row.assessment_id,
        action=action_val,
        target_tier=str(target_tier) if target_tier else None,
        reason=row.reason,
        evidence_ids=eids,
        signed_off_by=row.signed_off_by,
        expires_at=row.expires_at,
        re_review_on_snapshot_change=bool(row.re_review_on_snapshot_change),
        created_at=row.created_at,
    )


def _assessment_to_dto(
    row: VulnAssessmentORM,
    decisions: list[VulnDecisionORM] | None = None,
) -> VulnAssessmentDTO:
    factors = dict(row.factors or {})
    pending_raw = factors.get("pending_downgrades")
    pending_map: dict[str, Any] = dict(pending_raw) if isinstance(pending_raw, dict) else {}
    dec_dtos = [
        _decision_to_dto(
            d,
            pending_map.get(str(d.id)) if isinstance(pending_map.get(str(d.id)), dict) else None,
        )
        for d in (decisions or [])
    ]
    exp_meta_raw = factors.get("explanation_meta")
    exp_meta: dict[str, Any] = dict(exp_meta_raw) if isinstance(exp_meta_raw, dict) else {}
    raw_rev = exp_meta.get("review_again_if")
    rev_list = [str(x) for x in raw_rev] if isinstance(raw_rev, list) else []
    tier_val: Any = row.tier
    return VulnAssessmentDTO(
        id=row.id,
        group_id=row.group_id,
        snapshot_id=row.snapshot_id,
        tier=tier_val,
        original_severity=row.original_severity or Severity.INFO,
        factors=factors,
        linked_threat_key=row.linked_threat_key,
        confidence=row.confidence,
        explanation=row.explanation,
        review_again_if=rev_list,
        evidence=dict(row.evidence or {}),
        re_review_required=bool(factors.get("re_review_required")),
        architectural_context=bool(factors.get("architectural_context", True)),
        decisions=dec_dtos,
        created_at=row.created_at,
    )


def _orm_finding_to_normalized(row: VulnFindingORM) -> NormalizedFinding:
    raw = dict(row.raw or {})
    loc = dict(row.location or {})
    ev = raw.get("evidence")
    evidence = dict(ev) if isinstance(ev, dict) else {"kind": f"scanner_{row.tool or 'unknown'}"}
    cves: list[str] = []
    raw_cves = raw.get("cve_ids")
    if isinstance(raw_cves, list):
        cves.extend(str(c) for c in raw_cves if str(c).strip())
    return NormalizedFinding(
        tool=str(row.tool or "unknown"),
        source_format=str(raw.get("source_format") or row.tool or "unknown"),
        rule_id=str(row.rule_id or ""),
        cwe=[str(c) for c in (row.cwe or [])],
        title=str(row.title or ""),
        description=str(row.description or ""),
        severity=row.severity or Severity.INFO,
        location=loc,
        evidence=evidence,
        raw=raw,
        cve_ids=cves,
        fingerprint=row.fingerprint,
    )


def _snapshot_to_dto(row: VulnSnapshotORM) -> VulnSnapshotDTO:
    otm = dict(row.otm or {})
    nodes = extract_snapshot_nodes(otm)
    raw_threats = otm.get("threats")
    threats: list[Any] = raw_threats if isinstance(raw_threats, list) else []
    banner = str(otm.get("banner")) if otm.get("banner") else None
    if row.source == "none" and not banner:
        banner = "No architectural context. Ranking uses exploit data only."
    source_val: Any = row.source
    return VulnSnapshotDTO(
        id=row.id,
        tenant_id=row.tenant_id,
        project_id=row.project_id,
        source=source_val,
        model_version_id=row.model_version_id,
        content_hash=row.content_hash,
        frozen_at=row.frozen_at,
        node_count=len(nodes),
        threat_count=len(threats),
        banner=banner,
    )


class VulnService:
    """Service layer managing snapshots, imports, mapping, and grouping (`FR-X-1..7`)."""

    def __init__(
        self,
        *,
        session_factory: sessionmaker[Session] | None,
        artifact_store: ArtifactStore,
        settings: AppSettings,
        provider_getter: Callable[[], LLMProvider | None] | None = None,
        llm_settings_getter: Callable[[uuid.UUID], dict[str, Any] | None] | None = None,
        on_import_completed: Callable[[uuid.UUID, dict[str, Any]], None] | None = None,
        rls_role: str | None = "tmp_vuln_runtime",
    ) -> None:
        self._session_factory = session_factory
        self._artifact_store = artifact_store
        self._settings = settings
        self._provider_getter = provider_getter
        self._llm_settings_getter = llm_settings_getter
        self._on_import_completed = on_import_completed
        self._rls_role = rls_role

    def _require_factory(self) -> sessionmaker[Session]:
        if self._session_factory is None:
            raise ServiceUnavailableError("Database session factory is not configured")
        return self._session_factory

    def _tenant_session(self, tenant_id: uuid.UUID) -> AbstractContextManager[Session]:
        return tenant_session(self._require_factory(), tenant_id, rls_role=self._rls_role)

    def _active_gateway(self, tenant_id: uuid.UUID) -> LLMGateway | None:
        provider = self._provider_getter() if self._provider_getter is not None else None
        db_llm_cfg = (
            self._llm_settings_getter(tenant_id) if self._llm_settings_getter is not None else None
        )
        eff_settings = merge_llm_settings(self._settings, db_llm_cfg)
        caps = compute_rules_only_capabilities(
            settings=eff_settings,
            db_llm_config=db_llm_cfg,
            provider_override=provider,
        )
        if caps.rules_only_mode:
            return None
        return LLMGateway(settings=eff_settings, provider=provider)

    def freeze_snapshot(
        self,
        *,
        tenant_id: uuid.UUID,
        source: str,
        project_id: uuid.UUID | None = None,
        model_version_id: uuid.UUID | None = None,
        otm_filename: str = "architecture.otm.yaml",
        otm_bytes: bytes | None = None,
        otm_dict: dict[str, Any] | None = None,
    ) -> VulnSnapshotDTO:
        """Freeze an immutable snapshot (`platform_model`, `otm_import`, or `none`)."""
        clean_src = source.strip().lower()
        if clean_src not in {"platform_model", "otm_import", "none"}:
            raise ValidationError(
                f"Invalid snapshot source '{source}' (must be platform_model, otm_import, or none)"
            )

        with self._tenant_session(tenant_id) as session:
            repo = VulnRepository(session)
            snap_id = uuid7()
            resolved_proj = project_id
            resolved_ver: uuid.UUID | None = None

            if clean_src == "platform_model":
                if model_version_id is None:
                    raise ValidationError(
                        "model_version_id is required when source='platform_model'"
                    )
                frozen = read_model_version_snapshot(session, version_id=model_version_id)
                if resolved_proj is not None and resolved_proj != frozen.project_id:
                    raise ValidationError("model_version_id does not belong to project_id")
                resolved_proj = frozen.project_id
                resolved_ver = frozen.version_id
                otm_doc = frozen.otm
                content_hash = compute_snapshot_hash(otm_doc)
            elif clean_src == "otm_import":
                raw = otm_bytes
                if raw is None and otm_dict is not None:
                    raw = json.dumps(otm_dict).encode("utf-8")
                if raw is None:
                    raise ValidationError("OTM file or object is required when source='otm_import'")
                otm_doc, content_hash = parse_otm_snapshot(
                    snapshot_id=snap_id,
                    filename=otm_filename,
                    content=raw,
                )
            else:
                otm_doc, content_hash = build_none_snapshot(project_id=resolved_proj)

            row = repo.create_snapshot(
                snapshot_id=snap_id,
                project_id=resolved_proj,
                source=clean_src,
                model_version_id=resolved_ver,
                otm=otm_doc,
                content_hash=content_hash,
            )
            if clean_src == "platform_model":
                for th in otm_doc.get("threats") or []:
                    if not isinstance(th, dict):
                        continue
                    th_attrs_raw = th.get("attributes")
                    th_attrs: dict[str, Any] = (
                        dict(th_attrs_raw) if isinstance(th_attrs_raw, dict) else {}
                    )
                    th_tmp_raw = th_attrs.get("tmp")
                    th_tmp: dict[str, Any] = (
                        dict(th_tmp_raw) if isinstance(th_tmp_raw, dict) else {}
                    )
                    wc = canonicalize_attack_class(
                        str(th_tmp.get("weakness_class") or th.get("weakness_class") or "")
                    )
                    if not wc:
                        continue
                    t_key = str(
                        th_tmp.get("threat_key") or th.get("threat_key") or th.get("id") or ""
                    )
                    raw_ctrls = th_tmp.get("controls") or th.get("controls") or []
                    for ctrl in raw_ctrls:
                        if not isinstance(ctrl, dict):
                            continue
                        ckey = str(ctrl.get("control_key") or "").strip()
                        ev_fid = str(ctrl.get("evidence_fact_id") or "").strip()
                        if ckey and bool(ctrl.get("verified")) and ev_fid:
                            repo.upsert_control_effectiveness(
                                snapshot_id=row.id,
                                control_key=ckey,
                                attack_class=wc,
                                effectiveness="reduces",
                                verified=True,
                                evidence={"fact_id": ev_fid, "threat_key": t_key},
                            )
            if resolved_proj is not None:
                repo.flag_re_review_on_snapshot_change(
                    project_id=resolved_proj,
                    new_snapshot_id=row.id,
                    new_content_hash=content_hash,
                )
            session.commit()
            return _snapshot_to_dto(row)

    def list_snapshots(
        self,
        *,
        tenant_id: uuid.UUID,
        project_id: uuid.UUID | None = None,
        cursor: str | None = None,
        limit: int = 50,
    ) -> VulnSnapshotListPageDTO:
        """List paginated frozen snapshots within the tenant."""
        offset = _decode_cursor(cursor)
        with self._tenant_session(tenant_id) as session:
            rows = VulnRepository(session).list_snapshots(project_id=project_id)
            total = len(rows)
            sliced = rows[offset : offset + limit]
            next_cursor = str(offset + limit) if offset + limit < total else None
            return VulnSnapshotListPageDTO(
                items=[_snapshot_to_dto(r) for r in sliced],
                next_cursor=next_cursor,
                total=total,
            )

    def _resolve_existing_group(
        self,
        *,
        root_cause_key: str,
        by_key: dict[str, VulnGroupORM],
        code_anchors: dict[str, list[tuple[int, VulnGroupORM]]],
        line_tolerance: int = 3,
    ) -> VulnGroupORM | None:
        direct = by_key.get(root_cause_key)
        if direct is not None:
            return direct
        parsed = code_group_prefix_and_line(root_cause_key)
        if parsed is None:
            return None
        prefix, line_num = parsed
        for existing_line, grp in code_anchors.get(prefix, []):
            if abs(existing_line - line_num) <= line_tolerance:
                return grp
        return None

    def import_findings(
        self,
        *,
        tenant_id: uuid.UUID,
        files: list[tuple[str, bytes]],
        snapshot_id: uuid.UUID | None = None,
        format_hint: str | None = None,
        tool_override: str | None = None,
        idempotency_key: str | None = None,
        imported_by: uuid.UUID | None = None,
    ) -> VulnImportBatchResultDTO:
        """Parse, store, normalize, and root-cause-group uploaded scanner/SBOM files."""
        if not files:
            raise ValidationError("At least one finding file must be provided")

        clean_idem = (
            idempotency_key.strip() if idempotency_key and idempotency_key.strip() else None
        )
        max_bytes = self._settings.ingest_limits.max_size_mb * 1024 * 1024

        # Validate & parse all uploaded files deterministically before DB writes
        parsed_files: list[tuple[str, bytes, ParsedFindingsFile]] = []
        all_findings: list[NormalizedFinding] = []
        file_slices: list[tuple[str, bytes, ParsedFindingsFile, int, int]] = []
        for fname, raw_bytes in files:
            parsed = parse_findings_file(
                filename=fname,
                content=raw_bytes,
                format_hint=format_hint,
                tool_override=tool_override,
                max_bytes=max_bytes,
            )
            start = len(all_findings)
            all_findings.extend(parsed.findings)
            end = len(all_findings)
            parsed_files.append((fname, raw_bytes, parsed))
            file_slices.append((fname, raw_bytes, parsed, start, end))

        # Assign canonical root-cause keys across ALL files in this batch together (FR-X-3)
        batch_grouped = assign_root_cause_keys(all_findings)

        completed_dtos: list[VulnImportDTO] = []
        total_findings = 0
        total_groups = 0
        deduplicated_count = 0

        with self._tenant_session(tenant_id) as session:
            tid = require_tenant_id(session)
            repo = VulnRepository(session)

            snapshot_candidates: list[SnapshotNodeCandidate] = []
            if snapshot_id is not None:
                snap_row = repo.get_snapshot(snapshot_id)
                if snap_row is None:
                    raise NotFoundError(f"Snapshot {snapshot_id} was not found")
                snapshot_candidates = extract_snapshot_nodes(dict(snap_row.otm or {}))

            gateway = self._active_gateway(tenant_id) if snapshot_candidates else None

            if clean_idem is not None:
                existing_imports = repo.find_imports_by_idempotency_key(clean_idem)
                if existing_imports:
                    dtos = [_import_to_dto(row) for row in existing_imports]
                    primary = dtos[0]
                    batch_meta = primary.counts.get("batch_totals")
                    if isinstance(batch_meta, dict):
                        tf = int(batch_meta.get("total_findings", 0))
                        tg = int(batch_meta.get("total_groups", 0))
                        dc = int(batch_meta.get("deduplicated_count", 0))
                    else:
                        tf = sum(int(d.counts.get("raw_findings", 0)) for d in dtos)
                        tg = sum(int(d.counts.get("groups_touched", 0)) for d in dtos)
                        dc = sum(int(d.counts.get("deduplicated_count", 0)) for d in dtos)
                    return VulnImportBatchResultDTO(
                        import_id=primary.id,
                        status="completed",
                        status_url=f"/api/v1/vuln/imports/{primary.id}",
                        snapshot_id=primary.snapshot_id,
                        total_findings=tf,
                        total_groups=tg,
                        deduplicated_count=dc,
                        imports=dtos,
                    )

            existing_groups = repo.list_groups_for_scope(snapshot_id=snapshot_id)
            by_key: dict[str, VulnGroupORM] = {g.root_cause_key: g for g in existing_groups}
            code_anchors: dict[str, list[tuple[int, VulnGroupORM]]] = {}
            for g in existing_groups:
                parsed_code = code_group_prefix_and_line(g.root_cause_key)
                if parsed_code is not None:
                    code_anchors.setdefault(parsed_code[0], []).append((parsed_code[1], g))

            new_groups_created = 0
            touched_group_ids: set[uuid.UUID] = set()
            imported_rows: list[VulnImportORM] = []

            for fname, raw_bytes, parsed, start, end in file_slices:
                stored = self._artifact_store.put_bytes(tenant_id=tid, content=raw_bytes)
                slice_findings = batch_grouped[start:end]
                file_group_ids: set[uuid.UUID] = set()
                file_new_groups = 0
                sev_counts: dict[str, int] = {s.value: 0 for s in Severity}

                imp_row = repo.create_import(
                    snapshot_id=snapshot_id,
                    tool=parsed.tool,
                    format=parsed.format,
                    sha256=parsed.sha256,
                    storage_uri=stored.storage_uri,
                    counts={},
                    imported_by=imported_by,
                )

                for item in slice_findings:
                    grp = self._resolve_existing_group(
                        root_cause_key=item.root_cause_key,
                        by_key=by_key,
                        code_anchors=code_anchors,
                    )
                    if grp is None:
                        mapping = resolve_group_mapping(
                            finding=item,
                            candidates=snapshot_candidates,
                            gateway=gateway,
                        )
                        grp = repo.create_group(
                            root_cause_key=item.root_cause_key,
                            title=item.title or item.rule_id,
                            mapped_node_id=mapping.mapped_node_id,
                            mapping_confidence=mapping.mapping_confidence,
                            mapping_status=mapping.mapping_status,
                        )
                        by_key[item.root_cause_key] = grp
                        parsed_code = code_group_prefix_and_line(item.root_cause_key)
                        if parsed_code is not None:
                            code_anchors.setdefault(parsed_code[0], []).append(
                                (parsed_code[1], grp)
                            )
                        file_new_groups += 1
                        new_groups_created += 1
                    elif grp.mapping_status == "unmapped" and snapshot_candidates:
                        mapping = resolve_group_mapping(
                            finding=item,
                            candidates=snapshot_candidates,
                            gateway=gateway,
                        )
                        if mapping.mapping_status != "unmapped":
                            grp.mapped_node_id = mapping.mapped_node_id
                            grp.mapping_confidence = mapping.mapping_confidence
                            grp.mapping_status = mapping.mapping_status

                    file_group_ids.add(grp.id)
                    touched_group_ids.add(grp.id)
                    sev_counts[item.severity.value] = sev_counts.get(item.severity.value, 0) + 1

                    raw_payload = dict(item.raw)
                    raw_payload["evidence"] = dict(item.evidence)
                    repo.create_finding(
                        import_id=imp_row.id,
                        group_id=grp.id,
                        tool=item.tool,
                        rule_id=item.rule_id,
                        cwe=list(item.cwe),
                        title=item.title,
                        description=item.description,
                        severity=item.severity,
                        location=dict(item.location),
                        raw=raw_payload,
                        fingerprint=item.fingerprint,
                    )

                file_raw_cnt = len(slice_findings)
                counts_dict: dict[str, Any] = {
                    "filename": fname,
                    "raw_findings": file_raw_cnt,
                    "groups_touched": len(file_group_ids),
                    "new_groups": file_new_groups,
                    "deduplicated_count": max(0, file_raw_cnt - file_new_groups),
                    "by_severity": sev_counts,
                }
                if clean_idem is not None:
                    counts_dict["idempotency_key"] = clean_idem
                imp_row.counts = counts_dict
                imported_rows.append(imp_row)

            total_findings = len(batch_grouped)
            total_groups = len(touched_group_ids)
            deduplicated_count = max(0, total_findings - new_groups_created)
            if imported_rows:
                first_counts = dict(imported_rows[0].counts or {})
                first_counts["batch_totals"] = {
                    "total_findings": total_findings,
                    "total_groups": total_groups,
                    "new_groups": new_groups_created,
                    "deduplicated_count": deduplicated_count,
                }
                imported_rows[0].counts = first_counts

            session.commit()
            completed_dtos = [_import_to_dto(row) for row in imported_rows]

        primary_dto = completed_dtos[0]
        if self._on_import_completed is not None:
            self._on_import_completed(
                tenant_id,
                {
                    "import_id": str(primary_dto.id),
                    "snapshot_id": str(snapshot_id) if snapshot_id else None,
                    "counts": {
                        "total_findings": total_findings,
                        "total_groups": total_groups,
                        "deduplicated_count": deduplicated_count,
                    },
                    "summary": (
                        f"Imported {total_findings} findings across {len(completed_dtos)} file(s)"
                    ),
                },
            )

        return VulnImportBatchResultDTO(
            import_id=primary_dto.id,
            status="completed",
            status_url=f"/api/v1/vuln/imports/{primary_dto.id}",
            snapshot_id=snapshot_id,
            total_findings=total_findings,
            total_groups=total_groups,
            deduplicated_count=deduplicated_count,
            imports=completed_dtos,
        )

    def list_imports(
        self,
        *,
        tenant_id: uuid.UUID,
        snapshot_id: uuid.UUID | None = None,
        cursor: str | None = None,
        limit: int = 50,
    ) -> VulnImportListPageDTO:
        """List paginated vulnerability import batches within the tenant."""
        offset = _decode_cursor(cursor)
        with self._tenant_session(tenant_id) as session:
            rows = VulnRepository(session).list_imports(snapshot_id=snapshot_id)
            total = len(rows)
            sliced = rows[offset : offset + limit]
            next_cursor = str(offset + limit) if offset + limit < total else None
            return VulnImportListPageDTO(
                items=[_import_to_dto(r) for r in sliced],
                next_cursor=next_cursor,
                total=total,
            )

    def get_import(self, *, tenant_id: uuid.UUID, import_id: uuid.UUID) -> VulnImportDTO:
        """Fetch one vulnerability import batch by ID within the tenant."""
        with self._tenant_session(tenant_id) as session:
            row = VulnRepository(session).get_import(import_id)
            if row is None:
                raise NotFoundError(f"Vulnerability import {import_id} was not found")
            return _import_to_dto(row)

    def list_groups(
        self,
        *,
        tenant_id: uuid.UUID,
        snapshot_id: uuid.UUID | None = None,
        severity: Severity | None = None,
        mapped: bool | None = None,
        tier: str | None = None,
        query: str | None = None,
        cursor: str | None = None,
        limit: int = 50,
    ) -> VulnGroupListPageDTO:
        """List filtered root-cause finding groups with aggregated raw counts & severities."""
        offset = _decode_cursor(cursor)
        clean_tier = tier.strip().lower() if tier and tier.strip() else None
        clean_q = query.strip().lower() if query and query.strip() else None

        with self._tenant_session(tenant_id) as session:
            repo = VulnRepository(session)
            groups = repo.list_all_groups(snapshot_id=snapshot_id)
            group_ids = [g.id for g in groups]
            findings = repo.list_findings_for_groups(group_ids)
            latest_assess_by_group = repo.list_latest_assessments_for_groups(
                group_ids, snapshot_id=snapshot_id
            )
            snap_ids_by_group = repo.list_snapshot_ids_by_group(group_ids)

            node_meta_by_snap: dict[uuid.UUID, dict[uuid.UUID, SnapshotNodeCandidate]] = {}
            snap_source_by_id: dict[uuid.UUID, str] = {}
            for sid in set(snap_ids_by_group.values()):
                snap_obj = repo.get_snapshot(sid)
                if snap_obj is not None:
                    snap_source_by_id[sid] = snap_obj.source
                    node_meta_by_snap[sid] = {
                        c.node_id: c for c in extract_snapshot_nodes(dict(snap_obj.otm or {}))
                    }

            findings_by_group: dict[uuid.UUID, list[VulnFindingORM]] = {}
            for f in findings:
                if f.group_id is not None:
                    findings_by_group.setdefault(f.group_id, []).append(f)

            summaries: list[VulnGroupSummaryDTO] = []
            raw_total = 0
            for grp in groups:
                members = findings_by_group.get(grp.id, [])
                grp_sev = _highest_severity(members)
                assess_row = latest_assess_by_group.get(grp.id)
                grp_tier = assess_row.tier if assess_row is not None else None
                assess_factors = dict(assess_row.factors or {}) if assess_row is not None else {}
                is_mapped = grp.mapping_status != "unmapped" or grp.mapped_node_id is not None
                tools = sorted({str(m.tool) for m in members if m.tool})
                cwes = sorted({c for m in members for c in (m.cwe or [])})

                if severity is not None and grp_sev != severity:
                    continue
                if mapped is not None and is_mapped != mapped:
                    continue
                if clean_tier is not None and grp_tier != clean_tier:
                    continue
                if clean_q:
                    haystack = " ".join(
                        [grp.title or "", grp.root_cause_key, " ".join(tools), " ".join(cwes)]
                    ).lower()
                    if clean_q not in haystack:
                        continue

                locs: list[dict[str, Any]] = []
                for m in members:
                    if isinstance(m.location, dict) and m.location not in locs:
                        locs.append(dict(m.location))
                    if len(locs) >= 3:
                        break

                grp_snap_id = snap_ids_by_group.get(grp.id) or snapshot_id
                cand_node = (
                    node_meta_by_snap.get(grp_snap_id, {}).get(grp.mapped_node_id)
                    if grp_snap_id is not None and grp.mapped_node_id is not None
                    else None
                )
                has_arch = (
                    bool(assess_factors.get("architectural_context"))
                    if assess_row is not None
                    else (
                        snap_source_by_id.get(grp_snap_id, "platform_model") != "none"
                        if grp_snap_id is not None
                        else True
                    )
                )
                raw_total += len(members)
                summaries.append(
                    VulnGroupSummaryDTO(
                        id=grp.id,
                        snapshot_id=grp_snap_id,
                        root_cause_key=grp.root_cause_key,
                        title=str(grp.title or grp.root_cause_key),
                        severity=grp_sev,
                        tier=grp_tier,
                        mapped_node_id=grp.mapped_node_id,
                        mapped_node_key=cand_node.stable_key if cand_node else None,
                        mapped_node_name=cand_node.name if cand_node else None,
                        mapping_confidence=grp.mapping_confidence,
                        mapping_status=grp.mapping_status,
                        raw_count=len(members),
                        tools=tools,
                        cwes=cwes,
                        sample_locations=locs,
                        re_review_required=bool(assess_factors.get("re_review_required")),
                        architectural_context=has_arch,
                    )
                )

            summaries.sort(key=lambda g: (-_SEV_RANK[g.severity], -g.raw_count, g.title.lower()))
            total = len(summaries)
            sliced = summaries[offset : offset + limit]
            next_cursor = str(offset + limit) if offset + limit < total else None
            return VulnGroupListPageDTO(
                items=sliced,
                next_cursor=next_cursor,
                total=total,
                raw_findings_total=raw_total,
            )

    def _build_group_detail(
        self,
        *,
        repo: VulnRepository,
        grp: VulnGroupORM,
        snapshot_id: uuid.UUID | None = None,
    ) -> VulnGroupDetailDTO:
        members = repo.list_findings_for_groups([grp.id])
        resolved_sid = snapshot_id or repo.list_snapshot_ids_by_group([grp.id]).get(grp.id)
        latest_map = repo.list_latest_assessments_for_groups([grp.id], snapshot_id=snapshot_id)
        assess_row = latest_map.get(grp.id)
        assess_dto: VulnAssessmentDTO | None = None
        if assess_row is not None:
            decs = repo.list_decisions_for_assessments([assess_row.id]).get(assess_row.id, [])
            assess_dto = _assessment_to_dto(assess_row, decs)

        cand_node: SnapshotNodeCandidate | None = None
        snap_src = "platform_model"
        if resolved_sid is not None:
            snap_obj = repo.get_snapshot(resolved_sid)
            if snap_obj is not None:
                snap_src = snap_obj.source
                if grp.mapped_node_id is not None:
                    for cand in extract_snapshot_nodes(dict(snap_obj.otm or {})):
                        if cand.node_id == grp.mapped_node_id:
                            cand_node = cand
                            break
        return VulnGroupDetailDTO(
            id=grp.id,
            snapshot_id=resolved_sid,
            root_cause_key=grp.root_cause_key,
            title=str(grp.title or grp.root_cause_key),
            severity=_highest_severity(members),
            tier=assess_dto.tier if assess_dto else None,
            mapped_node_id=grp.mapped_node_id,
            mapped_node_key=cand_node.stable_key if cand_node else None,
            mapped_node_name=cand_node.name if cand_node else None,
            mapping_confidence=grp.mapping_confidence,
            mapping_status=grp.mapping_status,
            raw_count=len(members),
            tools=sorted({str(m.tool) for m in members if m.tool}),
            cwes=sorted({c for m in members for c in (m.cwe or [])}),
            findings=[_finding_to_dto(m) for m in members],
            assessment_id=assess_dto.id if assess_dto else None,
            linked_threat_key=assess_dto.linked_threat_key if assess_dto else None,
            factors=assess_dto.factors if assess_dto else {},
            explanation=assess_dto.explanation if assess_dto else None,
            review_again_if=assess_dto.review_again_if if assess_dto else [],
            decisions=assess_dto.decisions if assess_dto else [],
            re_review_required=assess_dto.re_review_required if assess_dto else False,
            architectural_context=(
                assess_dto.architectural_context if assess_dto else snap_src != "none"
            ),
        )

    def get_group_detail(self, *, tenant_id: uuid.UUID, group_id: uuid.UUID) -> VulnGroupDetailDTO:
        """Return one root-cause group and every normalized member finding."""
        with self._tenant_session(tenant_id) as session:
            repo = VulnRepository(session)
            grp = repo.get_group(group_id)
            if grp is None:
                raise NotFoundError(f"Finding group {group_id} was not found")
            return self._build_group_detail(repo=repo, grp=grp)

    def remap_finding_group(
        self,
        *,
        tenant_id: uuid.UUID,
        group_id: uuid.UUID,
        node_stable_key: str,
        snapshot_id: uuid.UUID | None = None,
    ) -> VulnGroupDetailDTO:
        """Manually remap a root-cause group to a node inside its frozen snapshot (FR-X-6)."""
        clean_key = node_stable_key.strip()
        if not clean_key:
            raise ValidationError("node_stable_key is required")

        with self._tenant_session(tenant_id) as session:
            repo = VulnRepository(session)
            grp = repo.get_group(group_id)
            if grp is None:
                raise NotFoundError(f"Finding group {group_id} was not found")

            snap = (
                repo.get_snapshot(snapshot_id)
                if snapshot_id is not None
                else repo.find_snapshot_for_group(group_id)
            )
            if snap is None:
                raise NotFoundError(
                    "Frozen snapshot for this finding group was not found"
                    if snapshot_id is not None
                    else "Finding group is not linked to a frozen snapshot"
                )

            candidates = extract_snapshot_nodes(dict(snap.otm or {}))
            matched = next((c for c in candidates if c.stable_key == clean_key), None)
            if matched is None:
                raise ValidationError(
                    f"Node stable key '{clean_key}' does not exist in snapshot {snap.id}"
                )

            node_changed = grp.mapped_node_id != matched.node_id
            grp.mapped_node_id = matched.node_id
            grp.mapping_confidence = 1.0
            grp.mapping_status = "manual"
            if node_changed:
                for assess_row in repo.list_assessments(snapshot_id=snap.id, group_id=grp.id):
                    decs = repo.list_decisions_for_assessments([assess_row.id]).get(
                        assess_row.id, []
                    )
                    if any(
                        d.re_review_on_snapshot_change
                        and d.action in {"downgrade_approved", "override", "confirm"}
                        for d in decs
                    ):
                        f_copy = dict(assess_row.factors or {})
                        f_copy["re_review_required"] = True
                        f_copy["re_review_reason"] = "mapping_changed"
                        assess_row.factors = f_copy
            session.commit()
            return self._build_group_detail(repo=repo, grp=grp, snapshot_id=snap.id)

    def upload_exploit_intel(
        self,
        *,
        tenant_id: uuid.UUID,
        kind: str,
        content: bytes,
        filename: str = "intel.dat",
    ) -> VulnIntelUploadDTO:
        """Parse and upsert EPSS or CISA KEV exploit intelligence files (FR-X-5)."""
        clean_kind = kind.strip().lower()
        max_bytes = self._settings.ingest_limits.max_size_mb * 1024 * 1024
        if clean_kind == "epss":
            entries = parse_epss_payload(content, filename=filename, max_bytes=max_bytes)
        elif clean_kind == "kev":
            entries = parse_kev_payload(content, filename=filename, max_bytes=max_bytes)
        else:
            raise ValidationError(f"Unsupported intel kind '{kind}' (must be 'epss' or 'kev')")

        with self._tenant_session(tenant_id) as session:
            inserted, updated = VulnRepository(session).upsert_exploit_intel(entries)
            session.commit()

        latest_date = max(e.source_date for e in entries)
        return VulnIntelUploadDTO(
            kind="epss" if clean_kind == "epss" else "kev",
            records_processed=len(entries),
            inserted=inserted,
            updated=updated,
            source_date=latest_date,
        )

    def list_snapshot_controls(
        self,
        *,
        tenant_id: uuid.UUID,
        snapshot_id: uuid.UUID,
    ) -> VulnControlEffectivenessListDTO:
        """List per-attack-class control effectiveness rows on a frozen snapshot (FR-X-11)."""
        with self._tenant_session(tenant_id) as session:
            repo = VulnRepository(session)
            if repo.get_snapshot(snapshot_id) is None:
                raise NotFoundError(f"Snapshot {snapshot_id} was not found")
            rows = repo.list_control_effectiveness(snapshot_id)
            dtos = [_control_to_dto(r) for r in rows]
            return VulnControlEffectivenessListDTO(
                snapshot_id=snapshot_id, items=dtos, total=len(dtos)
            )

    def put_snapshot_controls(
        self,
        *,
        tenant_id: uuid.UUID,
        snapshot_id: uuid.UUID,
        controls: list[dict[str, Any]],
    ) -> VulnControlEffectivenessListDTO:
        """Upsert control effectiveness records and re-check existing downgrades (FR-X-9/11)."""
        if not controls:
            raise ValidationError("At least one control effectiveness entry is required")
        validated = [
            validate_control_effectiveness_item(
                control_key=str(c.get("control_key") or ""),
                attack_class=str(c.get("attack_class") or ""),
                effectiveness=str(c.get("effectiveness") or ""),
                verified=bool(c.get("verified")),
                evidence=c.get("evidence"),
            )
            for c in controls
        ]

        with self._tenant_session(tenant_id) as session:
            repo = VulnRepository(session)
            if repo.get_snapshot(snapshot_id) is None:
                raise NotFoundError(f"Snapshot {snapshot_id} was not found")
            for item in validated:
                repo.upsert_control_effectiveness(
                    snapshot_id=snapshot_id,
                    control_key=item.control_key,
                    attack_class=item.attack_class,
                    effectiveness=item.effectiveness,
                    verified=item.verified,
                    evidence=item.evidence,
                )

            all_ctrl_rows = repo.list_control_effectiveness(snapshot_id)
            ctrl_records = [_control_to_record(r) for r in all_ctrl_rows]
            # Re-verify approved downgrades on this snapshot against updated control states
            snap_assessments = repo.list_assessments(snapshot_id=snapshot_id)
            if snap_assessments:
                dec_map = repo.list_decisions_for_assessments([a.id for a in snap_assessments])
                for assess_row in snap_assessments:
                    decs = dec_map.get(assess_row.id, [])
                    has_approved = any(d.action == "downgrade_approved" for d in decs)
                    if not has_approved:
                        continue
                    factors = dict(assess_row.factors or {})
                    pending_map = dict(factors.get("pending_downgrades") or {})
                    approved_eids: list[str] = []
                    for meta in pending_map.values():
                        if isinstance(meta, dict) and meta.get("status") == "approved":
                            approved_eids.extend(str(e) for e in (meta.get("evidence_ids") or []))
                    cwes = [str(c) for c in (factors.get("cwes") or [])]
                    still_valid = False
                    if approved_eids:
                        try:
                            validate_downgrade_proposal(
                                original_severity=assess_row.original_severity or Severity.HIGH,
                                current_tier="act_now",
                                target_tier=assess_row.tier,
                                finding_cwes=cwes,
                                reason="recheck",
                                evidence_ids=approved_eids,
                                expires_at=dt.date.today() + dt.timedelta(days=1),
                                controls=ctrl_records,
                            )
                            still_valid = True
                        except ValidationError:
                            still_valid = False
                    if not still_valid:
                        factors["re_review_required"] = True
                        factors["re_review_reason"] = "control_changed"
                        det_tier = str(factors.get("deterministic_tier") or "act_now")
                        assess_row.tier = det_tier
                        assess_row.factors = factors

            session.commit()
            dtos = [_control_to_dto(r) for r in all_ctrl_rows]
            return VulnControlEffectivenessListDTO(
                snapshot_id=snapshot_id, items=dtos, total=len(dtos)
            )

    def assess_snapshot(
        self,
        *,
        tenant_id: uuid.UUID,
        snapshot_id: uuid.UUID,
        group_ids: list[uuid.UUID] | None = None,
        questionnaire: dict[str, Any] | None = None,
        use_llm_explanation: bool = True,
    ) -> VulnAssessmentListPageDTO:
        """Assess finding groups against one frozen snapshot (FR-X-5, FR-X-7..11)."""
        with self._tenant_session(tenant_id) as session:
            repo = VulnRepository(session)
            snap = repo.get_snapshot(snapshot_id)
            if snap is None:
                raise NotFoundError(f"Snapshot {snapshot_id} was not found")

            groups = repo.list_groups_for_scope(snapshot_id=snapshot_id)
            if group_ids is not None:
                allowed = set(group_ids)
                groups = [g for g in groups if g.id in allowed]

            all_gids = [g.id for g in groups]
            findings = repo.list_findings_for_groups(all_gids)
            findings_by_group: dict[uuid.UUID, list[VulnFindingORM]] = {}
            norm_by_group: dict[uuid.UUID, list[NormalizedFinding]] = {}
            all_cves: list[str] = []
            for f_row in findings:
                if f_row.group_id is None:
                    continue
                findings_by_group.setdefault(f_row.group_id, []).append(f_row)
                norm = _orm_finding_to_normalized(f_row)
                norm_by_group.setdefault(f_row.group_id, []).append(norm)
                all_cves.extend(extract_cves_from_findings([norm]))

            intel_orm_map = repo.get_exploit_intel_map(all_cves)
            intel_map: dict[str, ExploitIntelRecord] = {
                cve: ExploitIntelRecord(
                    cve=row.cve,
                    epss=float(row.epss) if row.epss is not None else None,
                    kev=row.kev,
                    source_date=row.source_date,
                )
                for cve, row in intel_orm_map.items()
            }
            ctrl_records = [
                _control_to_record(c) for c in repo.list_control_effectiveness(snapshot_id)
            ]
            otm_doc = dict(snap.otm or {})
            nodes_by_id = {c.node_id: c for c in extract_snapshot_nodes(otm_doc)}

            gateway = self._active_gateway(tenant_id) if use_llm_explanation else None
            created_dtos: list[VulnAssessmentDTO] = []

            for grp in groups:
                members = findings_by_group.get(grp.id, [])
                norm_members = norm_by_group.get(grp.id, [])
                orig_sev = _highest_severity(members)
                mapped_cand = (
                    nodes_by_id.get(grp.mapped_node_id) if grp.mapped_node_id is not None else None
                )
                mapped_key = mapped_cand.stable_key if mapped_cand is not None else None

                factors = evaluate_finding_factors(
                    findings=norm_members,
                    otm_doc=otm_doc,
                    snapshot_source=snap.source,
                    mapped_node_stable_key=mapped_key,
                    verified_controls=ctrl_records,
                    exploit_intel=intel_map,
                    questionnaire=questionnaire,
                )
                det = compute_deterministic_tier(original_severity=orig_sev, factors=factors)
                linked_obj = factors.get("linked_threat")
                linked_key = (
                    str(linked_obj.get("threat_key"))
                    if isinstance(linked_obj, dict) and linked_obj.get("threat_key")
                    else None
                )

                explained = draft_tier_explanation(
                    tier=det.tier,
                    original_severity=orig_sev,
                    factors=factors,
                    linked_threat_key=linked_key,
                    gateway=gateway,
                )
                factors["deterministic_tier"] = det.tier
                factors["rationale"] = det.rationale
                factors["advisory"] = {
                    "auto_upgraded": det.auto_upgraded,
                    "eligible_for_downgrade_proposal": det.eligible_for_downgrade_proposal,
                    "suggested_downgrade_tier": det.suggested_downgrade_tier,
                }
                factors["explanation_meta"] = {
                    "review_again_if": explained.review_again_if,
                    "llm_used": explained.llm_used,
                    "prompt_id": explained.prompt_id,
                    "prompt_version": explained.prompt_version,
                }
                ev_payload: dict[str, Any] = {
                    "refs": list(factors.get("evidence_refs") or []),
                    "verified_controls": [
                        {
                            "control_key": c.get("control_key"),
                            "attack_class": c.get("attack_class"),
                            "evidence": c.get("evidence"),
                        }
                        for c in (factors.get("verified_controls") or [])
                    ],
                }
                row = repo.create_assessment(
                    group_id=grp.id,
                    snapshot_id=snapshot_id,
                    tier=det.tier,
                    original_severity=orig_sev,
                    factors=factors,
                    linked_threat_key=linked_key,
                    confidence=det.confidence,
                    explanation=explained.explanation,
                    evidence=ev_payload,
                )
                created_dtos.append(_assessment_to_dto(row, []))

            session.commit()
            return VulnAssessmentListPageDTO(
                items=created_dtos, next_cursor=None, total=len(created_dtos)
            )

    def list_assessments(
        self,
        *,
        tenant_id: uuid.UUID,
        snapshot_id: uuid.UUID | None = None,
        group_id: uuid.UUID | None = None,
        tier: str | None = None,
        re_review_required: bool | None = None,
        cursor: str | None = None,
        limit: int = 50,
    ) -> VulnAssessmentListPageDTO:
        """List paginated vulnerability assessments within the tenant."""
        offset = _decode_cursor(cursor)
        clean_tier = tier.strip().lower() if tier and tier.strip() else None
        with self._tenant_session(tenant_id) as session:
            repo = VulnRepository(session)
            rows = repo.list_assessments(
                snapshot_id=snapshot_id, group_id=group_id, tier=clean_tier
            )
            dec_map = repo.list_decisions_for_assessments([r.id for r in rows])
            dtos = [_assessment_to_dto(r, dec_map.get(r.id, [])) for r in rows]
            if re_review_required is not None:
                dtos = [d for d in dtos if d.re_review_required == re_review_required]
            total = len(dtos)
            sliced = dtos[offset : offset + limit]
            next_cursor = str(offset + limit) if offset + limit < total else None
            return VulnAssessmentListPageDTO(items=sliced, next_cursor=next_cursor, total=total)

    def get_assessment(
        self,
        *,
        tenant_id: uuid.UUID,
        assessment_id: uuid.UUID,
    ) -> VulnAssessmentDTO:
        """Fetch one assessment with its factor evidence and decision audit trail."""
        with self._tenant_session(tenant_id) as session:
            repo = VulnRepository(session)
            row = repo.get_assessment(assessment_id)
            if row is None:
                raise NotFoundError(f"Assessment {assessment_id} was not found")
            decs = repo.list_decisions_for_assessments([row.id]).get(row.id, [])
            return _assessment_to_dto(row, decs)

    def create_decision(
        self,
        *,
        tenant_id: uuid.UUID,
        assessment_id: uuid.UUID,
        action: str,
        target_tier: str | None = None,
        reason: str = "",
        evidence_ids: list[str] | None = None,
        expires_at: dt.date | None = None,
        re_review_on_snapshot_change: bool = True,
        actor_id: uuid.UUID | None = None,
    ) -> VulnDecisionDTO:
        """Record a confirm, override, or guarded downgrade proposal (`FR-X-9`, §9)."""
        clean_action = action.strip().lower()
        if clean_action not in {"confirm", "override", "downgrade_proposed"}:
            raise ValidationError(f"Unsupported decision action '{action}'")

        with self._tenant_session(tenant_id) as session:
            repo = VulnRepository(session)
            assess_row = repo.get_assessment(assessment_id)
            if assess_row is None:
                raise NotFoundError(f"Assessment {assessment_id} was not found")

            orig_sev = assess_row.original_severity or Severity.INFO
            members = repo.list_findings_for_groups([assess_row.group_id])
            cwes = sorted({c for m in members for c in (m.cwe or [])})
            rule_id = next((str(m.rule_id) for m in members if m.rule_id), "")
            ctrl_records = [
                _control_to_record(c)
                for c in repo.list_control_effectiveness(assess_row.snapshot_id)
            ]

            pending_meta: dict[str, Any] = {}
            clean_reason = reason.strip()

            if clean_action == "confirm":
                clean_reason = clean_reason or "Confirmed assessed tier"
                dec = repo.create_decision(
                    assessment_id=assess_row.id,
                    action="confirm",
                    reason=clean_reason,
                    signed_off_by=actor_id,
                    expires_at=expires_at,
                    re_review_on_snapshot_change=re_review_on_snapshot_change,
                )
                factors = dict(assess_row.factors or {})
                factors["re_review_required"] = False
                assess_row.factors = factors
            elif clean_action == "override":
                if not target_tier or target_tier.strip().lower() not in VALID_TIERS:
                    raise ValidationError("override requires a valid target_tier")
                clean_target = target_tier.strip().lower()
                if len(clean_reason) < 3:
                    raise ValidationError("override requires a descriptive reason")
                if TIER_ORDER[clean_target] < TIER_ORDER[assess_row.tier] and orig_sev in {
                    Severity.HIGH,
                    Severity.CRITICAL,
                }:
                    raise ValidationError(
                        "High or critical findings cannot be downgraded via override; "
                        "use downgrade_proposed with verified controls, expiry, and sign-off"
                    )
                assess_row.tier = clean_target
                factors = dict(assess_row.factors or {})
                factors["re_review_required"] = False
                assess_row.factors = factors
                dec = repo.create_decision(
                    assessment_id=assess_row.id,
                    action="override",
                    reason=clean_reason,
                    signed_off_by=actor_id,
                    expires_at=expires_at,
                    re_review_on_snapshot_change=re_review_on_snapshot_change,
                )
            else:
                if not target_tier:
                    raise ValidationError("downgrade_proposed requires target_tier")
                matched_eids = validate_downgrade_proposal(
                    original_severity=orig_sev,
                    current_tier=assess_row.tier,
                    target_tier=target_tier,
                    finding_cwes=cwes,
                    reason=clean_reason,
                    evidence_ids=evidence_ids or [],
                    expires_at=expires_at,
                    controls=ctrl_records,
                    rule_id=rule_id,
                )
                clean_target = target_tier.strip().lower()
                dec = repo.create_decision(
                    assessment_id=assess_row.id,
                    action="downgrade_proposed",
                    reason=clean_reason,
                    signed_off_by=None,
                    expires_at=expires_at,
                    re_review_on_snapshot_change=re_review_on_snapshot_change,
                )
                factors = dict(assess_row.factors or {})
                pending_all = dict(factors.get("pending_downgrades") or {})
                pending_meta = {
                    "target_tier": clean_target,
                    "evidence_ids": matched_eids,
                    "status": "pending",
                    "proposed_by": str(actor_id) if actor_id else None,
                }
                pending_all[str(dec.id)] = pending_meta
                factors["pending_downgrades"] = pending_all
                assess_row.factors = factors

            session.commit()
            return _decision_to_dto(dec, pending_meta)

    def sign_off_decision(
        self,
        *,
        tenant_id: uuid.UUID,
        decision_id: uuid.UUID,
        approve: bool,
        note: str = "",
        actor_id: uuid.UUID,
        actor_role: Role,
    ) -> VulnDecisionDTO:
        """Security Lead sign-off approving/rejecting a downgrade proposal (`FR-X-9`, §9)."""
        if actor_role != Role.SECURITY_LEAD:
            raise ForbiddenError("Signing off a downgrade proposal requires role security_lead")

        with self._tenant_session(tenant_id) as session:
            repo = VulnRepository(session)
            proposal = repo.get_decision(decision_id)
            if proposal is None:
                raise NotFoundError(f"Decision {decision_id} was not found")
            if proposal.action != "downgrade_proposed":
                raise ValidationError(f"Decision action '{proposal.action}' cannot be signed off")

            assess_row = repo.get_assessment(proposal.assessment_id)
            if assess_row is None:
                raise NotFoundError(f"Assessment {proposal.assessment_id} was not found")

            factors = dict(assess_row.factors or {})
            pending_all = dict(factors.get("pending_downgrades") or {})
            meta_raw = pending_all.get(str(proposal.id))
            meta: dict[str, Any] = dict(meta_raw) if isinstance(meta_raw, dict) else {}
            if meta.get("status") in {"approved", "rejected"}:
                raise ConflictError("This downgrade proposal has already been signed off")

            target_tier = str(meta.get("target_tier") or "track").strip().lower()
            eids = [str(e) for e in (meta.get("evidence_ids") or [])]

            if approve:
                members = repo.list_findings_for_groups([assess_row.group_id])
                cwes = sorted({c for m in members for c in (m.cwe or [])})
                rule_id = next((str(m.rule_id) for m in members if m.rule_id), "")
                ctrl_records = [
                    _control_to_record(c)
                    for c in repo.list_control_effectiveness(assess_row.snapshot_id)
                ]
                validate_downgrade_proposal(
                    original_severity=assess_row.original_severity or Severity.HIGH,
                    current_tier=assess_row.tier,
                    target_tier=target_tier,
                    finding_cwes=cwes,
                    reason=proposal.reason or note,
                    evidence_ids=eids,
                    expires_at=proposal.expires_at,
                    controls=ctrl_records,
                    rule_id=rule_id,
                )
                assess_row.tier = target_tier
                factors["re_review_required"] = False
                meta["status"] = "approved"
                final_action = "downgrade_approved"
            else:
                meta["status"] = "rejected"
                final_action = "downgrade_rejected"

            reason_text = note.strip() or proposal.reason or final_action
            signed_dec = repo.create_decision(
                assessment_id=assess_row.id,
                action=final_action,
                reason=reason_text,
                signed_off_by=actor_id,
                expires_at=proposal.expires_at,
                re_review_on_snapshot_change=proposal.re_review_on_snapshot_change,
            )
            meta["signed_off_decision_id"] = str(signed_dec.id)
            pending_all[str(proposal.id)] = meta
            pending_all[str(signed_dec.id)] = dict(meta)
            factors["pending_downgrades"] = pending_all
            assess_row.factors = factors

            session.commit()
            return _decision_to_dto(signed_dec, meta)

    def export_findings(
        self,
        *,
        tenant_id: uuid.UUID,
        fmt: str,
        snapshot_id: uuid.UUID | None = None,
    ) -> VulnExportFileDTO:
        """Render, schema-validate (VEX), and store downloadable export (FR-X-12, FR-X-13)."""
        with self._tenant_session(tenant_id) as session:
            repo = VulnRepository(session)
            if snapshot_id is not None:
                snap = repo.get_snapshot(snapshot_id)
                if snap is None:
                    raise NotFoundError(f"Snapshot {snapshot_id} was not found")
            else:
                snaps = repo.list_snapshots()
                if not snaps:
                    raise NotFoundError("No frozen snapshot found for export")
                snap = snaps[0]

            otm_doc = dict(snap.otm or {})
            banner_raw = otm_doc.get("banner")
            snap_in = VulnExportSnapshotInput(
                id=snap.id,
                tenant_id=snap.tenant_id,
                project_id=snap.project_id,
                source=snap.source,
                content_hash=snap.content_hash,
                frozen_at=snap.frozen_at,
                otm=otm_doc,
                banner=str(banner_raw) if banner_raw else None,
            )

            groups = repo.list_all_groups(snapshot_id=snap.id)
            group_ids = [g.id for g in groups]
            findings = repo.list_findings_for_groups(group_ids)
            assess_map = repo.list_latest_assessments_for_groups(group_ids, snapshot_id=snap.id)
            dec_map = repo.list_decisions_for_assessments([a.id for a in assess_map.values()])
            nodes_by_id = {c.node_id: c for c in extract_snapshot_nodes(otm_doc)}

            findings_by_group: dict[uuid.UUID, list[VulnFindingORM]] = {}
            for f in findings:
                if f.group_id is not None:
                    findings_by_group.setdefault(f.group_id, []).append(f)

            export_groups: list[VulnExportGroupInput] = []
            for grp in groups:
                members = findings_by_group.get(grp.id, [])
                norm_members = [_orm_finding_to_normalized(m) for m in members]
                cves = extract_cves_from_findings(norm_members)
                cwes = sorted({c for m in members for c in (m.cwe or [])})
                tools = sorted({str(m.tool) for m in members if m.tool})
                assess_row = assess_map.get(grp.id)
                assess_dto = (
                    _assessment_to_dto(assess_row, dec_map.get(assess_row.id, []))
                    if assess_row is not None
                    else None
                )
                cand_node = (
                    nodes_by_id.get(grp.mapped_node_id) if grp.mapped_node_id is not None else None
                )
                export_groups.append(
                    VulnExportGroupInput(
                        id=grp.id,
                        root_cause_key=grp.root_cause_key,
                        title=str(grp.title or grp.root_cause_key),
                        original_severity=(
                            assess_dto.original_severity
                            if assess_dto is not None
                            else _highest_severity(members)
                        ),
                        tier=assess_dto.tier if assess_dto is not None else None,
                        mapped_node_key=cand_node.stable_key if cand_node is not None else None,
                        mapped_node_name=cand_node.name if cand_node is not None else None,
                        mapping_status=grp.mapping_status,
                        linked_threat_key=assess_dto.linked_threat_key
                        if assess_dto is not None
                        else None,
                        re_review_required=assess_dto.re_review_required
                        if assess_dto is not None
                        else False,
                        architectural_context=(
                            assess_dto.architectural_context
                            if assess_dto is not None
                            else snap.source != "none"
                        ),
                        explanation=assess_dto.explanation if assess_dto is not None else None,
                        cwes=cwes,
                        cves=cves,
                        tools=tools,
                        factors=assess_dto.factors if assess_dto is not None else {},
                        decisions=assess_dto.decisions if assess_dto is not None else [],
                        findings=[_finding_to_dto(m) for m in members],
                    )
                )

            sev_order = {
                Severity.CRITICAL: 4,
                Severity.HIGH: 3,
                Severity.MEDIUM: 2,
                Severity.LOW: 1,
                Severity.INFO: 0,
            }
            tier_prio = {"act_now": 4, "fix_soon": 3, "track": 2, "deprioritized": 1}
            export_groups.sort(
                key=lambda item: (
                    -tier_prio.get(item.tier or "", 0),
                    -sev_order[item.original_severity],
                    item.root_cause_key,
                )
            )
            rendered = render_vuln_export(fmt=fmt, snapshot=snap_in, groups=export_groups)

        stored = self._artifact_store.put_bytes(
            tenant_id=tenant_id,
            content=rendered.content,
        )
        return VulnExportFileDTO(
            format=rendered.format,
            snapshot_id=snap_in.id,
            filename=rendered.filename,
            media_type=rendered.media_type,
            sha256=rendered.sha256,
            storage_uri=stored.storage_uri,
            content=rendered.content,
        )


__all__ = [
    "NormalizedFinding",
    "ParsedFindingsFile",
    "VulnAssessmentDTO",
    "VulnAssessmentListPageDTO",
    "VulnControlEffectivenessDTO",
    "VulnControlEffectivenessListDTO",
    "VulnDecisionDTO",
    "VulnExportFileDTO",
    "VulnFindingDTO",
    "VulnGroupDetailDTO",
    "VulnGroupListPageDTO",
    "VulnGroupSummaryDTO",
    "VulnImportBatchResultDTO",
    "VulnImportDTO",
    "VulnImportListPageDTO",
    "VulnIntelUploadDTO",
    "VulnService",
    "VulnSnapshotDTO",
    "VulnSnapshotListPageDTO",
    "dt",
]
