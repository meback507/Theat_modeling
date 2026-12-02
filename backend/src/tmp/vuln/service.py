"""Application service for isolated Vulnerability Context operations (FR-X-1..3).

Operates strictly against `vuln_*` tables via `VulnRepository` and read-only
storage; never writes to canonical model tables (FR-X-14).
"""

from __future__ import annotations

import datetime as dt
import json
import uuid
from collections.abc import Callable
from typing import Any

from sqlalchemy.orm import Session, sessionmaker

from tmp.core.common.capabilities import compute_rules_only_capabilities
from tmp.core.common.config import AppSettings
from tmp.core.common.db import require_tenant_id, tenant_session
from tmp.core.common.exceptions import NotFoundError, ServiceUnavailableError, ValidationError
from tmp.core.common.ids import uuid7
from tmp.core.common.storage import ArtifactStore
from tmp.core.llm.gateway import LLMGateway
from tmp.core.llm.providers import LLMProvider
from tmp.core.model.enums import Severity
from tmp.core.model.snapshots import read_model_version_snapshot
from tmp.vuln.dedupe import assign_root_cause_keys, code_group_prefix_and_line
from tmp.vuln.mapper import SnapshotNodeCandidate, extract_snapshot_nodes, resolve_group_mapping
from tmp.vuln.models import (
    NormalizedFinding,
    ParsedFindingsFile,
    VulnFindingDTO,
    VulnGroupDetailDTO,
    VulnGroupListPageDTO,
    VulnGroupSummaryDTO,
    VulnImportBatchResultDTO,
    VulnImportDTO,
    VulnImportListPageDTO,
    VulnSnapshotDTO,
    VulnSnapshotListPageDTO,
)
from tmp.vuln.orm import VulnFindingORM, VulnGroupORM, VulnImportORM, VulnSnapshotORM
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
        on_import_completed: Callable[[uuid.UUID, dict[str, Any]], None] | None = None,
    ) -> None:
        self._session_factory = session_factory
        self._artifact_store = artifact_store
        self._settings = settings
        self._provider_getter = provider_getter
        self._on_import_completed = on_import_completed

    def _require_factory(self) -> sessionmaker[Session]:
        if self._session_factory is None:
            raise ServiceUnavailableError("Database session factory is not configured")
        return self._session_factory

    def _active_gateway(self) -> LLMGateway | None:
        provider = self._provider_getter() if self._provider_getter is not None else None
        caps = compute_rules_only_capabilities(settings=self._settings, provider_override=provider)
        if caps.rules_only_mode:
            return None
        return LLMGateway(settings=self._settings, provider=provider)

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

        with tenant_session(self._require_factory(), tenant_id) as session:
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
        with tenant_session(self._require_factory(), tenant_id) as session:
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

        with tenant_session(self._require_factory(), tenant_id) as session:
            tid = require_tenant_id(session)
            repo = VulnRepository(session)

            snapshot_candidates: list[SnapshotNodeCandidate] = []
            if snapshot_id is not None:
                snap_row = repo.get_snapshot(snapshot_id)
                if snap_row is None:
                    raise NotFoundError(f"Snapshot {snapshot_id} was not found")
                snapshot_candidates = extract_snapshot_nodes(dict(snap_row.otm or {}))

            gateway = self._active_gateway() if snapshot_candidates else None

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
        with tenant_session(self._require_factory(), tenant_id) as session:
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
        with tenant_session(self._require_factory(), tenant_id) as session:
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

        with tenant_session(self._require_factory(), tenant_id) as session:
            repo = VulnRepository(session)
            groups = repo.list_all_groups(snapshot_id=snapshot_id)
            group_ids = [g.id for g in groups]
            findings = repo.list_findings_for_groups(group_ids)
            tiers_by_group = repo.list_latest_tiers_for_groups(group_ids, snapshot_id=snapshot_id)
            snap_ids_by_group = repo.list_snapshot_ids_by_group(group_ids)

            node_meta_by_snap: dict[uuid.UUID, dict[uuid.UUID, SnapshotNodeCandidate]] = {}
            for sid in set(snap_ids_by_group.values()):
                snap_obj = repo.get_snapshot(sid)
                if snap_obj is not None:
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
                grp_tier = tiers_by_group.get(grp.id)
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
        tiers = repo.list_latest_tiers_for_groups([grp.id], snapshot_id=snapshot_id)
        resolved_sid = snapshot_id or repo.list_snapshot_ids_by_group([grp.id]).get(grp.id)
        cand_node: SnapshotNodeCandidate | None = None
        if resolved_sid is not None and grp.mapped_node_id is not None:
            snap_obj = repo.get_snapshot(resolved_sid)
            if snap_obj is not None:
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
            tier=tiers.get(grp.id),
            mapped_node_id=grp.mapped_node_id,
            mapped_node_key=cand_node.stable_key if cand_node else None,
            mapped_node_name=cand_node.name if cand_node else None,
            mapping_confidence=grp.mapping_confidence,
            mapping_status=grp.mapping_status,
            raw_count=len(members),
            tools=sorted({str(m.tool) for m in members if m.tool}),
            cwes=sorted({c for m in members for c in (m.cwe or [])}),
            findings=[_finding_to_dto(m) for m in members],
        )

    def get_group_detail(self, *, tenant_id: uuid.UUID, group_id: uuid.UUID) -> VulnGroupDetailDTO:
        """Return one root-cause group and every normalized member finding."""
        with tenant_session(self._require_factory(), tenant_id) as session:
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

        with tenant_session(self._require_factory(), tenant_id) as session:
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

            grp.mapped_node_id = matched.node_id
            grp.mapping_confidence = 1.0
            grp.mapping_status = "manual"
            session.commit()
            return self._build_group_detail(repo=repo, grp=grp, snapshot_id=snap.id)


__all__ = [
    "NormalizedFinding",
    "ParsedFindingsFile",
    "VulnFindingDTO",
    "VulnGroupDetailDTO",
    "VulnGroupListPageDTO",
    "VulnGroupSummaryDTO",
    "VulnImportBatchResultDTO",
    "VulnImportDTO",
    "VulnImportListPageDTO",
    "VulnService",
    "VulnSnapshotDTO",
    "VulnSnapshotListPageDTO",
    "dt",
]
