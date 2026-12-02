"""Repositories for the isolated Vulnerability Context module (`vuln_*` tables only).

Requirements: FR-X-1 to FR-X-14, FR-A-6.
"""

from __future__ import annotations

import datetime as dt
import uuid
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from tmp.core.common.db import require_tenant_id
from tmp.core.common.ids import uuid7
from tmp.core.model.enums import Severity
from tmp.vuln.intel import ExploitIntelEntry
from tmp.vuln.orm import (
    VulnAssessmentORM,
    VulnControlEffectivenessORM,
    VulnDecisionORM,
    VulnExploitIntelORM,
    VulnFindingORM,
    VulnGroupORM,
    VulnImportORM,
    VulnSnapshotORM,
)


class VulnRepository:
    """Tenant-isolated repository operating strictly on `vuln_*` tables."""

    def __init__(self, session: Session) -> None:
        self._session = session

    def create_snapshot(
        self,
        *,
        project_id: uuid.UUID | None,
        source: str,
        content_hash: str,
        model_version_id: uuid.UUID | None = None,
        otm: dict[str, Any] | None = None,
        snapshot_id: uuid.UUID | None = None,
    ) -> VulnSnapshotORM:
        tid = require_tenant_id(self._session)
        row = VulnSnapshotORM(
            id=snapshot_id or uuid7(),
            tenant_id=tid,
            project_id=project_id,
            source=source,
            model_version_id=model_version_id,
            otm=otm,
            content_hash=content_hash,
        )
        self._session.add(row)
        self._session.flush()
        return row

    def get_snapshot(self, snapshot_id: uuid.UUID) -> VulnSnapshotORM | None:
        return self._session.scalar(
            select(VulnSnapshotORM).where(VulnSnapshotORM.id == snapshot_id)
        )

    def create_import(
        self,
        *,
        snapshot_id: uuid.UUID | None,
        tool: str | None,
        format: str | None,
        sha256: str,
        storage_uri: str | None = None,
        counts: dict[str, Any] | None = None,
        imported_by: uuid.UUID | None = None,
    ) -> VulnImportORM:
        tid = require_tenant_id(self._session)
        row = VulnImportORM(
            id=uuid7(),
            tenant_id=tid,
            snapshot_id=snapshot_id,
            tool=tool,
            format=format,
            sha256=sha256,
            storage_uri=storage_uri,
            counts=counts,
            imported_by=imported_by,
        )
        self._session.add(row)
        self._session.flush()
        return row

    def get_import(self, import_id: uuid.UUID) -> VulnImportORM | None:
        return self._session.scalar(select(VulnImportORM).where(VulnImportORM.id == import_id))

    def create_group(
        self,
        *,
        root_cause_key: str,
        title: str | None = None,
        mapped_node_id: uuid.UUID | None = None,
        mapping_confidence: float | None = None,
        mapping_status: str = "unmapped",
    ) -> VulnGroupORM:
        tid = require_tenant_id(self._session)
        row = VulnGroupORM(
            id=uuid7(),
            tenant_id=tid,
            root_cause_key=root_cause_key,
            title=title,
            mapped_node_id=mapped_node_id,
            mapping_confidence=mapping_confidence,
            mapping_status=mapping_status,
        )
        self._session.add(row)
        self._session.flush()
        return row

    def get_group(self, group_id: uuid.UUID) -> VulnGroupORM | None:
        return self._session.scalar(select(VulnGroupORM).where(VulnGroupORM.id == group_id))

    def create_finding(
        self,
        *,
        import_id: uuid.UUID,
        fingerprint: str,
        group_id: uuid.UUID | None = None,
        tool: str | None = None,
        rule_id: str | None = None,
        cwe: list[str] | None = None,
        title: str | None = None,
        description: str | None = None,
        severity: Severity | None = None,
        location: dict[str, Any] | None = None,
        raw: dict[str, Any] | None = None,
    ) -> VulnFindingORM:
        tid = require_tenant_id(self._session)
        row = VulnFindingORM(
            id=uuid7(),
            tenant_id=tid,
            import_id=import_id,
            group_id=group_id,
            tool=tool,
            rule_id=rule_id,
            cwe=cwe,
            title=title,
            description=description,
            severity=severity,
            location=location,
            raw=raw,
            fingerprint=fingerprint,
        )
        self._session.add(row)
        self._session.flush()
        return row

    def list_findings(self, import_id: uuid.UUID) -> list[VulnFindingORM]:
        return list(
            self._session.scalars(
                select(VulnFindingORM).where(VulnFindingORM.import_id == import_id)
            ).all()
        )

    def create_assessment(
        self,
        *,
        group_id: uuid.UUID,
        snapshot_id: uuid.UUID,
        tier: str,
        factors: dict[str, Any],
        original_severity: Severity | None = None,
        linked_threat_key: str | None = None,
        confidence: float | None = None,
        explanation: str | None = None,
        evidence: dict[str, Any] | None = None,
    ) -> VulnAssessmentORM:
        tid = require_tenant_id(self._session)
        row = VulnAssessmentORM(
            id=uuid7(),
            tenant_id=tid,
            group_id=group_id,
            snapshot_id=snapshot_id,
            tier=tier,
            original_severity=original_severity,
            factors=factors,
            linked_threat_key=linked_threat_key,
            confidence=confidence,
            explanation=explanation,
            evidence=evidence,
        )
        self._session.add(row)
        self._session.flush()
        return row

    def get_assessment(self, assessment_id: uuid.UUID) -> VulnAssessmentORM | None:
        return self._session.scalar(
            select(VulnAssessmentORM).where(VulnAssessmentORM.id == assessment_id)
        )

    def create_decision(
        self,
        *,
        assessment_id: uuid.UUID,
        action: str,
        reason: str | None = None,
        signed_off_by: uuid.UUID | None = None,
        expires_at: dt.date | None = None,
        re_review_on_snapshot_change: bool = True,
    ) -> VulnDecisionORM:
        tid = require_tenant_id(self._session)
        row = VulnDecisionORM(
            id=uuid7(),
            tenant_id=tid,
            assessment_id=assessment_id,
            action=action,
            reason=reason,
            signed_off_by=signed_off_by,
            expires_at=expires_at,
            re_review_on_snapshot_change=re_review_on_snapshot_change,
        )
        self._session.add(row)
        self._session.flush()
        return row

    def list_decisions(self, assessment_id: uuid.UUID) -> list[VulnDecisionORM]:
        return list(
            self._session.scalars(
                select(VulnDecisionORM).where(VulnDecisionORM.assessment_id == assessment_id)
            ).all()
        )

    def upsert_control_effectiveness(
        self,
        *,
        snapshot_id: uuid.UUID,
        control_key: str,
        attack_class: str,
        effectiveness: str,
        verified: bool,
        evidence: dict[str, Any] | None = None,
    ) -> VulnControlEffectivenessORM:
        tid = require_tenant_id(self._session)
        existing = self._session.scalar(
            select(VulnControlEffectivenessORM).where(
                VulnControlEffectivenessORM.snapshot_id == snapshot_id,
                VulnControlEffectivenessORM.control_key == control_key,
                VulnControlEffectivenessORM.attack_class == attack_class,
            )
        )
        if existing is not None:
            existing.effectiveness = effectiveness
            existing.verified = verified
            existing.evidence = evidence
            self._session.flush()
            return existing
        row = VulnControlEffectivenessORM(
            tenant_id=tid,
            snapshot_id=snapshot_id,
            control_key=control_key,
            attack_class=attack_class,
            effectiveness=effectiveness,
            verified=verified,
            evidence=evidence,
        )
        self._session.add(row)
        self._session.flush()
        return row

    def list_control_effectiveness(
        self, snapshot_id: uuid.UUID
    ) -> list[VulnControlEffectivenessORM]:
        return list(
            self._session.scalars(
                select(VulnControlEffectivenessORM).where(
                    VulnControlEffectivenessORM.snapshot_id == snapshot_id
                )
            ).all()
        )

    def list_imports(
        self,
        *,
        snapshot_id: uuid.UUID | None = None,
    ) -> list[VulnImportORM]:
        stmt = select(VulnImportORM).order_by(VulnImportORM.imported_at.desc(), VulnImportORM.id)
        if snapshot_id is not None:
            stmt = stmt.where(VulnImportORM.snapshot_id == snapshot_id)
        return list(self._session.scalars(stmt).all())

    def find_imports_by_idempotency_key(self, idempotency_key: str) -> list[VulnImportORM]:
        rows = list(
            self._session.scalars(
                select(VulnImportORM).order_by(VulnImportORM.imported_at.asc(), VulnImportORM.id)
            ).all()
        )
        return [
            row
            for row in rows
            if isinstance(row.counts, dict) and row.counts.get("idempotency_key") == idempotency_key
        ]

    def list_groups_for_scope(self, *, snapshot_id: uuid.UUID | None) -> list[VulnGroupORM]:
        """List existing groups linked to imports of the matching snapshot scope."""
        imp_stmt = select(VulnImportORM.id)
        if snapshot_id is None:
            imp_stmt = imp_stmt.where(VulnImportORM.snapshot_id.is_(None))
        else:
            imp_stmt = imp_stmt.where(VulnImportORM.snapshot_id == snapshot_id)
        import_ids = list(self._session.scalars(imp_stmt).all())
        if not import_ids:
            return []
        group_ids = list(
            self._session.scalars(
                select(VulnFindingORM.group_id)
                .where(
                    VulnFindingORM.import_id.in_(import_ids),
                    VulnFindingORM.group_id.is_not(None),
                )
                .distinct()
            ).all()
        )
        clean_ids = [gid for gid in group_ids if gid is not None]
        if not clean_ids:
            return []
        return list(
            self._session.scalars(
                select(VulnGroupORM).where(VulnGroupORM.id.in_(clean_ids)).order_by(VulnGroupORM.id)
            ).all()
        )

    def list_all_groups(self, *, snapshot_id: uuid.UUID | None = None) -> list[VulnGroupORM]:
        if snapshot_id is not None:
            return self.list_groups_for_scope(snapshot_id=snapshot_id)
        return list(self._session.scalars(select(VulnGroupORM).order_by(VulnGroupORM.id)).all())

    def list_findings_for_groups(
        self,
        group_ids: list[uuid.UUID],
    ) -> list[VulnFindingORM]:
        if not group_ids:
            return []
        return list(
            self._session.scalars(
                select(VulnFindingORM)
                .where(VulnFindingORM.group_id.in_(group_ids))
                .order_by(VulnFindingORM.id)
            ).all()
        )

    def list_latest_tiers_for_groups(
        self,
        group_ids: list[uuid.UUID],
        *,
        snapshot_id: uuid.UUID | None = None,
    ) -> dict[uuid.UUID, str]:
        if not group_ids:
            return {}
        stmt = select(VulnAssessmentORM).where(VulnAssessmentORM.group_id.in_(group_ids))
        if snapshot_id is not None:
            stmt = stmt.where(VulnAssessmentORM.snapshot_id == snapshot_id)
        stmt = stmt.order_by(VulnAssessmentORM.created_at.desc(), VulnAssessmentORM.id.desc())
        out: dict[uuid.UUID, str] = {}
        for row in self._session.scalars(stmt).all():
            if row.group_id not in out:
                out[row.group_id] = row.tier
        return out

    def list_snapshots(self, *, project_id: uuid.UUID | None = None) -> list[VulnSnapshotORM]:
        stmt = select(VulnSnapshotORM).order_by(
            VulnSnapshotORM.frozen_at.desc(), VulnSnapshotORM.id
        )
        if project_id is not None:
            stmt = stmt.where(VulnSnapshotORM.project_id == project_id)
        return list(self._session.scalars(stmt).all())

    def list_snapshot_ids_by_group(self, group_ids: list[uuid.UUID]) -> dict[uuid.UUID, uuid.UUID]:
        if not group_ids:
            return {}
        rows = self._session.execute(
            select(VulnFindingORM.group_id, VulnImportORM.snapshot_id)
            .join(VulnImportORM, VulnFindingORM.import_id == VulnImportORM.id)
            .where(
                VulnFindingORM.group_id.in_(group_ids),
                VulnImportORM.snapshot_id.is_not(None),
            )
        ).all()
        out: dict[uuid.UUID, uuid.UUID] = {}
        for gid, sid in rows:
            if gid is not None and sid is not None and gid not in out:
                out[gid] = sid
        return out

    def find_snapshot_for_group(self, group_id: uuid.UUID) -> VulnSnapshotORM | None:
        sid_map = self.list_snapshot_ids_by_group([group_id])
        sid = sid_map.get(group_id)
        if sid is None:
            return None
        return self.get_snapshot(sid)

    def upsert_exploit_intel(self, entries: list[ExploitIntelEntry]) -> tuple[int, int]:
        """Insert or merge EPSS / KEV rows into global `vuln_exploit_intel` catalog."""
        if not entries:
            return 0, 0
        cves = [e.cve for e in entries]
        existing_rows = {
            row.cve: row
            for row in self._session.scalars(
                select(VulnExploitIntelORM).where(VulnExploitIntelORM.cve.in_(cves))
            ).all()
        }
        inserted = 0
        updated = 0
        for item in entries:
            existing = existing_rows.get(item.cve)
            if existing is None:
                self._session.add(
                    VulnExploitIntelORM(
                        cve=item.cve,
                        epss=item.epss,
                        kev=item.kev,
                        source_date=item.source_date,
                    )
                )
                inserted += 1
            else:
                if item.epss is not None:
                    existing.epss = item.epss
                if item.kev is not None:
                    existing.kev = item.kev
                existing.source_date = item.source_date
                updated += 1
        self._session.flush()
        return inserted, updated

    def get_exploit_intel_map(self, cves: list[str]) -> dict[str, VulnExploitIntelORM]:
        clean = sorted({c.strip().upper() for c in cves if c.strip()})
        if not clean:
            return {}
        rows = self._session.scalars(
            select(VulnExploitIntelORM).where(VulnExploitIntelORM.cve.in_(clean))
        ).all()
        return {r.cve: r for r in rows}

    def list_assessments(
        self,
        *,
        snapshot_id: uuid.UUID | None = None,
        group_id: uuid.UUID | None = None,
        tier: str | None = None,
    ) -> list[VulnAssessmentORM]:
        stmt = select(VulnAssessmentORM).order_by(
            VulnAssessmentORM.created_at.desc(), VulnAssessmentORM.id.desc()
        )
        if snapshot_id is not None:
            stmt = stmt.where(VulnAssessmentORM.snapshot_id == snapshot_id)
        if group_id is not None:
            stmt = stmt.where(VulnAssessmentORM.group_id == group_id)
        if tier is not None:
            stmt = stmt.where(VulnAssessmentORM.tier == tier)
        return list(self._session.scalars(stmt).all())

    def list_latest_assessments_for_groups(
        self,
        group_ids: list[uuid.UUID],
        *,
        snapshot_id: uuid.UUID | None = None,
    ) -> dict[uuid.UUID, VulnAssessmentORM]:
        if not group_ids:
            return {}
        stmt = select(VulnAssessmentORM).where(VulnAssessmentORM.group_id.in_(group_ids))
        if snapshot_id is not None:
            stmt = stmt.where(VulnAssessmentORM.snapshot_id == snapshot_id)
        stmt = stmt.order_by(VulnAssessmentORM.created_at.desc(), VulnAssessmentORM.id.desc())
        out: dict[uuid.UUID, VulnAssessmentORM] = {}
        for row in self._session.scalars(stmt).all():
            if row.group_id not in out:
                out[row.group_id] = row
        return out

    def get_decision(self, decision_id: uuid.UUID) -> VulnDecisionORM | None:
        return self._session.scalar(
            select(VulnDecisionORM).where(VulnDecisionORM.id == decision_id)
        )

    def list_decisions_for_assessments(
        self, assessment_ids: list[uuid.UUID]
    ) -> dict[uuid.UUID, list[VulnDecisionORM]]:
        if not assessment_ids:
            return {}
        rows = self._session.scalars(
            select(VulnDecisionORM)
            .where(VulnDecisionORM.assessment_id.in_(assessment_ids))
            .order_by(VulnDecisionORM.created_at.asc(), VulnDecisionORM.id.asc())
        ).all()
        out: dict[uuid.UUID, list[VulnDecisionORM]] = {}
        for r in rows:
            out.setdefault(r.assessment_id, []).append(r)
        return out

    def flag_re_review_on_snapshot_change(
        self,
        *,
        project_id: uuid.UUID,
        new_snapshot_id: uuid.UUID,
        new_content_hash: str,
    ) -> int:
        """Flag prior approved/overridden decisions for re-review on snapshot changes."""
        prior_snaps = list(
            self._session.scalars(
                select(VulnSnapshotORM).where(
                    VulnSnapshotORM.project_id == project_id,
                    VulnSnapshotORM.id != new_snapshot_id,
                    VulnSnapshotORM.content_hash != new_content_hash,
                )
            ).all()
        )
        if not prior_snaps:
            return 0
        prior_snap_ids = [s.id for s in prior_snaps]
        prior_assessments = list(
            self._session.scalars(
                select(VulnAssessmentORM).where(VulnAssessmentORM.snapshot_id.in_(prior_snap_ids))
            ).all()
        )
        if not prior_assessments:
            return 0
        dec_map = self.list_decisions_for_assessments([a.id for a in prior_assessments])
        flagged = 0
        for assess in prior_assessments:
            decs = dec_map.get(assess.id, [])
            needs = any(
                d.re_review_on_snapshot_change
                and d.action in {"downgrade_approved", "override", "confirm"}
                for d in decs
            )
            if not needs:
                continue
            factors = dict(assess.factors or {})
            factors["re_review_required"] = True
            factors["re_review_reason"] = "snapshot_changed"
            factors["superseded_by_snapshot_id"] = str(new_snapshot_id)
            factors["superseded_by_content_hash"] = new_content_hash
            assess.factors = factors
            flagged += 1
        self._session.flush()
        return flagged
