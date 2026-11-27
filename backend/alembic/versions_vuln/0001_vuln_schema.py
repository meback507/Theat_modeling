"""Vulnerability Context schema (`vuln_*`), gated on `feature.vuln_context`.

Mirrors docs/spec/03-DATA-MODEL.md sections 3 and 4.
Requirements: FR-X-1 to FR-X-14, FR-A-6, NFR-14.
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op

revision: str = "0001_vuln"
down_revision: str | Sequence[str] | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

VULN_TENANT_TABLES = [
    "vuln_snapshots",
    "vuln_imports",
    "vuln_findings",
    "vuln_groups",
    "vuln_assessments",
    "vuln_decisions",
    "vuln_control_effectiveness",
]


def upgrade() -> None:
    op.execute(
        """
        CREATE TABLE vuln_snapshots (
            id uuid PRIMARY KEY,
            tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
            project_id uuid,
            source text NOT NULL CONSTRAINT ck_vuln_snapshots_source CHECK (
                source IN ('platform_model', 'otm_import', 'none')
            ),
            model_version_id uuid,
            otm jsonb,
            frozen_at timestamptz NOT NULL DEFAULT now(),
            content_hash text NOT NULL
        )
        """
    )

    op.execute(
        """
        CREATE TABLE vuln_imports (
            id uuid PRIMARY KEY,
            tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
            snapshot_id uuid REFERENCES vuln_snapshots(id) ON DELETE SET NULL,
            tool text,
            format text,
            sha256 text NOT NULL,
            storage_uri text,
            counts jsonb,
            imported_by uuid,
            imported_at timestamptz NOT NULL DEFAULT now()
        )
        """
    )

    op.execute(
        """
        CREATE TABLE vuln_groups (
            id uuid PRIMARY KEY,
            tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
            root_cause_key text NOT NULL,
            title text,
            mapped_node_id uuid,
            mapping_confidence numeric(3, 2),
            mapping_status text NOT NULL DEFAULT 'unmapped'
        )
        """
    )

    op.execute(
        """
        CREATE TABLE vuln_findings (
            id uuid PRIMARY KEY,
            tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
            import_id uuid NOT NULL REFERENCES vuln_imports(id) ON DELETE CASCADE,
            group_id uuid REFERENCES vuln_groups(id) ON DELETE SET NULL,
            tool text,
            rule_id text,
            cwe text[],
            title text,
            description text,
            severity severity,
            location jsonb,
            raw jsonb,
            fingerprint text NOT NULL
        )
        """
    )

    op.execute(
        """
        CREATE TABLE vuln_assessments (
            id uuid PRIMARY KEY,
            tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
            group_id uuid NOT NULL REFERENCES vuln_groups(id) ON DELETE CASCADE,
            snapshot_id uuid NOT NULL REFERENCES vuln_snapshots(id) ON DELETE CASCADE,
            tier text NOT NULL CONSTRAINT ck_vuln_assessments_tier CHECK (
                tier IN ('act_now', 'fix_soon', 'track', 'deprioritized')
            ),
            original_severity severity,
            factors jsonb NOT NULL,
            linked_threat_key text,
            confidence numeric(3, 2),
            explanation text,
            evidence jsonb,
            created_at timestamptz NOT NULL DEFAULT now()
        )
        """
    )

    op.execute(
        """
        CREATE TABLE vuln_decisions (
            id uuid PRIMARY KEY,
            tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
            assessment_id uuid NOT NULL REFERENCES vuln_assessments(id) ON DELETE CASCADE,
            action text NOT NULL CONSTRAINT ck_vuln_decisions_action CHECK (
                action IN (
                    'confirm',
                    'override',
                    'downgrade_proposed',
                    'downgrade_approved',
                    'downgrade_rejected'
                )
            ),
            reason text,
            signed_off_by uuid,
            expires_at date,
            re_review_on_snapshot_change boolean NOT NULL DEFAULT true,
            created_at timestamptz NOT NULL DEFAULT now()
        )
        """
    )

    op.execute(
        """
        CREATE TABLE vuln_control_effectiveness (
            tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
            snapshot_id uuid NOT NULL REFERENCES vuln_snapshots(id) ON DELETE CASCADE,
            control_key text NOT NULL,
            attack_class text NOT NULL,
            effectiveness text CONSTRAINT ck_vuln_control_eff CHECK (
                effectiveness IN ('none', 'reduces', 'blocks')
            ),
            verified boolean NOT NULL,
            evidence jsonb,
            PRIMARY KEY (snapshot_id, control_key, attack_class)
        )
        """
    )

    op.execute(
        """
        CREATE TABLE vuln_exploit_intel (
            cve text PRIMARY KEY,
            epss numeric(6, 5),
            kev boolean,
            source_date date
        )
        """
    )

    for tbl in VULN_TENANT_TABLES:
        op.execute(f"ALTER TABLE {tbl} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {tbl} FORCE ROW LEVEL SECURITY")
        op.execute(
            f"""
            CREATE POLICY tenant_isolation ON {tbl}
            USING (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)
            WITH CHECK (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)
            """
        )
        op.execute(f"GRANT SELECT, INSERT, UPDATE, DELETE ON {tbl} TO tmp_runtime")

    op.execute("GRANT SELECT, INSERT, UPDATE ON vuln_exploit_intel TO tmp_runtime")


def downgrade() -> None:
    op.execute("DROP TABLE IF EXISTS vuln_exploit_intel CASCADE")
    for tbl in reversed(VULN_TENANT_TABLES):
        op.execute(f"DROP TABLE IF EXISTS {tbl} CASCADE")
