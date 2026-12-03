"""Add kb_import_revisions and draft_rules tables for Step 35 (FR-K-5, FR-C-14).

Requirements: FR-K-5, FR-C-14, FR-A-6, NFR-14.
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op

revision: str = "0008_kb_rev_draft_rules"
down_revision: str | Sequence[str] | None = "0007_suppressions_notifs"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.execute(
        """
        CREATE TABLE kb_import_revisions (
            id uuid PRIMARY KEY,
            actor_user_id uuid,
            sources_summary jsonb NOT NULL DEFAULT '[]'::jsonb,
            diff_summary jsonb NOT NULL DEFAULT '{}'::jsonb,
            previous_bundles jsonb NOT NULL DEFAULT '[]'::jsonb,
            rolled_back_at timestamptz,
            created_at timestamptz NOT NULL DEFAULT now()
        )
        """
    )
    op.execute("GRANT SELECT ON kb_import_revisions TO tmp_runtime")

    op.execute(
        """
        CREATE TABLE draft_rules (
            id uuid PRIMARY KEY,
            tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
            project_id uuid REFERENCES projects(id) ON DELETE CASCADE,
            rule_id text NOT NULL,
            pack text NOT NULL DEFAULT 'learned',
            title text NOT NULL,
            rule_yaml text NOT NULL,
            positive_cases jsonb NOT NULL DEFAULT '[]'::jsonb,
            negative_cases jsonb NOT NULL DEFAULT '[]'::jsonb,
            rationale text NOT NULL DEFAULT '',
            source_fact_key text,
            evidence_refs jsonb NOT NULL DEFAULT '[]'::jsonb,
            status text NOT NULL DEFAULT 'draft'
                CHECK (status IN ('draft', 'tested', 'approved', 'rejected')),
            tests_passed boolean NOT NULL DEFAULT false,
            test_results jsonb NOT NULL DEFAULT '{}'::jsonb,
            proposed_by uuid REFERENCES users(id) ON DELETE SET NULL,
            approved_by uuid REFERENCES users(id) ON DELETE SET NULL,
            approved_at timestamptz,
            rejected_reason text,
            created_at timestamptz NOT NULL DEFAULT now(),
            updated_at timestamptz NOT NULL DEFAULT now(),
            CONSTRAINT uq_draft_rules_tenant_rule_id UNIQUE (tenant_id, rule_id),
            CONSTRAINT ck_draft_rules_approval_invariant CHECK (
                status <> 'approved' OR (tests_passed = true AND approved_by IS NOT NULL)
            )
        )
        """
    )
    op.execute(
        """
        CREATE INDEX ix_draft_rules_tenant_status
        ON draft_rules (tenant_id, status, created_at DESC)
        """
    )
    op.execute("ALTER TABLE draft_rules ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE draft_rules FORCE ROW LEVEL SECURITY")
    op.execute(
        """
        CREATE POLICY tenant_isolation ON draft_rules
        USING (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)
        WITH CHECK (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)
        """
    )
    op.execute("GRANT SELECT, INSERT, UPDATE, DELETE ON draft_rules TO tmp_runtime")


def downgrade() -> None:
    op.execute("REVOKE ALL ON draft_rules FROM tmp_runtime")
    op.execute("DROP POLICY IF EXISTS tenant_isolation ON draft_rules")
    op.execute("DROP TABLE IF EXISTS draft_rules CASCADE")
    op.execute("REVOKE ALL ON kb_import_revisions FROM tmp_runtime")
    op.execute("DROP TABLE IF EXISTS kb_import_revisions CASCADE")
