"""Add suppression_candidates and notifications tables for Step 26 lifecycle & webhooks.

Requirements: FR-R-3, FR-R-5, FR-R-8, FR-A-6, NFR-14.
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op

revision: str = "0007_suppressions_notifs"
down_revision: str | Sequence[str] | None = "0006_exports_tests_format"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.execute(
        """
        CREATE TABLE suppression_candidates (
            id uuid PRIMARY KEY,
            tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
            project_id uuid NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
            threat_key text NOT NULL,
            source_threat_id uuid,
            source_version_id uuid,
            reason text NOT NULL,
            status text NOT NULL DEFAULT 'candidate'
                CHECK (status IN ('candidate', 'applied', 'dismissed')),
            created_by uuid REFERENCES users(id) ON DELETE SET NULL,
            created_at timestamptz NOT NULL DEFAULT now(),
            CONSTRAINT uq_suppression_project_key UNIQUE (project_id, threat_key)
        )
        """
    )
    op.execute(
        """
        CREATE INDEX ix_suppression_candidates_lookup
        ON suppression_candidates (tenant_id, project_id, threat_key)
        """
    )

    op.execute(
        """
        CREATE TABLE notifications (
            id uuid PRIMARY KEY,
            tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
            project_id uuid REFERENCES projects(id) ON DELETE CASCADE,
            user_id uuid REFERENCES users(id) ON DELETE CASCADE,
            event_type text NOT NULL,
            title text NOT NULL,
            body text NOT NULL,
            target_kind text,
            target_id uuid,
            payload jsonb NOT NULL DEFAULT '{}'::jsonb,
            read_at timestamptz,
            created_at timestamptz NOT NULL DEFAULT now()
        )
        """
    )
    op.execute(
        """
        CREATE INDEX ix_notifications_tenant_user_created
        ON notifications (tenant_id, user_id, created_at DESC)
        """
    )

    for tbl in ("suppression_candidates", "notifications"):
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


def downgrade() -> None:
    for tbl in ("notifications", "suppression_candidates"):
        op.execute(f"REVOKE ALL ON {tbl} FROM tmp_runtime")
        op.execute(f"DROP POLICY IF EXISTS tenant_isolation ON {tbl}")
        op.execute(f"DROP TABLE IF EXISTS {tbl} CASCADE")
