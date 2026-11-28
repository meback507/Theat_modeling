"""Add tenant-isolated exports table for Step 20 register exports (FR-O-1, FR-O-9).

Requirements: FR-O-1, FR-O-9, FR-A-6, NFR-14.
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op

revision: str = "0005_exports"
down_revision: str | Sequence[str] | None = "0004_run_idempotency"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.execute(
        """
        CREATE TABLE exports (
            id uuid PRIMARY KEY,
            tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
            project_id uuid NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
            version_id uuid NOT NULL REFERENCES model_versions(id) ON DELETE CASCADE,
            run_id uuid,
            format text NOT NULL CONSTRAINT ck_exports_format
                CHECK (
                    format IN (
                        'csv','json','md','otm','sarif','mermaid','svg','drawio','pdf','docx'
                    )
                ),
            status text NOT NULL DEFAULT 'completed' CONSTRAINT ck_exports_status
                CHECK (status IN ('queued','running','completed','failed')),
            options jsonb NOT NULL DEFAULT '{}'::jsonb,
            filename text NOT NULL,
            media_type text NOT NULL,
            sha256 text NOT NULL,
            size_bytes bigint NOT NULL,
            storage_uri text NOT NULL,
            idempotency_key text,
            created_by uuid,
            created_at timestamptz NOT NULL DEFAULT now(),
            completed_at timestamptz
        )
        """
    )
    op.execute(
        "CREATE UNIQUE INDEX uq_exports_version_idempotency "
        "ON exports (tenant_id, version_id, idempotency_key) "
        "WHERE idempotency_key IS NOT NULL"
    )
    op.execute("CREATE INDEX idx_exports_version_created ON exports (version_id, created_at DESC)")
    op.execute("ALTER TABLE exports ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE exports FORCE ROW LEVEL SECURITY")
    op.execute(
        """
        CREATE POLICY tenant_isolation ON exports
        USING (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)
        WITH CHECK (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)
        """
    )
    op.execute("GRANT SELECT, INSERT, UPDATE, DELETE ON exports TO tmp_runtime")


def downgrade() -> None:
    op.execute("DROP TABLE IF EXISTS exports CASCADE")
