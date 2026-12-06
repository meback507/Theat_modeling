"""Add per-tenant wrapped encryption keys table with RLS for Step 46.

Requirements: FR-A-6, NFR-1, NFR-14.
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op

revision: str = "0009_tenant_keys"
down_revision: str | Sequence[str] | None = "0008_kb_rev_draft_rules"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.execute(
        """
        CREATE TABLE tenant_keys (
            id uuid PRIMARY KEY,
            tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
            key_version integer NOT NULL CHECK (key_version >= 1),
            algorithm text NOT NULL DEFAULT 'AES-256-GCM',
            wrapped_dek bytea NOT NULL,
            dek_fingerprint text NOT NULL,
            status text NOT NULL DEFAULT 'active'
                CHECK (status IN ('active', 'retired', 'revoked')),
            created_by uuid REFERENCES users(id) ON DELETE SET NULL,
            created_at timestamptz NOT NULL DEFAULT now(),
            rotated_at timestamptz,
            CONSTRAINT uq_tenant_keys_tenant_version UNIQUE (tenant_id, key_version)
        )
        """
    )
    op.execute(
        """
        CREATE UNIQUE INDEX uq_tenant_keys_active_per_tenant
        ON tenant_keys (tenant_id)
        WHERE status = 'active'
        """
    )
    op.execute("ALTER TABLE tenant_keys ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE tenant_keys FORCE ROW LEVEL SECURITY")
    op.execute(
        """
        CREATE POLICY tenant_isolation ON tenant_keys
        USING (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)
        WITH CHECK (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)
        """
    )
    op.execute("GRANT SELECT, INSERT, UPDATE, DELETE ON tenant_keys TO tmp_runtime")


def downgrade() -> None:
    op.execute("REVOKE ALL ON tenant_keys FROM tmp_runtime")
    op.execute("DROP POLICY IF EXISTS tenant_isolation ON tenant_keys")
    op.execute("DROP INDEX IF EXISTS uq_tenant_keys_active_per_tenant")
    op.execute("DROP TABLE IF EXISTS tenant_keys CASCADE")
