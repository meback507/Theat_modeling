"""Adjust RLS force flag on lookup tables and add auth/audit indexes.

Requirements: FR-A-1, FR-A-5, FR-A-6, NFR-14.
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op

revision: str = "0002_auth_lookup_rls"
down_revision: str | Sequence[str] | None = "0001_core"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    # Keep ENABLE ROW LEVEL SECURITY for tmp_runtime while permitting table-owner
    # system_session lookups for tenant bootstrap, email login, and token_hash auth.
    op.execute("ALTER TABLE tenants NO FORCE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE users NO FORCE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE api_tokens NO FORCE ROW LEVEL SECURITY")

    op.execute("CREATE UNIQUE INDEX uq_api_tokens_token_hash ON api_tokens (token_hash)")
    op.execute("CREATE INDEX idx_audit_log_tenant_at ON audit_log (tenant_id, at DESC)")


def downgrade() -> None:
    op.execute("DROP INDEX IF EXISTS idx_audit_log_tenant_at")
    op.execute("DROP INDEX IF EXISTS uq_api_tokens_token_hash")

    op.execute("ALTER TABLE api_tokens FORCE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE users FORCE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE tenants FORCE ROW LEVEL SECURITY")
