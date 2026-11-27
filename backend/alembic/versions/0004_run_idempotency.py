"""Add idempotency_key on runs and supporting stage indexes for FR-P/NFR-6 orchestration.

Requirements: NFR-6, FR-L-6, NFR-14.
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op

revision: str = "0004_run_idempotency"
down_revision: str | Sequence[str] | None = "0003_gap_questions"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.execute("ALTER TABLE runs ADD COLUMN idempotency_key text")
    op.execute(
        "CREATE UNIQUE INDEX uq_runs_project_idempotency "
        "ON runs (tenant_id, project_id, idempotency_key) "
        "WHERE idempotency_key IS NOT NULL"
    )
    op.execute("CREATE INDEX idx_runs_project_created ON runs (project_id, created_at DESC)")
    op.execute("CREATE INDEX idx_run_stages_run_id ON run_stages (run_id)")


def downgrade() -> None:
    op.execute("DROP INDEX IF EXISTS idx_run_stages_run_id")
    op.execute("DROP INDEX IF EXISTS idx_runs_project_created")
    op.execute("DROP INDEX IF EXISTS uq_runs_project_idempotency")
    op.execute("ALTER TABLE runs DROP COLUMN IF EXISTS idempotency_key")
