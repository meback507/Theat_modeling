"""Add tenant-isolated gap_questions table for FR-P-6 project gap question tracking.

Requirements: FR-P-6, FR-A-6, NFR-14.
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op

revision: str = "0003_gap_questions"
down_revision: str | Sequence[str] | None = "0002_auth_lookup_rls"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.execute(
        """
        CREATE TABLE gap_questions (
            id uuid PRIMARY KEY,
            tenant_id uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
            project_id uuid NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
            version_id uuid,
            question_text text NOT NULL,
            answer_type text NOT NULL CONSTRAINT ck_gap_questions_answer_type
                CHECK (answer_type IN ('boolean', 'choice', 'text')),
            choices jsonb NOT NULL DEFAULT '[]'::jsonb,
            maps_to_fact_key text NOT NULL,
            subject_kind text NOT NULL DEFAULT 'project' CONSTRAINT ck_gap_questions_subject_kind
                CHECK (subject_kind IN ('node', 'edge', 'project')),
            subject_id uuid,
            status text NOT NULL DEFAULT 'open' CONSTRAINT ck_gap_questions_status
                CHECK (status IN ('open', 'answered', 'dismissed')),
            answer_value jsonb,
            fact_id uuid,
            created_at timestamptz NOT NULL DEFAULT now(),
            answered_at timestamptz
        )
        """
    )
    op.execute(
        "CREATE INDEX idx_gap_questions_project_status ON gap_questions (project_id, status)"
    )
    op.execute("ALTER TABLE gap_questions ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE gap_questions FORCE ROW LEVEL SECURITY")
    op.execute(
        """
        CREATE POLICY tenant_isolation ON gap_questions
        USING (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)
        WITH CHECK (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid)
        """
    )
    op.execute("GRANT SELECT, INSERT, UPDATE, DELETE ON gap_questions TO tmp_runtime")


def downgrade() -> None:
    op.execute("DROP TABLE IF EXISTS gap_questions CASCADE")
