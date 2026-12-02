"""Dedicated least-privilege PostgreSQL role for Vulnerability Context (`FR-X-14`).

Grants `tmp_vuln_runtime` READ-ONLY (`SELECT`) on canonical model tables and
READ/WRITE (`SELECT, INSERT, UPDATE, DELETE`) exclusively on `vuln_*` tables.
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op

revision: str = "0002_vuln_role"
down_revision: str | Sequence[str] | None = "0001_vuln"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

READONLY_CANONICAL_TABLES = (
    "tenants",
    "projects",
    "model_versions",
    "nodes",
    "edges",
    "facts",
    "evidence",
    "threats",
    "threat_targets",
    "threat_facts",
    "threat_tags",
    "controls_applied",
)

VULN_RW_TABLES = (
    "vuln_snapshots",
    "vuln_imports",
    "vuln_findings",
    "vuln_groups",
    "vuln_assessments",
    "vuln_decisions",
    "vuln_control_effectiveness",
)


def upgrade() -> None:
    op.execute(
        """
        DO $$
        BEGIN
            IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'tmp_vuln_runtime') THEN
                CREATE ROLE tmp_vuln_runtime NOSUPERUSER NOCREATEDB NOCREATEROLE;
            END IF;
            EXECUTE format('GRANT tmp_vuln_runtime TO %I', current_user);
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'tmp_runtime') THEN
                GRANT tmp_vuln_runtime TO tmp_runtime;
            END IF;
        END
        $$;
        """
    )
    op.execute("GRANT USAGE ON SCHEMA public TO tmp_vuln_runtime")
    for tbl in READONLY_CANONICAL_TABLES:
        op.execute(f"GRANT SELECT ON TABLE {tbl} TO tmp_vuln_runtime")
    for tbl in VULN_RW_TABLES:
        op.execute(f"GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE {tbl} TO tmp_vuln_runtime")
    op.execute("GRANT SELECT, INSERT, UPDATE ON TABLE vuln_exploit_intel TO tmp_vuln_runtime")


def downgrade() -> None:
    for tbl in READONLY_CANONICAL_TABLES + VULN_RW_TABLES + ("vuln_exploit_intel",):
        op.execute(f"REVOKE ALL PRIVILEGES ON TABLE {tbl} FROM tmp_vuln_runtime")
    op.execute("REVOKE USAGE ON SCHEMA public FROM tmp_vuln_runtime")
