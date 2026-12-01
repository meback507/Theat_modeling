"""Allow grouped test-case ZIP bundles (`tests`) in `exports.format` (FR-O-6).

Requirements: FR-O-6, FR-O-9, FR-A-6, NFR-14.
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op

revision: str = "0006_exports_tests_format"
down_revision: str | Sequence[str] | None = "0005_exports"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.execute("ALTER TABLE exports DROP CONSTRAINT IF EXISTS ck_exports_format")
    op.execute(
        """
        ALTER TABLE exports ADD CONSTRAINT ck_exports_format
        CHECK (
            format IN (
                'csv','json','md','otm','sarif','mermaid','svg','drawio','pdf','docx','tests'
            )
        )
        """
    )


def downgrade() -> None:
    op.execute("DELETE FROM exports WHERE format = 'tests'")
    op.execute("ALTER TABLE exports DROP CONSTRAINT IF EXISTS ck_exports_format")
    op.execute(
        """
        ALTER TABLE exports ADD CONSTRAINT ck_exports_format
        CHECK (
            format IN (
                'csv','json','md','otm','sarif','mermaid','svg','drawio','pdf','docx'
            )
        )
        """
    )
