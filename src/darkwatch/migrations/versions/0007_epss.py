"""epss scores

Revision ID: 0007
Revises: 0006
Create Date: 2026-12-31 23:00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0007"
down_revision: str | None = "0006"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "kb_epss",
        sa.Column("cve_id", sa.String(length=32), nullable=False),
        sa.Column("probability", sa.Float(), nullable=False),
        sa.Column("percentile", sa.Float(), nullable=False),
        sa.PrimaryKeyConstraint("cve_id"),
    )


def downgrade() -> None:
    op.drop_table("kb_epss")
    op.execute("DELETE FROM kb_sync_run WHERE source = 'epss'")
