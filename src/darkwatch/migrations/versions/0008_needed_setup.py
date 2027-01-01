"""the setup a CVE needs, from its publisher

Revision ID: 0008
Revises: 0007
Create Date: 2027-01-01 17:30:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0008"
down_revision: str | None = "0007"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "kb_setup",
        sa.Column("cve_id", sa.String(length=32), nullable=False),
        sa.Column("publisher", sa.Text(), nullable=False),
        sa.Column("text", sa.Text(), nullable=False),
        sa.PrimaryKeyConstraint("cve_id"),
    )


def downgrade() -> None:
    op.drop_table("kb_setup")
