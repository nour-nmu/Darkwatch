"""patched cves

The summary of a scan counts the levels of the findings under "levels" now. "bands" counted
the score of our own, which is gone.

Revision ID: 0006
Revises: 0005
Create Date: 2026-12-31 22:00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0006"
down_revision: str | None = "0005"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "patched_cve",
        sa.Column("website_id", sa.Uuid(), nullable=False),
        sa.Column("technology", sa.String(length=200), nullable=False),
        sa.Column("cve_id", sa.String(length=30), nullable=False),
        sa.Column("organization_id", sa.Uuid(), nullable=False),
        sa.Column("marked_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("note_hidden", sa.Boolean(), nullable=False),
        sa.ForeignKeyConstraint(["organization_id"], ["organization.id"]),
        sa.ForeignKeyConstraint(["website_id"], ["website.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("website_id", "technology", "cve_id"),
    )
    op.execute(
        "UPDATE scan SET summary = summary - 'cvss' - 'bands' "
        "|| jsonb_build_object('levels', summary->'cvss') WHERE summary ? 'cvss'"
    )


def downgrade() -> None:
    op.execute(
        "UPDATE scan SET summary = summary - 'levels' "
        "|| jsonb_build_object('cvss', summary->'levels', 'bands', '{}'::jsonb) "
        "WHERE summary ? 'levels'"
    )
    op.drop_table("patched_cve")
