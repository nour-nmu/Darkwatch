"""owner versions and rechecks

Revision ID: 0003
Revises: 0002
Create Date: 2026-12-27 01:40:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0003"
down_revision: str | None = "0002"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    json = sa.JSON().with_variant(postgresql.JSONB(astext_type=sa.Text()), "postgresql")
    for table, column, empty in (
        ("website", "known_versions", "{}"),
        ("scan", "scanner_warnings", "[]"),
    ):
        op.add_column(table, sa.Column(column, json, nullable=False, server_default=empty))
        op.alter_column(table, column, server_default=None)
    op.add_column("scan", sa.Column("reuses_scan_id", sa.Uuid(), nullable=True))


def downgrade() -> None:
    op.drop_column("scan", "reuses_scan_id")
    op.drop_column("scan", "scanner_warnings")
    op.drop_column("website", "known_versions")
