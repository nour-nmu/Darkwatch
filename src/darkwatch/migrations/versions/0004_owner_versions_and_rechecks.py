"""owner versions and rechecks

A test version of this migration had the number 0003. A database that ran it has the columns
already, so only missing ones are added, and it never ran the published 0003, which is safe to
run twice.

Revision ID: 0004
Revises: 0003
Create Date: 2026-12-27 01:40:00
"""

from collections.abc import Sequence
from importlib import import_module

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0004"
down_revision: str | None = "0003"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    import_module("darkwatch.migrations.versions.0003_snapshot_products").upgrade()
    json = sa.JSON().with_variant(postgresql.JSONB(astext_type=sa.Text()), "postgresql")
    inspector = sa.inspect(op.get_bind())
    existing = {t: {c["name"] for c in inspector.get_columns(t)} for t in ("website", "scan")}
    for table, column, empty in (
        ("website", "known_versions", "{}"),
        ("scan", "scanner_warnings", "[]"),
    ):
        if column not in existing[table]:
            op.add_column(table, sa.Column(column, json, nullable=False, server_default=empty))
            op.alter_column(table, column, server_default=None)
    if "reuses_scan_id" not in existing["scan"]:
        op.add_column("scan", sa.Column("reuses_scan_id", sa.Uuid(), nullable=True))


def downgrade() -> None:
    op.drop_column("scan", "reuses_scan_id")
    op.drop_column("scan", "scanner_warnings")
    op.drop_column("website", "known_versions")
