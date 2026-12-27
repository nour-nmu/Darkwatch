"""no repeated links or scores

NVD repeats a link for every publisher that names it, and sometimes a score. Each is kept
once now, a link with the tags of all its copies, and the database refuses another copy.

Revision ID: 0005
Revises: 0004
Create Date: 2026-12-27 15:00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0005"
down_revision: str | None = "0004"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

# The first copy stays. It gets the tags of all copies where they differ.
MERGE_TAGS = """
WITH copies AS (
    SELECT cve_id, url, min(id) AS first_id
    FROM kb_reference GROUP BY cve_id, url HAVING count(DISTINCT tags) > 1
), merged AS (
    SELECT c.first_id, jsonb_agg(DISTINCT tag) AS tags
    FROM copies c JOIN kb_reference r USING (cve_id, url), jsonb_array_elements(r.tags) AS tag
    GROUP BY c.first_id
)
UPDATE kb_reference r SET tags = merged.tags FROM merged WHERE r.id = merged.first_id
"""
DELETE_COPIES = """
DELETE FROM {table} WHERE id IN (
    SELECT id FROM (
        SELECT id, row_number() OVER (PARTITION BY {columns} ORDER BY id) AS copy FROM {table}
    ) AS numbered WHERE copy > 1
)
"""


def upgrade() -> None:
    op.execute(MERGE_TAGS)
    op.execute(DELETE_COPIES.format(table="kb_reference", columns="cve_id, url"))
    op.execute(
        DELETE_COPIES.format(table="kb_cvss", columns="cve_id, source, type, version, vector")
    )
    op.create_index("uq_kb_reference", "kb_reference", ["cve_id", sa.text("md5(url)")], unique=True)
    op.create_unique_constraint(
        "uq_kb_cvss", "kb_cvss", ["cve_id", "source", "type", "version", "vector"]
    )


def downgrade() -> None:
    op.drop_constraint("uq_kb_cvss", "kb_cvss")
    op.drop_index("uq_kb_reference", "kb_reference")
