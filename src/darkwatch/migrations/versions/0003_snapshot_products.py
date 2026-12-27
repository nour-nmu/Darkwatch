"""say which products the shipped snapshots cover

Snapshots now name the products they cover. Databases that imported a shipped snapshot
before that get the same list here. Any other old snapshot covers nothing until the worker
has read its products again.

Revision ID: 0003
Revises: 0002
Create Date: 2026-12-27 12:00:00.000000
"""

import json
from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0003"
down_revision: str | None = "0002"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

SHIPPED = {
    "nvd-0e65f786157585f9": [  # data/kb
        "apache_http_server",
        "nginx",
        "php",
        "joomla",
        "wordpress",
        "jquery",
        "openssl",
    ],
    "nvd-0b272534b29ff8bc": ["apache_http_server", "nginx"],  # demo/kb
}


def upgrade() -> None:
    add_products = sa.text(
        "UPDATE kb_sync_run SET scope = scope || CAST(:added AS jsonb) "
        "WHERE scope->>'snapshot_id' = :snapshot_id AND scope->'products' IS NULL"
    )
    for snapshot_id, products in SHIPPED.items():
        added = json.dumps({"products": products})
        op.get_bind().execute(add_products, {"added": added, "snapshot_id": snapshot_id})


def downgrade() -> None:
    """Nothing to undo: the older version ignores the list."""
