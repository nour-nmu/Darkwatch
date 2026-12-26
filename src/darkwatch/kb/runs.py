"""How current the knowledge base is, worked out from the recorded sync runs.

A run limited to recent changes (`--since`, `--incremental`) only continues a product
that was already complete up to that date. If it starts later, the changes in
between were never read, so the product stays as old as it was before.
"""

from __future__ import annotations

from collections.abc import Iterable
from datetime import datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from darkwatch.kb.catalog import MVP_CATALOG
from darkwatch.kb.models import KbSyncRun


def complete_until(session: Session, *, snapshots: bool) -> dict[str, datetime | None]:
    """Per product, the date up to which every NVD change was read (None: not recorded).

    With `snapshots`, an imported snapshot counts for every product. A snapshot can hold
    only some products, so that is good enough for a date but not to sync on from.
    """
    until: dict[str, datetime | None] = {}
    runs = select(KbSyncRun).where(KbSyncRun.status == "succeeded").order_by(KbSyncRun.id)
    for run in session.scalars(runs):
        if "snapshot_id" in run.scope:
            if snapshots:
                stamp = run.scope.get("data_as_of")
                as_of = datetime.fromisoformat(stamp) if stamp else None
                until = {p.key: as_of for p in MVP_CATALOG}
            continue
        since = run.scope.get("last_modified_since")
        for key in run.scope.get("products", []):
            known = until.get(key)
            if since is None or (known and datetime.fromisoformat(since) <= known):
                until[key] = run.started_at
    return until


def data_as_of(session: Session) -> datetime | None:
    """The date the whole KB is current to: the oldest of its products' dates."""
    dates = list(complete_until(session, snapshots=True).values())
    known = [d for d in dates if d is not None]
    return min(known, default=None) if len(known) == len(dates) else None


def resume_point(session: Session, product_keys: Iterable[str]) -> datetime | None:
    """Where an incremental sync of these products may start. None: a full sync is needed."""
    until = complete_until(session, snapshots=False)
    dates = [until.get(key) for key in product_keys]
    known = [d for d in dates if d is not None]
    return min(known, default=None) if len(known) == len(dates) else None
