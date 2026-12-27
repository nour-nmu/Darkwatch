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

from darkwatch.kb.catalog import MVP_CATALOG, CatalogProduct, on_demand_key
from darkwatch.kb.models import KbSyncRun


def has_every_name(
    key: str, read: Iterable[str] | None, others: Iterable[CatalogProduct] = ()
) -> bool:
    """False if this product has a new NVD name now that was not read then.

    `read` holds the match strings of a run or snapshot, None if they were not recorded.
    `others`: products outside the catalog, whose names are not known here.
    """
    products = (*MVP_CATALOG, *others)
    names = {name for p in products if p.key == key for name in p.match_strings()}
    return read is None or names <= set(read)


def complete_until(
    session: Session, *, snapshots: bool, others: Iterable[CatalogProduct] = ()
) -> dict[str, datetime | None]:
    """Per product, the date up to which every NVD change was read (None: not recorded).

    With `snapshots`, an imported snapshot counts for the products it says it covers. That
    is good enough to match with, but not to sync on from. `others`: see has_every_name.
    """
    others = tuple(others)
    until: dict[str, datetime | None] = {}
    runs = select(KbSyncRun).where(KbSyncRun.status == "succeeded").order_by(KbSyncRun.id)
    for run in session.scalars(runs):
        names = run.scope.get("match_strings")
        if "snapshot_id" in run.scope:
            if snapshots:
                stamp = run.scope.get("data_as_of")
                as_of = datetime.fromisoformat(stamp) if stamp else None
                products = run.scope.get("products", [])
                until = {key: as_of for key in products if has_every_name(key, names)}
            continue
        since = run.scope.get("last_modified_since")
        for key in run.scope.get("products", []):
            if not has_every_name(key, names, others):
                until.pop(key, None)
                continue
            known = until.get(key)
            if since is None or (known and datetime.fromisoformat(since) <= known):
                until[key] = run.started_at
    return until


def oldest(dates: Iterable[datetime | None]) -> datetime | None:
    """None if there is no date, or if one of them is not known."""
    dates = list(dates)
    known = [d for d in dates if d is not None]
    return min(known, default=None) if len(known) == len(dates) else None


def data_as_of(session: Session, on_demand: Iterable[tuple[str, str]] = ()) -> datetime | None:
    """The date the KB is current to: the oldest date of its catalog products.

    Products outside the catalog count only if they are named in `on_demand`. Nobody
    refreshes them until a scan finds them again, so they would hold the date back.
    """
    counted = {p.key for p in MVP_CATALOG} | {on_demand_key(*pair) for pair in on_demand}
    until = complete_until(session, snapshots=True)
    return oldest(date for key, date in until.items() if key in counted)


def resume_point(session: Session, product_keys: Iterable[str]) -> datetime | None:
    """Where an incremental sync of these products may start. None: a full sync is needed."""
    until = complete_until(session, snapshots=False)
    return oldest(until.get(key) for key in product_keys)
