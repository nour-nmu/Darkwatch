"""Sync the knowledge base from NVD for the catalog products.

Full sync: every CVE that NVD returns for each product's match strings.
Incremental sync: only CVEs modified since the last successful run (with a
one-day overlap, so nothing falls between two runs).

Each run is recorded in kb_sync_run. A failed run is marked failed and keeps
what it already committed; re-running is always safe because writes are
idempotent (an unchanged record is skipped by its hash).
"""

from __future__ import annotations

import logging
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from darkwatch.kb.catalog import CatalogProduct
from darkwatch.kb.models import KbSyncRun
from darkwatch.kb.nvd_client import NvdClient
from darkwatch.kb.store import write_cve

log = logging.getLogger(__name__)

SOURCE = "nvd-cve-api-2.0"
OVERLAP = timedelta(days=1)
COMMIT_EVERY = 200


@dataclass(frozen=True)
class SyncSummary:
    run_id: int
    status: str
    cves_seen: int
    cves_written: int
    since: datetime | None


def last_successful_start(session: Session, product_keys: Iterable[str]) -> datetime | None:
    """Start time of the newest succeeded run that covered all of these products."""
    wanted = set(product_keys)
    runs = session.scalars(
        select(KbSyncRun)
        .where(KbSyncRun.status == "succeeded", KbSyncRun.source == SOURCE)
        .order_by(KbSyncRun.started_at.desc())
    )
    for run in runs:
        if wanted <= set(run.scope.get("products", [])):
            return run.started_at
    return None


def sync_products(
    sessions: sessionmaker,  # type: ignore[type-arg]
    client: NvdClient,
    products: Iterable[CatalogProduct],
    *,
    since: datetime | None = None,
    incremental: bool = False,
    now: Callable[[], datetime] = lambda: datetime.now(UTC),
) -> SyncSummary:
    products = list(products)
    keys = [p.key for p in products]

    with sessions() as session:
        if incremental and since is None:
            last = last_successful_start(session, keys)
            since = last - OVERLAP if last else None
        run = KbSyncRun(
            source=SOURCE,
            started_at=now(),
            status="running",
            scope={
                "products": keys,
                "match_strings": [m for p in products for m in p.match_strings()],
                "last_modified_since": since.isoformat() if since else None,
            },
            cves_seen=0,
            cves_written=0,
        )
        session.add(run)
        session.commit()
        run_id = run.id

    seen = written = 0
    try:
        with sessions() as session:
            pending = 0
            for product in products:
                for match in product.match_strings():
                    log.info("syncing %s (%s)", product.key, match)
                    for raw in client.iter_cves(
                        virtual_match_string=match, last_modified_since=since
                    ):
                        seen += 1
                        if write_cve(session, raw, run_id, now()):
                            written += 1
                            pending += 1
                        if pending >= COMMIT_EVERY:
                            session.commit()
                            pending = 0
            session.commit()
        status, error = "succeeded", None
    except Exception as exc:
        status, error = "failed", f"{type(exc).__name__}: {exc}"[:2000]
        raise
    finally:
        with sessions() as session:
            stored = session.get(KbSyncRun, run_id)
            if stored is not None:
                stored.status = status
                stored.error = error
                stored.finished_at = now()
                stored.cves_seen = seen
                stored.cves_written = written
                session.commit()

    return SyncSummary(run_id, status, seen, written, since)
