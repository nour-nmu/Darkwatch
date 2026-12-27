"""Sync the knowledge base from NVD for the catalog products.

Full sync: every CVE that NVD returns for each product's match strings, then
every stored CVE of those products that NVD no longer returned. NVD drops the
product list when it rejects a CVE, so the match strings alone would miss that and
the KB would keep reporting it. Run a full sync regularly for this reason.
Incremental sync: only CVEs modified since the products were last complete (with a
one-day overlap, so nothing falls between two runs; see runs.py).

Each run is recorded in kb_sync_run. A failed run is marked failed and keeps
what it already committed; re-running is always safe because writes are
idempotent (an unchanged record is skipped by its hash).
"""

from __future__ import annotations

import logging
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import select, tuple_
from sqlalchemy.orm import Session, sessionmaker

from darkwatch.kb.catalog import CatalogProduct
from darkwatch.kb.cve_program import NOT_ANALYSED
from darkwatch.kb.models import KbCpeMatch, KbCve, KbSyncRun
from darkwatch.kb.nvd_client import NvdClient, NvdError
from darkwatch.kb.runs import resume_point
from darkwatch.kb.store import lock_for_writing, write_cve

log = logging.getLogger(__name__)

SOURCE = "nvd-cve-api-2.0"
OVERLAP = timedelta(days=1)
COMMIT_EVERY = 200
MAX_REREADS = 20  # while a scan may be waiting: two minutes without an API key


@dataclass(frozen=True)
class SyncSummary:
    run_id: int
    status: str
    cves_seen: int
    cves_written: int
    since: datetime | None


def _stored_cves(session: Session, products: Iterable[CatalogProduct]) -> set[str]:
    pairs = [pair for p in products for pair in p.nvd_products]
    return set(
        session.scalars(
            select(KbCpeMatch.cve_id)
            .where(tuple_(KbCpeMatch.vendor, KbCpeMatch.product).in_(pairs))
            .where(KbCpeMatch.vulnerable.is_(True))
            # NVD never listed these for the product, so it has nothing to take back.
            .where(
                KbCpeMatch.cve_id.in_(select(KbCve.cve_id).where(KbCve.vuln_status != NOT_ANALYSED))
            )
        )
    )


def _fetch(
    session: Session,
    client: NvdClient,
    products: list[CatalogProduct],
    since: datetime | None,
    max_rereads: int | None,
) -> Iterator[dict[str, Any]]:
    returned: set[str] = set()
    for product in products:
        for match in product.match_strings():
            log.info("syncing %s (%s)", product.key, match)
            for raw in client.iter_cves(virtual_match_string=match, last_modified_since=since):
                returned.add(raw["id"])
                yield raw
    if since is None:
        missing = sorted(_stored_cves(session, products) - returned)
        for cve_id in missing[:max_rereads]:
            log.info("re-reading %s, which NVD no longer lists for these products", cve_id)
            yield from client.iter_cves(cve_id=cve_id)
        if max_rereads is not None and len(missing) > max_rereads:
            raise NvdError(f"NVD no longer lists {len(missing)} stored CVEs, too many for one run")


def _batches(records: Iterator[dict[str, Any]]) -> Iterator[list[dict[str, Any]]]:
    """Like itertools.batched, but what was read before an error is not lost."""
    batch: list[dict[str, Any]] = []
    try:
        for raw in records:
            batch.append(raw)
            if len(batch) == COMMIT_EVERY:
                yield batch
                batch = []
    except Exception:
        yield batch
        raise
    yield batch


def sync_products(
    sessions: sessionmaker,  # type: ignore[type-arg]
    client: NvdClient,
    products: Iterable[CatalogProduct],
    *,
    since: datetime | None = None,
    incremental: bool = False,
    max_rereads: int | None = None,
    now: Callable[[], datetime] = lambda: datetime.now(UTC),
) -> SyncSummary:
    """`max_rereads`: re-read at most this many stored CVEs that vanished from NVD's answer.
    Each costs a request, so a wrong answer could keep a caller busy for an hour. If there
    are more, the run fails but keeps its work, and the next run continues.
    """
    products = list(products)
    keys = [p.key for p in products]

    with sessions() as session:
        if incremental and since is None:
            last = resume_point(session, keys)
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
    status, error = "failed", "interrupted"  # stays so on Ctrl+C
    try:
        with sessions() as session:
            for batch in _batches(_fetch(session, client, products, since, max_rereads)):
                lock_for_writing(session)  # held only for this batch, never during a request
                for raw in batch:
                    seen += 1
                    written += write_cve(session, raw, run_id, now())
                session.commit()
                session.expunge_all()  # another writer may change these rows now
        status, error = "succeeded", ""
    except Exception as exc:
        error = f"{type(exc).__name__}: {exc}"[:2000]
        raise
    finally:
        with sessions() as session:
            stored = session.get(KbSyncRun, run_id)
            if stored is not None:
                stored.status = status
                stored.error = error or None
                stored.finished_at = now()
                stored.cves_seen = seen
                stored.cves_written = written
                session.commit()

    return SyncSummary(run_id, status, seen, written, since)
