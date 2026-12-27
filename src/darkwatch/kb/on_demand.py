"""Fetch CVE data for the products a scan found, at the moment it finds them.

The catalog holds the products loaded in advance. When a scan detects another one
that has a CPE, its CVEs are read live from the NVD API with the same sync job and
kept, so the next scan does not ask again until the data is a week old. A detected
catalog product is read again after the same time.

Products outside the catalog keep the "vers_map" mapping: nobody reviewed the product name, so
NVD may file some of its CVEs under a name we do not know. A lookup that fails or
finds nothing therefore stays on the "not checked" list.
"""

from __future__ import annotations

import logging
from collections.abc import Iterable
from contextlib import AbstractContextManager
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Protocol

import httpx
from sqlalchemy.orm import Session, sessionmaker

from darkwatch.contracts import TechnologyObservation
from darkwatch.kb.catalog import CatalogProduct, get_product, on_demand_key
from darkwatch.kb.nvd_client import NvdClient, NvdError
from darkwatch.kb.runs import complete_until
from darkwatch.kb.sync import MAX_REREADS, sync_products
from darkwatch.matching.normalize import ProductNormalizer, matchable_versions

log = logging.getLogger(__name__)

MAX_AGE = timedelta(days=7)
MAX_PRODUCTS = 25  # per scan; the client waits as NVD asks (without a key, 5 requests in 30 s)


class ClientFactory(Protocol):
    def __call__(self) -> AbstractContextManager[NvdClient]: ...


@dataclass
class OnDemandResult:
    available: set[tuple[str, str]] = field(default_factory=set)
    """Every vendor:product read completely, now or earlier."""
    warnings: list[str] = field(default_factory=list)


def _product(obs: TechnologyObservation, names: tuple[tuple[str, str], ...]) -> CatalogProduct:
    vendor, product = names[0]
    return CatalogProduct(
        key=on_demand_key(vendor, product),
        display_name=obs.technology,
        nvd_products=names,
        vers_names=(obs.technology,),
        vers_cpe=(vendor, product),
    )


def fetch_missing_products(
    sessions: sessionmaker[Session],
    make_client: ClientFactory,
    observations: Iterable[TechnologyObservation],
    *,
    now: datetime | None = None,
) -> OnDemandResult:
    """Read NVD data for detected products outside the catalog. Never raises for NVD errors."""
    now = now or datetime.now(UTC)
    normalizer = ProductNormalizer()
    wanted: dict[str, CatalogProduct] = {}
    for obs in observations:
        mapping = normalizer.map(obs)
        if not matchable_versions(obs):
            continue
        if mapping.catalog_key:
            wanted[mapping.catalog_key] = get_product(mapping.catalog_key)
        elif mapping.confidence == "vers_map":
            product = _product(obs, mapping.nvd_products)
            wanted[product.key] = product

    result = OnDemandResult()
    with sessions() as session:
        # The snapshot holds the catalog products only, so its date counts for them.
        read_until = complete_until(session, snapshots=True, others=wanted.values())
    due = []
    for key, product in wanted.items():
        read_at = read_until.get(key)
        if read_at is not None:
            result.available.update(product.nvd_products)
        if read_at is None or now - read_at > MAX_AGE:
            due.append(product)

    due.sort(key=lambda product: product.key in read_until)  # what was never read comes first

    for product in due[MAX_PRODUCTS:]:
        result.warnings.append(
            f"{product.display_name}: not looked up, a scan looks up {MAX_PRODUCTS} "
            "products at most. Scan again to continue."
        )
    if not due:
        return result
    with make_client() as client:
        for product in due[:MAX_PRODUCTS]:
            try:
                sync_products(sessions, client, [product], max_rereads=MAX_REREADS)
                result.available.update(product.nvd_products)
            except Exception as exc:  # one odd record must not cost the user the whole scan
                known = isinstance(exc, NvdError | httpx.HTTPError)
                reason = str(exc) if known else "its answer could not be used, see the worker log"
                log.warning("NVD lookup for %s failed: %s", product.key, exc, exc_info=not known)
                old = product.nvd_products[0] in result.available
                result.warnings.append(
                    f"{product.display_name}: the NVD lookup failed ({reason})."
                    + (" Older data was used." if old else "")
                )
    return result
