"""Product normalization: map what Vers observed to every NVD vendor:product.

Lookup order (EASM plan 6.2):

1. Vers's CPE vendor:product is a curated catalog alias -> all NVD names of that
   product, confidence "curated".
2. Vers's technology name is a curated catalog name -> same, "curated".
3. Otherwise Vers's own CPE vendor:product, unreviewed -> confidence "vers_map".
4. No vendor/product at all -> "none" (the technology cannot be matched).

Only "curated" mappings may support "Applicable with strong evidence" later.

STATUS: the alias data lives in the catalog (open decision D4). Moving it to
the Product / Product Alias tables from the ERD is planned once the catalog is
agreed.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass

from darkwatch.contracts.common import ProductMapping
from darkwatch.contracts.observation import TechnologyObservation
from darkwatch.kb.catalog import MVP_CATALOG, CatalogProduct
from darkwatch.matching.version import version_span


@dataclass(frozen=True)
class MappedProduct:
    confidence: ProductMapping
    nvd_products: tuple[tuple[str, str], ...]
    catalog_key: str | None
    reason: str


def matchable_versions(obs: TechnologyObservation) -> tuple[str, str | None] | None:
    """The version to match, as (version, None) or as the ends of a range, or None.

    A range is enough for CVEs that affect every version in it (decided by Nour, 2026-12-26).
    """
    if obs.cpe.ready and obs.version is not None:
        return obs.version, None
    if obs.cpe.reason == "range_not_exact" and obs.version_range:
        return version_span(obs.version_range)
    return None


def _norm(text: str) -> str:
    return "".join(ch for ch in text.casefold() if ch.isalnum())


class ProductNormalizer:
    def __init__(
        self,
        catalog: tuple[CatalogProduct, ...] = MVP_CATALOG,
        *,
        also_synced: Iterable[tuple[str, str]] = (),
    ) -> None:
        """`also_synced`: NVD vendor:product pairs fetched outside the catalog (kb/on_demand.py)."""
        self._by_cpe = {p.vers_cpe: p for p in catalog}
        self._synced = {pair for p in catalog for pair in p.nvd_products} | set(also_synced)
        self._by_name = {_norm(name): p for p in catalog for name in p.vers_names}

    def is_synced(self, mapping: MappedProduct) -> bool:
        """Is NVD data fetched for this product? Other products are at best there by chance."""
        return any(pair in self._synced for pair in mapping.nvd_products)

    def map(self, obs: TechnologyObservation, *, use_aliases: bool = True) -> MappedProduct:
        vendor, product = obs.cpe.vendor, obs.cpe.product
        if use_aliases:
            hit = self._by_cpe.get((vendor, product)) if vendor and product else None
            if hit is None:
                hit = self._by_name.get(_norm(obs.technology))
            if hit is not None:
                return MappedProduct(
                    "curated",
                    hit.nvd_products,
                    hit.key,
                    f"catalog product {hit.key!r}",
                )
        if vendor and product:
            return MappedProduct(
                "vers_map",
                ((vendor, product),),
                None,
                "Vers CPE mapping, not reviewed" if use_aliases else "aliases disabled",
            )
        return MappedProduct("none", (), None, "no CPE vendor/product")
