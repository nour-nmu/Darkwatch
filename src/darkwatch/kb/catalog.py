"""MVP product catalog: which products the knowledge base is synced for.

STATUS: proposal (open decision D4). The team has not fixed the catalog yet.
These are the 7 products from the EASM plan, all of which Vers already maps
to a CPE vendor/product.

Each product lists every NVD CPE vendor:product it is published under. NVD is
not always consistent, which is why one product can have several. Example:
most Joomla! CVEs use `joomla:joomla\\!` (with an escaped "!"), but some use
`joomla:joomla`. Vers emits `joomla:joomla`, so Phase 3 normalization must map
it to both. Likewise, NVD files almost all nginx CVEs under `f5:nginx` or
`f5:nginx_open_source` (checked 2026-12-20: 2 CVEs under `nginx:nginx`), while
Vers emits `nginx:nginx`. NGINX Plus (`f5:nginx_plus`) is left out on purpose:
a banner cannot tell Plus from open source. The sync fetches all listed pairs.

NVD's virtualMatchString can also return neighbouring products; the matcher
filters on exact vendor/product, so extra rows in the KB are harmless.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass


@dataclass(frozen=True)
class CatalogProduct:
    key: str
    display_name: str
    nvd_products: tuple[tuple[str, str], ...]  # (vendor, product) as written in NVD CPEs
    vers_names: tuple[str, ...]  # technology names Vers reports
    vers_cpe: tuple[str, str]  # vendor, product that Vers writes in its CPE

    def match_strings(self) -> list[str]:
        """NVD virtualMatchString values selecting every CVE for this product."""
        return [f"cpe:2.3:a:{vendor}:{product}" for vendor, product in self.nvd_products]


MVP_CATALOG: tuple[CatalogProduct, ...] = (
    CatalogProduct(
        key="apache_http_server",
        display_name="Apache HTTP Server",
        nvd_products=(("apache", "http_server"),),
        vers_names=("Apache",),
        vers_cpe=("apache", "http_server"),
    ),
    CatalogProduct(
        key="nginx",
        display_name="nginx",
        nvd_products=(("nginx", "nginx"), ("f5", "nginx"), ("f5", "nginx_open_source")),
        vers_names=("Nginx",),
        vers_cpe=("nginx", "nginx"),
    ),
    CatalogProduct(
        key="php",
        display_name="PHP",
        nvd_products=(("php", "php"),),
        vers_names=("PHP",),
        vers_cpe=("php", "php"),
    ),
    CatalogProduct(
        key="joomla",
        display_name="Joomla!",
        nvd_products=(("joomla", "joomla\\!"), ("joomla", "joomla")),
        vers_names=("Joomla",),
        vers_cpe=("joomla", "joomla"),
    ),
    CatalogProduct(
        key="wordpress",
        display_name="WordPress",
        nvd_products=(("wordpress", "wordpress"),),
        vers_names=("WordPress",),
        vers_cpe=("wordpress", "wordpress"),
    ),
    CatalogProduct(
        key="jquery",
        display_name="jQuery",
        nvd_products=(("jquery", "jquery"),),
        vers_names=("jQuery",),
        vers_cpe=("jquery", "jquery"),
    ),
    CatalogProduct(
        key="openssl",
        display_name="OpenSSL",
        nvd_products=(("openssl", "openssl"),),
        vers_names=("OpenSSL",),
        vers_cpe=("openssl", "openssl"),
    ),
)


def get_product(key: str) -> CatalogProduct:
    for product in MVP_CATALOG:
        if product.key == key:
            return product
    known = ", ".join(p.key for p in MVP_CATALOG)
    raise KeyError(f"unknown catalog product {key!r}; known: {known}")


def catalog_pairs(keys: Iterable[str]) -> frozenset[tuple[str, str]]:
    """Every NVD vendor:product of these catalog products. Other keys are ignored."""
    wanted = set(keys)
    return frozenset(pair for p in MVP_CATALOG if p.key in wanted for pair in p.nvd_products)


def on_demand_key(vendor: str, product: str, other_names: int = 0) -> str:
    """The key in the sync history of a product outside the catalog (kb/on_demand.py).

    `other_names`: how many other names NVD uses for it. A new name means reading it again.
    """
    return f"nvd:{vendor}:{product}" + (f"+{other_names}" if other_names else "")
