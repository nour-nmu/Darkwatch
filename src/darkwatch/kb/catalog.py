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

from dataclasses import dataclass


@dataclass(frozen=True)
class CatalogProduct:
    key: str
    display_name: str
    nvd_products: tuple[tuple[str, str], ...]  # (vendor, product) as written in NVD CPEs
    vers_names: tuple[str, ...]  # technology names Vers reports

    def match_strings(self) -> list[str]:
        """NVD virtualMatchString values selecting every CVE for this product."""
        return [f"cpe:2.3:a:{vendor}:{product}" for vendor, product in self.nvd_products]


MVP_CATALOG: tuple[CatalogProduct, ...] = (
    CatalogProduct(
        "apache_http_server", "Apache HTTP Server", (("apache", "http_server"),), ("Apache",)
    ),
    CatalogProduct(
        "nginx",
        "nginx",
        (("nginx", "nginx"), ("f5", "nginx"), ("f5", "nginx_open_source")),
        ("Nginx",),
    ),
    CatalogProduct("php", "PHP", (("php", "php"),), ("PHP",)),
    CatalogProduct(
        "joomla", "Joomla!", (("joomla", "joomla\\!"), ("joomla", "joomla")), ("Joomla",)
    ),
    CatalogProduct("wordpress", "WordPress", (("wordpress", "wordpress"),), ("WordPress",)),
    CatalogProduct("jquery", "jQuery", (("jquery", "jquery"),), ("jQuery",)),
    CatalogProduct("openssl", "OpenSSL", (("openssl", "openssl"),), ("OpenSSL",)),
)


def get_product(key: str) -> CatalogProduct:
    for product in MVP_CATALOG:
        if product.key == key:
            return product
    known = ", ".join(p.key for p in MVP_CATALOG)
    raise KeyError(f"unknown catalog product {key!r}; known: {known}")
