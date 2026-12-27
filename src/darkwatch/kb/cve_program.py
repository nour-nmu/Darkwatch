"""CVEs that NVD has not analysed: product and versions from the CVE Program record.

Since 2024 NVD publishes many CVEs without saying which product they affect, so a
match on NVD data alone never finds them. The publisher of a CVE usually states the
product and the versions in the official CVE record (github.com/CVEProject/cvelistV5).

`Converter.convert` rewrites such a record as an NVD record, so everything after it works
unchanged. It is marked with the status NOT_ANALYSED, which the assessment and the
report show. Two rules keep it honest:

- NVD wins. As soon as NVD has analysed the CVE, its record replaces this one.
- Only version statements that can be read exactly are used. The others are left out,
  because a wrong range is worse than a missing one.

The publisher's product name is translated by `data/cve_program/products.tsv`, which was
learned from the CVEs that have both descriptions (see scripts/build_cve_program.py).
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from uuid import NAMESPACE_URL, uuid5

from darkwatch.matching.version import is_comparable

NOT_ANALYSED = "Not analysed by NVD"

_CONDITION = re.compile(r"(<=|>=|<|>|=)\s*v?([0-9][0-9A-Za-z._+-]*)")
_SPAN = re.compile(r"v?(\d[\w.+]*)\s+(?:-|to|through)\s+v?(\d[\w.+]*)", re.IGNORECASE)
_TIGHT_SPAN = re.compile(r"(\d+(?:\.\d+)+)-(\d+(?:\.\d+)+)")  # 3.0.0-5.4.3
_BRANCH = re.compile(r"(\d+(?:\.\d+)*)\.[x*]")
_METRICS = {
    "cvssV4_0": "cvssMetricV40",
    "cvssV3_1": "cvssMetricV31",
    "cvssV3_0": "cvssMetricV30",
    "cvssV2_0": "cvssMetricV2",
}


def name_key(text: str | None) -> str:
    return re.sub(r"[^a-z0-9]", "", (text or "").lower())


@dataclass(frozen=True)
class Range:
    """One statement about affected versions, in NVD's terms."""

    version: str = "*"
    start_including: str | None = None
    start_excluding: str | None = None
    end_including: str | None = None
    end_excluding: str | None = None

    @property
    def is_useful(self) -> bool:
        """An open range ("every version") is NVD's to say, not something to assume."""
        return self.version != "*" or bool(self.end_including or self.end_excluding)


def _clean(text: object) -> str:
    return re.sub(r"^v(?=\d)", "", str(text or "").strip(), flags=re.IGNORECASE)


def _next_branch(branch: str) -> str:
    """The first version after a branch: 5.1 -> 5.2."""
    *head, last = branch.split(".")
    return ".".join([*head, str(int(last) + 1)])


def _conditions(text: str) -> Range | None:
    """ ">= 5.0.0, < 5.0.3", as GitHub writes it."""
    found = _CONDITION.findall(text)
    if not found or _CONDITION.sub("", text).strip(" ,"):
        return None
    names = {
        ">=": "start_including",
        ">": "start_excluding",
        "<=": "end_including",
        "<": "end_excluding",
        "=": "version",
    }
    values = {names[op]: version for op, version in found}
    if len(values) != len(found) or not all(map(is_comparable, values.values())):
        return None
    return Range(**values)


def _upper(entry: dict[str, Any]) -> dict[str, str] | None:
    """The end of the range. {} if there is none, None if it cannot be read."""
    for change in entry.get("changes") or []:
        at = _clean(change.get("at"))
        if change.get("status") == "unaffected" and is_comparable(at):
            return {"end_excluding": at}
    for key, name in (("lessThan", "end_excluding"), ("lessThanOrEqual", "end_including")):
        text = _clean(entry.get(key))
        if not text:
            continue
        if branch := _BRANCH.fullmatch(text):
            return {"end_excluding": _next_branch(branch[1])}
        if text == "*":
            return {}
        return {name: text} if is_comparable(text) else None
    return {}


def _entry_range(entry: dict[str, Any]) -> Range | None:
    if entry.get("versionType") == "git":
        return None
    text = _clean(entry.get("version"))
    if any(c in text for c in "<>="):
        return _conditions(text)
    upper = _upper(entry)
    if upper is None:
        return None
    bounded = "lessThan" in entry or "lessThanOrEqual" in entry
    if bounded or upper:
        if text in ("", "0", "*", "n/a", "unspecified"):
            return Range(**upper)
        if branch := _BRANCH.fullmatch(text):
            text = branch[1]
        return Range(start_including=text, **upper) if is_comparable(text) else None
    if span := _SPAN.fullmatch(text) or _TIGHT_SPAN.fullmatch(text):
        if is_comparable(span[1]) and is_comparable(span[2]):
            return Range(start_including=span[1], end_including=span[2])
        return None
    if branch := _BRANCH.fullmatch(text):
        return Range(start_including=branch[1], end_excluding=_next_branch(branch[1]))
    return Range(version=text) if is_comparable(text) else None


def affected_ranges(affected: dict[str, Any]) -> list[Range]:
    """The versions one `affected` entry names, as far as they can be read exactly."""
    versions = [v for v in affected.get("versions") or [] if isinstance(v, dict)]
    found = [_entry_range(v) for v in versions if v.get("status") == "affected"]
    if not found and affected.get("defaultStatus") == "affected" and len(versions) == 1:
        # Everything is affected except from this version on.
        fixed = _entry_range(versions[0])
        if fixed and not (fixed.end_including or fixed.end_excluding):
            start = fixed.start_including or fixed.version
            found = [Range(end_excluding=start)] if start != "*" else []
    return [r for r in dict.fromkeys(found) if r is not None and r.is_useful]


def _containers(record: dict[str, Any]) -> Iterator[dict[str, Any]]:
    containers = record["containers"]
    yield containers.get("cna") or {}
    yield from containers.get("adp") or []


def _source(container: dict[str, Any]) -> str:
    provider = container.get("providerMetadata") or {}
    return str(provider.get("shortName") or "unknown")


def _match(cve_id: str, product: str, r: Range) -> dict[str, Any]:
    criteria = f"cpe:2.3:a:{product}:{r.version.replace('+', '\\+')}:*:*:*:*:*:*:*"
    bounds = {
        "versionStartIncluding": r.start_including,
        "versionStartExcluding": r.start_excluding,
        "versionEndIncluding": r.end_including,
        "versionEndExcluding": r.end_excluding,
    }
    return {
        "vulnerable": True,
        "criteria": criteria,
        # NVD gives every criterion an id. This one is ours, and stable.
        "matchCriteriaId": str(uuid5(NAMESPACE_URL, f"{cve_id} {criteria} {bounds}")).upper(),
        **{key: value for key, value in bounds.items() if value},
    }


class Converter:
    """Rewrites CVE Program records of known products as NVD records."""

    def __init__(self, products: dict[tuple[str, str], tuple[str, ...]]) -> None:
        self._products = products

    @classmethod
    def from_file(cls, path: Path) -> Converter:
        """Columns: publisher's vendor, publisher's product, NVD vendor:product."""
        products: dict[tuple[str, str], tuple[str, ...]] = {}
        for line in path.read_text(encoding="utf-8").splitlines():
            if line and not line.startswith("#"):
                vendor, product, nvd = line.split("\t")
                key = (vendor, product)
                products[key] = (*products.get(key, ()), nvd)
        return cls(products)

    def products_of(self, affected: dict[str, Any]) -> tuple[str, ...]:
        key = (name_key(affected.get("vendor")), name_key(affected.get("product")))
        return self._products.get(key, ())

    def convert(self, record: dict[str, Any]) -> dict[str, Any] | None:
        """The record in NVD's form, or None if it names no known product and version."""
        meta = record.get("cveMetadata") or {}
        if meta.get("state") != "PUBLISHED":
            return None
        cve_id = meta["cveId"]
        matches = {
            m["matchCriteriaId"]: m
            for container in _containers(record)
            for affected in container.get("affected") or []
            for product in self.products_of(affected)
            for m in (_match(cve_id, product, r) for r in affected_ranges(affected))
        }
        if not matches:
            return None
        published = meta.get("datePublished") or meta["dateUpdated"]
        cna = record["containers"]["cna"]
        return {
            "id": cve_id,
            "sourceIdentifier": meta.get("assignerShortName"),
            "published": published,
            "lastModified": meta.get("dateUpdated") or published,
            "vulnStatus": NOT_ANALYSED,
            "descriptions": [
                {"lang": d["lang"].split("-")[0].lower(), "value": d["value"]}
                for d in cna.get("descriptions") or []
            ],
            "metrics": _metrics(_containers(record)),
            "weaknesses": _weaknesses(_containers(record)),
            "configurations": [
                {"nodes": [{"operator": "OR", "negate": False, "cpeMatch": [*matches.values()]}]}
            ],
            "references": _references(_containers(record)),
            **_known_exploited(_containers(record)),
        }


def _metrics(containers: Iterable[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    metrics: dict[str, list[dict[str, Any]]] = {}
    for container in containers:
        for metric in container.get("metrics") or []:
            for key, name in _METRICS.items():
                data = metric.get(key)
                if data and data.get("vectorString") and data.get("baseScore") is not None:
                    entry = {"source": _source(container), "type": "Secondary", "cvssData": data}
                    metrics.setdefault(name, []).append(entry)
    return metrics


def _weaknesses(containers: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    return [
        {
            "source": _source(container),
            "type": "Secondary",
            "description": [{"lang": "en", "value": d["cweId"]}],
        }
        for container in containers
        for problem in container.get("problemTypes") or []
        for d in problem.get("descriptions") or []
        if d.get("cweId")
    ]


def _references(containers: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    found: dict[str, dict[str, Any]] = {}
    for container in containers:
        for r in container.get("references") or []:
            tags = [t.replace("-", " ").title() for t in r.get("tags") or [] if t[:2] != "x_"]
            found.setdefault(
                r["url"], {"url": r["url"], "source": _source(container), "tags": tags}
            )
    return list(found.values())


def _known_exploited(containers: Iterable[dict[str, Any]]) -> dict[str, str]:
    """CISA adds its Known Exploited Vulnerabilities date to the record."""
    for container in containers:
        for metric in container.get("metrics") or []:
            other = metric.get("other") or {}
            if other.get("type") == "kev" and (other.get("content") or {}).get("dateAdded"):
                return {"cisaExploitAdd": other["content"]["dateAdded"]}
    return {}
