"""Versions the owner of a website told us, for software that hides its version.

An owner's word is evidence of its own kind. It never replaces what was seen from
outside: an exact version that the scan read stays, and a difference becomes a warning.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, replace
from functools import cache
from pathlib import Path
from uuid import uuid4

from darkwatch.contracts import CpeReadiness, ObservedEvidence, TechnologyObservation
from darkwatch.contracts.observation import OWNER_STATEMENT
from darkwatch.ingest.ingest import IngestResult, ScanContext
from darkwatch.matching.version import compare, is_comparable, version_span

TECHNOLOGIES = Path("data/technologies.tsv")
MAX_LENGTH = 50

# What a distribution or a build adds: "2.4.6-1", "7.4.3-4ubuntu2.18", "1.0.1e-fips". CVE
# records name the maker's release, and with the addition a version would sort after it.
_PACKAGE = re.compile(r"(\d+(?:\.\d+)+(?:[a-z]|p\d+)?)[-+](?:\d|fips|dfsg|ubuntu|deb|el\d).*", re.I)
# "7.0.10-23" is ImageMagick's own way to number its releases.
_NUMBERED_WITH_HYPHEN = frozenset({"imagemagick"})
# Oracle names PeopleTools 8.61.05 only as 8.61 in its CVEs, whatever the patch.
_WITHOUT_PATCH = frozenset({"peoplesoft_enterprise_peopletools"})


@dataclass(frozen=True)
class KnownVersion:
    technology: str
    vendor: str
    product: str
    version: str


@cache
def known_technologies(path: Path = TECHNOLOGIES) -> dict[str, tuple[str, str]]:
    """Technology name -> NVD vendor and product, for everything Vers can name."""
    if not path.is_file():
        return {}
    rows = (line.split("\t") for line in path.read_text(encoding="utf-8").splitlines())
    return {row[0]: (row[1], row[2]) for row in rows if not row[0].startswith("#")}


def is_version(text: str) -> bool:
    return len(text) <= MAX_LENGTH and is_comparable(text)


def _release(known: KnownVersion) -> str:
    """The maker's release in the version as it was entered."""
    if known.product in _WITHOUT_PATCH:
        return ".".join(known.version.split(".")[:2])
    package = _PACKAGE.fullmatch(known.version)
    return package[1] if package and known.product not in _NUMBERED_WITH_HYPHEN else known.version


def _cpe(known: KnownVersion) -> str:
    version = re.sub(r"([^A-Za-z0-9._-])", r"\\\1", _release(known))
    return f"cpe:2.3:a:{known.vendor}:{known.product}:{version}:*:*:*:*:*:*:*"


def _stated(
    known: KnownVersion, seen: TechnologyObservation | None, result: IngestResult, ctx: ScanContext
) -> TechnologyObservation:
    evidence = ObservedEvidence(
        type=OWNER_STATEMENT, location="Entered in Dark Watch", value=known.version
    )
    report = result.report
    return TechnologyObservation(
        observation_id=seen.observation_id if seen else uuid4(),
        organization_id=ctx.organization_id,
        asset_id=ctx.asset_id,
        scan_id=ctx.scan_id,
        technology=seen.technology if seen else known.technology,
        category=seen.category if seen else "",
        version=_release(known),
        version_type="Exact",
        version_confidence="medium",  # a person can be out of date
        detection_confidence=seen.detection_confidence if seen else "medium",
        cpe=CpeReadiness(
            ready=True,
            reason="exact_version_with_cpe_mapping",
            cpe23=_cpe(known),
            vendor=known.vendor,
            product=known.product,
        ),
        evidence=(evidence, *(seen.evidence if seen else ())),
        sources=("owner", *(seen.sources if seen else ())),
        source_tool_version=report.version,
        source_schema_version=report.schema_version,
        observed_at=report.finished_at,
    )


def _contradicts(seen: TechnologyObservation, version: str) -> bool:
    """Does the version differ from the part of it that was seen?"""
    if seen.version_type == "Range":
        span = version_span(seen.version_range or "")
        return span is not None and not (
            compare(span[0], version) <= 0 and compare(version, span[1]) <= 0
        )
    if seen.version_type == "Major" and seen.version:
        return version.split(".")[0] != seen.version.split(".")[0]
    return False


def apply_known_versions(
    result: IngestResult, known: list[KnownVersion], ctx: ScanContext
) -> IngestResult:
    """Fill in the stated versions where the scan read none."""
    observations = list(result.observations)
    warnings = list(result.warnings)
    settled = set()
    for item in known:
        index = next(
            (
                i
                for i, o in enumerate(observations)
                if (o.cpe.vendor, o.cpe.product) == (item.vendor, item.product)
                or o.technology.casefold() == item.technology.casefold()
            ),
            None,
        )
        if index is None:
            observations.append(_stated(item, None, result, ctx))
            continue
        seen = observations[index]
        if seen.cpe.ready and seen.version:
            if compare(seen.version, _release(item)) != 0:
                warnings.append(
                    f"{seen.technology}: you entered {item.version}, but the website shows "
                    f"{seen.version}. The version from the website was used."
                )
            continue
        if _contradicts(seen, _release(item)):
            warnings.append(
                f"{seen.technology}: you entered {item.version}, but the scan suggests "
                f"{seen.version_range or seen.version}. Your version was used. Please check it."
            )
        observations[index] = _stated(item, seen, result, ctx)
        settled.add(seen.observation_id)
    return replace(
        result,
        observations=observations,
        warnings=warnings,
        coverage=[c for c in result.coverage if c.observation_id not in settled],
    )
