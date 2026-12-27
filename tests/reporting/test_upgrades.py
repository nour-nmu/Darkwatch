"""Upgrade advice: only versions from the CVE records, checked against every CVE."""

from __future__ import annotations

import json
from typing import Any
from uuid import uuid4

from darkwatch.contracts import AssessmentReport
from darkwatch.ingest import KnownVersion, ScanContext, apply_known_versions, ingest_report
from darkwatch.kb.source import InMemoryKbSource
from darkwatch.matching.normalize import ProductNormalizer
from darkwatch.pipeline import run_pipeline
from darkwatch.reporting import build_report
from tests.kb.conftest import load_raw_cve
from tests.matching.conftest import SAMPLE_REPORT

HOST = "www.example.org"
CONTEXT = ScanContext(uuid4(), uuid4(), uuid4(), HOST)


def cve(number: int, *spans: tuple[str, str]) -> dict[str, Any]:
    """A CVE of acme:shop that affects the versions [start, end) of each span."""
    raw = load_raw_cve("CVE-2021-41773") | {"id": f"CVE-2099-{number:04d}"}
    raw["cisaExploitAdd"] = None
    matches = [
        {
            "vulnerable": True,
            "criteria": "cpe:2.3:a:acme:shop:*:*:*:*:*:*:*:*",
            "matchCriteriaId": str(uuid4()),
            "versionStartIncluding": start,
            "versionEndExcluding": end,
        }
        for start, end in spans
    ]
    raw["configurations"] = [{"nodes": [{"operator": "OR", "negate": False, "cpeMatch": matches}]}]
    return raw


def report(version: str, *cves: dict[str, Any]) -> AssessmentReport:
    vers = json.loads(SAMPLE_REPORT.read_text(encoding="utf-8"))
    vers |= {"host": HOST, "technologies": [], "cve_ready": [], "vulnerabilities": []}
    known = [KnownVersion("Shop", "acme", "shop", version)]
    ingest = apply_known_versions(ingest_report(json.dumps(vers), CONTEXT), known, CONTEXT)
    kb = InMemoryKbSource(list(cves))
    normalizer = ProductNormalizer(also_synced=[("acme", "shop")])
    return build_report(run_pipeline(ingest, kb, normalizer=normalizer), kb, CONTEXT)


def options(result: AssessmentReport) -> list[tuple[str, int, int]]:
    return [(o.version, o.fixes, o.known_cves_left) for o in result.upgrades[0].options]


def test_the_same_release_line_comes_first_then_the_best_of_all() -> None:
    result = report(
        "5.0.2", cve(1, ("5.0.0", "5.0.9")), cve(2, ("5.0.0", "5.1.0")), cve(3, ("4.0", "5.0.5"))
    )
    assert options(result) == [("5.0.9", 2, 1), ("5.1.0", 3, 0)]
    assert result.upgrades[0].findings == 3


def test_a_fix_that_another_range_of_the_cve_affects_is_not_offered_as_a_fix() -> None:
    # 5.1.0 ends one range of CVE 2, but CVE 1 affects 5.1.0 too.
    result = report(
        "5.0.2", cve(1, ("5.0.0", "5.0.9"), ("5.1.0", "5.1.4")), cve(2, ("5.0.0", "5.1.0"))
    )
    assert options(result) == [("5.0.9", 1, 1), ("5.1.4", 2, 0)]


def test_cves_that_only_the_new_version_has_are_counted() -> None:
    result = report("5.0.2", cve(1, ("5.0.0", "5.0.9")), cve(2, ("5.0.9", "6.0")))
    # The CVE left in 5.0.9 ends in 6.0, so that is the clean one.
    assert options(result) == [("5.0.9", 1, 1), ("6.0", 1, 0)]


def test_no_fixed_version_means_no_option() -> None:
    raw = cve(1, ("5.0.0", "6"))
    match = raw["configurations"][0]["nodes"][0]["cpeMatch"][0]
    match["versionEndIncluding"] = match.pop("versionEndExcluding")
    assert options(report("5.0.2", raw)) == []


def test_a_technology_without_findings_gets_no_advice() -> None:
    assert report("7.0", cve(1, ("5.0.0", "5.0.9"))).upgrades == ()
