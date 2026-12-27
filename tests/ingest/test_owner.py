"""Versions the owner stated: used where the scan read none, and always marked."""

from __future__ import annotations

import json
from typing import Any
from uuid import uuid4

import pytest

from darkwatch.contracts import TechnologyObservation
from darkwatch.ingest import KnownVersion, ScanContext, apply_known_versions, ingest_report
from darkwatch.ingest.ingest import IngestResult
from darkwatch.ingest.owner import is_version, known_technologies
from tests.matching.conftest import SAMPLE_REPORT

HOST = "www.example.org"
CONTEXT = ScanContext(uuid4(), uuid4(), uuid4(), HOST)


def scan(**change: Any) -> IngestResult:
    """A scan that saw jQuery, with some fields changed."""
    report = json.loads(SAMPLE_REPORT.read_text(encoding="utf-8"))
    jquery = next(t for t in report["technologies"] if t["technology"] == "jQuery")
    if change:
        reason = {"Unknown": "no_version", "Major": "major_only", "Range": "range_not_exact"}
        jquery |= change
        jquery["cpe"] |= {"ready": False, "cpe23": "", "reason": reason[change["version_type"]]}
    report |= {"host": HOST, "technologies": [jquery], "cve_ready": [], "vulnerabilities": []}
    return ingest_report(json.dumps(report), CONTEXT)


HIDDEN = {"version": "Unknown", "version_type": "Unknown", "version_confidence": "none"}


def state(result: IngestResult, version: str, name: str = "jQuery") -> IngestResult:
    known = KnownVersion(name, "jquery", "jquery", version)
    return apply_known_versions(result, [known], CONTEXT)


def only(result: IngestResult) -> TechnologyObservation:
    (observation,) = result.observations
    return observation


def test_a_hidden_version_is_filled_in_and_marked() -> None:
    hidden = scan(**HIDDEN)
    result = state(hidden, "3.4.1")
    seen = only(result)
    assert (seen.version, seen.version_confidence, seen.stated_by_owner) == (
        "3.4.1",
        "medium",
        True,
    )
    assert seen.cpe.ready
    assert "owner" in seen.sources
    assert hidden.coverage
    assert not result.coverage  # it can be checked now
    assert only(hidden).version is None  # the scan itself is not changed


def test_an_exact_version_from_the_scan_stays() -> None:
    result = state(scan(), "1.0.0")
    assert not only(result).stated_by_owner
    assert "you entered 1.0.0" in result.warnings[-1]


def test_a_version_that_does_not_fit_is_used_with_a_warning() -> None:
    major = scan(version="3", version_type="Major", version_confidence="medium")
    assert "Please check it" in state(major, "2.2.4").warnings[-1]
    assert not state(major, "3.7.1").warnings


def test_software_the_scan_cannot_see_is_added() -> None:
    result = apply_known_versions(
        scan(), [KnownVersion("MySQL", "oracle", "mysql", "8.0.30")], CONTEXT
    )
    added = result.observations[-1]
    assert (added.technology, added.version) == ("MySQL", "8.0.30")
    assert added.cpe.cpe23 == "cpe:2.3:a:oracle:mysql:8.0.30:*:*:*:*:*:*:*"


def test_another_name_of_the_same_product_is_recognised() -> None:
    assert only(state(scan(**HIDDEN), "3.4.1", name="jQuery library")).technology == "jQuery"


@pytest.mark.parametrize("text", ["", "latest", "2.4.x", "1:2", "1" * 60, "1.0\n2"])
def test_what_is_not_a_version_is_refused(text: str) -> None:
    assert not is_version(text)


@pytest.mark.parametrize(
    ("product", "entered", "release"),
    [
        ("http_server", "2.4.6-1", "2.4.6"),
        ("php", "7.4.3-4ubuntu2.18", "7.4.3"),
        ("openssl", "1.0.1e-fips", "1.0.1e"),
        ("openssh", "9.2p1-2+deb12u3", "9.2p1"),
        ("tomcat", "9.0.0-rc1", "9.0.0-rc1"),
        ("imagemagick", "7.0.10-23", "7.0.10-23"),
        ("peoplesoft_enterprise_peopletools", "8.61.05", "8.61"),
        ("peoplesoft_enterprise_peopletools", "8.62", "8.62"),
    ],
)
def test_a_package_version_counts_as_its_release(product: str, entered: str, release: str) -> None:
    known = KnownVersion("Example", "example", product, entered)
    added = apply_known_versions(scan(), [known], CONTEXT).observations[-1]
    assert added.version == release
    assert added.evidence[0].value == entered  # the distribution can still be seen


def test_the_shipped_list_can_be_read() -> None:
    names = known_technologies()
    assert names["Tomcat"] == ("apache", "tomcat")
    assert len(names) > 300
