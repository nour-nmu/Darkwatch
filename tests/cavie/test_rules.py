"""The CAVIE rule set loads, and malformed rule sets fail loudly."""

from __future__ import annotations

import copy
from importlib.resources import files
from pathlib import Path
from typing import Any

import pytest
import yaml

from darkwatch.cavie import RuleSetError, default_rule_set, parse_rule_set
from darkwatch.contracts import ApplicabilityState
from darkwatch.kb.snapshot import read_snapshot_records

DEMO_KB = Path(__file__).resolve().parents[2] / "demo" / "kb"


def _raw() -> dict[str, Any]:
    data: dict[str, Any] = yaml.safe_load(
        files("darkwatch.cavie").joinpath("rules.yaml").read_text(encoding="utf-8")
    )
    return data


def test_default_rule_set() -> None:
    rules = default_rule_set()
    assert rules.version == "cavie-1.4"
    assert rules.decision[-1].state is ApplicabilityState.UNKNOWN
    assert {r.state for r in rules.decision} == set(ApplicabilityState)


def test_first_matching_row_wins() -> None:
    rules = default_rule_set()
    facts = frozenset({"version_in_range", "version_confidence_high", "product_curated"})
    assert rules.decide(facts).state is ApplicabilityState.LIKELY_APPLICABLE
    met = facts | {"conditions_met"}
    assert rules.decide(met).state is ApplicabilityState.APPLICABLE_STRONG
    assert rules.decide(facts | {"platform_mismatch"}).state is ApplicabilityState.NOT_APPLICABLE
    assert rules.decide(frozenset()).state is ApplicabilityState.UNKNOWN


def test_unknown_fact_is_rejected() -> None:
    data = _raw()
    data["decision"][1]["all"].append("version_in_rnage")
    with pytest.raises(RuleSetError, match="unknown facts"):
        parse_rule_set(data)


def test_unknown_state_is_rejected() -> None:
    data = _raw()
    data["decision"][0]["state"] = "confirmed"
    with pytest.raises(RuleSetError):
        parse_rule_set(data)


@pytest.mark.parametrize("mutate", ["drop_default", "default_not_unknown", "missing_key"])
def test_structure_is_checked(mutate: str) -> None:
    data = copy.deepcopy(_raw())
    if mutate == "drop_default":
        data["decision"].pop()
    elif mutate == "default_not_unknown":
        data["decision"][-1]["state"] = "potentially_applicable"
    else:
        del data["os_families"]
    with pytest.raises(RuleSetError):
        parse_rule_set(data)


def test_curated_conditions_quote_the_nvd_record() -> None:
    """Every condition is backed by exact words from the NVD description."""
    from tests.matching.conftest import all_raw_fixtures

    _, demo_records = read_snapshot_records(DEMO_KB)
    conditions = default_rule_set().conditions
    checked = set()
    for raw in [*all_raw_fixtures(), *demo_records]:
        text = " ".join(next(d["value"] for d in raw["descriptions"] if d["lang"] == "en").split())
        for c in conditions.get(raw["id"], ()):
            assert c.basis in text
            checked.add(raw["id"])
    assert len(checked) >= 10  # the Apache, nginx, PHP and OpenSSL entries


@pytest.mark.parametrize(
    "entry",
    [{"needs": "x"}, {"needs": "", "basis": "y"}, {"needs": "x", "basis": "y", "os": "beos"}],
)
def test_bad_conditions_are_rejected(entry: dict[str, str]) -> None:
    with pytest.raises(RuleSetError):
        parse_rule_set(_raw(), {"conditions": {"CVE-2021-1": [entry]}})


def test_unknown_covered_family_is_rejected() -> None:
    data = _raw()
    data["os_families"]["unix"]["covers"].append("beos")
    with pytest.raises(RuleSetError, match="unknown os family"):
        parse_rule_set(data)


@pytest.mark.parametrize(
    ("banner", "family", "distribution", "expected"),
    [
        ("Apache/2.4 (Unix)", "windows", None, "contradicted"),
        ("Apache/2.4 (Unix)", "macos", None, "open"),  # Apache on macOS says "(Unix)" too
        ("Apache/2.4 (Unix)", "linux", "ubuntu", "open"),
        ("Apache/2.4 (Unix)", "unix", None, "met"),
        ("Apache/2.4 (Ubuntu)", "unix", None, "met"),
        ("Apache/2.4 (Ubuntu)", "linux", None, "met"),
        ("Apache/2.4 (Ubuntu)", "linux", "ubuntu", "met"),
        ("Apache/2.4 (Fedora)", "linux", "ubuntu", "open"),
        ("Apache/2.4 (Ubuntu)", "macos", None, "contradicted"),
        ("Apache/2.4 (Win64)", "linux", "ubuntu", "contradicted"),
        ("Apache/2.4", "windows", None, "open"),
        ("Apache/2.4 (Unix)", None, None, "open"),  # not an OS at all
    ],
)
def test_os_relation(
    banner: str, family: str | None, distribution: str | None, expected: str
) -> None:
    rules = default_rule_set()
    assert rules.os_relation(family, distribution, rules.observed_os(banner)) == expected
