"""Load and validate the CAVIE rule set (rules.yaml and conditions.yaml).

The YAML holds the rule catalogue, the OS and distribution word lists and the
decision table, so the team can review and change the policy without touching
the evidence code in engine.py.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from functools import cache
from importlib.resources import files
from typing import Any, Literal

import yaml

from darkwatch.contracts.applicability import ApplicabilityState

# Every fact an evidence rule may emit. The decision table may only use these,
# so a typo in rules.yaml fails at load time instead of silently never matching.
KNOWN_FACTS = frozenset(
    {
        "version_in_range",
        "version_unbounded",
        "version_confidence_high",
        "version_confidence_medium",
        "version_confidence_low",
        "product_curated",
        "product_unreviewed",
        "platform_condition_open",
        "platform_mismatch",
        "conditions_met",
        "condition_open",
        "backport_possible",
        "scanner_lead",
        "kb_rejected",
    }
)


class RuleSetError(ValueError):
    """rules.yaml is malformed."""


@dataclass(frozen=True)
class CuratedCondition:
    """Something that must be true for one CVE to apply (conditions.yaml)."""

    needs: str
    basis: str
    os: str | None = None


@dataclass(frozen=True)
class OsFamily:
    label: str
    evidence: re.Pattern[str]
    cpe: tuple[str, ...]
    qualifiers: tuple[str, ...] = ()
    covers: frozenset[str] = frozenset()


@dataclass(frozen=True)
class Distribution:
    evidence: re.Pattern[str]
    cpe: tuple[str, ...]


@dataclass(frozen=True)
class OptionalFeature:
    """Words in a CVE description that name something the CVE needs (CAVIE-COND-02)."""

    pattern: re.Pattern[str]
    needs: str
    products: frozenset[str] = frozenset()  # vendor:product; empty for every product
    setup: str = ""  # how the needed setup is shown, if not as `needs`

    def named_in(self, text: str) -> list[str]:
        """What the pattern finds: its group if it has one, else the whole match."""
        plain = " ".join(text.split())  # NVD texts have line breaks and hard spaces inside
        found = (m[m.lastindex or 0] for m in self.pattern.finditer(plain))
        return list({name.casefold(): name for name in found}.values())


@dataclass(frozen=True)
class OtherRole:
    """A job of a product that has nothing to do with a website, such as a mail proxy."""

    role: str
    pattern: re.Pattern[str]
    products: frozenset[str]


@dataclass(frozen=True)
class ObservedOs:
    """What the server banners say about the operating system. Empty if nothing."""

    families: frozenset[str] = frozenset()
    distributions: frozenset[str] = frozenset()


# How a required OS relates to the observed one.
OsRelation = Literal["met", "open", "contradicted"]


@dataclass(frozen=True)
class DecisionRow:
    state: ApplicabilityState
    all: frozenset[str]
    any: frozenset[str]
    none: frozenset[str]
    because: str

    def holds(self, facts: frozenset[str]) -> bool:
        return (
            self.all <= facts
            and (not self.any or bool(self.any & facts))
            and not (self.none & facts)
        )


@dataclass(frozen=True)
class RuleSet:
    version: str
    rule_titles: dict[str, str]
    os_evidence_types: tuple[str, ...]
    os_families: dict[str, OsFamily]
    distributions: dict[str, Distribution]
    new_for: timedelta
    old_after: timedelta
    optional_features: tuple[OptionalFeature, ...]
    other_roles: tuple[OtherRole, ...]
    decision: tuple[DecisionRow, ...]
    conditions: dict[str, tuple[CuratedCondition, ...]] = field(default_factory=dict)

    def decide(self, facts: frozenset[str]) -> DecisionRow:
        for row in self.decision:
            if row.holds(facts):
                return row
        raise RuleSetError("decision table has no default row")  # validated at load

    def is_new(self, published: datetime, at: datetime) -> bool:
        return at - published <= self.new_for

    def is_old(self, published: datetime, at: datetime) -> bool:
        return at - published > self.old_after

    def distributions_in(self, text: str) -> frozenset[str]:
        return frozenset(n for n, d in self.distributions.items() if d.evidence.search(text))

    def observed_os(self, banner: str) -> ObservedOs:
        families = {n for n, f in self.os_families.items() if f.evidence.search(banner)}
        distributions = self.distributions_in(banner)
        if distributions:
            families.add("linux")
        return ObservedOs(frozenset(families), distributions)

    def os_of_cpe(self, vendor_product: str) -> tuple[str | None, str | None]:
        """(family, distribution) that a platform CPE stands for. None where it is neither."""
        key = vendor_product.casefold()
        for name, d in self.distributions.items():
            if key.startswith(d.cpe):
                return "linux", name
        for name, f in self.os_families.items():
            if key.startswith(f.cpe):
                return name, None
        return None, None

    def os_of_qualifier(self, value: str) -> str | None:
        folded = value.casefold()
        return next((n for n, f in self.os_families.items() if folded in f.qualifiers), None)

    def os_relation(
        self, family: str | None, distribution: str | None, seen: ObservedOs
    ) -> OsRelation:
        if family is None or not seen.families:
            return "open"
        if seen.families & ({family} | self.os_families[family].covers):
            return "open" if distribution and distribution not in seen.distributions else "met"
        if any(family in self.os_families[f].covers for f in seen.families):
            return "open"  # e.g. Linux is required and the banner only says "Unix"
        return "contradicted"


def _words(value: Any, where: str) -> tuple[str, ...]:
    if not isinstance(value, list) or not all(isinstance(v, str) and v for v in value):
        raise RuleSetError(f"{where} must be a list of non-empty strings")
    return tuple(v.casefold() for v in value)


def _word_pattern(value: Any, where: str) -> re.Pattern[str]:
    """Any of the words, not inside a longer word: "deb" is in "+deb11u5", not in "debug"."""
    words = "|".join(re.escape(w) for w in _words(value, where))
    return re.compile(rf"(?<![a-z])(?:{words})(?![a-z])", re.IGNORECASE)


def _os_families(data: dict[str, Any]) -> dict[str, OsFamily]:
    families = {
        name: OsFamily(
            label=str(v["label"]),
            evidence=_word_pattern(v["evidence"], f"{name}.evidence"),
            cpe=_words(v["cpe"], f"{name}.cpe"),
            qualifiers=_words(v.get("qualifiers", []), f"{name}.qualifiers"),
            covers=frozenset(_words(v.get("covers", []), f"{name}.covers")),
        )
        for name, v in data.items()
    }
    for name, f in families.items():
        if f.covers - set(families):
            raise RuleSetError(f"{name}.covers names an unknown os family")
    if "linux" not in families:
        raise RuleSetError("os_families must define linux: distributions belong to it")
    return families


def _facts(row: dict[str, Any], key: str, index: int) -> frozenset[str]:
    facts = frozenset(_words(row.get(key, []), f"decision[{index}].{key}"))
    unknown = facts - KNOWN_FACTS
    if unknown:
        raise RuleSetError(f"decision[{index}].{key} uses unknown facts: {sorted(unknown)}")
    return facts


def _conditions(
    data: dict[str, Any], families: set[str]
) -> dict[str, tuple[CuratedCondition, ...]]:
    out = {}
    for cve_id, entries in data["conditions"].items():
        parsed = tuple(CuratedCondition(**entry) for entry in entries)
        if not parsed or any(not c.needs or not c.basis for c in parsed):
            raise RuleSetError(f"{cve_id}: every condition needs 'needs' and 'basis'")
        if any(c.os is not None and c.os not in families for c in parsed):
            raise RuleSetError(f"{cve_id}: unknown os family")
        out[cve_id] = parsed
    return out


def parse_rule_set(data: dict[str, Any], curated: dict[str, Any] | None = None) -> RuleSet:
    try:
        rows = []
        for i, row in enumerate(data["decision"]):
            rows.append(
                DecisionRow(
                    state=ApplicabilityState(row["state"]),
                    all=_facts(row, "all", i),
                    any=_facts(row, "any", i),
                    none=_facts(row, "none", i),
                    because=" ".join(str(row["because"]).split()),
                )
            )
        families = _os_families(data["os_families"])
        rule_set = RuleSet(
            version=str(data["version"]),
            rule_titles={k: str(v["title"]) for k, v in data["rules"].items()},
            os_evidence_types=_words(data["os_evidence_types"], "os_evidence_types"),
            os_families=families,
            distributions={
                k: Distribution(_word_pattern(v["evidence"], k), _words(v["cpe"], k))
                for k, v in data["distributions"].items()
            },
            new_for=timedelta(days=int(data["new_for_days"])),
            old_after=timedelta(days=int(data["old_after_days"])),
            optional_features=tuple(
                OptionalFeature(
                    re.compile(f["pattern"], re.IGNORECASE),
                    str(f["needs"]),
                    frozenset(_words(f.get("products", []), "optional_features.products")),
                    str(f.get("setup", "")),
                )
                for f in data["optional_features"]
            ),
            other_roles=tuple(
                OtherRole(
                    str(r["role"]),
                    re.compile(r["pattern"], re.IGNORECASE),
                    frozenset(_words(r["products"], "other_roles.products")),
                )
                for r in data["other_roles"]
            ),
            decision=tuple(rows),
            conditions=_conditions(curated, set(families)) if curated else {},
        )
    except (AttributeError, KeyError, TypeError, ValueError, re.error) as exc:
        if isinstance(exc, RuleSetError):
            raise
        raise RuleSetError(f"invalid CAVIE rule set: {exc!r}") from exc

    last = rule_set.decision[-1] if rule_set.decision else None
    if last is None or last.all or last.any or last.none:
        raise RuleSetError("the last decision row must be an unconditional default")
    if last.state is not ApplicabilityState.UNKNOWN:
        raise RuleSetError("the default decision must be 'unknown'")
    return rule_set


@cache
def default_rule_set() -> RuleSet:
    folder = files("darkwatch.cavie")
    rules, curated = (
        yaml.safe_load(folder.joinpath(name).read_text(encoding="utf-8"))
        for name in ("rules.yaml", "conditions.yaml")
    )
    return parse_rule_set(rules, curated)
