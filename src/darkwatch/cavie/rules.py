"""Load and validate the CAVIE rule set (rules.yaml).

The YAML holds the rule catalogue, the OS and distribution word lists and the
decision table, so the team can review and change the policy without touching
the evidence code in engine.py.
"""

from __future__ import annotations

from dataclasses import dataclass
from functools import cache
from importlib.resources import files
from typing import Any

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
        "backport_possible",
        "scanner_lead",
        "kb_rejected",
    }
)


class RuleSetError(ValueError):
    """rules.yaml is malformed."""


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
    os_evidence: dict[str, tuple[str, ...]]
    os_cpe: dict[str, tuple[str, ...]]
    distribution_markers: tuple[str, ...]
    decision: tuple[DecisionRow, ...]

    def decide(self, facts: frozenset[str]) -> DecisionRow:
        for row in self.decision:
            if row.holds(facts):
                return row
        raise RuleSetError("decision table has no default row")  # validated at load


def _words(value: Any, where: str) -> tuple[str, ...]:
    if not isinstance(value, list) or not all(isinstance(v, str) and v for v in value):
        raise RuleSetError(f"{where} must be a list of non-empty strings")
    return tuple(v.casefold() for v in value)


def _facts(row: dict[str, Any], key: str, index: int) -> frozenset[str]:
    facts = frozenset(_words(row.get(key, []), f"decision[{index}].{key}"))
    unknown = facts - KNOWN_FACTS
    if unknown:
        raise RuleSetError(f"decision[{index}].{key} uses unknown facts: {sorted(unknown)}")
    return facts


def parse_rule_set(data: dict[str, Any]) -> RuleSet:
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
        families = data["os_families"]
        rule_set = RuleSet(
            version=str(data["version"]),
            rule_titles={k: str(v["title"]) for k, v in data["rules"].items()},
            os_evidence={k: _words(v["evidence"], k) for k, v in families.items()},
            os_cpe={k: _words(v["cpe"], k) for k, v in families.items()},
            distribution_markers=_words(data["distribution_markers"], "distribution_markers"),
            decision=tuple(rows),
        )
    except (KeyError, TypeError, ValueError) as exc:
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
    text = files("darkwatch.cavie").joinpath("rules.yaml").read_text(encoding="utf-8")
    return parse_rule_set(yaml.safe_load(text))
