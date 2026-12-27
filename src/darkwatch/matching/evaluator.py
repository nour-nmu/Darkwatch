"""Evaluate one NVD configuration against one observed product and version.

NVD describes affected software as configurations: a list of nodes joined by
the configuration operator (AND/OR), each node a list of CPE criteria joined by
the node operator, optionally negated. Criteria marked `vulnerable` name the
affected software; non-vulnerable criteria in an AND configuration are
platform conditions ("only when running on X").

From the outside we only see one product and version. So the evaluator answers:
does a VULNERABLE criterion match it, and if so, which other conditions would
also have to hold? It never decides those conditions: they are handed to CAVIE
as evidence to look for. That is what separates the baseline (which stops
here) from CAVIE.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum

from darkwatch.contracts.common import cpe23_qualifiers
from darkwatch.kb.source import KbConfiguration, KbCveRecord, KbMatch, KbNode
from darkwatch.matching.version import UncomparableVersionError, compare

_ANY = "*"
_NA = "-"


class CriterionResult(Enum):
    MATCH = "match"
    NO_MATCH = "no_match"
    UNDECIDABLE = "undecidable"  # a version or bound could not be compared


@dataclass(frozen=True)
class ObservedProduct:
    nvd_products: frozenset[tuple[str, str]]
    version: str
    up_to: str | None = None
    """Set when only a range is known: some version from `version` to `up_to`."""


def _split_update(version: str, update: str) -> tuple[str, str] | None:
    """Split '9.5.0-rc1' into ('9.5.0', 'rc1') when the criterion names an update."""
    for sep in ("-", "_", ".", ""):
        suffix = f"{sep}{update}".casefold()
        if update and version.casefold().endswith(suffix) and len(version) > len(suffix):
            return version[: -len(suffix)], update
    return None


def criterion_matches(m: KbMatch, observed: ObservedProduct) -> CriterionResult:
    """Does this single CPE criterion cover the observed product and version?

    An observed range is covered only as a whole. A criterion has at most one lower and
    one upper bound, so it covers every version in between if it covers both ends.
    """
    if m.part != "a" or (m.vendor, m.product) not in observed.nvd_products:
        return CriterionResult.NO_MATCH
    low = _covers(m, observed.version)
    if observed.up_to is None or low is CriterionResult.NO_MATCH:
        return low
    high = _covers(m, observed.up_to)
    return high if low is CriterionResult.MATCH else low


def _covers(m: KbMatch, version: str) -> CriterionResult:
    try:
        if m.update not in (_ANY, _NA):
            # Criterion names a specific update, e.g. 8.1.2 + "alpha1".
            split = _split_update(version, m.update)
            if split is None:
                return CriterionResult.NO_MATCH
            base, _ = split
            if m.version in (_ANY, _NA):
                return CriterionResult.UNDECIDABLE
            return (
                CriterionResult.MATCH if compare(base, m.version) == 0 else CriterionResult.NO_MATCH
            )

        if m.version == _NA:
            return CriterionResult.UNDECIDABLE  # NVD names no version, so nothing can be compared
        if m.version != _ANY:
            return (
                CriterionResult.MATCH
                if compare(version, m.version) == 0
                else CriterionResult.NO_MATCH
            )

        if m.start_including is not None and compare(version, m.start_including) < 0:
            return CriterionResult.NO_MATCH
        if m.start_excluding is not None and compare(version, m.start_excluding) <= 0:
            return CriterionResult.NO_MATCH
        if m.end_including is not None and compare(version, m.end_including) > 0:
            return CriterionResult.NO_MATCH
        if m.end_excluding is not None and compare(version, m.end_excluding) >= 0:
            return CriterionResult.NO_MATCH
        # Inside every bound (or no bounds at all: "every version").
        return CriterionResult.MATCH
    except UncomparableVersionError:
        return CriterionResult.UNDECIDABLE


@dataclass(frozen=True)
class ConfigurationHit:
    """A vulnerable criterion in one configuration matched the observation."""

    configuration: KbConfiguration
    node: KbNode
    match: KbMatch
    conditions: tuple[tuple[KbMatch, bool], ...]  # (criterion, node negated) that must also hold

    @property
    def constraints(self) -> int:
        """How much else must be true: AND conditions plus edition/target qualifiers."""
        return len(self.conditions) + len(cpe23_qualifiers(self.match.criteria))

    @property
    def unbounded(self) -> bool:
        m = self.match
        bounds = (m.start_including, m.start_excluding, m.end_including, m.end_excluding)
        return m.version == _ANY and not any(bounds)


@dataclass
class CveEvaluation:
    cve_id: str
    hits: list[ConfigurationHit] = field(default_factory=list)
    undecidable: list[KbMatch] = field(default_factory=list)
    skipped_negated: int = 0

    @property
    def best_hit(self) -> ConfigurationHit | None:
        """The hit with the fewest constraints, then the one with a real version range."""
        if not self.hits:
            return None
        return min(self.hits, key=lambda h: (h.constraints, h.unbounded, h.configuration.index))

    @property
    def alternatives(self) -> list[ConfigurationHit]:
        """The other hits, one per distinct set of constraints.

        Empty when the best hit is unconditional: nothing else can matter then.
        """
        best = self.best_hit
        if best is None or best.constraints == 0:
            return []
        distinct = {_constraint_key(h): h for h in reversed(self.hits)}
        distinct.pop(_constraint_key(best), None)
        return list(reversed(distinct.values()))


def _constraint_key(hit: ConfigurationHit) -> tuple[object, ...]:
    return (
        cpe23_qualifiers(hit.match.criteria),
        frozenset((m.criteria, negated) for m, negated in hit.conditions),
    )


def evaluate_cve(record: KbCveRecord, observed: ObservedProduct) -> CveEvaluation:
    result = CveEvaluation(record.cve_id)
    for conf in record.configurations:
        for node in conf.nodes:
            for m in node.matches:
                if not m.vulnerable:
                    continue
                outcome = criterion_matches(m, observed)
                if outcome is CriterionResult.UNDECIDABLE:
                    result.undecidable.append(m)
                    continue
                if outcome is CriterionResult.NO_MATCH:
                    continue
                if node.negate or conf.negate:
                    # "NOT this product": a match here argues against the CVE.
                    result.skipped_negated += 1
                    continue
                result.hits.append(ConfigurationHit(conf, node, m, _conditions(conf, node, m)))
    return result


def _conditions(
    conf: KbConfiguration, node: KbNode, hit: KbMatch
) -> tuple[tuple[KbMatch, bool], ...]:
    conditions: list[tuple[KbMatch, bool]] = []
    if node.operator == "AND":
        conditions += [(m, node.negate) for m in node.matches if m is not hit]
    if conf.operator == "AND":
        for other in conf.nodes:
            if other is node:
                continue
            # In an OR node any one criterion would do; record them all as options.
            conditions += [(m, other.negate) for m in other.matches]
    return tuple(conditions)
