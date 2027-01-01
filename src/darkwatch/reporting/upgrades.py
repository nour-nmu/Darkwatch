"""Which update of a technology removes how many of the CVEs we found.

Every version offered here is one that NVD (or the CVE's publisher) names as the first one
not affected by some CVE. Each is then checked against every CVE of the product, because a
version that fixes one CVE can be affected by another.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable
from functools import cmp_to_key
from uuid import UUID

from darkwatch.contracts.report import UpgradeAdvice, UpgradeOption
from darkwatch.kb.source import KbCveRecord, VulnKnowledgeSource
from darkwatch.matching.evaluator import ObservedProduct, evaluate_cve
from darkwatch.matching.matcher import ObservationMatch
from darkwatch.matching.version import compare, is_comparable, version_span
from darkwatch.pipeline import PipelineResult


def _fixed_versions(
    records: Iterable[KbCveRecord], products: frozenset[tuple[str, str]], above: str
) -> list[str]:
    """The versions after `above` that end an affected range of these products, in order."""
    found = {
        m.end_excluding
        for record in records
        for conf in record.configurations
        for node in conf.nodes
        for m in node.matches
        if m.vulnerable and m.end_excluding and (m.vendor, m.product) in products
    }
    later = [v for v in found if is_comparable(v) and compare(v, above) > 0]
    return sorted(later, key=cmp_to_key(compare))


def _branch(version: str) -> list[str]:
    return version.split(".")[:2]


def _advise(
    match: ObservationMatch, open_cves: set[str], left_out: set[str], kb: VulnKnowledgeSource
) -> UpgradeAdvice:
    products = frozenset(match.mapping.nvd_products)
    records = {r.cve_id: r for pair in products for r in kb.cves_for_product(*pair)}
    observation = match.observation
    span = observation.version_range
    ends = version_span(span) if span else None
    current = ends[1] if ends else observation.version or ""

    def still_open(version: str) -> set[str]:
        """An undecidable CVE counts as open: it must not look fixed."""
        observed = ObservedProduct(products, version)
        checked = (evaluate_cve(r, observed) for c, r in records.items() if c not in left_out)
        return {e.cve_id for e in checked if e.hits or e.undecidable}

    left: dict[str, set[str]] = {}

    def best(within: Callable[[str], bool]) -> str | None:
        """The version with the fewest findings, then the fewest CVEs, then the smallest step."""
        choice, unfixed = None, open_cves
        while True:
            fixed = _fixed_versions((records[c] for c in unfixed), products, current)
            candidates = [v for v in fixed if within(v)]
            for version in candidates:
                left.setdefault(version, still_open(version))
            better = min(
                [*([choice] if choice else []), *candidates],
                key=lambda v: (len(open_cves & left[v]), len(left[v])),
                default=None,
            )
            if better is None or better == choice:
                return choice
            # The CVEs left in it may end in a later version, which can be better still.
            choice, unfixed = better, left[better]

    def option(version: str) -> UpgradeOption:
        return UpgradeOption(
            version=version,
            fixes=tuple(sorted(open_cves - left[version])),
            known_cves_left=len(left[version]),
        )

    chosen: list[str] = []
    for within in (lambda v: _branch(v) == _branch(current), lambda v: True):
        version = best(within)
        if version and open_cves - left[version] and version not in chosen:
            chosen.append(version)
    return UpgradeAdvice(
        technology=observation.technology,
        version=span or observation.version or "",
        options=tuple(option(v) for v in chosen),
    )


def upgrade_advice(result: PipelineResult, kb: VulnKnowledgeSource) -> tuple[UpgradeAdvice, ...]:
    """One entry per technology with findings, in the order of its most important one."""
    found: dict[UUID, set[str]] = {}
    for f in result.findings:  # most important first
        found.setdefault(f.observation_id, set()).add(f.cve_id)
    old = result.assessment.old_without_version
    left_out = {id_: set(old.get(id_, ())) for id_ in found}
    observation_of = {c.candidate_id: c.observation_id for c in result.match.candidates}
    for e in result.assessment.evaluations:
        id_ = observation_of[e.candidate_id]
        if id_ in found and e.cve_id not in found[id_]:
            left_out[id_].add(e.cve_id)
    matches = {m.observation.observation_id: m for m in result.match.results}
    return tuple(_advise(matches[id_], cves, left_out[id_], kb) for id_, cves in found.items())
