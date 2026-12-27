"""Which update of a technology removes how many of the CVEs we found.

Every version offered here is one that NVD (or the CVE's publisher) names as the first one
not affected by some CVE. Each is then checked against every CVE of the product, because a
version that fixes one CVE can be affected by another.
"""

from __future__ import annotations

from collections.abc import Iterable
from functools import cmp_to_key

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
    match: ObservationMatch, open_cves: set[str], result: PipelineResult, kb: VulnKnowledgeSource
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
        checked = (evaluate_cve(r, observed) for r in records.values())
        return {e.cve_id for e in checked if e.hits or e.undecidable}

    left = {
        version: still_open(version)
        for version in _fixed_versions((records[c] for c in open_cves), products, current)
    }

    def option(version: str) -> UpgradeOption:
        return UpgradeOption(
            version=version,
            fixes=len(open_cves - left[version]),
            known_cves_left=len(left[version]),
        )

    # min() keeps the first, so the smallest step that gives the result.
    chosen: list[str] = []
    same_branch = [v for v in left if _branch(v) == _branch(current)]
    for versions in (same_branch, list(left)):
        if versions:
            best = min(versions, key=lambda v: (len(open_cves & left[v]), len(left[v])))
            if open_cves - left[best] and best not in chosen:
                chosen.append(best)
    findings = [f for f in result.findings if f.observation_id == observation.observation_id]
    scores = [f.cvss.base_score for f in findings if f.cvss]
    return UpgradeAdvice(
        technology=observation.technology,
        version=span or observation.version or "",
        findings=len(open_cves),
        known_exploited=sum(records[c].cisa_exploit_add is not None for c in open_cves),
        highest_cvss=max(scores, default=None),
        options=tuple(option(v) for v in chosen),
    )


def upgrade_advice(result: PipelineResult, kb: VulnKnowledgeSource) -> tuple[UpgradeAdvice, ...]:
    """One entry per technology with findings: known exploited first, then the highest CVSS."""
    advice = []
    for match in result.match.results:
        mine = {
            f.cve_id
            for f in result.findings
            if f.observation_id == match.observation.observation_id
        }
        if mine:
            advice.append(_advise(match, mine, result, kb))
    return tuple(
        sorted(
            advice,
            key=lambda a: (a.known_exploited > 0, a.highest_cvss or 0, a.findings),
            reverse=True,
        )
    )
