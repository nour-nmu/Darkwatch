"""Baseline matcher: CPE-ready observations -> CandidateMatch records.

This is the evaluation BASELINE: plain version-to-CVE matching with no
applicability step. CAVIE (Phase 4) takes exactly these candidates as input,
so both systems always see the same observations and the same KB snapshot.

`use_aliases=False` gives the naive variant that trusts Vers's CPE as-is. It
exists so the evaluation can measure what product normalization adds.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from uuid import UUID, uuid4

from darkwatch.contracts import CandidateMatch, CoverageEntry, TechnologyObservation
from darkwatch.contracts.candidate import (
    AlternativeMatch,
    ConfigurationPath,
    MatchedCriterion,
    PlatformCondition,
    VersionBounds,
)
from darkwatch.kb.source import KbMatch, VulnKnowledgeSource
from darkwatch.matching.evaluator import ConfigurationHit, ObservedProduct, evaluate_cve
from darkwatch.matching.normalize import MappedProduct, ProductNormalizer, matchable_versions
from darkwatch.matching.version import is_comparable

MATCHER_VERSION = "baseline-1.4"


@dataclass
class ObservationMatch:
    observation: TechnologyObservation
    mapping: MappedProduct
    candidates: list[CandidateMatch] = field(default_factory=list)
    undecidable_cves: list[str] = field(default_factory=list)
    unversioned_cves: list[str] = field(default_factory=list)  # those for which NVD names none
    negated_skips: int = 0


@dataclass
class MatchRun:
    kb_snapshot_id: str
    use_aliases: bool
    results: list[ObservationMatch] = field(default_factory=list)
    coverage: list[CoverageEntry] = field(default_factory=list)

    @property
    def candidates(self) -> list[CandidateMatch]:
        return [c for r in self.results for c in r.candidates]


def _bounds(m: KbMatch) -> VersionBounds:
    return VersionBounds(
        start_including=m.start_including,
        start_excluding=m.start_excluding,
        end_including=m.end_including,
        end_excluding=m.end_excluding,
    )


def _criterion(hit: ConfigurationHit) -> MatchedCriterion:
    return MatchedCriterion(
        criteria=hit.match.criteria,
        match_criteria_id=UUID(hit.match.match_criteria_id),
        bounds=_bounds(hit.match),
    )


def _platform_conditions(hit: ConfigurationHit) -> tuple[PlatformCondition, ...]:
    return tuple(
        PlatformCondition(
            criteria=m.criteria,
            match_criteria_id=UUID(m.match_criteria_id),
            negate=negated,
            bounds=_bounds(m),
        )
        for m, negated in hit.conditions
    )


def match_observations(
    observations: Iterable[TechnologyObservation],
    kb: VulnKnowledgeSource,
    *,
    use_aliases: bool = True,
    now: datetime | None = None,
) -> MatchRun:
    now = now or datetime.now(UTC)
    normalizer = ProductNormalizer()
    run = MatchRun(kb.snapshot_id, use_aliases)

    for obs in observations:
        versions = matchable_versions(obs)
        if versions is None:
            continue  # ingest already put it on the coverage list with Vers's reason

        mapping = normalizer.map(obs, use_aliases=use_aliases)
        result = ObservationMatch(obs, mapping)
        run.results.append(result)

        if mapping.confidence == "none":
            run.coverage.append(_coverage(obs, "unmapped_product", mapping.reason, now))
            continue
        if not is_comparable(versions[0]):
            run.coverage.append(
                _coverage(obs, "unsafe_version_for_cpe", "version cannot be ordered", now)
            )
            continue

        observed = ObservedProduct(frozenset(mapping.nvd_products), *versions)
        records = {}
        for vendor, product in mapping.nvd_products:
            for record in kb.cves_for_product(vendor, product):
                records[record.cve_id] = record
        if not records or not kb.covered.issuperset(mapping.nvd_products):
            # Finding nothing here says nothing. CVEs that also name another product
            # may still match below, so the list can be incomplete rather than empty.
            detail = "NVD data for this product is not in the knowledge base"
            run.coverage.append(_coverage(obs, "not_in_knowledge_base", detail, now))

        for cve_id in sorted(records):
            evaluation = evaluate_cve(records[cve_id], observed)
            result.negated_skips += evaluation.skipped_negated
            hit = evaluation.best_hit
            if hit is None:
                if evaluation.undecidable:
                    result.undecidable_cves.append(cve_id)
                    if all(m.version == "-" for m in evaluation.undecidable):
                        result.unversioned_cves.append(cve_id)
                continue
            result.candidates.append(
                CandidateMatch(
                    candidate_id=uuid4(),
                    observation_id=obs.observation_id,
                    organization_id=obs.organization_id,
                    cve_id=cve_id,
                    observed_cpe23=_observed_cpe(obs),
                    product_mapping=mapping.confidence,
                    matched=_criterion(hit),
                    path=ConfigurationPath(
                        configuration_index=hit.configuration.index,
                        node_index=hit.node.index,
                        configuration_operator="AND"
                        if hit.configuration.operator == "AND"
                        else "OR",
                        node_operator="AND" if hit.node.operator == "AND" else "OR",
                    ),
                    platform_conditions=_platform_conditions(hit),
                    alternatives=tuple(
                        AlternativeMatch(
                            matched=_criterion(other),
                            platform_conditions=_platform_conditions(other),
                        )
                        for other in evaluation.alternatives
                    ),
                    kb_snapshot_id=kb.snapshot_id,
                    matcher_version=MATCHER_VERSION,
                    matched_at=now,
                )
            )
    return run


def _observed_cpe(obs: TechnologyObservation) -> str:
    """Vers's CPE. It gives none for a range, which a CPE cannot express: any version (*)."""
    return obs.cpe.cpe23 or f"cpe:2.3:a:{obs.cpe.vendor}:{obs.cpe.product}:*:*:*:*:*:*:*:*"


def _coverage(obs: TechnologyObservation, reason: str, detail: str, now: datetime) -> CoverageEntry:
    return CoverageEntry(
        observation_id=obs.observation_id,
        organization_id=obs.organization_id,
        scan_id=obs.scan_id,
        technology=obs.technology,
        version=obs.version_range or obs.version,
        reason=reason,  # type: ignore[arg-type]
        detail=detail,
        recorded_at=now,
    )
