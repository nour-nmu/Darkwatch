"""CAVIE v1 engine: CandidateMatch + evidence -> one of the five states.

Pipeline for one candidate:

1. Evidence rules (functions below, one per rule id in rules.yaml) look at the
   candidate, its observation, its NVD record and the scanner leads. Each emits
   labelled evidence items (supporting / contradictory / missing) and facts.
2. The decision table in rules.yaml maps the facts to a state. First row wins.

CAVIE never confirms a vulnerability. "Applicable with strong evidence" means
the external evidence is consistent and specific, not that exploitation works.

For known products without a usable version, CAVIE abstains once per
technology with Unknown (decision D2) instead of evaluating candidates.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import get_args
from uuid import uuid4

from darkwatch.cavie.rules import RuleSet, default_rule_set
from darkwatch.contracts import (
    ApplicabilityEvaluation,
    CandidateMatch,
    EvidenceItem,
    TechnologyAbstention,
    TechnologyObservation,
)
from darkwatch.contracts.applicability import AbstentionReason, EvidenceKind, EvidenceRole
from darkwatch.contracts.common import cpe23_components, cpe23_unescape
from darkwatch.ingest import IngestResult, ScannerLead
from darkwatch.kb.source import KbCveRecord, VulnKnowledgeSource
from darkwatch.matching.matcher import MatchRun
from darkwatch.matching.normalize import ProductNormalizer
from darkwatch.matching.version import is_comparable

_ABSTAIN_REASONS: frozenset[str] = frozenset(get_args(AbstentionReason))


@dataclass
class _Collector:
    """Evidence and facts gathered for one candidate."""

    evidence: list[EvidenceItem] = field(default_factory=list)
    facts: set[str] = field(default_factory=set)
    rules: list[str] = field(default_factory=list)

    def add(self, rule: str, role: EvidenceRole, kind: EvidenceKind, summary: str) -> None:
        self.evidence.append(EvidenceItem(role=role, kind=kind, summary=summary, source=rule))
        if rule not in self.rules:
            self.rules.append(rule)


@dataclass(frozen=True)
class _Context:
    candidate: CandidateMatch
    observation: TechnologyObservation
    record: KbCveRecord | None
    leads: tuple[ScannerLead, ...]
    rules: RuleSet


def _range_text(c: CandidateMatch) -> str:
    b = c.matched.bounds
    version = cpe23_unescape(cpe23_components(c.matched.criteria)[5])
    if version not in ("*", "-"):
        return f"version {version}"
    parts = []
    if b.start_including:
        parts.append(f">= {b.start_including}")
    if b.start_excluding:
        parts.append(f"> {b.start_excluding}")
    if b.end_including:
        parts.append(f"<= {b.end_including}")
    if b.end_excluding:
        parts.append(f"< {b.end_excluding}")
    return " and ".join(parts)


# --- evidence rules ---------------------------------------------------------


def rule_version_range(ctx: _Context, out: _Collector) -> None:
    """CAVIE-VER-01 / CAVIE-VER-02."""
    c, version = ctx.candidate, ctx.observation.version
    rng = _range_text(c)
    if rng:
        out.facts.add("version_in_range")
        out.add(
            "CAVIE-VER-01",
            "supporting",
            "version_match",
            f"Observed version {version} is inside the NVD range ({rng}).",
        )
    else:
        out.facts.add("version_unbounded")
        out.add(
            "CAVIE-VER-02",
            "missing",
            "version_match",
            "NVD lists every version of the product for this CVE, so the observed version "
            "cannot be checked against a range.",
        )


def rule_version_confidence(ctx: _Context, out: _Collector) -> None:
    """CAVIE-VER-03."""
    level = ctx.observation.version_confidence
    out.facts.add(f"version_confidence_{'low' if level == 'none' else level}")
    if level == "high":
        out.add(
            "CAVIE-VER-03",
            "supporting",
            "version_match",
            "Vers reports the version with high confidence.",
        )
    else:
        out.add(
            "CAVIE-VER-03",
            "missing",
            "version_match",
            f"Vers reports the version with {level} confidence; a more specific source would help.",
        )


def rule_product_identity(ctx: _Context, out: _Collector) -> None:
    """CAVIE-PROD-01."""
    if ctx.candidate.product_mapping == "curated":
        out.facts.add("product_curated")
        out.add(
            "CAVIE-PROD-01",
            "supporting",
            "product_identity",
            f"{ctx.observation.technology} maps to the NVD product through a reviewed alias.",
        )
    else:
        out.facts.add("product_unreviewed")
        out.add(
            "CAVIE-PROD-01",
            "missing",
            "product_identity",
            f"{ctx.observation.technology} maps to the NVD product only through Vers's "
            "unreviewed CPE guess.",
        )


def _os_family_of_cpe(criteria: str, rules: RuleSet) -> str | None:
    parts = cpe23_components(criteria)
    key = f"{cpe23_unescape(parts[3])}:{cpe23_unescape(parts[4])}".casefold()
    for family, prefixes in rules.os_cpe.items():
        if any(key.startswith(p) for p in prefixes):
            return family
    return None


def _observed_os_families(obs: TechnologyObservation, rules: RuleSet) -> set[str]:
    text = " ".join(e.value for e in obs.evidence).casefold()
    return {f for f, words in rules.os_evidence.items() if any(w in text for w in words)}


def _os_names(families: set[str], rules: RuleSet) -> str:
    return ", ".join(sorted(rules.os_labels[f] for f in families))


def rule_platform_conditions(ctx: _Context, out: _Collector) -> None:
    """CAVIE-PLAT-01.

    Conservative by design: "Not applicable" only when every condition is an
    OS condition and the observation points to a different OS. Conditions from
    an OR node are alternatives, so one unknown or satisfied condition keeps
    the candidate open.
    """
    conditions = [p for p in ctx.candidate.platform_conditions if not p.negate]
    if not conditions:
        return
    seen = _observed_os_families(ctx.observation, ctx.rules)
    satisfied, mismatched, unknown = [], [], []
    for p in conditions:
        family = _os_family_of_cpe(p.criteria, ctx.rules)
        if family is None or not seen:
            unknown.append(p.criteria)
        elif family in seen:
            satisfied.append(p.criteria)
        else:
            mismatched.append((p.criteria, family))

    if mismatched and not satisfied and not unknown:
        out.facts.add("platform_mismatch")
        needs = _os_names({f for _, f in mismatched}, ctx.rules)
        out.add(
            "CAVIE-PLAT-01",
            "contradictory",
            "platform_condition",
            f"NVD lists this CVE only for {needs}, but the observation points to "
            f"{_os_names(seen, ctx.rules)}.",
        )
        return
    if satisfied and not unknown and not mismatched:
        out.add(
            "CAVIE-PLAT-01",
            "supporting",
            "platform_condition",
            "The operating system the CVE requires matches the observation.",
        )
        return
    out.facts.add("platform_condition_open")
    out.add(
        "CAVIE-PLAT-01",
        "missing",
        "platform_condition",
        f"The CVE also requires {len(conditions)} other platform condition(s) that cannot "
        "all be checked from outside.",
    )


def rule_curated_conditions(ctx: _Context, out: _Collector) -> None:
    """CAVIE-COND-01."""
    conditions = ctx.rules.conditions.get(ctx.candidate.cve_id)
    if not conditions:
        return
    seen = _observed_os_families(ctx.observation, ctx.rules)
    met = 0
    for c in conditions:
        kind: EvidenceKind = "platform_condition" if c.os else "configuration"
        if c.os and seen:
            if c.os in seen:
                met += 1
                out.add("CAVIE-COND-01", "supporting", kind, f"Condition met: {c.needs}.")
            else:
                out.facts.add("platform_mismatch")
                out.add(
                    "CAVIE-COND-01",
                    "contradictory",
                    kind,
                    f"This CVE applies only if {c.needs}, but the observation points to "
                    f"{_os_names(seen, ctx.rules)}.",
                )
        else:
            out.facts.add("condition_open")
            out.add(
                "CAVIE-COND-01",
                "missing",
                kind,
                f"This CVE applies only if {c.needs}. That was not observed from outside.",
            )
    if met == len(conditions):
        out.facts.add("conditions_met")


def rule_backport(ctx: _Context, out: _Collector) -> None:
    """CAVIE-BACKPORT-01."""
    for e in ctx.observation.evidence:
        value = e.value.casefold()
        marker = next((m for m in ctx.rules.distribution_markers if m in value), None)
        if marker:
            out.facts.add("backport_possible")
            out.add(
                "CAVIE-BACKPORT-01",
                "missing",
                "vendor_backport",
                f"The banner '{e.value}' names a distribution package; distributions often "
                "backport fixes without changing the version number.",
            )
            return


def rule_scanner_lead(ctx: _Context, out: _Collector) -> None:
    """CAVIE-LEAD-01."""
    tech = ctx.observation.technology.casefold()
    for lead in ctx.leads:
        if ctx.candidate.cve_id in lead.cve_ids and lead.technology.casefold() == tech:
            out.facts.add("scanner_lead")
            out.add(
                "CAVIE-LEAD-01",
                "supporting",
                "scanner_lead",
                f"{lead.source} independently reported {ctx.candidate.cve_id}.",
            )
            return


def rule_nvd_status(ctx: _Context, out: _Collector) -> None:
    """CAVIE-KB-01."""
    if ctx.record is not None and ctx.record.vuln_status.casefold() == "rejected":
        out.facts.add("kb_rejected")
        out.add("CAVIE-KB-01", "contradictory", "nvd_status", "NVD has rejected this CVE record.")


EVIDENCE_RULES = (
    rule_version_range,
    rule_version_confidence,
    rule_product_identity,
    rule_platform_conditions,
    rule_curated_conditions,
    rule_backport,
    rule_scanner_lead,
    rule_nvd_status,
)


# --- assessment -------------------------------------------------------------


def assess_candidate(
    candidate: CandidateMatch,
    observation: TechnologyObservation,
    *,
    record: KbCveRecord | None = None,
    leads: Iterable[ScannerLead] = (),
    rules: RuleSet | None = None,
    now: datetime | None = None,
) -> ApplicabilityEvaluation:
    if candidate.observation_id != observation.observation_id:
        raise ValueError("candidate and observation do not belong together")
    rules = rules or default_rule_set()
    ctx = _Context(candidate, observation, record, tuple(leads), rules)
    out = _Collector()
    for rule in EVIDENCE_RULES:
        rule(ctx, out)

    row = rules.decide(frozenset(out.facts))
    return ApplicabilityEvaluation(
        evaluation_id=uuid4(),
        candidate_id=candidate.candidate_id,
        organization_id=candidate.organization_id,
        cve_id=candidate.cve_id,
        state=row.state,
        evidence=tuple(out.evidence),
        product_mapping=candidate.product_mapping,
        rule_ids=tuple(out.rules),
        rationale=row.because,
        engine_version=rules.version,
        kb_snapshot_id=candidate.kb_snapshot_id,
        evaluated_at=now or datetime.now(UTC),
    )


def abstain(
    observation: TechnologyObservation,
    *,
    normalizer: ProductNormalizer | None = None,
    rules: RuleSet | None = None,
    now: datetime | None = None,
) -> TechnologyAbstention | None:
    """D2: one Unknown per known product whose version is not usable, else None."""
    reason: str = observation.cpe.reason
    if observation.cpe.ready:
        if observation.version is None or is_comparable(observation.version):
            return None  # usable version: the matcher handles it
        reason = "unsafe_version_for_cpe"
    if reason not in _ABSTAIN_REASONS:
        return None
    mapping = (normalizer or ProductNormalizer()).map(observation)
    if mapping.confidence == "none":
        return None
    rules = rules or default_rule_set()
    reported = observation.version_range or observation.version
    detail = f" (Vers reported '{reported}')" if reported else ""
    return TechnologyAbstention(
        abstention_id=uuid4(),
        observation_id=observation.observation_id,
        organization_id=observation.organization_id,
        scan_id=observation.scan_id,
        technology=observation.technology,
        version=reported,
        reason=reason,  # type: ignore[arg-type]  # checked against _ABSTAIN_REASONS
        product_mapping=mapping.confidence,
        nvd_products=tuple(f"{v}:{p}" for v, p in mapping.nvd_products),
        evidence=(
            EvidenceItem(
                role="missing",
                kind="version_match",
                summary=f"No exact, reliable version{detail}: {reason.replace('_', ' ')}.",
                source="CAVIE-D2",
            ),
        ),
        rationale="The product is identified but its version is not usable, so CAVIE "
        "abstains instead of listing every CVE of the product.",
        engine_version=rules.version,
        evaluated_at=now or datetime.now(UTC),
    )


@dataclass
class AssessmentRun:
    engine_version: str
    kb_snapshot_id: str
    evaluations: list[ApplicabilityEvaluation] = field(default_factory=list)
    abstentions: list[TechnologyAbstention] = field(default_factory=list)


def assess_run(
    match_run: MatchRun,
    ingest: IngestResult,
    kb: VulnKnowledgeSource,
    *,
    rules: RuleSet | None = None,
    now: datetime | None = None,
) -> AssessmentRun:
    """Assess every candidate of a baseline run, plus D2 abstentions."""
    rules = rules or default_rule_set()
    now = now or datetime.now(UTC)
    observations = {o.observation_id: o for o in ingest.observations}
    run = AssessmentRun(rules.version, match_run.kb_snapshot_id)
    for c in match_run.candidates:
        run.evaluations.append(
            assess_candidate(
                c,
                observations[c.observation_id],
                record=kb.get_cve(c.cve_id),
                leads=ingest.scanner_leads,
                rules=rules,
                now=now,
            )
        )
    normalizer = ProductNormalizer()
    for o in ingest.observations:
        a = abstain(o, normalizer=normalizer, rules=rules, now=now)
        if a is not None:
            run.abstentions.append(a)
    return run
