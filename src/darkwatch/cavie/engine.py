"""CAVIE v1 engine: CandidateMatch + evidence -> one of the five states.

Pipeline for one candidate:

1. Evidence rules (functions below, one per rule id in rules.yaml) look at the
   candidate, its observation, its NVD record and the scanner leads. Each emits
   labelled evidence items (supporting / contradictory / missing) and facts.
2. The decision table in rules.yaml maps the facts to a state. First row wins.

CAVIE never confirms a vulnerability. "Applicable with strong evidence" means
the external evidence is consistent and specific, not that exploitation works.

For known products without a usable version, CAVIE abstains once per
technology with Unknown (decision D2) instead of evaluating candidates. A version
range is usable for the CVEs that affect every version in it; it is an abstention
only if there are none.

Some CVEs are set aside: nothing contradicts them, but they are not worth a place in
the list of findings. See _set_aside.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from itertools import islice
from typing import get_args
from uuid import UUID, uuid4

from darkwatch.cavie.rules import ObservedOs, OsRelation, RuleSet, default_rule_set
from darkwatch.contracts import (
    ApplicabilityEvaluation,
    ApplicabilityState,
    CandidateMatch,
    EvidenceItem,
    PlatformCondition,
    StatedSetup,
    TechnologyAbstention,
    TechnologyObservation,
    VersionBounds,
)
from darkwatch.contracts.applicability import AbstentionReason, EvidenceKind, EvidenceRole
from darkwatch.contracts.common import cpe23_components, cpe23_qualifiers, cpe23_unescape
from darkwatch.contracts.observation import OWNER_STATEMENT
from darkwatch.ingest import IngestResult, ScannerLead
from darkwatch.kb.cve_program import NOT_ANALYSED
from darkwatch.kb.source import KbCveRecord, VulnKnowledgeSource
from darkwatch.matching.matcher import MatchRun
from darkwatch.matching.normalize import ProductNormalizer
from darkwatch.matching.version import is_comparable

_ABSTAIN_REASONS: frozenset[str] = frozenset(get_args(AbstentionReason))
MAX_NAMES = 2  # how many of the things a description names one sentence repeats
MAX_NEEDS = 2  # how many sentences of CAVIE-COND-02 one CVE gets


@dataclass
class _Collector:
    """Evidence and facts gathered for one candidate."""

    evidence: list[EvidenceItem] = field(default_factory=list)
    facts: set[str] = field(default_factory=set)
    rules: list[str] = field(default_factory=list)
    needs: list[str] = field(default_factory=list)  # the setup the CVE needs
    publisher: str | None = None  # who states it, if it is not read from the description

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
    banners: str
    seen_os: ObservedOs
    at: datetime  # the date of the CVE data, so the same data always gives the same result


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


def _nvd_analysed(ctx: _Context) -> bool:
    return ctx.record is None or ctx.record.vuln_status != NOT_ANALYSED


# --- evidence rules ---------------------------------------------------------


def rule_version_range(ctx: _Context, out: _Collector) -> None:
    """CAVIE-VER-01 / CAVIE-VER-02."""
    span, version = ctx.observation.version_range, ctx.observation.version
    how = "Stated" if ctx.observation.stated_by_owner else "Observed"
    observed = f"Every version in the observed range {span}" if span else f"{how} version {version}"
    rng = _range_text(ctx.candidate)
    if rng:
        source = "the NVD range" if _nvd_analysed(ctx) else "the range its publisher gives"
        out.facts.add("version_in_range")
        out.add(
            "CAVIE-VER-01",
            "supporting",
            "version_match",
            f"{observed} is inside {source} ({rng}).",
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
    elif ctx.observation.stated_by_owner:
        out.add(
            "CAVIE-VER-03",
            "missing",
            "version_match",
            "The owner stated this version. It was not seen from outside.",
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


def _banners(obs: TechnologyObservation, rules: RuleSet) -> str:
    types = rules.os_evidence_types
    return "\n".join(e.value for e in obs.evidence if e.type.casefold() in types)


def _labels(families: Iterable[str], rules: RuleSet) -> str:
    return ", ".join(sorted({rules.os_families[f].label for f in families}))


@dataclass
class _Constraints:
    """What one matching criterion requires besides product and version."""

    relation: OsRelation
    contradicted: set[str] = field(default_factory=set)  # OS families that are ruled out
    unseen: list[str] = field(default_factory=list)  # what could not be checked


def _listed_without_os(criteria: str, ctx: _Context) -> bool:
    """Does NVD also list this product for the CVE without naming an OS?

    Then an OS edition on single versions is an accident of NVD's product list (CVE-2006-4154
    has "win32" on 2.2.2 but not on 2.2.0), so it cannot rule the CVE out.
    """
    product = cpe23_components(criteria)[3:5]
    for configuration in ctx.record.configurations if ctx.record else ():
        matches = [m for node in configuration.nodes for m in node.matches]
        if all(m.vulnerable for m in matches) and any(
            [m.vendor, m.product] == product
            and not any(ctx.rules.os_of_qualifier(q) for q in cpe23_qualifiers(m.criteria))
            for m in matches
        ):
            return True
    return False


def _constraints(
    criteria: str, conditions: Iterable[PlatformCondition], ctx: _Context
) -> _Constraints | None:
    """Compare one criterion's edition and AND conditions with the observed OS.

    None if it has no constraints. NVD joins the conditions of one node by OR,
    so they are contradicted only when every one of them is. The edition belongs
    to the criterion itself, so a contradicted edition is enough.
    """
    out = _Constraints("met")
    listed_without_os = _listed_without_os(criteria, ctx)

    def relation(family: str | None, distribution: str | None, name: str) -> OsRelation:
        result = ctx.rules.os_relation(family, distribution, ctx.seen_os)
        if result == "contradicted" and family:
            out.contradicted.add(family)
        elif result == "open":
            out.unseen.append(name)
        return result

    editions = []
    for q in cpe23_qualifiers(criteria):
        family = ctx.rules.os_of_qualifier(q)
        if listed_without_os and ctx.rules.os_relation(family, None, ctx.seen_os) == "contradicted":
            out.unseen.append(f"the {q!r} edition for this version but no system for others")
            editions.append("open")
        else:
            editions.append(relation(family, None, f"the {q!r} edition"))
    platforms = []
    for p in conditions:
        if p.negate:
            continue
        parts = cpe23_components(p.criteria)
        vendor, product = cpe23_unescape(parts[3]), cpe23_unescape(parts[4])
        family, distribution = ctx.rules.os_of_cpe(f"{vendor}:{product}")
        platforms.append(relation(family, distribution, f"{vendor} {product}".replace("_", " ")))

    if not editions and not platforms:
        return None
    if "contradicted" in editions or (platforms and set(platforms) == {"contradicted"}):
        out.relation = "contradicted"
    elif set(editions + platforms) != {"met"}:
        out.relation = "open"
    return out


def rule_platform_conditions(ctx: _Context, out: _Collector) -> None:
    """CAVIE-PLAT-01.

    Conservative by design: the CVE is ruled out only when every NVD criterion
    that covers this version is contradicted by the observed OS.
    """
    c = ctx.candidate
    found = [_constraints(c.matched.criteria, c.platform_conditions, ctx)] + [
        _constraints(a.matched.criteria, a.platform_conditions, ctx) for a in c.alternatives
    ]
    constrained = [f for f in found if f is not None]
    if len(constrained) < len(found):
        return  # some criterion covers this version unconditionally

    relations = {f.relation for f in constrained}
    if relations == {"contradicted"}:
        out.facts.add("platform_mismatch")
        needs = _labels(set().union(*(f.contradicted for f in constrained)), ctx.rules)
        out.add(
            "CAVIE-PLAT-01",
            "contradictory",
            "platform_condition",
            f"NVD lists this CVE only for {needs}, but the server banner points to "
            f"{_labels(ctx.seen_os.families, ctx.rules)}.",
        )
    elif "met" in relations:
        out.add(
            "CAVIE-PLAT-01",
            "supporting",
            "platform_condition",
            "The operating system the CVE requires matches the server banner.",
        )
    else:
        out.facts.add("platform_condition_open")
        names = list(dict.fromkeys(n for f in constrained for n in f.unseen))
        listed = ", ".join(names[:3]) + (f" and {len(names) - 3} more" if len(names) > 3 else "")
        out.add(
            "CAVIE-PLAT-01",
            "missing",
            "platform_condition",
            f"NVD ties this CVE to {listed}, which cannot be settled from outside.",
        )


def rule_curated_conditions(ctx: _Context, out: _Collector) -> None:
    """CAVIE-COND-01."""
    conditions = ctx.rules.conditions.get(ctx.candidate.cve_id, ())
    met = 0
    for c in conditions:
        out.needs.append(c.needs)
        kind: EvidenceKind = "platform_condition" if c.os else "configuration"
        relation = ctx.rules.os_relation(c.os, None, ctx.seen_os)
        if relation == "met":
            met += 1
            out.add("CAVIE-COND-01", "supporting", kind, f"Condition met: {c.needs}.")
        elif relation == "contradicted":
            out.facts.add("platform_mismatch")
            out.add(
                "CAVIE-COND-01",
                "contradictory",
                kind,
                f"This CVE applies only if {c.needs}, but the server banner points to "
                f"{_labels(ctx.seen_os.families, ctx.rules)}.",
            )
        else:
            out.facts.add("condition_open")
            out.add(
                "CAVIE-COND-01",
                "missing",
                kind,
                f"This CVE applies only if {c.needs}. That was not observed from outside.",
            )
    if conditions and met == len(conditions):
        out.facts.add("conditions_met")


def _nvd_product(c: CandidateMatch) -> str:
    return ":".join(cpe23_components(c.matched.criteria)[3:5]).casefold()


def _other_role(ctx: _Context) -> str | None:
    """The job of the product that this CVE is about, if it is not serving a website."""
    if ctx.record is None:
        return None
    product, text = _nvd_product(ctx.candidate), ctx.record.description
    roles = ctx.rules.other_roles
    return next((r.role for r in roles if product in r.products and r.pattern.search(text)), None)


def rule_publisher_setup(ctx: _Context, out: _Collector) -> None:
    """CAVIE-COND-04. The words of the publisher are shown as the needed setup."""
    if ctx.record is None or ctx.record.setup is None:
        return
    if ctx.candidate.cve_id in ctx.rules.conditions:
        return
    if ctx.record.setup.none_needed:
        out.add(
            "CAVIE-COND-04",
            "supporting",
            "configuration",
            "The publisher of the CVE says that it needs no special setup.",
        )
    else:
        out.needs.append(ctx.record.setup.text)
        out.publisher = ctx.record.setup.publisher
        out.facts.add("condition_open")
        out.add(
            "CAVIE-COND-04",
            "missing",
            "configuration",
            "The publisher of the CVE says which setup it needs. Whether this server has that "
            "setup was not observed from outside.",
        )


def rule_optional_feature(ctx: _Context, out: _Collector) -> None:
    """CAVIE-COND-02. A curated entry or the publisher, where there is one, says it better."""
    if ctx.record is None or ctx.candidate.cve_id in ctx.rules.conditions:
        return
    if role := _other_role(ctx):
        out.facts.add("condition_open")
        if not out.needs:
            out.needs.append(f"{ctx.observation.technology} works as {role}")
        out.add(
            "CAVIE-COND-02",
            "missing",
            "configuration",
            f"The description is about {ctx.observation.technology} as {role}. "
            "That was not observed from outside.",
        )
        return
    if ctx.record.setup:
        return
    product = _nvd_product(ctx.candidate)
    named = (
        (feature, names)
        for feature in ctx.rules.optional_features
        if not feature.products or product in feature.products
        if (names := feature.named_in(ctx.record.description))
    )
    for feature, names in islice(named, MAX_NEEDS):
        out.facts.add("condition_open")
        name = " or ".join(names[:MAX_NAMES])
        needs = feature.needs.format(name)
        out.needs.append(feature.setup.format(name) if feature.setup else needs)
        banners = {n.casefold() for n in feature.named_in(ctx.banners)}
        seen = [n for n in names if n.casefold() in banners]
        if seen:
            out.add(
                "CAVIE-COND-02",
                "supporting",
                "configuration",
                f"The server banner names {' and '.join(seen)}, as the NVD description does.",
            )
            out.add(
                "CAVIE-COND-02",
                "missing",
                "configuration",
                f"How {' and '.join(seen)} is configured was not observed from outside.",
            )
        else:
            out.add(
                "CAVIE-COND-02",
                "missing",
                "configuration",
                f"The description suggests this CVE matters only if {needs}. "
                "That was not observed from outside.",
            )


def rule_attack_requirements(ctx: _Context, out: _Collector) -> None:
    """CAVIE-COND-03. Only where no other rule could say what the CVE needs."""
    if ctx.record is None or ctx.candidate.cve_id in ctx.rules.conditions:
        return
    if ctx.record.setup or "condition_open" in out.facts:
        return
    if any(m.version == "4.0" and "/AT:P/" in m.vector for m in ctx.record.cvss):
        out.facts.add("condition_open")
        out.add(
            "CAVIE-COND-03",
            "missing",
            "configuration",
            "Its CVSS 4.0 score says that the attack works only under special conditions, but "
            "not which ones. Read the advisory to see if they are true here.",
        )


def rule_backport(ctx: _Context, out: _Collector) -> None:
    """CAVIE-BACKPORT-01."""
    for e in ctx.observation.evidence:
        stated = e.type == OWNER_STATEMENT  # a package version, such as 7.4.3-4ubuntu2.18
        if not stated and e.type.casefold() not in ctx.rules.os_evidence_types:
            continue  # a theme or file can be named "alpine"
        if ctx.rules.distributions_in(e.value):
            package = (
                f"The {'stated version' if stated else 'banner'} '{e.value}' names a "
                "distribution package; distributions often "
                "backport fixes without changing the version number."
            )
            if ctx.record is not None and ctx.rules.is_new(ctx.record.published, ctx.at):
                package += (
                    f" This CVE is new ({ctx.record.published:%Y-%m-%d}), so the fix may not "
                    "be in the package yet."
                )
            else:
                out.facts.add("backport_possible")
            out.add("CAVIE-BACKPORT-01", "missing", "vendor_backport", package)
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
    elif not _nvd_analysed(ctx):
        out.add(
            "CAVIE-KB-01",
            "missing",
            "nvd_status",
            "NVD has not analysed this CVE. The product and the versions come from the "
            "publisher's own CVE record.",
        )


EVIDENCE_RULES = (
    rule_version_range,
    rule_version_confidence,
    rule_product_identity,
    rule_platform_conditions,
    rule_curated_conditions,
    rule_publisher_setup,
    rule_optional_feature,
    rule_attack_requirements,
    rule_backport,
    rule_scanner_lead,
    rule_nvd_status,
)


# --- set aside --------------------------------------------------------------


def _names_no_version(c: CandidateMatch) -> bool:
    criteria = [c.matched, *(a.matched for a in c.alternatives)]
    return all(
        m.bounds == VersionBounds() and cpe23_components(m.criteria)[5] == "*" for m in criteria
    )


def _found_on_website(ctx: _Context) -> bool:
    return any(
        e.type.casefold() in ctx.rules.os_evidence_types and e.url.startswith(("http:", "https:"))
        for e in ctx.observation.evidence
    )


def _set_aside(ctx: _Context) -> str | None:
    """Why a CVE that nothing contradicts is still left out of the findings.

    Decided by Nour (2026-12-31) for two kinds: very old CVEs without a version, and CVEs for
    another job of the product than serving a website. Never for a CVE that is known to be
    exploited or that a scanner reported for this website.
    """
    record = ctx.record
    if record is None or record.cisa_exploit_add:
        return None
    if _names_no_version(ctx.candidate) and ctx.rules.is_old(record.published, ctx.at):
        return (
            f"NVD names no version for it, and it is more than {ctx.rules.old_after.days // 365} "
            "years old, so nothing shows that the version seen here is affected."
        )
    role = _other_role(ctx)
    if role and _found_on_website(ctx):
        return (
            f"It affects {ctx.observation.technology} only as {role}, and "
            f"{ctx.observation.technology} was found here serving a website."
        )
    return None


# --- assessment -------------------------------------------------------------


def assess_candidate(
    candidate: CandidateMatch,
    observation: TechnologyObservation,
    *,
    record: KbCveRecord | None = None,
    leads: Iterable[ScannerLead] = (),
    rules: RuleSet | None = None,
    as_of: datetime | None = None,
    now: datetime | None = None,
) -> ApplicabilityEvaluation:
    """`as_of`: the date of the CVE data, for the age of a CVE. Without it, today."""
    if candidate.observation_id != observation.observation_id:
        raise ValueError("candidate and observation do not belong together")
    rules = rules or default_rule_set()
    now = now or datetime.now(UTC)
    banners = _banners(observation, rules)
    ctx = _Context(
        candidate,
        observation,
        record,
        tuple(leads),
        rules,
        banners,
        rules.observed_os(banners),
        as_of or now,
    )
    out = _Collector()
    for rule in EVIDENCE_RULES:
        rule(ctx, out)

    row = rules.decide(frozenset(out.facts))
    may_set_aside = (
        row.state is ApplicabilityState.POTENTIALLY_APPLICABLE and "scanner_lead" not in out.facts
    )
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
        set_aside=_set_aside(ctx) if may_set_aside else None,
        needed_setup=StatedSetup(needs=tuple(out.needs), publisher=out.publisher)
        if out.needs
        else None,
        engine_version=rules.version,
        kb_snapshot_id=candidate.kb_snapshot_id,
        evaluated_at=now,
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
    old_without_version: dict[UUID, list[str]] = field(default_factory=dict)
    """Observation -> CVEs that could not be compared because NVD names no version ("-")."""


def _old_without_version(
    cve_ids: list[str], kb: VulnKnowledgeSource, rules: RuleSet, at: datetime
) -> list[str]:
    """Set aside like the CVEs in _set_aside, but the matcher made no candidate for them."""
    records = [r for cve_id in cve_ids if (r := kb.get_cve(cve_id))]
    return [r.cve_id for r in records if not r.cisa_exploit_add and rules.is_old(r.published, at)]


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
                as_of=kb.as_of,
                now=now,
            )
        )
    for result in match_run.results:
        old = _old_without_version(result.unversioned_cves, kb, rules, kb.as_of or now)
        if old:
            run.old_without_version[result.observation.observation_id] = old
    normalizer = ProductNormalizer()
    matched = {c.observation_id for c in match_run.candidates}
    for o in ingest.observations:
        if o.observation_id in matched:
            continue  # a range that some CVEs cover completely
        a = abstain(o, normalizer=normalizer, rules=rules, now=now)
        if a is not None:
            run.abstentions.append(a)
    return run
