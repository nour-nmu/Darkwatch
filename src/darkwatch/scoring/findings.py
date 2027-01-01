"""Build VulnerabilityFinding records from CAVIE evaluations.

Remediation comes only from NVD: references tagged "Vendor Advisory" or
"Patch", and an upgrade step only when the matched NVD criterion has a
versionEndExcluding bound. Nothing is derived or guessed.

"Not applicable" evaluations, and those that CAVIE set aside, produce no
finding: they stay in the assessment output with the reason, so the report can
show why they were left out.
"""

from __future__ import annotations

from datetime import UTC, datetime
from uuid import uuid4

from pydantic import HttpUrl

from darkwatch.cavie.engine import AssessmentRun
from darkwatch.cavie.rules import RuleSet, default_rule_set
from darkwatch.contracts import (
    ApplicabilityState,
    CandidateMatch,
    EpssScore,
    Remediation,
    VulnerabilityFinding,
)
from darkwatch.ingest import IngestResult
from darkwatch.kb.source import KbCveRecord, VulnKnowledgeSource
from darkwatch.matching.matcher import MatchRun
from darkwatch.scoring.priority import cvss_scores, prioritize, priority_order

MAX_REFERENCES = 5


def remediation_for(
    candidate: CandidateMatch, record: KbCveRecord | None
) -> tuple[Remediation, ...]:
    steps: list[Remediation] = []
    end = candidate.matched.bounds.end_excluding
    if end:
        steps.append(
            Remediation(
                kind="upgrade_beyond_affected_range",
                first_unaffected_version=end,
                note=f"NVD lists versions before {end} as affected. Check the vendor advisory "
                "for the fixed release; distributions may ship the fix under another version.",
            )
        )
    if record is None:
        return tuple(steps)

    seen: set[str] = set()
    advisories: list[Remediation] = []
    patches: list[Remediation] = []
    for ref in record.references:
        if ref.url in seen or not ref.url.startswith(("https://", "http://")):
            continue
        if "Vendor Advisory" in ref.tags:
            advisories.append(
                Remediation(
                    kind="vendor_advisory", url=HttpUrl(ref.url), nvd_reference_tags=ref.tags
                )
            )
        elif "Patch" in ref.tags:
            patches.append(
                Remediation(kind="patch", url=HttpUrl(ref.url), nvd_reference_tags=ref.tags)
            )
        else:
            continue
        seen.add(ref.url)
    return tuple(steps + (advisories + patches)[:MAX_REFERENCES])


def build_findings(
    assessment: AssessmentRun,
    match: MatchRun,
    ingest: IngestResult,
    kb: VulnKnowledgeSource,
    *,
    rules: RuleSet | None = None,
    now: datetime | None = None,
) -> list[VulnerabilityFinding]:
    """One finding per CVE that may apply, most important first."""
    rules = rules or default_rule_set()
    now = now or datetime.now(UTC)
    candidates = {c.candidate_id: c for c in match.candidates}
    observations = {o.observation_id: o for o in ingest.observations}

    ranked = []
    for e in assessment.evaluations:
        if e.state is ApplicabilityState.NOT_APPLICABLE or e.set_aside:
            continue
        c = candidates[e.candidate_id]
        obs = observations[c.observation_id]
        record = kb.get_cve(c.cve_id)
        cvss, older_cvss = cvss_scores(record)
        forecast = kb.epss(c.cve_id)
        new = record is not None and rules.is_new(record.published, kb.as_of or now)
        finding = VulnerabilityFinding(
            finding_id=uuid4(),
            organization_id=obs.organization_id,
            asset_id=obs.asset_id,
            scan_id=obs.scan_id,
            observation_id=obs.observation_id,
            candidate_id=c.candidate_id,
            evaluation_id=e.evaluation_id,
            cve_id=c.cve_id,
            technology=obs.technology,
            version=obs.version_range or obs.version or "",
            applicability=e.state,
            cvss=cvss,
            older_cvss=older_cvss,
            epss=EpssScore(**forecast._asdict()) if forecast else None,
            priority=prioritize(cvss, record, new=new),
            remediation=remediation_for(c, record),
            kb_snapshot_id=c.kb_snapshot_id,
            generated_at=now,
        )
        exploited = record is not None and record.cisa_exploit_add is not None
        ranked.append((priority_order(finding, exploited=exploited, new=new), finding))
    return [finding for _, finding in sorted(ranked, key=lambda pair: pair[0])]
