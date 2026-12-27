"""Build VulnerabilityFinding records from CAVIE evaluations.

Remediation comes only from NVD: references tagged "Vendor Advisory" or
"Patch", and an upgrade step only when the matched NVD criterion has a
versionEndExcluding bound. Nothing is derived or guessed.

"Not applicable" evaluations produce no finding: they stay in the assessment
output with their contradictory evidence, so the report can show why they
were excluded.
"""

from __future__ import annotations

from datetime import UTC, datetime
from uuid import uuid4

from pydantic import HttpUrl

from darkwatch.cavie.engine import AssessmentRun
from darkwatch.contracts import (
    ApplicabilityState,
    CandidateMatch,
    Remediation,
    VulnerabilityFinding,
)
from darkwatch.ingest import IngestResult
from darkwatch.kb.source import KbCveRecord, VulnKnowledgeSource
from darkwatch.matching.matcher import MatchRun
from darkwatch.scoring.risk import AssetContext, RiskPolicy, cvss_contract, score, select_cvss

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
    asset: AssetContext | None = None,
    policy: RiskPolicy | None = None,
    now: datetime | None = None,
) -> list[VulnerabilityFinding]:
    """One finding per applicable evaluation, highest priority first."""
    asset = asset or AssetContext()
    now = now or datetime.now(UTC)
    candidates = {c.candidate_id: c for c in match.candidates}
    observations = {o.observation_id: o for o in ingest.observations}

    findings = []
    for e in assessment.evaluations:
        if e.state is ApplicabilityState.NOT_APPLICABLE:
            continue
        c = candidates[e.candidate_id]
        obs = observations[c.observation_id]
        record = kb.get_cve(c.cve_id)
        metric = select_cvss(record.cvss) if record else None
        findings.append(
            VulnerabilityFinding(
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
                cvss=cvss_contract(metric) if metric else None,
                risk=score(e.state, record, asset, policy),
                remediation=remediation_for(c, record),
                kb_snapshot_id=c.kb_snapshot_id,
                generated_at=now,
            )
        )
    findings.sort(key=lambda f: (-f.risk.score, f.cve_id))
    return findings
