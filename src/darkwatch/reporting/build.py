"""Turn one pipeline result into an AssessmentReport."""

from __future__ import annotations

from datetime import UTC, datetime
from uuid import uuid4

from darkwatch.contracts import AssessmentReport, ReportItem, ReportScan
from darkwatch.contracts.report import CheckedTechnology, SourceReportedLead, UncomparedCves
from darkwatch.ingest import ScanContext
from darkwatch.kb.source import VulnKnowledgeSource
from darkwatch.matching.matcher import MATCHER_VERSION
from darkwatch.pipeline import PipelineResult
from darkwatch.reporting.upgrades import upgrade_advice
from darkwatch.scoring import FORMULA_VERSION


def _unmatched_leads(result: PipelineResult) -> tuple[SourceReportedLead, ...]:
    """Scanner-reported ids with no candidate for the same technology, merged per source."""
    observations = {o.observation_id: o for o in result.ingest.observations}
    matched = {
        (observations[c.observation_id].technology.casefold(), c.cve_id)
        for c in result.match.candidates
    }
    grouped: dict[tuple[str, str | None, str], dict[str, None]] = {}
    for lead in result.ingest.scanner_leads:
        # A scanner gives one advisory several ids (CVE and GHSA). The CVE ids are enough.
        ids = lead.cve_ids or lead.other_ids
        left = [i for i in ids if (lead.technology.casefold(), i) not in matched]
        if left:
            key = (lead.technology, lead.version, lead.source)
            grouped.setdefault(key, {}).update(dict.fromkeys(left))
    return tuple(
        SourceReportedLead(technology=technology, version=version, source=source, ids=tuple(ids))
        for (technology, version, source), ids in grouped.items()
    )


def build_report(
    result: PipelineResult,
    kb: VulnKnowledgeSource,
    scan: ScanContext,
    *,
    now: datetime | None = None,
) -> AssessmentReport:
    vers = result.ingest.report
    observations = {o.observation_id: o for o in result.ingest.observations}
    candidates = {c.candidate_id: c for c in result.match.candidates}
    findings = {f.evaluation_id: f for f in result.findings}

    not_checked = {c.observation_id for c in result.match.coverage}
    # A version range of a product without an NVD name was not compared: one reason is enough.
    unnamed = {c.observation_id for c in result.match.coverage if c.reason == "unmapped_product"}
    coverage = [c for c in result.ingest.coverage if c.observation_id not in unnamed]

    items = []
    for e in result.assessment.evaluations:
        candidate = candidates[e.candidate_id]
        observation = observations[candidate.observation_id]
        record = kb.get_cve(e.cve_id)
        items.append(
            ReportItem(
                technology=observation.technology,
                version=observation.version_range or observation.version or "",
                description=record.description if record else "",
                kev_added=record.cisa_exploit_add if record else None,
                candidate=candidate,
                evaluation=e,
                finding=findings.get(e.evaluation_id),
            )
        )
    items.sort(
        key=lambda i: (-(i.finding.risk.score if i.finding else -1.0), i.evaluation.cve_id),
    )
    return AssessmentReport(
        report_id=uuid4(),
        organization_id=scan.organization_id,
        asset_id=scan.asset_id,
        scan_id=scan.scan_id,
        generated_at=now or datetime.now(UTC),
        scan=ReportScan(
            target=vers.target,
            host=vers.host,
            mode=vers.mode,
            started_at=vers.started_at,
            finished_at=vers.finished_at,
            vers_version=vers.version,
            technologies_seen=len(vers.technologies),
            waf_detected=vers.waf_detected,
        ),
        asset_criticality=result.asset.criticality,
        internet_facing=result.asset.internet_facing,
        kb_snapshot_id=kb.snapshot_id,
        kb_as_of=kb.as_of,
        matcher_version=MATCHER_VERSION,
        engine_version=result.assessment.engine_version,
        formula_version=FORMULA_VERSION,
        items=tuple(items),
        upgrades=upgrade_advice(result, kb),
        abstentions=tuple(result.assessment.abstentions),
        coverage=tuple([*coverage, *result.match.coverage]),
        checked_without_match=tuple(
            CheckedTechnology(technology=o.technology, version=o.version or "")
            for r in result.match.results
            if (o := r.observation).observation_id not in not_checked
            and not o.version_range  # compared, but not for a part of the range
            and not r.candidates
            and not r.undecidable_cves
        ),
        unmatched_leads=_unmatched_leads(result),
        not_compared=tuple(
            UncomparedCves(
                technology=r.observation.technology,
                version=r.observation.version_range or r.observation.version or "",
                cve_ids=tuple(r.undecidable_cves),
            )
            for r in result.match.results
            if r.undecidable_cves
        ),
    )
