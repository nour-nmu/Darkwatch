"""Turn one pipeline result into an AssessmentReport."""

from __future__ import annotations

from datetime import UTC, datetime
from uuid import uuid4

from darkwatch.contracts import AssessmentReport, ReportItem, ReportScan
from darkwatch.ingest import ScanContext
from darkwatch.kb.source import VulnKnowledgeSource
from darkwatch.matching.matcher import MATCHER_VERSION
from darkwatch.pipeline import PipelineResult
from darkwatch.scoring import FORMULA_VERSION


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

    items = []
    for e in result.assessment.evaluations:
        candidate = candidates[e.candidate_id]
        observation = observations[candidate.observation_id]
        record = kb.get_cve(e.cve_id)
        items.append(
            ReportItem(
                technology=observation.technology,
                version=observation.version or "",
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
        ),
        asset_criticality=result.asset.criticality,
        internet_facing=result.asset.internet_facing,
        kb_snapshot_id=kb.snapshot_id,
        kb_as_of=kb.as_of,
        matcher_version=MATCHER_VERSION,
        engine_version=result.assessment.engine_version,
        formula_version=FORMULA_VERSION,
        items=tuple(items),
        abstentions=tuple(result.assessment.abstentions),
        coverage=tuple([*result.ingest.coverage, *result.match.coverage]),
    )
