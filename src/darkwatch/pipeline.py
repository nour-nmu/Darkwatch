"""The whole assessment path as one call: ingest result -> match -> CAVIE -> findings.

Command-line tools and, later, the workers use this, so every entry point runs
the same steps on the same inputs.
"""

from __future__ import annotations

from dataclasses import dataclass

from darkwatch.cavie.engine import AssessmentRun, assess_run
from darkwatch.contracts import VulnerabilityFinding
from darkwatch.ingest import IngestResult
from darkwatch.kb.source import VulnKnowledgeSource
from darkwatch.matching.matcher import MatchRun, match_observations
from darkwatch.scoring import AssetContext, build_findings


@dataclass(frozen=True)
class PipelineResult:
    ingest: IngestResult
    match: MatchRun  # the baseline
    assessment: AssessmentRun  # CAVIE on exactly those candidates
    findings: list[VulnerabilityFinding]
    asset: AssetContext


def run_pipeline(
    ingest: IngestResult, kb: VulnKnowledgeSource, asset: AssetContext | None = None
) -> PipelineResult:
    asset = asset or AssetContext()
    match = match_observations(ingest.observations, kb)
    assessment = assess_run(match, ingest, kb)
    findings = build_findings(assessment, match, ingest, kb, asset=asset)
    return PipelineResult(ingest, match, assessment, findings, asset)
