"""The whole assessment path as one call: ingest result -> match -> CAVIE -> findings.

Command-line tools and, later, the workers use this, so every entry point runs
the same steps on the same inputs.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Literal

from darkwatch.cavie.engine import AssessmentRun, assess_run
from darkwatch.contracts import VulnerabilityFinding
from darkwatch.ingest import IngestResult
from darkwatch.kb.source import VulnKnowledgeSource
from darkwatch.matching.matcher import MatchRun, match_observations
from darkwatch.matching.normalize import ProductNormalizer
from darkwatch.scoring import AssetContext, build_findings

Step = Literal["match", "assess", "score"]


@dataclass(frozen=True)
class PipelineResult:
    ingest: IngestResult
    match: MatchRun  # the baseline
    assessment: AssessmentRun  # CAVIE on exactly those candidates
    findings: list[VulnerabilityFinding]
    asset: AssetContext


def run_pipeline(
    ingest: IngestResult,
    kb: VulnKnowledgeSource,
    asset: AssetContext | None = None,
    *,
    normalizer: ProductNormalizer | None = None,
    on_step: Callable[[Step], None] = lambda _: None,
) -> PipelineResult:
    """`on_step` is called as each step starts, so a caller can show progress."""
    asset = asset or AssetContext()
    on_step("match")
    match = match_observations(ingest.observations, kb, normalizer=normalizer)
    on_step("assess")
    assessment = assess_run(match, ingest, kb)
    on_step("score")
    findings = build_findings(assessment, match, ingest, kb, asset=asset)
    return PipelineResult(ingest, match, assessment, findings, asset)
