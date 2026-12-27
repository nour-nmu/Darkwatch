"""The text that `darkwatch scan` prints."""

from __future__ import annotations

from dataclasses import replace

import pytest

from darkwatch.__main__ import _print_result
from darkwatch.ingest import IngestResult
from darkwatch.kb.source import InMemoryKbSource
from darkwatch.matching.__main__ import demo_context
from darkwatch.pipeline import run_pipeline
from darkwatch.reporting import build_report
from tests.matching.conftest import fixture_kb, sample_ingest

__all__ = ["fixture_kb", "sample_ingest"]


@pytest.mark.parametrize("empty", [True, False])
def test_a_scan_without_comparisons_does_not_look_clean(
    sample_ingest: IngestResult,
    fixture_kb: InMemoryKbSource,
    capsys: pytest.CaptureFixture[str],
    empty: bool,
) -> None:
    vers = sample_ingest.report.model_copy(update={"waf_detected": empty})
    observations = [] if empty else sample_ingest.observations
    ingest = replace(sample_ingest, report=vers, observations=observations)
    result = run_pipeline(ingest, fixture_kb)
    _print_result(build_report(result, fixture_kb, demo_context("example.com")), limit=5)
    out = capsys.readouterr().out
    assert ("No CVE could be checked. This is not a clean result." in out) is empty
    assert ("firewall or CDN" in out) is empty
    assert ("3 findings" in out) is not empty
