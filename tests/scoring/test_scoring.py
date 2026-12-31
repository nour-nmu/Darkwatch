"""Level, order, CVSS selection, NVD-only remediation and finding assembly."""

from __future__ import annotations

import dataclasses
from datetime import date
from typing import Any

import pytest

from darkwatch.cavie import assess_run
from darkwatch.contracts import ApplicabilityState, EpssScore
from darkwatch.contracts.candidate import VersionBounds
from darkwatch.ingest import IngestResult
from darkwatch.kb.source import InMemoryKbSource, KbCveRecord, KbCvssRecord
from darkwatch.matching.matcher import match_observations
from darkwatch.scoring import build_findings, remediation_for
from darkwatch.scoring.priority import cvss_level, cvss_scores, prioritize, priority_order
from tests.matching.conftest import fixture_record

S = ApplicabilityState


def _metric(version: str, base: float, kind: str = "Primary") -> KbCvssRecord:
    return KbCvssRecord(
        version=version,
        source="nvd@nist.gov",
        type=kind,
        vector=f"CVSS:{version}/AV:N",
        base_score=base,
        base_severity="HIGH",
    )


def _with(record: KbCveRecord, **changes: object) -> KbCveRecord:
    return dataclasses.replace(record, **changes)  # type: ignore[arg-type]


# --- level and order ---------------------------------------------------------


@pytest.mark.parametrize(
    ("version", "score", "level"),
    [
        ("3.1", 9.8, "critical"),
        ("4.0", 9.0, "critical"),
        ("3.0", 8.9, "high"),
        ("3.1", 7.0, "high"),
        ("3.1", 6.9, "medium"),
        ("3.1", 4.0, "medium"),
        ("3.1", 0.1, "low"),
        ("3.1", 0.0, "none"),
        ("2.0", 10.0, "high"),  # CVSS 2.0 has no Critical
        ("2.0", 0.0, "low"),
    ],
)
def test_cvss_level(version: str, score: float, level: str) -> None:
    assert cvss_level(version, score) == level


@pytest.mark.parametrize("state", [S.POTENTIALLY_APPLICABLE, S.LIKELY_APPLICABLE])
def test_weak_evidence_never_lowers_the_level(
    sample_ingest: IngestResult, fixture_kb: InMemoryKbSource, state: ApplicabilityState
) -> None:
    """The complaint of 2026-12-25: a CVE with CVSS 9.8 was shown as Medium."""
    match = match_observations(sample_ingest.observations, fixture_kb)
    assessment = assess_run(match, sample_ingest, fixture_kb)
    assessment.evaluations = [
        e.model_copy(update={"state": state})
        for e in assessment.evaluations
        if e.cve_id == "CVE-2021-41773"
    ]
    [finding] = build_findings(assessment, match, sample_ingest, fixture_kb)
    assert finding.cvss is not None
    assert finding.cvss.base_score == 9.8
    assert finding.priority.level == "critical"
    assert finding.priority.because.startswith("CVSS 3.1 rates it 9.8, which is critical.")


def test_order_of_the_findings(sample_ingest: IngestResult, fixture_kb: InMemoryKbSource) -> None:
    match = match_observations(sample_ingest.observations, fixture_kb)
    assessment = assess_run(match, sample_ingest, fixture_kb)
    some = build_findings(assessment, match, sample_ingest, fixture_kb)[0]
    record = fixture_record("CVE-2021-23017")

    def key(
        base: float | None,
        state: ApplicabilityState = S.POTENTIALLY_APPLICABLE,
        *,
        exploited: bool = False,
        new: bool = False,
        epss: float = 0.0,
    ) -> Any:
        cvss, _ = cvss_scores(_with(record, cvss=(_metric("3.1", base),) if base else ()))
        priority = prioritize(cvss, record, new=new)
        finding = some.model_copy(update={"applicability": state, "cvss": cvss})
        forecast = EpssScore(probability=epss, percentile=0.5, day=date(2026, 12, 31))
        finding = finding.model_copy(update={"priority": priority, "epss": forecast})
        return priority_order(finding, exploited=exploited, new=new)

    expected = [
        key(5.0, exploited=True),  # attackers use it
        key(9.0, S.LIKELY_APPLICABLE),
        key(9.0, epss=0.6),  # weaker evidence, but attacks are likely
        key(9.8),  # as serious, but the evidence is weaker
        key(7.5),
        key(7.0),
        key(None, new=True),  # new and not scored: right after High
        key(6.9, S.LIKELY_APPLICABLE),
        key(None),
        key(3.0),
    ]
    assert sorted(reversed(expected)) == expected


def test_a_cve_without_a_score_says_so() -> None:
    record = _with(fixture_record("CVE-2021-23017"), cvss=(), cisa_exploit_add=None)
    assert cvss_scores(record) == (None, None)
    for new, words in ((True, "It is new"), (False, "Nobody has scored it.")):
        priority = prioritize(None, record, new=new)
        assert priority.level == "not scored"
        assert words in priority.because


def test_known_exploitation_is_explained() -> None:
    record = _with(fixture_record("CVE-2021-23017"), cisa_exploit_add=date(2025, 1, 2))
    assert "Attackers are known to use it" in prioritize(None, record, new=False).because


# --- CVSS selection ----------------------------------------------------------


def _scores(*metrics: KbCvssRecord) -> tuple[Any, Any]:
    pair = cvss_scores(_with(fixture_record("CVE-2021-23017"), cvss=metrics))
    return tuple((c.version, c.base_score) if c else None for c in pair)  # type: ignore[return-value]


def test_the_newest_cvss_version_counts() -> None:
    v2, v31, v4 = _metric("2.0", 7.5), _metric("3.1", 9.8), _metric("4.0", 5.3, "Secondary")
    assert _scores(v2, v31, v4) == (("4.0", 5.3), ("3.1", 9.8))
    assert _scores(v2, v31) == (("3.1", 9.8), ("2.0", 7.5))
    assert _scores(v2) == (("2.0", 7.5), None)


def test_within_a_version_nvd_comes_first_then_the_highest() -> None:
    assert _scores(_metric("3.1", 9.8, "Secondary"), _metric("3.1", 7.5))[0] == ("3.1", 7.5)
    low, high = _metric("3.1", 5.0, "Secondary"), _metric("3.1", 8.0, "Secondary")
    assert _scores(low, high)[0] == _scores(high, low)[0] == ("3.1", 8.0)


def test_an_older_score_is_shown_only_if_it_gives_another_level() -> None:
    assert _scores(_metric("4.0", 9.3), _metric("3.1", 9.8)) == (("4.0", 9.3), None)


# --- remediation -------------------------------------------------------------


def test_remediation_only_from_nvd(
    sample_ingest: IngestResult, fixture_kb: InMemoryKbSource
) -> None:
    nginx = next(o for o in sample_ingest.observations if o.technology == "Nginx")
    (c,) = match_observations([nginx], fixture_kb).candidates
    steps = remediation_for(c, fixture_kb.get_cve(c.cve_id))
    assert steps[0].kind == "upgrade_beyond_affected_range"
    assert steps[0].first_unaffected_version == "1.20.1"  # NVD versionEndExcluding
    refs = steps[1:]
    assert 0 < len(refs) <= 5
    assert all(r.url is not None for r in refs)
    assert [r.kind for r in refs] == sorted(
        (r.kind for r in refs), key=lambda k: k != "vendor_advisory"
    )
    urls = [str(r.url) for r in refs]
    assert len(urls) == len(set(urls))


def test_no_upgrade_step_without_end_bound(
    sample_ingest: IngestResult, fixture_kb: InMemoryKbSource
) -> None:
    nginx = next(o for o in sample_ingest.observations if o.technology == "Nginx")
    (c,) = match_observations([nginx], fixture_kb).candidates
    exact = c.model_copy(
        update={"matched": c.matched.model_copy(update={"bounds": VersionBounds()})}
    )
    steps = remediation_for(exact, None)
    assert steps == ()


# --- findings ------------------------------------------------------------------


def test_build_findings(sample_ingest: IngestResult, fixture_kb: InMemoryKbSource) -> None:
    match = match_observations(sample_ingest.observations, fixture_kb)
    assessment = assess_run(match, sample_ingest, fixture_kb)
    findings = build_findings(assessment, match, sample_ingest, fixture_kb)
    assert [f.cve_id for f in findings] == ["CVE-2021-41773", "CVE-2021-42013", "CVE-2021-23017"]
    assert [f.priority.level for f in findings] == ["critical", "critical", "high"]
    for f in findings:
        assert f.cvss is not None
        assert f.kb_snapshot_id == fixture_kb.snapshot_id
        assert f.applicability is not S.NOT_APPLICABLE


def test_not_applicable_gets_no_finding(
    sample_ingest: IngestResult, fixture_kb: InMemoryKbSource
) -> None:
    match = match_observations(sample_ingest.observations, fixture_kb)
    assessment = assess_run(match, sample_ingest, fixture_kb)
    target = assessment.evaluations[0]
    assessment.evaluations[0] = target.model_copy(update={"state": S.NOT_APPLICABLE})
    findings = build_findings(assessment, match, sample_ingest, fixture_kb)
    assert target.candidate_id not in {f.candidate_id for f in findings}
    assert len(findings) == len(assessment.evaluations) - 1


def test_what_was_set_aside_gets_no_finding(
    sample_ingest: IngestResult, fixture_kb: InMemoryKbSource
) -> None:
    match = match_observations(sample_ingest.observations, fixture_kb)
    assessment = assess_run(match, sample_ingest, fixture_kb)
    target = assessment.evaluations[0]
    aside = {"state": S.POTENTIALLY_APPLICABLE, "set_aside": "It is for a mail proxy."}
    assessment.evaluations[0] = target.model_copy(update=aside)
    findings = build_findings(assessment, match, sample_ingest, fixture_kb)
    assert target.candidate_id not in {f.candidate_id for f in findings}
