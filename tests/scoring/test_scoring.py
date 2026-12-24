"""Risk formula v2, CVSS selection, NVD-only remediation and finding assembly."""

from __future__ import annotations

import dataclasses
from datetime import date

import pytest

from darkwatch.cavie import assess_run
from darkwatch.contracts import ApplicabilityState
from darkwatch.contracts.candidate import VersionBounds
from darkwatch.ingest import IngestResult
from darkwatch.kb.source import InMemoryKbSource, KbCveRecord, KbCvssRecord
from darkwatch.matching.matcher import match_observations
from darkwatch.scoring import (
    AssetContext,
    RiskPolicy,
    build_findings,
    remediation_for,
    score,
    select_cvss,
)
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


# --- formula ---------------------------------------------------------------


def test_formula_by_hand() -> None:
    """CVE-2021-41773: CVSS 9.8, in KEV, default asset (criticality 2, internet-facing)."""
    record = fixture_record("CVE-2021-41773")
    r = score(S.LIKELY_APPLICABLE, record, AssetContext())
    # 100 * 0.85 * (0.55*0.98 + 0.25*1 + 0.10*0.5 + 0.10*1) = 79.8
    assert r.score == pytest.approx(79.8)
    assert r.band == "high"
    assert r.formula_version == 2
    by_name = {f.name: f for f in r.factors}
    assert by_name["threat"].value == 1.0
    assert "KEV" in by_name["threat"].note
    assert by_name["applicability"].value == 0.85
    assert sum(f.contribution or 0 for f in r.factors) == pytest.approx(r.score, abs=0.05)


def test_applicability_multiplies() -> None:
    record = fixture_record("CVE-2021-41773")
    scores = {s: score(s, record, AssetContext()).score for s in S}
    assert scores[S.NOT_APPLICABLE] == 0.0
    assert (
        scores[S.APPLICABLE_STRONG]
        > scores[S.LIKELY_APPLICABLE]
        > scores[S.POTENTIALLY_APPLICABLE]
        == scores[S.UNKNOWN]
    )


def test_asset_context_changes_score() -> None:
    record = fixture_record("CVE-2021-23017")
    base = score(S.APPLICABLE_STRONG, record, AssetContext()).score
    assert score(S.APPLICABLE_STRONG, record, AssetContext(criticality=3)).score > base
    assert score(S.APPLICABLE_STRONG, record, AssetContext(internet_facing=False)).score < base
    with pytest.raises(ValueError, match="criticality"):
        AssetContext(criticality=5)


def test_unscored_cve_uses_flagged_neutral_value() -> None:
    record = _with(fixture_record("CVE-2021-23017"), cvss=(), cisa_exploit_add=None)
    r = score(S.APPLICABLE_STRONG, record, AssetContext())
    severity = next(f for f in r.factors if f.name == "severity")
    assert severity.value == 0.5
    assert "not scored" in severity.note


@pytest.mark.parametrize(
    ("value", "band"),
    [
        (100, "critical"),
        (80, "critical"),
        (79.9, "high"),
        (60, "high"),
        (40, "medium"),
        (20, "low"),
        (19.9, "informational"),
        (0, "informational"),
    ],
)
def test_bands(value: float, band: str) -> None:
    assert RiskPolicy().band(value) == band


def test_weights_must_sum_to_one() -> None:
    with pytest.raises(ValueError, match="sum to 1"):
        RiskPolicy(w_severity=0.6)


# --- CVSS selection ----------------------------------------------------------


def test_select_cvss_prefers_primary_then_version() -> None:
    picked = select_cvss(
        (_metric("2.0", 5.0), _metric("3.1", 7.5, "Secondary"), _metric("3.1", 9.8))
    )
    assert picked is not None
    assert (picked.version, picked.base_score) == ("3.1", 9.8)
    assert select_cvss((_metric("4.0", 8.7), _metric("2.0", 5.0))).version == "4.0"  # type: ignore[union-attr]
    assert select_cvss(()) is None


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
    assert [f.risk.score for f in findings] == sorted(
        (f.risk.score for f in findings), reverse=True
    )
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


def test_kev_date_in_note() -> None:
    record = _with(fixture_record("CVE-2021-23017"), cisa_exploit_add=date(2025, 1, 2))
    threat = next(
        f for f in score(S.LIKELY_APPLICABLE, record, AssetContext()).factors if f.name == "threat"
    )
    assert "2025-01-02" in threat.note


def test_cvss_2_is_used_only_without_a_newer_score() -> None:
    """CVE-2012-1823 (KEV): NVD scored it 7.5 in CVSS 2.0; the 9.8 in 3.1 is Secondary."""
    old, new = _metric("2.0", 7.5), _metric("3.1", 9.8, "Secondary")
    assert select_cvss((new, old)) == new
    assert select_cvss((old,)) == old
