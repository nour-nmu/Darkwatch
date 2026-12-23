"""CAVIE v1: each evidence rule, the decision table, D2 abstentions and the CLI."""

from __future__ import annotations

import dataclasses
import json
from pathlib import Path
from typing import Any
from uuid import UUID

import pytest

from darkwatch.cavie import abstain, assess_candidate, assess_run, default_rule_set
from darkwatch.cavie.rules import CuratedCondition, RuleSet
from darkwatch.contracts import (
    ApplicabilityState,
    CandidateMatch,
    PlatformCondition,
    TechnologyObservation,
)
from darkwatch.contracts.candidate import VersionBounds
from darkwatch.contracts.observation import ObservedEvidence
from darkwatch.ingest import IngestResult, ScannerLead
from darkwatch.kb.source import InMemoryKbSource
from darkwatch.matching.matcher import match_observations
from tests.matching.conftest import SAMPLE_REPORT, raw_fixture
from tests.matching.test_matcher import _write_snapshot

S = ApplicabilityState
WINDOWS = "cpe:2.3:o:microsoft:windows:-:*:*:*:*:*:*:*"
MYSQL = "cpe:2.3:a:oracle:mysql:*:*:*:*:*:*:*:*"


def _obs(ingest: IngestResult, name: str) -> TechnologyObservation:
    return next(o for o in ingest.observations if o.technology == name)


@pytest.fixture
def nginx(
    sample_ingest: IngestResult, fixture_kb: InMemoryKbSource
) -> tuple[CandidateMatch, TechnologyObservation]:
    """Real candidate: nginx 1.18.0 vs CVE-2021-23017 (f5:nginx >= 0.6.18, < 1.20.1)."""
    obs = _obs(sample_ingest, "Nginx")
    (candidate,) = match_observations([obs], fixture_kb).candidates
    return candidate, obs


def _cond(criteria: str) -> PlatformCondition:
    return PlatformCondition(
        criteria=criteria, match_criteria_id=UUID("00000000-0000-4000-8000-0000000000aa")
    )


def _evidence(*values: str) -> tuple[ObservedEvidence, ...]:
    return tuple(ObservedEvidence(type="service_banner", value=v) for v in values)


def _rules(*conditions: CuratedCondition) -> RuleSet:
    """The default rule set with only these curated conditions, for the nginx CVE."""
    curated = {"CVE-2021-23017": conditions} if conditions else {}
    return dataclasses.replace(default_rule_set(), conditions=curated)


ON_LINUX = CuratedCondition(needs="it runs on Linux", basis="test", os="linux")
ON_WINDOWS = CuratedCondition(needs="it runs on Windows", basis="test", os="windows")
FEATURE = CuratedCondition(needs="a feature is on", basis="test")


def _assess(c: CandidateMatch, o: TechnologyObservation, **kw: Any) -> Any:
    """Assess without curated conditions unless the test passes its own rules."""
    return assess_candidate(c, o, **({"rules": _rules()} | kw))


# --- decision table on real and edited candidates --------------------------


def test_version_match_alone_is_likely_never_strong(
    nginx: tuple[CandidateMatch, TechnologyObservation],
) -> None:
    c, o = nginx
    e = _assess(c, o)
    assert e.state is S.LIKELY_APPLICABLE
    assert {"CAVIE-VER-01", "CAVIE-VER-03", "CAVIE-PROD-01"} <= set(e.rule_ids)
    assert all(x.role == "supporting" for x in e.evidence)
    assert e.kb_snapshot_id == c.kb_snapshot_id


def test_strong_needs_every_curated_condition_met(
    nginx: tuple[CandidateMatch, TechnologyObservation],
) -> None:
    c, o = nginx
    o = o.model_copy(update={"evidence": _evidence("nginx/1.18.0 (Linux)")})
    e = _assess(c, o, rules=_rules(ON_LINUX))
    assert e.state is S.APPLICABLE_STRONG
    assert "CAVIE-COND-01" in e.rule_ids
    assert _assess(c, o, rules=_rules(ON_LINUX, FEATURE)).state is S.POTENTIALLY_APPLICABLE
    assert _assess(c, o, rules=_rules(ON_WINDOWS)).state is S.NOT_APPLICABLE
    unreviewed = c.model_copy(update={"product_mapping": "vers_map"})
    assert _assess(unreviewed, o, rules=_rules(ON_LINUX)).state is S.LIKELY_APPLICABLE


def test_plan_example_resolver_is_missing_evidence(
    nginx: tuple[CandidateMatch, TechnologyObservation],
) -> None:
    """EASM plan section 10: CVE-2021-23017 is Potentially, with the resolver missing."""
    e = assess_candidate(*nginx)
    assert e.state is S.POTENTIALLY_APPLICABLE
    missing = [x for x in e.evidence if x.role == "missing"]
    assert [x.kind for x in missing] == ["configuration"]
    assert "resolver" in missing[0].summary


def test_distribution_banner_caps_at_potentially(
    nginx: tuple[CandidateMatch, TechnologyObservation],
) -> None:
    c, o = nginx
    o = o.model_copy(update={"evidence": _evidence("nginx/1.18.0 (Ubuntu)")})
    e = _assess(c, o)
    assert e.state is S.POTENTIALLY_APPLICABLE
    assert any(x.kind == "vendor_backport" and x.role == "missing" for x in e.evidence)


def test_medium_confidence_is_potentially(
    nginx: tuple[CandidateMatch, TechnologyObservation],
) -> None:
    c, o = nginx
    assert _assess(c, o.model_copy(update={"version_confidence": "medium"})).state is (
        S.POTENTIALLY_APPLICABLE
    )


def test_low_confidence_is_potentially(
    nginx: tuple[CandidateMatch, TechnologyObservation],
) -> None:
    c, o = nginx
    assert _assess(c, o.model_copy(update={"version_confidence": "low"})).state is (
        S.POTENTIALLY_APPLICABLE
    )


def test_unreviewed_mapping_is_never_strong(
    nginx: tuple[CandidateMatch, TechnologyObservation],
) -> None:
    c, o = nginx
    e = _assess(c.model_copy(update={"product_mapping": "vers_map"}), o)
    assert e.state is S.LIKELY_APPLICABLE
    assert any(x.kind == "product_identity" and x.role == "missing" for x in e.evidence)


def test_unbounded_criterion_is_potentially(
    nginx: tuple[CandidateMatch, TechnologyObservation],
) -> None:
    c, o = nginx
    matched = c.matched.model_copy(update={"bounds": VersionBounds()})
    e = _assess(c.model_copy(update={"matched": matched}), o)
    assert e.state is S.POTENTIALLY_APPLICABLE
    assert "CAVIE-VER-02" in e.rule_ids


def test_windows_only_cve_on_linux_is_not_applicable(
    nginx: tuple[CandidateMatch, TechnologyObservation],
) -> None:
    c, o = nginx
    c = c.model_copy(update={"platform_conditions": (_cond(WINDOWS),)})
    o = o.model_copy(update={"evidence": _evidence("nginx/1.18.0 (Ubuntu)")})
    e = _assess(c, o)
    assert e.state is S.NOT_APPLICABLE
    assert any(x.role == "contradictory" and x.kind == "platform_condition" for x in e.evidence)


def test_windows_only_cve_on_windows_stays_likely(
    nginx: tuple[CandidateMatch, TechnologyObservation],
) -> None:
    c, o = nginx
    c = c.model_copy(update={"platform_conditions": (_cond(WINDOWS),)})
    o = o.model_copy(update={"evidence": _evidence("nginx/1.18.0 (Win64)")})
    assert _assess(c, o).state is S.LIKELY_APPLICABLE


def test_os_condition_without_os_hint_is_open(
    nginx: tuple[CandidateMatch, TechnologyObservation],
) -> None:
    c, o = nginx
    e = _assess(c.model_copy(update={"platform_conditions": (_cond(WINDOWS),)}), o)
    assert e.state is S.POTENTIALLY_APPLICABLE


def test_non_os_condition_keeps_mismatch_open(
    nginx: tuple[CandidateMatch, TechnologyObservation],
) -> None:
    """An OR alternative we cannot see means the CVE may still apply."""
    c, o = nginx
    c = c.model_copy(update={"platform_conditions": (_cond(WINDOWS), _cond(MYSQL))})
    o = o.model_copy(update={"evidence": _evidence("nginx/1.18.0 (Ubuntu)")})
    assert _assess(c, o).state is S.POTENTIALLY_APPLICABLE


def test_negated_conditions_are_ignored(
    nginx: tuple[CandidateMatch, TechnologyObservation],
) -> None:
    c, o = nginx
    negated = _cond(WINDOWS).model_copy(update={"negate": True})
    assert _assess(c.model_copy(update={"platform_conditions": (negated,)}), o).state is (
        S.LIKELY_APPLICABLE
    )


def test_scanner_lead_is_supporting(
    nginx: tuple[CandidateMatch, TechnologyObservation],
) -> None:
    c, o = nginx
    lead = ScannerLead(
        organization_id=o.organization_id,
        scan_id=o.scan_id,
        technology="nginx",
        version="1.18.0",
        source="nuclei",
        cve_ids=(c.cve_id,),
    )
    e = _assess(c, o.model_copy(update={"version_confidence": "low"}), leads=[lead])
    assert any(x.kind == "scanner_lead" for x in e.evidence)
    assert e.state is S.POTENTIALLY_APPLICABLE  # a lead alone never lifts weak version evidence


def test_rejected_record_is_not_applicable(
    nginx: tuple[CandidateMatch, TechnologyObservation],
) -> None:
    from darkwatch.kb.source import record_from_raw

    c, o = nginx
    raw = raw_fixture("CVE-2021-23017") | {"vulnStatus": "Rejected"}
    assert _assess(c, o, record=record_from_raw(raw)).state is S.NOT_APPLICABLE


def test_mismatched_observation_is_refused(
    sample_ingest: IngestResult, nginx: tuple[CandidateMatch, TechnologyObservation]
) -> None:
    c, _ = nginx
    with pytest.raises(ValueError, match="belong together"):
        _assess(c, _obs(sample_ingest, "Apache"))


# --- D2 abstentions ---------------------------------------------------------


def test_abstentions_on_sample(sample_ingest: IngestResult) -> None:
    found = {
        a.technology: a.reason for o in sample_ingest.observations if (a := abstain(o)) is not None
    }
    # Known products without a usable version; unmapped ones (DOMPurify) and
    # non-application CPEs (TLS) are not abstentions, they stay on coverage.
    assert found == {
        "Drupal": "range_not_exact",
        "Tailwind CSS": "no_version",
        "Cloudflare": "no_version",
    }


def test_abstention_for_uncomparable_ready_version(sample_ingest: IngestResult) -> None:
    obs = _obs(sample_ingest, "Apache").model_copy(update={"version": "2.4.x"})
    a = abstain(obs)
    assert a is not None
    assert a.reason == "unsafe_version_for_cpe"
    assert a.state is S.UNKNOWN
    assert a.product_mapping == "curated"


def test_ready_observation_does_not_abstain(sample_ingest: IngestResult) -> None:
    assert abstain(_obs(sample_ingest, "Apache")) is None


# --- whole run ------------------------------------------------------------


def test_run_on_fixtures(sample_ingest: IngestResult, fixture_kb: InMemoryKbSource) -> None:
    match = match_observations(sample_ingest.observations, fixture_kb)
    run = assess_run(match, sample_ingest, fixture_kb)
    states = {e.cve_id: e.state for e in run.evaluations}
    # Apache: Ubuntu banner (possible backport) and an unseen configuration condition.
    assert states["CVE-2021-41773"] is S.POTENTIALLY_APPLICABLE
    assert states["CVE-2021-42013"] is S.POTENTIALLY_APPLICABLE
    assert states["CVE-2021-23017"] is S.POTENTIALLY_APPLICABLE
    assert len(run.abstentions) == 3
    assert run.engine_version == default_rule_set().version
    for e in run.evaluations:
        assert "confirm" not in e.rationale.lower()


def test_cli(
    tmp_path: Path, fixture_kb: InMemoryKbSource, capsys: pytest.CaptureFixture[str]
) -> None:
    from darkwatch.cavie.__main__ import main

    _write_snapshot(tmp_path, fixture_kb)
    args = [str(SAMPLE_REPORT), "--host", "example.com", "--snapshot", str(tmp_path)]
    assert main(args) == 0
    text = capsys.readouterr().out
    assert "[Potentially applicable; CVSS" in text
    assert "Drupal" in text
    assert "not confirmed vulnerabilities" in text

    assert main([*args, "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert len(data["evaluations"]) == 3
    assert len(data["abstentions"]) == 3
    assert data["findings"][0]["cve_id"] == "CVE-2021-41773"


def test_abstention_contract_rules(sample_ingest: IngestResult) -> None:
    from pydantic import ValidationError

    a = abstain(_obs(sample_ingest, "Tailwind CSS"))
    assert a is not None
    data = a.model_dump()
    with pytest.raises(ValidationError, match="identified product"):
        type(a).model_validate(data | {"product_mapping": "none"})
    with pytest.raises(ValidationError, match="confirmed"):
        type(a).model_validate(data | {"rationale": "Confirmed vulnerable."})
    with pytest.raises(ValidationError):
        type(a).model_validate(data | {"state": "likely_applicable"})
