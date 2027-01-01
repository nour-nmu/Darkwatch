"""CAVIE v1: each evidence rule, the decision table, D2 abstentions and the CLI."""

from __future__ import annotations

import dataclasses
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import UUID

import pytest

from darkwatch.cavie import abstain, assess_candidate, assess_run, default_rule_set
from darkwatch.cavie.engine import AssessmentRun
from darkwatch.cavie.rules import CuratedCondition, RuleSet
from darkwatch.contracts import (
    ApplicabilityState,
    CandidateMatch,
    PlatformCondition,
    StatedSetup,
    TechnologyObservation,
)
from darkwatch.contracts.candidate import AlternativeMatch, VersionBounds
from darkwatch.contracts.observation import OWNER_STATEMENT, ObservedEvidence
from darkwatch.ingest import IngestResult, ScannerLead
from darkwatch.kb.setup import NeededSetup
from darkwatch.kb.source import InMemoryKbSource, KbCveRecord, KbCvssRecord
from darkwatch.matching.matcher import match_observations
from tests.matching.conftest import SAMPLE_REPORT, raw_fixture
from tests.matching.test_matcher import _write_snapshot, as_range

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


def test_medium_confidence_is_likely_only_if_nothing_is_open(
    nginx: tuple[CandidateMatch, TechnologyObservation],
) -> None:
    """Decided by Nour on 2026-12-24: a clear banner version is enough for Likely."""
    c, o = nginx
    o = o.model_copy(update={"version_confidence": "medium"})
    e = _assess(c, o)
    assert e.state is S.LIKELY_APPLICABLE
    assert any(x.kind == "version_match" and x.role == "missing" for x in e.evidence)
    assert _assess(c, o, rules=_rules(FEATURE)).state is S.POTENTIALLY_APPLICABLE
    on_linux = o.model_copy(update={"evidence": _evidence("nginx/1.18.0 (Linux)")})
    assert _assess(c, on_linux, rules=_rules(ON_LINUX)).state is S.LIKELY_APPLICABLE  # not Strong
    ubuntu = o.model_copy(update={"evidence": _evidence("nginx/1.18.0 (Ubuntu)")})
    assert _assess(c, ubuntu).state is S.POTENTIALLY_APPLICABLE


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


def test_range_is_assessed_or_abstained_on(
    sample_ingest: IngestResult, fixture_kb: InMemoryKbSource
) -> None:
    """A range is assessed for the CVEs that cover it, and is Unknown if there are none."""
    nginx = _obs(sample_ingest, "Nginx")

    def run(text: str) -> AssessmentRun:
        ingest = dataclasses.replace(sample_ingest, observations=[as_range(nginx, text)])
        return assess_run(match_observations(ingest.observations, fixture_kb), ingest, fixture_kb)

    covered = run("1.17.0 - 1.18.0")
    assert covered.abstentions == []
    evaluation = next(e for e in covered.evaluations if e.cve_id == "CVE-2021-23017")
    assert evaluation.state is S.POTENTIALLY_APPLICABLE
    assert "Every version in the observed range 1.17.0 - 1.18.0" in evaluation.evidence[0].summary

    not_covered = run("1.18.0 - 99.0")
    assert not_covered.evaluations == []
    assert [a.reason for a in not_covered.abstentions] == ["range_not_exact"]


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


# --- platform evidence: editions, distributions, alternatives ---------------

UBUNTU = "cpe:2.3:o:canonical:ubuntu_linux:16.04:*:*:*:*:*:*:*"
MACOS = "cpe:2.3:o:apple:mac_os_x:*:*:*:*:*:*:*:*"


def _edition(c: CandidateMatch, edition: str) -> CandidateMatch:
    criteria = f"cpe:2.3:a:f5:nginx:1.18.0:*:{edition}:*:*:*:*:*"
    return c.model_copy(update={"matched": c.matched.model_copy(update={"criteria": criteria})})


@pytest.mark.parametrize("edition", ["win32", "windows"])
def test_windows_edition_is_ruled_out_on_unix(
    nginx: tuple[CandidateMatch, TechnologyObservation], edition: str
) -> None:
    """NVD marks CVE-2006-4110 as Windows-only in the CPE edition, not in an AND node."""
    c, o = nginx
    o = o.model_copy(update={"evidence": _evidence("nginx/1.18.0 (Unix)")})
    assert _assess(_edition(c, edition), o).state is S.NOT_APPLICABLE


def test_other_editions_are_missing_evidence(
    nginx: tuple[CandidateMatch, TechnologyObservation],
) -> None:
    c, o = nginx
    e = _assess(_edition(c, "plus"), o)
    assert e.state is S.POTENTIALLY_APPLICABLE
    assert any("'plus' edition" in x.summary for x in e.evidence if x.role == "missing")


@pytest.mark.parametrize(
    ("condition", "banner", "state"),
    [
        (UBUNTU, "nginx/1.18.0 (Unix)", S.POTENTIALLY_APPLICABLE),
        (UBUNTU, "nginx/1.18.0 (Fedora)", S.POTENTIALLY_APPLICABLE),
        (MACOS, "nginx/1.18.0 (Unix)", S.POTENTIALLY_APPLICABLE),
        (MACOS, "nginx/1.18.0 (Ubuntu)", S.NOT_APPLICABLE),
    ],
)
def test_a_general_banner_neither_proves_nor_excludes(
    nginx: tuple[CandidateMatch, TechnologyObservation],
    condition: str,
    banner: str,
    state: ApplicabilityState,
) -> None:
    c, o = nginx
    c = c.model_copy(update={"platform_conditions": (_cond(condition),)})
    e = _assess(c, o.model_copy(update={"evidence": _evidence(banner)}))
    assert e.state is state
    assert not any(x.role == "supporting" and x.kind == "platform_condition" for x in e.evidence)


def test_one_fitting_alternative_keeps_the_cve(
    nginx: tuple[CandidateMatch, TechnologyObservation],
) -> None:
    """NVD configurations are joined by OR: Windows-only in one is not Windows-only."""
    c, o = nginx
    o = o.model_copy(update={"evidence": _evidence("nginx/1.18.0 (Ubuntu)")})
    windows = {"platform_conditions": (_cond(WINDOWS),)}
    other = AlternativeMatch(matched=c.matched, platform_conditions=(_cond(UBUNTU),))
    same = AlternativeMatch(matched=c.matched, platform_conditions=(_cond(WINDOWS),))
    kept = _assess(c.model_copy(update=windows | {"alternatives": (other,)}), o)
    assert kept.state is S.POTENTIALLY_APPLICABLE
    assert any(x.role == "supporting" and x.kind == "platform_condition" for x in kept.evidence)
    assert _assess(c.model_copy(update=windows | {"alternatives": (same,)}), o).state is (
        S.NOT_APPLICABLE
    )


def test_only_banners_name_the_os(
    nginx: tuple[CandidateMatch, TechnologyObservation],
) -> None:
    c, o = nginx
    c = c.model_copy(update={"platform_conditions": (_cond(MACOS),)})
    script = ObservedEvidence(type="javascript_library", value="jquery.windows-1.8.3.js")
    issuer = ObservedEvidence(type="certificate_transparency", value="Debian CA")
    e = _assess(c, o.model_copy(update={"evidence": (script, issuer)}))
    assert e.state is S.POTENTIALLY_APPLICABLE  # not ruled out by a file name
    assert not any(x.kind == "vendor_backport" for x in e.evidence)


def test_modules_named_by_nvd_are_missing_evidence(
    nginx: tuple[CandidateMatch, TechnologyObservation],
) -> None:
    from darkwatch.kb.source import record_from_raw

    c, o = nginx
    raw = raw_fixture("CVE-2021-23017")
    text = "A flaw in ngx_http_mp4_module when HTTP/2 is used."
    record = record_from_raw(raw | {"descriptions": [{"lang": "en", "value": text}]})
    e = _assess(c, o, record=record)
    assert e.state is S.POTENTIALLY_APPLICABLE
    missing = " ".join(x.summary for x in e.evidence if x.role == "missing")
    assert "ngx_http_mp4_module" in missing
    assert "HTTP/2 is enabled" in missing
    # A curated entry replaces the generic wording.
    curated = _assess(c, o, record=record, rules=_rules(FEATURE))
    assert "CAVIE-COND-02" not in curated.rule_ids


def test_module_in_the_banner_is_not_called_unobserved(
    nginx: tuple[CandidateMatch, TechnologyObservation], fixture_kb: InMemoryKbSource
) -> None:
    c, o = nginx
    record = fixture_kb.get_cve(c.cve_id)
    assert record is not None
    record = dataclasses.replace(record, description="A flaw in mod_ssl and mod_lua.")
    o = o.model_copy(update={"evidence": _evidence("Apache/2.4.6 mod_ssl/2.4.6")})
    e = _assess(c, o, record=record)
    items = [(x.role, x.summary) for x in e.evidence if x.source == "CAVIE-COND-02"]
    assert [role for role, _ in items] == ["supporting", "missing"]
    assert "banner names mod_ssl," in items[0][1]
    assert "configured" in items[1][1]
    assert e.state is S.POTENTIALLY_APPLICABLE  # loaded does not mean set up as the CVE needs


@pytest.mark.parametrize(
    ("banner", "distribution"),
    [
        ("PHP/7.4.33-1+deb11u5", "debian"),
        ("Apache/2.4.6-97.el7", "redhat"),
        ("openSUSE", "suse"),
        ("PHP/7.2.24-0ubuntu0.18.04.17", "ubuntu"),
        ("x-debug: misused", None),
    ],
)
def test_distribution_words(banner: str, distribution: str | None) -> None:
    found = default_rule_set().distributions_in(banner)
    assert found == ({distribution} if distribution else set())


def test_os_word_inside_another_word_is_not_an_os() -> None:
    assert default_rule_set().observed_os("CentOS/2.1").families == {"linux"}


def _windows_record(first: dict[str, Any]) -> Any:
    """An NVD record with one more configuration before the "win32" criterion on 1.18.0."""
    from darkwatch.kb.source import record_from_raw

    def match(criteria: str, vulnerable: bool = True) -> dict[str, Any]:
        id_ = "00000000-0000-4000-8000-0000000000aa"
        return {"criteria": criteria, "vulnerable": vulnerable, "matchCriteriaId": id_}

    nodes = [
        {"operator": "OR", "negate": False, "cpeMatch": [match(c, v)]} for c, v in first.items()
    ]
    win32 = match("cpe:2.3:a:f5:nginx:1.18.0:*:win32:*:*:*:*:*")
    configurations = [
        {"operator": "AND", "nodes": nodes},
        {"nodes": [{"operator": "OR", "negate": False, "cpeMatch": [win32]}]},
    ]
    return record_from_raw(raw_fixture("CVE-2021-23017") | {"configurations": configurations})


def test_windows_on_a_single_version_does_not_rule_a_cve_out(
    nginx: tuple[CandidateMatch, TechnologyObservation],
) -> None:
    """Like CVE-2006-4154: NVD lists 2.2.0 without an OS, but 2.2.2 only as "win32"."""
    c, o = nginx
    o = o.model_copy(update={"evidence": _evidence("nginx/1.18.0 (Unix)")})
    plain = "cpe:2.3:a:f5:nginx:1.17.0:*:*:*:*:*:*:*"
    e = _assess(_edition(c, "win32"), o, record=_windows_record({plain: True}))
    assert e.state is S.POTENTIALLY_APPLICABLE
    assert any("no system for others" in x.summary for x in e.evidence)
    # An OS in the AND part names Windows too, so the CVE stays ruled out.
    record = _windows_record({plain: True, WINDOWS: False})
    assert _assess(_edition(c, "win32"), o, record=record).state is S.NOT_APPLICABLE


def test_a_file_name_is_not_a_distribution(
    nginx: tuple[CandidateMatch, TechnologyObservation],
) -> None:
    c, o = nginx
    theme = ObservedEvidence(type="asset_url", value="/wp-content/themes/alpine/style.css")
    e = _assess(c, o.model_copy(update={"evidence": (theme,)}))
    assert not any(x.kind == "vendor_backport" for x in e.evidence)


def test_a_distribution_in_the_stated_version_is_a_possible_backport(
    nginx: tuple[CandidateMatch, TechnologyObservation],
) -> None:
    """The owner enters what the package manager shows, for example 7.4.3-4ubuntu2.18."""
    c, o = nginx

    def stated(version: str) -> Any:
        evidence = ObservedEvidence(type=OWNER_STATEMENT, value=version)
        return _assess(c, o.model_copy(update={"evidence": (evidence,)}))

    assert stated("1.18.0").state is S.LIKELY_APPLICABLE
    packaged = stated("1.18.0-0ubuntu1.4")
    assert packaged.state is S.POTENTIALLY_APPLICABLE
    assert any("stated version" in x.summary for x in packaged.evidence)


# --- the age of a CVE, special setups, and what is set aside -------------------

DATA_DATE = datetime(2026, 12, 20, tzinfo=UTC)
YEAR = timedelta(days=365)


def _nginx_record(kb: InMemoryKbSource, **changes: Any) -> KbCveRecord:
    record = kb.get_cve("CVE-2021-23017")
    assert record is not None
    plain: dict[str, Any] = {"description": "A flaw.", "cisa_exploit_add": None}
    return dataclasses.replace(record, **(plain | changes))


def test_a_new_cve_is_likely_although_a_distribution_is_named(
    nginx: tuple[CandidateMatch, TechnologyObservation], fixture_kb: InMemoryKbSource
) -> None:
    """Decided 2026-12-31: a silent fix is assumed for older CVEs only."""
    c, o = nginx
    o = o.model_copy(update={"evidence": _evidence("nginx/1.18.0 (Ubuntu)")})

    def assess(age: timedelta) -> Any:
        record = _nginx_record(fixture_kb, published=DATA_DATE - age)
        return _assess(c, o, record=record, as_of=DATA_DATE)

    new = assess(YEAR)
    assert new.state is S.LIKELY_APPLICABLE
    assert any("may not be in the package yet" in x.summary for x in new.evidence)
    assert assess(YEAR + timedelta(days=1)).state is S.POTENTIALLY_APPLICABLE


@pytest.mark.parametrize(
    ("description", "needs"),
    [
        ("A flaw with the map\xa0directive and a regex.", "uses the map directive"),
        ("When configured to use TLS 1.3, a crash.", 'its description says ("configured to use'),
        ("A crash in an undisclosed way under certain configurations.", "under certain"),
        ("The server crashes if a malicious backend answers.", '"malicious backend"'),
        ("Unsafe deserialization in React Server Components.", "the server uses React Server"),
        ("A flaw if MaxBody is set to more than 1 GB.", '"if MaxBody is set to more than 1 GB"'),
    ],
)
def test_a_setup_that_the_description_names_is_missing_evidence(
    nginx: tuple[CandidateMatch, TechnologyObservation],
    fixture_kb: InMemoryKbSource,
    description: str,
    needs: str,
) -> None:
    c, o = nginx
    e = _assess(c, o, record=_nginx_record(fixture_kb, description=description))
    assert e.state is S.POTENTIALLY_APPLICABLE
    assert e.set_aside is None
    [missing] = [x.summary for x in e.evidence if x.source == "CAVIE-COND-02"]
    assert needs in missing
    assert e.needed_setup is not None
    assert e.needed_setup.publisher is None


def test_a_function_name_counts_for_php_but_not_for_a_server(
    nginx: tuple[CandidateMatch, TechnologyObservation], fixture_kb: InMemoryKbSource
) -> None:
    c, o = nginx
    record = _nginx_record(fixture_kb, description="A flaw in the php_filter_float() function.")
    assert _assess(c, o, record=record).state is S.LIKELY_APPLICABLE
    php = c.matched.model_copy(update={"criteria": "cpe:2.3:a:php:php:*:*:*:*:*:*:*:*"})
    e = _assess(c.model_copy(update={"matched": php}), o, record=record)
    assert e.state is S.POTENTIALLY_APPLICABLE


def test_a_cve_for_another_job_of_the_product_is_set_aside(
    nginx: tuple[CandidateMatch, TechnologyObservation], fixture_kb: InMemoryKbSource
) -> None:
    c, o = nginx
    banner = ObservedEvidence(type="header", value="nginx/1.18.0", url="https://example.com/")
    on_website = o.model_copy(update={"evidence": (banner,)})
    elsewhere = o.model_copy(
        update={"evidence": (banner.model_copy(update={"url": "smtp://example.com"}),)}
    )
    mail = _nginx_record(fixture_kb, description="A flaw in the SMTP proxy of nginx.")
    e = _assess(c, on_website, record=mail)
    assert e.state is S.POTENTIALLY_APPLICABLE
    assert e.set_aside == (
        "It affects Nginx only as a mail proxy, and Nginx was found here serving a website."
    )
    assert _assess(c, elsewhere, record=mail).set_aside is None
    exploited = dataclasses.replace(mail, cisa_exploit_add=DATA_DATE.date())
    assert _assess(c, on_website, record=exploited).set_aside is None


def test_only_an_old_cve_without_any_version_is_set_aside(
    nginx: tuple[CandidateMatch, TechnologyObservation], fixture_kb: InMemoryKbSource
) -> None:
    c, o = nginx
    any_version = c.matched.model_copy(update={"bounds": VersionBounds()})
    unbounded = c.model_copy(update={"matched": any_version, "alternatives": ()})
    old = _nginx_record(fixture_kb, published=DATA_DATE - 11 * YEAR)
    recent = _nginx_record(fixture_kb, published=DATA_DATE - 9 * YEAR)

    def reason(candidate: CandidateMatch, record: KbCveRecord, **kw: Any) -> str | None:
        found: str | None = _assess(candidate, o, record=record, as_of=DATA_DATE, **kw).set_aside
        return found

    assert "more than 10 years old" in (reason(unbounded, old) or "")
    assert reason(unbounded, recent) is None
    assert reason(c, old) is None  # it names a range
    exploited = dataclasses.replace(old, cisa_exploit_add=DATA_DATE.date())
    assert reason(unbounded, exploited) is None
    lead = ScannerLead(
        organization_id=o.organization_id,
        scan_id=o.scan_id,
        technology="Nginx",
        version=None,
        source="wpscan",
        cve_ids=(c.cve_id,),
        other_ids=(),
    )
    assert reason(unbounded, old, leads=[lead]) is None


@pytest.mark.parametrize(
    ("requirements", "state"), [("P", S.POTENTIALLY_APPLICABLE), ("N", S.LIKELY_APPLICABLE)]
)
def test_special_conditions_according_to_the_cvss_score(
    nginx: tuple[CandidateMatch, TechnologyObservation],
    fixture_kb: InMemoryKbSource,
    requirements: str,
    state: S,
) -> None:
    c, o = nginx
    vector = f"CVSS:4.0/AV:N/AC:L/AT:{requirements}/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
    score = KbCvssRecord("4.0", "f5sirt@f5.com", "Secondary", vector, 9.2, "CRITICAL")
    e = _assess(c, o, record=_nginx_record(fixture_kb, cvss=(score,)))
    assert e.state is state
    assert ("CAVIE-COND-03" in e.rule_ids) is (requirements == "P")
    # Where the description says what is needed, that is the better reason.
    named = _nginx_record(fixture_kb, cvss=(score,), description="A flaw in mod_lua.")
    assert "CAVIE-COND-03" not in _assess(c, o, record=named).rule_ids


def test_the_setup_that_the_publisher_states(
    nginx: tuple[CandidateMatch, TechnologyObservation], fixture_kb: InMemoryKbSource
) -> None:
    c, o = nginx
    vector = "CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
    score = KbCvssRecord("4.0", "f5sirt@f5.com", "Secondary", vector, 9.2, "CRITICAL")

    def assess(stated: str) -> Any:
        setup = NeededSetup("f5", stated)
        record = _nginx_record(
            fixture_kb, cvss=(score,), description="A flaw in mod_lua.", setup=setup
        )
        return _assess(c, o, record=record)

    needed = assess("The directive x is set.")
    assert needed.state is S.POTENTIALLY_APPLICABLE
    none = assess("No special configuration is required.")
    assert none.state is S.LIKELY_APPLICABLE
    for e, role in ((needed, "missing"), (none, "supporting")):
        assert [x.role for x in e.evidence if x.source == "CAVIE-COND-04"] == [role]
        assert not {"CAVIE-COND-02", "CAVIE-COND-03"} & set(e.rule_ids)
    assert needed.needed_setup == StatedSetup(needs=("The directive x is set.",), publisher="f5")
    assert none.needed_setup is None
