from __future__ import annotations

import copy
import json
from typing import Any

import pytest

from darkwatch.ingest import IngestError, ScanContext, ingest_report
from darkwatch.ingest.__main__ import main as cli_main
from darkwatch.ingest.ingest import parse_report
from darkwatch.ingest.vers_report import MAX_REPORT_BYTES
from tests.contracts.factories import ASSET, FIXTURES, NOW, ORG, SCAN, load_vers_sample

CTX = ScanContext(ORG, ASSET, SCAN, "example.com")


def _raw(report: dict[str, Any]) -> bytes:
    return json.dumps(report).encode()


def _ingest(report: dict[str, Any], ctx: ScanContext = CTX) -> Any:
    return ingest_report(_raw(report), ctx, now=NOW)


def test_sample_report_maps_every_technology() -> None:
    report = load_vers_sample()
    result = _ingest(report)

    assert len(result.observations) == len(report["technologies"])
    assert {o.technology for o in result.cve_ready} == {
        "Apache",
        "Nginx",
        "PHP",
        "Joomla",
        "WordPress",
        "jQuery",
        "OpenSSL",
    }
    assert result.warnings == []


def test_ids_come_from_the_job_not_the_report() -> None:
    result = _ingest(load_vers_sample())
    for o in result.observations:
        assert (o.organization_id, o.asset_id, o.scan_id) == (ORG, ASSET, SCAN)


def test_every_non_ready_technology_has_a_coverage_reason() -> None:
    result = _ingest(load_vers_sample())
    not_ready = {o.observation_id for o in result.observations if not o.cpe.ready}
    covered = {c.observation_id for c in result.coverage}
    assert not_ready == covered
    reasons = {c.technology: c.reason for c in result.coverage}
    assert reasons["Drupal"] == "range_not_exact"
    assert reasons["Tailwind CSS"] == "no_version"
    assert reasons["TLS"] == "not_application_cpe"
    assert reasons["DOMPurify"] == "no_cpe_mapping"


def test_unknown_and_range_versions_are_not_turned_into_exact_versions() -> None:
    result = _ingest(load_vers_sample())
    by_name = {o.technology: o for o in result.observations}
    assert by_name["Cloudflare"].version is None
    drupal = by_name["Drupal"]
    assert drupal.version_type == "Range"
    assert drupal.version_range == "9.5.0-9.5.11"
    assert not drupal.cpe.ready


def test_scanner_leads_are_kept_separately_and_split_by_id_type() -> None:
    result = _ingest(load_vers_sample())
    dompurify = next(lead for lead in result.scanner_leads if lead.technology == "DOMPurify")
    assert dompurify.cve_ids == ("CVE-2024-45801", "CVE-2024-47875")
    assert dompurify.other_ids == ("GHSA-mmhx-hmjr-r674",)
    assert dompurify.source == "retire"


def test_host_mismatch_rejects_the_whole_report() -> None:
    other = ScanContext(ORG, ASSET, SCAN, "victim.example.org")
    with pytest.raises(IngestError, match="authorized host"):
        _ingest(load_vers_sample(), other)


def test_host_comparison_ignores_case_and_trailing_dot() -> None:
    ctx = ScanContext(ORG, ASSET, SCAN, "Example.COM.")
    assert _ingest(load_vers_sample(), ctx).observations


@pytest.mark.parametrize(
    ("mutate", "message"),
    [
        (lambda r: r.update(schema_version="2.0"), "schema_version"),
        (lambda r: r.update(tool="other"), "tool"),
        (lambda r: r.pop("host"), "host"),
        (lambda r: r.update(finished_at="2026-11-21T18:45:11"), "finished_at"),
    ],
)
def test_bad_envelope_is_rejected(mutate: Any, message: str) -> None:
    report = load_vers_sample()
    mutate(report)
    with pytest.raises(IngestError, match=message):
        _ingest(report)


@pytest.mark.parametrize("raw", [b"", b"not json", b"[]", b'"string"', b"\xff\xfe"])
def test_non_report_input_is_rejected(raw: bytes) -> None:
    with pytest.raises(IngestError):
        ingest_report(raw, CTX)


def test_oversized_report_is_rejected_before_parsing() -> None:
    with pytest.raises(IngestError, match="larger"):
        ingest_report(b" " * (MAX_REPORT_BYTES + 1), CTX)


def test_one_malformed_technology_does_not_discard_the_rest() -> None:
    report = load_vers_sample()
    report["technologies"][1] = {"technology": "Nginx", "version_type": "Sometimes"}
    result = _ingest(report)
    assert len(result.observations) == len(report["technologies"]) - 1
    rejected = [c for c in result.coverage if c.reason == "ingest_rejected"]
    assert len(rejected) == 1
    assert rejected[0].technology == "Nginx"
    assert rejected[0].observation_id is None
    assert "Nginx" not in {o.technology for o in result.cve_ready}


def test_vers_cpe_with_a_different_version_is_rejected_not_matched() -> None:
    report = load_vers_sample()
    apache = report["technologies"][0]
    apache["cpe"]["cpe23"] = "cpe:2.3:a:apache:http_server:2.4.51:*:*:*:*:*:*:*"
    result = _ingest(report)
    assert "Apache" not in {o.technology for o in result.observations}
    rejected = next(c for c in result.coverage if c.technology == "Apache")
    assert rejected.reason == "ingest_rejected"
    assert "differs" in rejected.detail
    assert any("cve_ready" in w for w in result.warnings)


def test_duplicate_technology_keeps_the_first() -> None:
    report = load_vers_sample()
    dup = copy.deepcopy(report["technologies"][0])
    dup["version"] = "2.4.51"
    dup["cpe"]["cpe23"] = "cpe:2.3:a:apache:http_server:2.4.51:*:*:*:*:*:*:*"
    report["technologies"].append(dup)
    result = _ingest(report)
    apache = [o for o in result.observations if o.technology == "Apache"]
    assert [o.version for o in apache] == ["2.4.49"]
    assert any("duplicate" in c.detail for c in result.coverage)


def test_unknown_vers_reason_is_rejected_conservatively() -> None:
    report = load_vers_sample()
    report["technologies"][3]["cpe"]["reason"] = "some_new_reason"
    result = _ingest(report)
    drupal = next(c for c in result.coverage if c.technology == "Drupal")
    assert drupal.reason == "ingest_rejected"


def test_long_evidence_text_is_clipped_not_rejected() -> None:
    report = load_vers_sample()
    report["technologies"][0]["evidence"][0]["value"] = "A" * 10_000
    result = _ingest(report)
    apache = next(o for o in result.observations if o.technology == "Apache")
    assert len(apache.evidence[0].value) == 2000


def test_extra_keys_from_newer_vers_are_ignored() -> None:
    report = load_vers_sample()
    report["new_top_level_field"] = {"x": 1}
    report["technologies"][0]["new_field"] = "x"
    assert _ingest(report).cve_ready


def test_cli_summary(capsys: pytest.CaptureFixture[str]) -> None:
    path = FIXTURES / "vers" / "sample-output.json"
    assert cli_main([str(path), "--host", "example.com"]) == 0
    out = capsys.readouterr().out
    assert "CVE-ready (7)" in out
    assert "Drupal 9.5.0-9.5.11: range_not_exact" in out
    assert "not findings" in out


def test_cli_json_and_host_error(capsys: pytest.CaptureFixture[str]) -> None:
    path = FIXTURES / "vers" / "sample-output.json"
    assert cli_main([str(path), "--host", "example.com", "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert len(data["observations"]) == 17
    assert cli_main([str(path), "--host", "other.com"]) == 2


@pytest.mark.parametrize("raw", ["[" * 200_000, '{"a": ' + "9" * 5000 + "}"])
def test_hostile_json_is_rejected_not_a_crash(raw: str) -> None:
    with pytest.raises(IngestError, match="not valid JSON"):
        parse_report(raw)


def test_a_blank_name_does_not_fail_the_scan() -> None:
    report = load_vers_sample()
    others = len(report["technologies"]) - 1
    report["technologies"][0]["technology"] = "   "
    result = _ingest(report)
    assert len(result.observations) == others
    assert any(c.technology == "(unnamed entry)" for c in result.coverage)


@pytest.mark.parametrize(
    "change",
    [
        {"product": "tomcat"},
        {"vendor": ""},
        {"vendor": "*", "product": "*", "cpe23": "cpe:2.3:a:*:*:2.4.49:*:*:*:*:*:*:*"},
        {"product": "http*", "cpe23": "cpe:2.3:a:apache:http*:2.4.49:*:*:*:*:*:*:*"},
    ],
)
def test_a_cpe_for_another_or_any_product_is_rejected(change: dict[str, str]) -> None:
    report = load_vers_sample()
    apache = report["technologies"][0]
    apache["cpe"] |= {"cpe23": f"cpe:2.3:a:apache:http_server:{apache['version']}:*:*:*:*:*:*:*"}
    apache["cpe"] |= change
    result = _ingest(report)
    assert "Apache" not in {o.technology for o in result.observations}
