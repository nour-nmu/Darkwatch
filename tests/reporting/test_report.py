"""AssessmentReport, its HTML and PDF views, and the darkwatch-report command."""

from __future__ import annotations

import json
import re
import sys
from collections import Counter
from dataclasses import replace
from datetime import date
from pathlib import Path
from uuid import uuid4

import pytest
from pydantic import ValidationError

from darkwatch.contracts import ApplicabilityState, AssessmentReport, StatedSetup
from darkwatch.contracts.observation import ObservedEvidence
from darkwatch.ingest import IngestResult, ScannerLead
from darkwatch.kb.epss import EpssScores
from darkwatch.kb.source import InMemoryKbSource
from darkwatch.matching.__main__ import demo_context
from darkwatch.pipeline import run_pipeline
from darkwatch.reporting import PdfUnavailableError, build_report, render_html, render_pdf
from darkwatch.reporting.__main__ import main
from darkwatch.reporting.render import COVERAGE_REASONS
from tests.matching.conftest import all_raw_fixtures

DEMO = Path(__file__).resolve().parents[2] / "demo"
FIXTURES = Path(__file__).resolve().parents[1] / "fixtures"


@pytest.fixture
def report(sample_ingest: IngestResult, fixture_kb: InMemoryKbSource) -> AssessmentReport:
    result = run_pipeline(sample_ingest, fixture_kb)
    return build_report(result, fixture_kb, demo_context("example.com"))


def _demo_report(scan: str, out: Path, *extra: str) -> AssessmentReport:
    args = [str(DEMO / "scans" / f"{scan}.json"), "--host", "127.0.0.1"]
    args += ["--snapshot", str(DEMO / "kb"), "--out", str(out), "--format", "json"]
    assert main([*args, "--format", "html", *extra]) == 0
    return AssessmentReport.model_validate_json((out / f"{scan}.json").read_text("utf-8"))


# --- contract ---------------------------------------------------------------


def test_report_keeps_everything(report: AssessmentReport, sample_ingest: IngestResult) -> None:
    assert [i.evaluation.cve_id for i in report.findings] == [
        "CVE-2021-41773",
        "CVE-2021-42013",
        "CVE-2021-23017",
    ]
    assert len(report.items) == 3
    assert len(report.abstentions) == 3
    # Joomla, WordPress and one more are CPE-ready, but the fixture KB has no data on them.
    missing = [c for c in report.coverage if c.reason == "not_in_knowledge_base"]
    assert len(report.coverage) == len(sample_ingest.coverage) + len(missing)
    assert {"Joomla", "WordPress"} <= {c.technology for c in missing}
    assert AssessmentReport.model_validate_json(report.model_dump_json()) == report


def test_a_range_of_an_unknown_product_has_one_reason(
    sample_ingest: IngestResult, fixture_kb: InMemoryKbSource
) -> None:
    drupal = next(o for o in sample_ingest.observations if o.technology == "Drupal")
    nameless = drupal.cpe.model_copy(update={"vendor": None, "product": None})
    unknown = drupal.model_copy(update={"technology": "Homemade", "cpe": nameless})
    observations = [unknown if o is drupal else o for o in sample_ingest.observations]
    result = run_pipeline(replace(sample_ingest, observations=observations), fixture_kb)
    report = build_report(result, fixture_kb, demo_context("example.com"))
    reasons = [c.reason for c in report.coverage if c.observation_id == drupal.observation_id]
    assert reasons == ["unmapped_product"]


def test_item_parts_must_belong_together(report: AssessmentReport) -> None:
    first, second = (i.model_dump() for i in report.items[:2])
    item = type(report.items[0])
    with pytest.raises(ValidationError, match="belong together"):
        item.model_validate(first | {"candidate": second["candidate"]})
    with pytest.raises(ValidationError, match="have no finding"):
        item.model_validate(first | {"finding": None})


# --- HTML -------------------------------------------------------------------


def test_html_shows_findings_unknowns_and_unchecked(report: AssessmentReport) -> None:
    html = render_html(report)
    for item in report.items:
        assert item.evaluation.cve_id in html
    for name in ("Drupal", "Tailwind CSS", "DOMPurify"):
        assert name in html
    assert "does not prove that any vulnerability is present" in html
    assert "not endorsed or certified by the NVD" in html
    assert not re.search(r"\bconfirmed vulnerab", html, re.IGNORECASE)


def test_scanned_text_is_escaped(sample_ingest: IngestResult, fixture_kb: InMemoryKbSource) -> None:
    """A target can put HTML in its banner; it must never become markup."""
    evil = "<script>alert(1)</script> (Ubuntu)"
    apache = next(o for o in sample_ingest.observations if o.technology == "Apache")
    hostile = apache.model_copy(
        update={
            "technology": "Apache<img src=x>",
            "evidence": (ObservedEvidence(type="header", value=evil),),
        }
    )
    ingest = IngestResult(report=sample_ingest.report, observations=[hostile])
    result = run_pipeline(ingest, fixture_kb)
    html = render_html(build_report(result, fixture_kb, demo_context("example.com")))
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html
    assert "<script" not in html
    assert "<img" not in html


def test_no_candidates_never_reads_as_safe(
    sample_ingest: IngestResult, fixture_kb: InMemoryKbSource
) -> None:
    ingest = IngestResult(report=sample_ingest.report)
    result = run_pipeline(ingest, fixture_kb)
    html = render_html(build_report(result, fixture_kb, demo_context("example.com")))
    assert "No CVE could be checked" in html


def test_every_coverage_reason_has_a_sentence() -> None:
    reasons = AssessmentReport.model_json_schema()["$defs"]["CoverageEntry"]["properties"]["reason"]
    allowed = {v for part in reasons.get("anyOf", [reasons]) for v in part["enum"]}
    assert allowed - {"exact_version_with_cpe_mapping"} == set(COVERAGE_REASONS)


# --- PDF --------------------------------------------------------------------


def test_pdf(report: AssessmentReport) -> None:
    pytest.importorskip("weasyprint", exc_type=(ImportError, OSError))  # type: ignore[arg-type]
    assert render_pdf(render_html(report)).startswith(b"%PDF-")


def test_missing_weasyprint_is_explained(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setitem(sys.modules, "weasyprint", None)
    with pytest.raises(PdfUnavailableError, match="print it to PDF"):
        render_pdf("<p>x</p>")
    args = [str(DEMO / "scans/t2-nginx-1.18.0.json"), "--host", "127.0.0.1"]
    args += ["--snapshot", str(DEMO / "kb"), "--out", str(tmp_path)]
    assert main(args) == 0  # JSON and HTML are still written
    assert {p.suffix for p in tmp_path.iterdir()} == {".json", ".html"}
    assert main([*args, "--format", "pdf"]) == 3


# --- the 14 January demo, on real recorded scans ------------------------------


def test_demo_nginx_plan_example(tmp_path: Path) -> None:
    """EASM plan section 10: CVE-2021-23017 with the resolver as missing evidence."""
    report = _demo_report("t2-nginx-1.18.0", tmp_path, "--detail", "CVE-2021-3618")
    items = {i.evaluation.cve_id: i for i in report.items}
    assert "CVE-2019-20372" not in items  # fixed in 1.17.7, before 1.18.0
    item = items["CVE-2021-23017"]
    assert item.evaluation.state.value == "potentially_applicable"
    assert any("resolver" in e.summary for e in item.evaluation.evidence if e.role == "missing")
    html = (tmp_path / "t2-nginx-1.18.0.html").read_text("utf-8")
    top, rest = html.split("Also in detail")
    assert "CVE-2021-23017 in Nginx 1.18.0" in top
    assert "CVE-2021-3618 in Nginx 1.18.0" in rest


def test_demo_apache_rules_out_windows_only(tmp_path: Path) -> None:
    report = _demo_report("t1-httpd-2.4.49", tmp_path)
    excluded = {i.evaluation.cve_id for i in report.items if i.ruled_out}
    in_nvd_configuration = {"CVE-2022-28330", "CVE-2024-40898", "CVE-2024-43394"}
    in_description_only = {"CVE-2024-38472", "CVE-2025-59775", "CVE-2026-59685"}
    assert excluded == in_nvd_configuration | in_description_only
    states = Counter(i.evaluation.state for i in report.items)
    assert states[ApplicabilityState.LIKELY_APPLICABLE] == 6
    assert states[ApplicabilityState.POTENTIALLY_APPLICABLE] == 75
    assert ApplicabilityState.APPLICABLE_STRONG not in states  # a banner version is not enough


def test_demo_apache_level_is_the_cvss_level(tmp_path: Path) -> None:
    """The PDF of 2026-12-24 showed all 21 CVEs with CVSS 9 or more as Medium or Low."""
    report = _demo_report("t1-httpd-2.4.49", tmp_path)
    findings = [i.finding for i in report.findings if i.finding]
    assert Counter(f.priority.level for f in findings) == {
        "critical": 21,
        "high": 42,
        "medium": 17,
        "low": 1,
    }
    assert all(
        f.priority.level == "critical" for f in findings if f.cvss and f.cvss.base_score >= 9
    )
    assert findings[0].cve_id == "CVE-2021-41773"  # attackers use it
    exploited = [i.kev_added is not None for i in report.findings]
    assert exploited == sorted(exploited, reverse=True)
    html = (tmp_path / "t1-httpd-2.4.49.html").read_text("utf-8")
    assert "What to do first" in html
    assert "Update Apache 2.4.49." in html
    [option] = report.upgrades[0].options
    # Only the CVE that could not be compared is left, not the ones CAVIE left out.
    assert (len(option.fixes), option.known_cves_left) == (81, 1)
    [old] = report.old_without_version
    assert len(old.cve_ids) == 10
    assert old.cve_ids[0] in html  # left out of the list, but not hidden


def test_demo_nginx_sets_mail_proxy_cves_aside(tmp_path: Path) -> None:
    report = _demo_report("t2-nginx-1.18.0", tmp_path)
    aside = {i.evaluation.cve_id for i in report.items if i.evaluation.set_aside}
    assert aside == {"CVE-2025-53859", "CVE-2026-113425", "CVE-2026-27651", "CVE-2026-28753"}
    assert not aside & {i.evaluation.cve_id for i in report.findings}
    html = (tmp_path / "t2-nginx-1.18.0.html").read_text("utf-8")
    assert "Left out of the list" in html
    assert "It affects Nginx only as a mail proxy" in html


def test_what_is_marked_as_patched_is_no_longer_open(tmp_path: Path) -> None:
    report = _demo_report("t2-nginx-1.18.0", tmp_path)
    before = report.upgrades[0].options[-1].fixes
    first, *others = [i.evaluation.cve_id for i in report.findings]
    marked = report.with_patched({("Nginx", first): report.generated_at})
    assert [i.evaluation.cve_id for i in marked.findings] == others
    assert set(marked.upgrades[0].options[-1].fixes) == set(before) - {first}
    html = render_html(marked)
    assert "<h2>Already patched</h2>" in html
    assert f"{len(others)} CVEs may apply" in html
    # With nothing open there is nothing to update.
    done = report.with_patched({("Nginx", c): report.generated_at for c in [first, *others]})
    assert (done.findings, done.upgrades) == ([], ())
    html = render_html(done)
    assert "Nothing is open." in html
    assert "What to do first" not in html


def test_demo_hidden_version_is_unknown(tmp_path: Path) -> None:
    report = _demo_report("t5-nginx-version-hidden", tmp_path)
    assert report.items == ()
    assert [a.technology for a in report.abstentions] == ["Nginx"]


def test_cli_errors(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    scan = str(DEMO / "scans/t2-nginx-1.18.0.json")
    kb = ["--snapshot", str(DEMO / "kb"), "--out", str(tmp_path)]
    assert main([scan, "--host", "other.example", *kb]) == 2  # not the authorized host
    assert main([str(tmp_path / "nope.json"), "--host", "127.0.0.1", *kb]) == 2
    assert "error:" in capsys.readouterr().err
    assert not list(tmp_path.iterdir())


def test_report_never_overwrites_its_scan(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    scan = tmp_path / "t2.json"
    original = (DEMO / "scans/t2-nginx-1.18.0.json").read_bytes()
    scan.write_bytes(original)
    args = [str(scan), "--host", "127.0.0.1", "--snapshot", str(DEMO / "kb")]
    args += ["--out", str(tmp_path), "--format", "json"]
    assert main(args) == 2
    assert "would overwrite the scan" in capsys.readouterr().err
    assert list(tmp_path.iterdir()) == [scan]
    assert main([*args, "--name", "t2-report"]) == 0
    assert scan.read_bytes() == original


def test_demo_manifest_matches_its_records() -> None:
    from darkwatch.kb.snapshot import read_snapshot_records

    manifest, records = read_snapshot_records(DEMO / "kb")
    assert InMemoryKbSource(records).snapshot_id == manifest.snapshot_id
    assert len(records) == manifest.cve_count
    assert json.loads((DEMO / "kb/snapshot.json").read_text("utf-8"))["cve_count"] == 430


def test_unmatched_scanner_leads_are_listed_not_scored(
    sample_ingest: IngestResult, fixture_kb: InMemoryKbSource
) -> None:
    """Risk design, section 5: a lead with no match is for review, never a finding."""

    def lead(technology: str, cves: tuple[str, ...], other: tuple[str, ...] = ()) -> ScannerLead:
        scan = demo_context("example.com")
        return ScannerLead(
            organization_id=scan.organization_id,
            scan_id=scan.scan_id,
            technology=technology,
            version="3.3.6",
            source="retire",
            cve_ids=cves,
            other_ids=other,
        )

    leads = [
        lead("Nginx", ("CVE-2021-23017",)),  # already a candidate
        lead("Bootstrap", ("CVE-2018-14041",), ("GHSA-pj7m-g53m-7638",)),
        lead("Bootstrap", ("CVE-2018-14041", "CVE-2019-8331")),
    ]
    ingest = replace(sample_ingest, scanner_leads=leads)
    result = run_pipeline(ingest, fixture_kb)
    report = build_report(result, fixture_kb, demo_context("example.com"))
    (left,) = report.unmatched_leads
    assert (left.technology, left.ids) == ("Bootstrap", ("CVE-2018-14041", "CVE-2019-8331"))
    assert "CVE-2018-14041" not in {i.evaluation.cve_id for i in report.items}
    assert "leads to review, not findings" in render_html(report)


def test_uncompared_cves_are_shown(
    sample_ingest: IngestResult, fixture_kb: InMemoryKbSource
) -> None:
    result = run_pipeline(sample_ingest, fixture_kb)
    before = build_report(result, fixture_kb, demo_context("example.com")).technologies_checked
    [php] = [r for r in result.match.results if r.observation.technology == "PHP"]
    php.undecidable_cves.append("CVE-2000-0001")
    report = build_report(result, fixture_kb, demo_context("example.com"))
    assert "PHP" not in {t.technology for t in report.checked_without_match}
    assert report.technologies_checked == before  # compared, only not with every CVE
    html = render_html(report)
    assert "could not be compared" in html
    assert "CVE-2000-0001" in html


def test_unknown_detail_id_is_reported(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    _demo_report("t2-nginx-1.18.0", tmp_path, "--detail", "CVE-1999-0001")
    assert "no finding to detail for: CVE-1999-0001" in capsys.readouterr().err


def test_product_without_nvd_data_is_not_reported_as_checked(
    sample_ingest: IngestResult, fixture_kb: InMemoryKbSource
) -> None:
    """Bootstrap is CPE-ready, but NVD data is only fetched for the catalog products."""
    php = next(o for o in sample_ingest.observations if o.technology == "PHP")
    bootstrap = php.model_copy(
        update={
            "observation_id": uuid4(),
            "technology": "Bootstrap",
            "cpe": php.cpe.model_copy(update={"vendor": "getbootstrap", "product": "bootstrap"}),
        }
    )
    ingest = replace(sample_ingest, observations=[php, bootstrap], coverage=[], scanner_leads=[])
    report = build_report(run_pipeline(ingest, fixture_kb), fixture_kb, demo_context("example.com"))
    assert [(c.technology, c.reason) for c in report.coverage] == [
        ("Bootstrap", "not_in_knowledge_base")
    ]
    assert [t.technology for t in report.checked_without_match] == ["PHP"]
    html = render_html(report)
    assert "Every technology the scan detected" not in html
    assert "does not cover this product" in html
    assert "Checked, no known CVEs: PHP 8.1.2." in html


@pytest.mark.parametrize(
    ("detected", "message"),
    [
        (False, "did not detect any technology"),
        (True, "none of them could be compared"),
    ],
)
def test_a_scan_that_compared_nothing_does_not_look_clean(
    sample_ingest: IngestResult, fixture_kb: InMemoryKbSource, detected: bool, message: str
) -> None:
    vers = sample_ingest.report
    empty = replace(
        sample_ingest,
        report=vers if detected else vers.model_copy(update={"technologies": []}),
        observations=[],
        coverage=sample_ingest.coverage if detected else [],
        scanner_leads=[],
    )
    report = build_report(run_pipeline(empty, fixture_kb), fixture_kb, demo_context("example.com"))
    assert report.technologies_checked == 0
    html = " ".join(render_html(report).split())
    assert message in html
    assert "This is not a clean result" in html
    assert "Every technology the scan detected" not in html
    assert "No CVE matched" not in html


@pytest.mark.parametrize("waf", [True, False])
def test_a_firewall_is_mentioned(
    sample_ingest: IngestResult, fixture_kb: InMemoryKbSource, waf: bool
) -> None:
    vers = sample_ingest.report.model_copy(update={"waf_detected": waf})
    ingest = replace(sample_ingest, report=vers)
    report = build_report(run_pipeline(ingest, fixture_kb), fixture_kb, demo_context("example.com"))
    assert report.scan.waf_detected is waf
    assert ("firewall or CDN" in render_html(report)) is waf


def test_openssl_is_not_checked_with_the_demo_data(tmp_path: Path) -> None:
    """The demo data has a few OpenSSL CVEs by chance, not all of them."""
    scan = json.loads((FIXTURES / "vers/sample-output.json").read_text("utf-8"))
    path = tmp_path / "scan.json"
    path.write_text(json.dumps(scan), "utf-8")
    args = [str(path), "--host", scan["host"], "--snapshot", str(DEMO / "kb")]
    assert main([*args, "--out", str(tmp_path / "out"), "--format", "json"]) == 0
    text = (tmp_path / "out/scan.json").read_text("utf-8")
    report = AssessmentReport.model_validate_json(text)
    reasons = {c.technology: c.reason for c in report.coverage}
    assert reasons["OpenSSL"] == "not_in_knowledge_base"
    assert "OpenSSL" not in {t.technology for t in report.checked_without_match}


def test_stray_cves_do_not_make_a_product_count_as_checked(sample_ingest: IngestResult) -> None:
    """Without coverage, a CVE that was ruled out or not comparable is no sign of a check."""
    kb = InMemoryKbSource(all_raw_fixtures())
    php = next(o for o in sample_ingest.observations if o.technology == "PHP")
    ingest = replace(sample_ingest, observations=[php], coverage=[], scanner_leads=[])
    result = run_pipeline(ingest, kb)
    result.match.results[0].undecidable_cves.append("CVE-2000-0001")
    report = build_report(result, kb, demo_context("example.com"))
    assert report.not_compared
    assert report.technologies_checked == 0
    assert "No CVE could be checked" in render_html(report)


def test_the_attack_forecast_is_shown_with_its_source(sample_ingest: IngestResult) -> None:
    chances = {"CVE-2021-23017": (0.99999, 1.0), "CVE-2021-41773": (0.0004, 0.1)}
    scores = EpssScores(date(2026, 12, 31), "test", chances)
    context = demo_context("example.com")

    def html(kb: InMemoryKbSource) -> str:
        return render_html(build_report(run_pipeline(sample_ingest, kb), kb, context))

    page = html(InMemoryKbSource(all_raw_fixtures(), epss=scores))
    assert "over 99% chance that attackers try to use it somewhere" in page
    assert "under 1%" in page
    assert "EPSS score of 31 December 2026" in page
    assert "Attack forecast" not in html(InMemoryKbSource(all_raw_fixtures()))


def test_the_needed_setup_is_shown_and_escaped(sample_ingest: IngestResult) -> None:
    kb = InMemoryKbSource(all_raw_fixtures())
    report = build_report(run_pipeline(sample_ingest, kb), kb, demo_context("example.com"))
    page = render_html(report, ["CVE-2021-23017"])
    assert "Needed setup:</strong> nginx is configured with a resolver" in page
    assert "Source: the description of the CVE." in page

    stated = StatedSetup(needs=("resolver is <b>set</b>",), publisher="f5")
    items = tuple(
        i.model_copy(
            update={"evaluation": i.evaluation.model_copy(update={"needed_setup": stated})}
        )
        for i in report.items
    )
    page = render_html(report.model_copy(update={"items": items}), ["CVE-2021-23017"])
    assert "Needed setup:</strong> resolver is &lt;b&gt;set&lt;/b&gt;<br>" in page
    assert "Source: f5, who published the CVE." in page
