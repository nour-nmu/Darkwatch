"""Render an AssessmentReport as HTML and PDF.

Evidence strings come from scanned targets, which can put anything in a
banner. So every value is HTML-escaped by Jinja, only http(s) links are
rendered, the page forbids scripts, and the PDF engine may not fetch anything.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Collection
from dataclasses import dataclass
from datetime import UTC, date, datetime
from typing import Any, NoReturn, get_args

from jinja2 import Environment, PackageLoader, StrictUndefined

from darkwatch.contracts import ApplicabilityState, AssessmentReport, ReportItem
from darkwatch.contracts.common import cpe23_components, cpe23_unescape
from darkwatch.contracts.finding import Level
from darkwatch.contracts.report import UpgradeAdvice

DETAILED_FINDINGS = 10
FIRST_STEPS = 5
LEVELS: tuple[Level, ...] = get_args(Level)
LEVEL_LABELS: dict[Level, str] = {x: x.capitalize() for x in LEVELS} | {
    "not scored": "Not rated yet"
}

NO_NVD_NAME = "NVD has no CVE under a product name that we know for it."
COVERAGE_REASONS = {
    "no_version": "Version hidden, so we could not check it. CVEs depend on the version.",
    "major_only": "Only the major version was visible, which is not enough to compare CVEs.",
    "range_not_exact": "Only a version range was visible. CVEs that affect every version in it "
    "are listed, but not those that affect only a part of it.",
    "low_version_confidence": "The version evidence was too weak.",
    "conflicting_versions": "Different sources reported different versions.",
    "no_cpe_mapping": NO_NVD_NAME,
    "unmapped_product": NO_NVD_NAME,
    "not_in_knowledge_base": "Our NVD data does not cover this product, so CVEs may be missing.",
    "not_application_cpe": "Not an application that NVD tracks by version.",
    "unsafe_version_for_cpe": "The version text cannot be compared safely.",
    "ingest_rejected": "The scanner's entry was malformed.",
}


class PdfUnavailableError(RuntimeError):
    """WeasyPrint or its system libraries are not installed."""


@dataclass(frozen=True)
class TechnologyRow:
    technology: str
    version: str
    matched: int
    ruled_out: int
    findings: list[ReportItem]  # most important first


def _technology_rows(report: AssessmentReport) -> list[TechnologyRow]:
    groups: dict[tuple[str, str], list[ReportItem]] = {}
    for item in report.items:  # already most important first
        groups.setdefault((item.technology, item.version), []).append(item)
    return [
        TechnologyRow(
            technology=technology,
            version=version,
            matched=len(items),
            ruled_out=sum(i.ruled_out for i in items),
            findings=[i for i in items if i.open],
        )
        for (technology, version), items in groups.items()
    ]


@dataclass(frozen=True)
class Step:
    """One thing to do, and what it is good for."""

    advice: UpgradeAdvice
    findings: list[ReportItem]

    def fixed_by(self, cve_ids: Collection[str]) -> list[ReportItem]:
        return [i for i in self.findings if i.evaluation.cve_id in cve_ids]


def _steps(report: AssessmentReport) -> list[Step]:
    of = {(row.technology, row.version): row.findings for row in _technology_rows(report)}
    return [Step(u, of[u.technology, u.version]) for u in report.upgrades]


def _counts(items: Collection[ReportItem]) -> str:
    """For example "4 critical, 11 high", with the known-exploited ones first."""
    levels = Counter(i.finding.priority.level for i in items if i.finding)
    exploited = sum(i.kev_added is not None for i in items)
    parts = [f"{exploited} known to be exploited"] if exploited else []
    return ", ".join(
        parts + [f"{levels[x]} {LEVEL_LABELS[x].lower()}" for x in LEVELS if levels[x]]
    )


def affected_range(item: ReportItem) -> str:
    """The NVD version criterion this candidate matched, in words."""
    b = item.candidate.matched.bounds
    parts = [
        f"{word} {value}"
        for word, value in (
            ("from", b.start_including),
            ("after", b.start_excluding),
            ("up to and including", b.end_including),
            ("before", b.end_excluding),
        )
        if value
    ]
    if parts:
        return " ".join(parts)
    version = cpe23_unescape(cpe23_components(item.candidate.matched.criteria)[5])
    return "every version (NVD gives no range)" if version == "*" else f"exactly {version}"


def _epss_day(findings: Collection[ReportItem]) -> date | None:
    forecasts = (i.finding.epss for i in findings if i.finding)
    return next((f.day for f in forecasts if f), None)


def _view(report: AssessmentReport, detail: Collection[str]) -> dict[str, Any]:
    findings = report.findings
    top, rest = findings[:DETAILED_FINDINGS], findings[DETAILED_FINDINGS:]
    return {
        "report": report,
        "findings": findings,
        "steps": _steps(report),
        "first_steps": FIRST_STEPS,
        "top_count": len(top),
        "detailed": top + [i for i in rest if i.evaluation.cve_id in detail],
        "ruled_out": [i for i in report.items if i.ruled_out],
        "set_aside": [i for i in report.items if i.evaluation.set_aside],
        "patched": [i for i in report.items if i.finding and i.patched_at],
        "levels": Counter(i.finding.priority.level for i in findings if i.finding),
        "level_labels": LEVEL_LABELS,
        "states": Counter(i.evaluation.state for i in report.items if i.open or i.ruled_out),
        "state_order": tuple(ApplicabilityState),
        "epss_day": _epss_day(findings),
        "known_exploited": sum(i.kev_added is not None for i in findings),
        "technologies": _technology_rows(report),
        "affected_range": affected_range,
        "coverage_reasons": COVERAGE_REASONS,
    }


def _day(value: date) -> str:
    return f"{value.day} {value:%B %Y}"


def _chance(probability: float) -> str:
    """An EPSS probability in words. It is never 0 or 1."""
    if probability < 0.01:
        return "under 1%"
    return "over 99%" if probability >= 0.995 else f"{probability:.0%}"


def _when(value: datetime) -> str:
    utc = value.astimezone(UTC)
    return f"{_day(utc)}, {utc:%H:%M} UTC"


def render_html(report: AssessmentReport, detail: Collection[str] = ()) -> str:
    """The report as one self-contained page.

    The most important findings are explained in full; `detail` adds more CVE IDs.
    """
    env = Environment(
        loader=PackageLoader("darkwatch.reporting"),
        autoescape=True,
        undefined=StrictUndefined,
        trim_blocks=True,
        lstrip_blocks=True,
    )
    env.filters |= {"day": _day, "when": _when, "chance": _chance, "counts": _counts}
    return env.get_template("report.html.j2").render(_view(report, detail))


def _no_fetch(url: str, *_: Any, **__: Any) -> NoReturn:
    raise ValueError(f"the report may not load external resources: {url}")


def render_pdf(html: str) -> bytes:
    try:
        from weasyprint import HTML
    except (ImportError, OSError) as exc:  # OSError: Pango is missing
        raise PdfUnavailableError(
            "PDF output needs WeasyPrint and the Pango library. Install with "
            'pip install "darkwatch[pdf]" (see docs/reporting.md), or open the HTML '
            "report in a browser and print it to PDF."
        ) from exc
    pdf: bytes = HTML(string=html, url_fetcher=_no_fetch).write_pdf()
    return pdf
