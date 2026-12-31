"""AssessmentReport v2: everything one scan produced, ready to render.

The JSON file is this contract. The HTML and PDF reports are views of it, so
the web dashboard and the PDF can never disagree. It keeps every baseline
candidate with its CAVIE evaluation, including the excluded ones, plus the
abstentions and the coverage list: silence must never read as "no
vulnerabilities".
"""

from __future__ import annotations

from collections.abc import Mapping
from datetime import date, datetime
from typing import Literal, Self
from uuid import UUID

from pydantic import AwareDatetime, Field, model_validator

from darkwatch.contracts.applicability import (
    ApplicabilityEvaluation,
    ApplicabilityState,
    TechnologyAbstention,
)
from darkwatch.contracts.candidate import CandidateMatch
from darkwatch.contracts.common import Contract, CveId, NonEmptyStr
from darkwatch.contracts.finding import VulnerabilityFinding
from darkwatch.contracts.observation import CoverageEntry


class ReportScan(Contract):
    """Where the fingerprints came from."""

    target: NonEmptyStr
    host: NonEmptyStr
    mode: NonEmptyStr
    started_at: AwareDatetime | None = None
    finished_at: AwareDatetime
    vers_version: NonEmptyStr
    technologies_seen: int = Field(ge=0)
    waf_detected: bool = Field(
        default=False,
        description="A web application firewall or CDN answered, so software may be hidden.",
    )


class SourceReportedLead(Contract):
    """CVE ids a scanner reported that did not match the knowledge base. Never a finding."""

    technology: NonEmptyStr
    version: str | None = None
    source: NonEmptyStr
    ids: tuple[NonEmptyStr, ...] = Field(min_length=1)


class UncomparedCves(Contract):
    """CVEs whose NVD version could not be ordered against the observed one, or that have none."""

    technology: NonEmptyStr
    version: NonEmptyStr
    cve_ids: tuple[CveId, ...] = Field(min_length=1)


class CheckedTechnology(Contract):
    """A technology compared with the knowledge base that matched no CVE."""

    technology: NonEmptyStr
    version: NonEmptyStr


class UpgradeOption(Contract):
    version: NonEmptyStr = Field(description="First version a CVE record names as not affected.")
    fixes: tuple[CveId, ...] = Field(description="Findings of this technology it is not in.")
    known_cves_left: int = Field(
        ge=0,
        description="Known CVEs that list it as affected, except those CAVIE left out.",
    )


class UpgradeAdvice(Contract):
    """What an update of one technology would fix, by version alone."""

    technology: NonEmptyStr
    version: NonEmptyStr
    options: tuple[UpgradeOption, ...] = Field(
        default=(), description="The best in the same release line, then the best of all."
    )


class ReportItem(Contract):
    """One baseline candidate, its CAVIE evaluation, and its finding if it has one."""

    technology: NonEmptyStr
    version: NonEmptyStr
    description: str = Field(default="", description="NVD description, unchanged.")
    published: date | None = Field(default=None, description="When the CVE was published.")
    kev_added: date | None = Field(default=None, description="Date added to CISA KEV, from NVD.")
    patched_at: AwareDatetime | None = Field(
        default=None, description="When a member said that this is already patched."
    )
    candidate: CandidateMatch
    evaluation: ApplicabilityEvaluation
    finding: VulnerabilityFinding | None = Field(
        description="None when Not applicable or set aside."
    )

    @model_validator(mode="after")
    def _belongs_together(self) -> Self:
        if self.evaluation.candidate_id != self.candidate.candidate_id:
            raise ValueError("evaluation and candidate do not belong together")
        if (self.ruled_out or self.evaluation.set_aside is not None) != (self.finding is None):
            raise ValueError("exactly the Not applicable and set-aside candidates have no finding")
        if self.finding and self.finding.evaluation_id != self.evaluation.evaluation_id:
            raise ValueError("finding and evaluation do not belong together")
        return self

    @property
    def ruled_out(self) -> bool:
        return self.evaluation.state is ApplicabilityState.NOT_APPLICABLE

    @property
    def open(self) -> bool:
        """A finding that nobody has marked as patched."""
        return self.finding is not None and self.patched_at is None


class AssessmentReport(Contract):
    contract: Literal["AssessmentReport"] = "AssessmentReport"
    contract_version: Literal["2.0"] = "2.0"

    report_id: UUID
    organization_id: UUID
    asset_id: UUID
    scan_id: UUID
    generated_at: AwareDatetime

    scan: ReportScan

    kb_snapshot_id: NonEmptyStr
    kb_as_of: AwareDatetime | None = Field(
        description="When the NVD data was last synced or frozen. None if not recorded."
    )
    matcher_version: NonEmptyStr
    engine_version: NonEmptyStr
    priority_rules_version: int = Field(ge=3)

    items: tuple[ReportItem, ...] = Field(
        description="Most important first, those without a finding last."
    )
    upgrades: tuple[UpgradeAdvice, ...] = Field(
        default=(), description="One per technology with findings, most urgent first."
    )
    abstentions: tuple[TechnologyAbstention, ...]
    coverage: tuple[CoverageEntry, ...] = Field(description="Technologies not checked, and why.")
    checked_without_match: tuple[CheckedTechnology, ...] = Field(
        default=(), description="Technologies that were checked and matched no CVE."
    )
    unmatched_leads: tuple[SourceReportedLead, ...] = Field(
        default=(), description="Scanner-reported ids without a match, for analyst review."
    )
    not_compared: tuple[UncomparedCves, ...] = Field(
        default=(), description="CVEs left undecided because a version could not be ordered."
    )
    old_without_version: tuple[UncomparedCves, ...] = Field(
        default=(), description="Set aside: old CVEs for which NVD names no version."
    )

    @property
    def findings(self) -> list[ReportItem]:
        """The open findings, most important first."""
        return [i for i in self.items if i.open]

    def with_patched(self, patched: Mapping[tuple[str, str], datetime]) -> Self:
        """The report with what members marked as patched: (technology, CVE) -> when.

        Such a CVE is no longer a finding, and an update is not advised because of it.
        """
        items = tuple(
            i.model_copy(update={"patched_at": patched.get((i.technology, i.evaluation.cve_id))})
            for i in self.items
        )
        still_open = {(i.technology, i.evaluation.cve_id) for i in items if i.open}
        upgrades = []
        for u in self.upgrades:
            if all(technology != u.technology for technology, _ in still_open):
                continue
            left = [
                (o, tuple(c for c in o.fixes if (u.technology, c) in still_open)) for o in u.options
            ]
            options = tuple(o.model_copy(update={"fixes": fixes}) for o, fixes in left if fixes)
            upgrades.append(u.model_copy(update={"options": options}))
        return self.model_copy(update={"items": items, "upgrades": tuple(upgrades)})

    @property
    def technologies_not_checked(self) -> set[str]:
        """Those that were not compared with NVD, or not with every CVE."""
        return {c.technology for c in self.coverage} | {u.technology for u in self.not_compared}

    @property
    def technologies_checked(self) -> int:
        """How many were compared with NVD data. If 0, "no findings" says nothing.

        A product that the data does not cover is not counted. It can still have matches,
        from CVEs that are there because they also name another product.
        """
        groups = (self.items, self.checked_without_match, self.not_compared)
        compared = {(t.technology, t.version) for group in groups for t in group}
        no_data = {
            (c.technology, c.version or "")
            for c in self.coverage
            if c.reason == "not_in_knowledge_base"
        }
        return len(compared - no_data)
