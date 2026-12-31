"""VulnerabilityFinding v2: a rated, explained, reportable result.

A finding joins one observation, one candidate CVE and its CAVIE evaluation,
then adds the CVSS score from the CVE record, a priority, and remediation that
comes only from the CVE record (never invented).

The priority has the level of the CVSS score. There is no score of our own: v1 had
one, and it rated CVEs with CVSS 9.8 as Medium. The rules live in
darkwatch.scoring.priority.
"""

from __future__ import annotations

from datetime import date
from typing import Literal, Self
from uuid import UUID

from pydantic import AwareDatetime, Field, HttpUrl, model_validator

from darkwatch.contracts.applicability import ApplicabilityState
from darkwatch.contracts.common import Contract, CveId, NonEmptyStr

CvssVersion = Literal["2.0", "3.0", "3.1", "4.0"]
CvssSeverity = Literal["NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL"]
Level = Literal["critical", "high", "medium", "low", "none", "not scored"]


class CvssScore(Contract):
    """A CVSS score as published in the NVD record."""

    version: CvssVersion
    vector: NonEmptyStr
    base_score: float = Field(ge=0.0, le=10.0)
    severity: CvssSeverity | None = None
    source: NonEmptyStr = Field(description="Who scored it, e.g. 'nvd@nist.gov' or a CNA.")
    source_type: Literal["Primary", "Secondary"]


class EpssScore(Contract):
    """The forecast of FIRST's EPSS model for the whole world, not for this asset."""

    probability: float = Field(
        ge=0.0, le=1.0, description="That attackers try to use the CVE in the next 30 days."
    )
    percentile: float = Field(
        ge=0.0, le=1.0, description="Share of all CVEs with the same or a lower probability."
    )
    day: date = Field(description="The day of the forecast.")


class Priority(Contract):
    """How serious a finding is, and why it stands where it does in the list."""

    level: Level = Field(description="The level of the CVSS score, on the scale of its version.")
    because: NonEmptyStr = Field(description="One or two sentences a user can read.")
    rules_version: int = Field(ge=3, description="1 and 2 were formulas with a score of 0-100.")


class Remediation(Contract):
    """A remediation step taken from NVD data only."""

    kind: Literal["patch", "vendor_advisory", "upgrade_beyond_affected_range"]
    url: HttpUrl | None = Field(
        default=None, description="NVD reference URL tagged Patch or Vendor Advisory."
    )
    nvd_reference_tags: tuple[str, ...] = ()
    first_unaffected_version: str | None = Field(
        default=None,
        description=(
            "Only from an NVD versionEndExcluding bound. Never derived or guessed. "
            "Note: the next release is not always a fixed release; vendors may backport."
        ),
    )
    note: str = ""

    @model_validator(mode="after")
    def _has_source(self) -> Self:
        if self.kind == "upgrade_beyond_affected_range":
            if self.first_unaffected_version is None:
                raise ValueError("an upgrade step needs a versionEndExcluding bound from NVD")
        elif self.url is None:
            raise ValueError(f"a {self.kind} step needs its NVD reference URL")
        return self


class VulnerabilityFinding(Contract):
    """One scored candidate CVE on one asset (contract v2)."""

    contract: Literal["VulnerabilityFinding"] = "VulnerabilityFinding"
    contract_version: Literal["2.0"] = "2.0"

    finding_id: UUID
    organization_id: UUID
    asset_id: UUID
    scan_id: UUID
    observation_id: UUID
    candidate_id: UUID
    evaluation_id: UUID

    cve_id: CveId
    technology: NonEmptyStr
    version: NonEmptyStr
    applicability: ApplicabilityState

    cvss: CvssScore | None = Field(
        default=None, description="In the newest CVSS version. None when nobody has scored the CVE."
    )
    older_cvss: CvssScore | None = Field(
        default=None,
        description="The score in an older CVSS version, if that gives another level.",
    )
    epss: EpssScore | None = None
    priority: Priority
    remediation: tuple[Remediation, ...] = ()

    kb_snapshot_id: NonEmptyStr
    generated_at: AwareDatetime
