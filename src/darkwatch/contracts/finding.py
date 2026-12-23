"""VulnerabilityFinding v1: a scored, explained, reportable result.

A finding joins one observation, one candidate CVE and its CAVIE evaluation,
then adds CVSS data from NVD, a risk score with a factor breakdown, and
remediation that comes only from NVD (never invented).

The risk formula lives in darkwatch.scoring.risk (formula v1). This contract
only fixes the shape: every score must carry its factors and formula version.
"""

from __future__ import annotations

from typing import Literal, Self
from uuid import UUID

from pydantic import AwareDatetime, Field, HttpUrl, model_validator

from darkwatch.contracts.applicability import ApplicabilityState
from darkwatch.contracts.common import Contract, CveId, NonEmptyStr

CvssVersion = Literal["2.0", "3.0", "3.1", "4.0"]
CvssSeverity = Literal["NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL"]
RiskBand = Literal["critical", "high", "medium", "low", "informational"]


class CvssScore(Contract):
    """A CVSS score as published in the NVD record."""

    version: CvssVersion
    vector: NonEmptyStr
    base_score: float = Field(ge=0.0, le=10.0)
    severity: CvssSeverity | None = None
    source: NonEmptyStr = Field(description="Who scored it, e.g. 'nvd@nist.gov' or a CNA.")
    source_type: Literal["Primary", "Secondary"]


class RiskFactor(Contract):
    """One input to the risk score, kept so the score can be explained."""

    name: NonEmptyStr
    value: float
    weight: float | None = None
    contribution: float | None = None
    note: str = ""


class RiskScore(Contract):
    score: float = Field(ge=0.0, le=100.0)
    band: RiskBand
    formula_version: int = Field(ge=1)
    factors: tuple[RiskFactor, ...] = Field(min_length=1)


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
    """One scored candidate CVE on one asset (contract v1)."""

    contract: Literal["VulnerabilityFinding"] = "VulnerabilityFinding"
    contract_version: Literal["1.0"] = "1.0"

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
        default=None, description="None when NVD has not scored the CVE yet."
    )
    risk: RiskScore
    remediation: tuple[Remediation, ...] = ()

    kb_snapshot_id: NonEmptyStr
    generated_at: AwareDatetime
