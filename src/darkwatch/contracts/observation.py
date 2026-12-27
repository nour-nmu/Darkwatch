"""TechnologyObservation v1 and CoverageEntry v1.

A TechnologyObservation is one fingerprinted technology on one asset in one
scan, as reported by Vers. Tenant, asset and scan IDs always come from the scan
job, never from the Vers report itself.

Technologies that cannot be matched against CVEs (no exact version, no CPE
mapping, conflicting versions, ...) are still stored as observations, and each
one also gets a CoverageEntry saying why it was not matched. Nothing is dropped
silently, and no version is ever guessed to make a technology matchable.
"""

from __future__ import annotations

import re
from typing import Literal, Self
from uuid import UUID

from pydantic import AwareDatetime, Field, model_validator

from darkwatch.contracts.common import (
    ConfidenceLevel,
    Contract,
    Cpe23,
    NonEmptyStr,
    cpe23_components,
    cpe23_unescape,
)

_WILDCARD = re.compile(r"(?<!\\)[*?]")
OWNER_STATEMENT = "owner_statement"
"""Evidence type of a version that the website's owner stated. It was not seen from outside."""

VersionType = Literal["Exact", "Major", "Range", "Unknown"]

# Reasons Vers 3.0 gives for cpe.ready (see vers refresh_cpe_state()).
VersCpeReason = Literal[
    "exact_version_with_cpe_mapping",
    "no_version",
    "major_only",
    "range_not_exact",
    "low_version_confidence",
    "conflicting_versions",
    "no_cpe_mapping",
    "not_application_cpe",
    "unsafe_version_for_cpe",
]


class ObservedEvidence(Contract):
    """One piece of fingerprinting evidence, copied from the Vers report."""

    type: NonEmptyStr = Field(description="Evidence type, e.g. 'header', 'service_banner'.")
    location: str = Field(default="", description="Where it was seen, e.g. a header name.")
    value: str = Field(default="", description="The observed value, sanitized by Vers.")
    url: str = Field(default="", description="URL the evidence was collected from.")


class CpeReadiness(Contract):
    """Vers's conservative decision on whether this technology can be CPE-matched."""

    ready: bool
    reason: VersCpeReason
    cpe23: Cpe23 | None = None
    vendor: str | None = Field(default=None, description="CPE vendor from the Vers map.")
    product: str | None = Field(default=None, description="CPE product from the Vers map.")

    @model_validator(mode="after")
    def _ready_needs_cpe(self) -> Self:
        if self.ready:
            if self.cpe23 is None:
                raise ValueError("cpe.ready is true but cpe23 is missing")
            if self.reason != "exact_version_with_cpe_mapping":
                raise ValueError(f"cpe.ready is true but reason is {self.reason!r}")
        else:
            if self.cpe23 is not None:
                raise ValueError("cpe23 must be empty when cpe.ready is false")
            if self.reason == "exact_version_with_cpe_mapping":
                raise ValueError("reason says ready but cpe.ready is false")
        return self


class TechnologyObservation(Contract):
    """One technology seen on one asset during one scan (contract v1)."""

    contract: Literal["TechnologyObservation"] = "TechnologyObservation"
    contract_version: Literal["1.0"] = "1.0"

    observation_id: UUID
    organization_id: UUID = Field(description="Tenant. Taken from the scan job.")
    asset_id: UUID = Field(description="Verified, authorized asset. Taken from the scan job.")
    scan_id: UUID = Field(description="Scan run. Taken from the scan job.")

    technology: NonEmptyStr = Field(description="Normalized technology name from Vers.")
    category: str = Field(default="", description="Vers category, e.g. 'Web Server'.")

    version: str | None = Field(
        default=None,
        description="Observed version, or the one the owner stated (evidence 'owner_statement'). "
        "None when it is unknown; never guessed.",
    )
    version_type: VersionType
    version_range: str | None = Field(
        default=None, description="Version span when version_type is Range, e.g. '6.0-6.4'."
    )
    version_confidence: ConfidenceLevel
    detection_confidence: ConfidenceLevel

    conflict: bool = False
    conflict_versions: tuple[str, ...] = ()

    cpe: CpeReadiness
    evidence: tuple[ObservedEvidence, ...] = ()
    sources: tuple[str, ...] = Field(default=(), description="Tools that reported it.")

    source_tool: Literal["vers"] = "vers"
    source_tool_version: NonEmptyStr = Field(description="Vers version, e.g. '3.0.0'.")
    source_schema_version: Literal["1.0"] = Field(description="Vers report schema version.")
    observed_at: AwareDatetime

    @property
    def stated_by_owner(self) -> bool:
        return any(e.type == OWNER_STATEMENT for e in self.evidence)

    @model_validator(mode="after")
    def _version_consistency(self) -> Self:
        vt = self.version_type
        if vt == "Unknown":
            if self.version is not None:
                raise ValueError("version must be None when version_type is Unknown")
            if self.version_confidence != "none":
                raise ValueError("an Unknown version cannot have a version confidence")
        elif self.version is None:
            raise ValueError(f"version_type {vt} requires a version")

        if vt == "Range":
            if not self.version_range:
                raise ValueError("version_type Range requires version_range")
        elif self.version_range is not None:
            raise ValueError("version_range is only allowed when version_type is Range")

        if self.conflict_versions and not self.conflict:
            raise ValueError("conflict_versions given but conflict is false")
        return self

    @model_validator(mode="after")
    def _cpe_consistency(self) -> Self:
        """A CPE-ready observation must carry the exact observed version, unchanged."""
        if not self.cpe.ready:
            return self
        if self.version_type != "Exact":
            raise ValueError("only Exact versions can be CPE-ready")
        if self.conflict:
            raise ValueError("an observation with conflicting versions cannot be CPE-ready")
        if self.version_confidence not in ("high", "medium"):
            raise ValueError("CPE-ready requires high or medium version confidence")
        if not self.evidence:
            raise ValueError("a CPE-ready observation needs at least one evidence item")
        if self.cpe.cpe23 is None:  # pragma: no cover - CpeReadiness guarantees this
            raise ValueError("cpe23 missing")
        parts = cpe23_components(self.cpe.cpe23)
        if parts[2] != "a":
            raise ValueError("only application CPEs (part 'a') can be CPE-ready")
        if cpe23_unescape(parts[5]) != self.version:
            raise ValueError(
                f"CPE version {cpe23_unescape(parts[5])!r} differs from observed "
                f"version {self.version!r}"
            )
        named = (self.cpe.vendor or "", self.cpe.product or "")
        if "" in named or "-" in named or any(_WILDCARD.search(p) for p in parts[3:5]):
            raise ValueError("a CPE-ready observation must name one vendor and one product")
        if [cpe23_unescape(n) for n in named] != [cpe23_unescape(p) for p in parts[3:5]]:
            raise ValueError("cpe vendor and product differ from cpe23")
        return self


CoverageReason = (
    VersCpeReason | Literal["unmapped_product", "not_in_knowledge_base", "ingest_rejected"]
)


class CoverageEntry(Contract):
    """Why a technology was not matched against CVEs (contract v1).

    The coverage list is shown to the user next to the findings, so that
    "no CVEs found" is never confused with "not checked".
    """

    contract: Literal["CoverageEntry"] = "CoverageEntry"
    contract_version: Literal["1.0"] = "1.0"

    observation_id: UUID | None = Field(
        description="The observation this entry explains. None only for ingest_rejected, "
        "where the Vers entry was too malformed to become an observation."
    )
    organization_id: UUID
    scan_id: UUID
    technology: NonEmptyStr
    version: str | None = None
    reason: CoverageReason
    detail: str = ""
    recorded_at: AwareDatetime

    @model_validator(mode="after")
    def _not_ready(self) -> Self:
        if self.reason == "exact_version_with_cpe_mapping":
            raise ValueError("a CPE-ready technology is not a coverage gap")
        if self.observation_id is None and self.reason != "ingest_rejected":
            raise ValueError("observation_id is required unless reason is ingest_rejected")
        return self
