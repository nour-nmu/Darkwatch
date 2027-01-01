"""ApplicabilityEvaluation v1 (CAVIE output).

CAVIE assigns exactly one of five states to each CandidateMatch, based on
labelled evidence. It is evidence-based and rule-based; it is not a trained
model. External-only analysis can never confirm a vulnerability, so no state
means "confirmed", and strong evidence is not proof of exploitability.

The validators below implement the tightened revision of the draft schema:
the draft could accept a strong-evidence verdict with no supporting evidence.
Every rule here is listed in docs/contracts.md with its decision status.

Decision D2 (Nour, 2026-12-21): when the product is known but the version is
not usable, CAVIE abstains ONCE per technology with UNKNOWN
(TechnologyAbstention below) instead of listing every CVE of the product as
"Potentially applicable". The evaluation counts these as abstentions.
"""

from __future__ import annotations

import re
from enum import StrEnum
from typing import Literal, Self
from uuid import UUID

from pydantic import AwareDatetime, Field, field_validator, model_validator

from darkwatch.contracts.common import Contract, CveId, NonEmptyStr, ProductMapping


class ApplicabilityState(StrEnum):
    """The five CAVIE applicability states. Do not add or rename without a team decision."""

    APPLICABLE_STRONG = "applicable_strong_evidence"
    LIKELY_APPLICABLE = "likely_applicable"
    POTENTIALLY_APPLICABLE = "potentially_applicable"
    NOT_APPLICABLE = "not_applicable"
    UNKNOWN = "unknown"

    @property
    def label(self) -> str:
        return _STATE_LABELS[self]


_STATE_LABELS: dict[ApplicabilityState, str] = {
    ApplicabilityState.APPLICABLE_STRONG: "Applicable with strong evidence",
    ApplicabilityState.LIKELY_APPLICABLE: "Likely applicable",
    ApplicabilityState.POTENTIALLY_APPLICABLE: "Potentially applicable",
    ApplicabilityState.NOT_APPLICABLE: "Not applicable",
    ApplicabilityState.UNKNOWN: "Unknown",
}

EvidenceRole = Literal["supporting", "contradictory", "missing"]

EvidenceKind = Literal[
    "version_match",  # observed version is inside the NVD range
    "product_identity",  # how sure we are which product this is
    "platform_condition",  # an AND condition from the NVD configuration
    "configuration",  # a feature, module or setting the CVE depends on
    "exposure",  # whether the affected component is reachable from outside
    "vendor_backport",  # distribution or vendor patch without a version bump
    "scanner_lead",  # Retire.js / WPScan reported the same CVE
    "nvd_status",  # the NVD record itself, e.g. rejected
]


class EvidenceItem(Contract):
    """One labelled piece of evidence for or against applicability."""

    role: EvidenceRole
    kind: EvidenceKind
    summary: NonEmptyStr = Field(description="One sentence a user can read.")
    source: str = Field(
        default="",
        description="Where it came from: an observation evidence ref, NVD field, or rule id.",
    )


class StatedSetup(Contract):
    """The setup a CVE needs: what must be true on a server for the CVE to apply."""

    needs: tuple[NonEmptyStr, ...] = Field(min_length=1)
    publisher: NonEmptyStr | None = Field(
        default=None,
        description="Who published the CVE, if `needs` are their own words. Without it, they "
        "come from the description of the CVE.",
    )


_CONFIRMED = re.compile(r"\bconfirm(?:ed|s|ation)?\b", re.IGNORECASE)


def _reject_confirmed(text: str) -> str:
    if _CONFIRMED.search(text):
        raise ValueError(
            "external-only assessment must not use 'confirmed' wording; "
            "describe the evidence instead"
        )
    return text


class ApplicabilityEvaluation(Contract):
    """CAVIE's verdict on one CandidateMatch (contract v1, tightened revision)."""

    contract: Literal["ApplicabilityEvaluation"] = "ApplicabilityEvaluation"
    contract_version: Literal["1.0"] = "1.0"

    evaluation_id: UUID
    candidate_id: UUID
    organization_id: UUID
    cve_id: CveId

    state: ApplicabilityState
    evidence: tuple[EvidenceItem, ...] = Field(min_length=1)
    product_mapping: ProductMapping = Field(
        description="Confidence of the alias-to-CPE mapping used for this candidate."
    )
    rule_ids: tuple[NonEmptyStr, ...] = Field(
        min_length=1, description="CAVIE rules that produced this verdict."
    )
    rationale: NonEmptyStr = Field(description="Short explanation shown in the report.")
    set_aside: NonEmptyStr | None = Field(
        default=None,
        description="Why the CVE is left out of the findings although nothing contradicts it.",
    )

    needed_setup: StatedSetup | None = Field(
        default=None, description="Shown whether or not the setup could be observed."
    )

    engine_version: NonEmptyStr
    kb_snapshot_id: NonEmptyStr
    evaluated_at: AwareDatetime

    @field_validator("rationale")
    @classmethod
    def _no_confirmed_wording(cls, v: str) -> str:
        return _reject_confirmed(v)

    def _count(self, role: EvidenceRole) -> int:
        return sum(1 for e in self.evidence if e.role == role)

    @model_validator(mode="after")
    def _state_needs_matching_evidence(self) -> Self:
        supporting = self._count("supporting")
        contradictory = self._count("contradictory")
        missing = self._count("missing")
        s = ApplicabilityState

        if self.state is s.APPLICABLE_STRONG:
            if supporting == 0:
                raise ValueError("'Applicable with strong evidence' needs supporting evidence")
            if contradictory > 0:
                raise ValueError(
                    "'Applicable with strong evidence' is not allowed with contradictory evidence"
                )
            if self.product_mapping != "curated":
                raise ValueError(
                    "'Applicable with strong evidence' needs a curated product mapping"
                )
        elif self.state is s.LIKELY_APPLICABLE:
            if supporting == 0:
                raise ValueError("'Likely applicable' needs supporting evidence")
        elif self.state is s.NOT_APPLICABLE:
            if contradictory == 0:
                raise ValueError("'Not applicable' needs contradictory evidence")
        elif self.state is s.UNKNOWN and missing == 0:
            raise ValueError("'Unknown' must name the missing evidence")
        if self.set_aside and self.state is not s.POTENTIALLY_APPLICABLE:
            raise ValueError("only a 'Potentially applicable' CVE can be set aside")
        return self


AbstentionReason = Literal[
    "no_version",
    "major_only",
    "range_not_exact",
    "low_version_confidence",
    "conflicting_versions",
    "unsafe_version_for_cpe",
]


class TechnologyAbstention(Contract):
    """CAVIE abstains once for a known product whose version is not usable (D2).

    The product is identified, so it is not silently "not checked", but no CVE
    is listed for it: every CVE of the product would match, which says nothing.
    The state is always Unknown and names the missing evidence.
    """

    contract: Literal["TechnologyAbstention"] = "TechnologyAbstention"
    contract_version: Literal["1.0"] = "1.0"

    abstention_id: UUID
    observation_id: UUID
    organization_id: UUID
    scan_id: UUID
    technology: NonEmptyStr
    version: str | None = Field(default=None, description="What Vers reported, if anything.")
    reason: AbstentionReason
    product_mapping: ProductMapping
    nvd_products: tuple[NonEmptyStr, ...] = Field(
        min_length=1, description="NVD vendor:product names the product maps to."
    )

    state: Literal[ApplicabilityState.UNKNOWN] = ApplicabilityState.UNKNOWN
    evidence: tuple[EvidenceItem, ...] = Field(min_length=1)
    rationale: NonEmptyStr
    engine_version: NonEmptyStr
    evaluated_at: AwareDatetime

    @field_validator("rationale")
    @classmethod
    def _no_confirmed_wording(cls, v: str) -> str:
        return _reject_confirmed(v)

    @model_validator(mode="after")
    def _known_product_missing_version(self) -> Self:
        if self.product_mapping == "none":
            raise ValueError("an abstention needs an identified product")
        if not any(e.role == "missing" for e in self.evidence):
            raise ValueError("an abstention must name the missing evidence")
        return self
