"""CandidateMatch v1.

A CandidateMatch says: "this observed product and version falls inside a
vulnerable NVD match criterion for this CVE". It is a candidate only. It is
NOT a confirmed vulnerability, and it carries no applicability verdict.

The baseline system used in the evaluation is exactly the list of
CandidateMatch records with no applicability step applied.
"""

from __future__ import annotations

from typing import Literal, Self
from uuid import UUID

from pydantic import AwareDatetime, Field, model_validator

from darkwatch.contracts.common import Contract, Cpe23, CveId, NonEmptyStr, ProductMapping


class VersionBounds(Contract):
    """Version bounds from an NVD cpeMatch entry. All four may be absent."""

    start_including: str | None = None
    start_excluding: str | None = None
    end_including: str | None = None
    end_excluding: str | None = None

    @model_validator(mode="after")
    def _one_per_side(self) -> Self:
        if self.start_including is not None and self.start_excluding is not None:
            raise ValueError("only one lower bound (including or excluding) is allowed")
        if self.end_including is not None and self.end_excluding is not None:
            raise ValueError("only one upper bound (including or excluding) is allowed")
        return self


class MatchedCriterion(Contract):
    """The NVD cpeMatch entry that produced this candidate."""

    criteria: Cpe23 = Field(description="CPE pattern from NVD, may contain '*' wildcards.")
    match_criteria_id: UUID = Field(description="NVD matchCriteriaId.")
    vulnerable: Literal[True] = Field(
        default=True, description="Only vulnerable criteria can produce candidates."
    )
    bounds: VersionBounds = VersionBounds()


class PlatformCondition(Contract):
    """A non-vulnerable criterion that must ALSO hold (AND node in NVD).

    Example: a CVE that affects an application only when it runs on a given
    operating system. CAVIE must find evidence for or against each condition;
    the matcher only records that it exists.
    """

    criteria: Cpe23
    match_criteria_id: UUID
    negate: bool = Field(default=False, description="True if the NVD node is negated.")
    bounds: VersionBounds = VersionBounds()


class AlternativeMatch(Contract):
    """Another NVD criterion of the same CVE that also covers the observation.

    Alternatives are joined by OR: the CVE is ruled out only if all of them are.
    """

    matched: MatchedCriterion
    platform_conditions: tuple[PlatformCondition, ...] = ()


class ConfigurationPath(Contract):
    """Where in the CVE's NVD configuration list the match was found."""

    configuration_index: int = Field(ge=0)
    node_index: int = Field(ge=0)
    configuration_operator: Literal["AND", "OR"] = "OR"
    node_operator: Literal["AND", "OR"] = "OR"


class CandidateMatch(Contract):
    """A candidate CVE for one observation (contract v1). Not a confirmed vulnerability."""

    contract: Literal["CandidateMatch"] = "CandidateMatch"
    contract_version: Literal["1.0"] = "1.0"

    candidate_id: UUID
    observation_id: UUID
    organization_id: UUID
    cve_id: CveId

    observed_cpe23: Cpe23 = Field(description="The CPE built from the observation.")
    product_mapping: ProductMapping = Field(
        description="How the observed product was mapped to the matched NVD vendor:product."
    )
    matched: MatchedCriterion
    path: ConfigurationPath
    platform_conditions: tuple[PlatformCondition, ...] = Field(
        default=(),
        description="Other conditions in an AND configuration; each needs its own evidence.",
    )

    alternatives: tuple[AlternativeMatch, ...] = Field(
        default=(),
        description="Other matching criteria. Listed only when `matched` is conditional.",
    )

    kb_snapshot_id: NonEmptyStr = Field(
        description="Which knowledge base snapshot was used, for reproducibility."
    )
    matcher_version: NonEmptyStr
    matched_at: AwareDatetime

    @model_validator(mode="after")
    def _mapped_product(self) -> Self:
        if self.product_mapping == "none":
            raise ValueError("a candidate needs a product mapping")
        return self

    @model_validator(mode="after")
    def _and_conditions(self) -> Self:
        is_and = "AND" in (self.path.configuration_operator, self.path.node_operator)
        if self.platform_conditions and not is_and:
            raise ValueError("platform conditions only exist in AND configurations")
        return self
