from __future__ import annotations

import pytest
from pydantic import ValidationError

from darkwatch.contracts import ApplicabilityEvaluation, ApplicabilityState
from tests.contracts.factories import contradictory, evaluation, missing, supporting


def test_exactly_five_states_with_agreed_labels() -> None:
    assert [s.label for s in ApplicabilityState] == [
        "Applicable with strong evidence",
        "Likely applicable",
        "Potentially applicable",
        "Not applicable",
        "Unknown",
    ]


def test_there_is_no_confirmed_state() -> None:
    assert not any("confirm" in s.value or "confirm" in s.label.lower() for s in ApplicabilityState)


def test_strong_evidence_without_supporting_evidence_is_rejected() -> None:
    """The bug found in the draft schema: this must never validate."""
    with pytest.raises(ValidationError, match="needs supporting evidence"):
        ApplicabilityEvaluation.model_validate(
            evaluation(state="applicable_strong_evidence", evidence=[missing()])
        )


def test_strong_evidence_with_contradictory_evidence_is_rejected() -> None:
    with pytest.raises(ValidationError, match="contradictory"):
        ApplicabilityEvaluation.model_validate(
            evaluation(state="applicable_strong_evidence", evidence=[supporting(), contradictory()])
        )


def test_strong_evidence_needs_curated_product_mapping() -> None:
    with pytest.raises(ValidationError, match="curated"):
        ApplicabilityEvaluation.model_validate(
            evaluation(
                state="applicable_strong_evidence",
                evidence=[supporting()],
                product_mapping="vers_map",
            )
        )


def test_valid_strong_evidence() -> None:
    e = ApplicabilityEvaluation.model_validate(
        evaluation(
            state="applicable_strong_evidence",
            evidence=[supporting(), supporting("configuration")],
        )
    )
    assert e.state is ApplicabilityState.APPLICABLE_STRONG


def test_likely_needs_supporting() -> None:
    with pytest.raises(ValidationError, match="Likely"):
        ApplicabilityEvaluation.model_validate(
            evaluation(state="likely_applicable", evidence=[missing()])
        )


def test_not_applicable_needs_contradictory() -> None:
    with pytest.raises(ValidationError, match="Not applicable"):
        ApplicabilityEvaluation.model_validate(
            evaluation(state="not_applicable", evidence=[supporting()])
        )


def test_unknown_must_name_missing_evidence() -> None:
    with pytest.raises(ValidationError, match="missing"):
        ApplicabilityEvaluation.model_validate(evaluation(state="unknown", evidence=[supporting()]))


def test_potentially_applicable_allows_supporting_plus_missing() -> None:
    e = ApplicabilityEvaluation.model_validate(
        evaluation(state="potentially_applicable", evidence=[supporting(), missing()])
    )
    assert e.state.label == "Potentially applicable"


def test_evaluation_needs_evidence_and_rules() -> None:
    with pytest.raises(ValidationError):
        ApplicabilityEvaluation.model_validate(evaluation(evidence=[]))
    with pytest.raises(ValidationError):
        ApplicabilityEvaluation.model_validate(evaluation(rule_ids=[]))


@pytest.mark.parametrize(
    "text",
    ["Vulnerability confirmed on host.", "We CONFIRM the issue.", "Confirmation via banner."],
)
def test_rationale_cannot_claim_confirmation(text: str) -> None:
    with pytest.raises(ValidationError, match="confirmed"):
        ApplicabilityEvaluation.model_validate(evaluation(rationale=text))


def test_unknown_state_name_rejected() -> None:
    with pytest.raises(ValidationError):
        ApplicabilityEvaluation.model_validate(evaluation(state="confirmed"))
