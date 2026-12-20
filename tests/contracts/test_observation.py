from __future__ import annotations

from uuid import uuid4

import pytest
from pydantic import ValidationError

from darkwatch.contracts import CoverageEntry, TechnologyObservation
from tests.contracts.factories import (
    NOW,
    ORG,
    SCAN,
    apache_observation,
    load_vers_sample,
    observation_from_vers,
)


def test_every_technology_in_the_vers_sample_fits_the_contract() -> None:
    report = load_vers_sample()
    observations = [
        TechnologyObservation.model_validate(observation_from_vers(t, report))
        for t in report["technologies"]
    ]
    assert len(observations) == len(report["technologies"])
    ready = {o.technology for o in observations if o.cpe.ready}
    assert ready == {t["technology"] for t in report["cve_ready"]}


def test_unknown_version_is_stored_as_none_not_a_string() -> None:
    report = load_vers_sample()
    tech = next(t for t in report["technologies"] if t["version_type"] == "Unknown")
    obs = TechnologyObservation.model_validate(observation_from_vers(tech, report))
    assert obs.version is None


def test_unknown_version_type_rejects_an_invented_version() -> None:
    with pytest.raises(ValidationError, match="must be None"):
        TechnologyObservation.model_validate(
            apache_observation(
                version_type="Unknown",
                version="2.4.49",
                version_confidence="none",
                cpe={"ready": False, "reason": "no_version"},
            )
        )


def test_exact_version_type_requires_a_version() -> None:
    with pytest.raises(ValidationError, match="requires a version"):
        TechnologyObservation.model_validate(
            apache_observation(version=None, cpe={"ready": False, "reason": "no_version"})
        )


def test_cpe_version_must_equal_observed_version() -> None:
    with pytest.raises(ValidationError, match="differs from observed"):
        TechnologyObservation.model_validate(
            apache_observation(
                cpe={
                    "ready": True,
                    "reason": "exact_version_with_cpe_mapping",
                    "cpe23": "cpe:2.3:a:apache:http_server:2.4.50:*:*:*:*:*:*:*",
                }
            )
        )


@pytest.mark.parametrize(
    ("override", "message"),
    [
        ({"conflict": True, "conflict_versions": ["2.4.49", "2.4.51"]}, "conflicting"),
        ({"version_confidence": "low"}, "high or medium"),
        ({"evidence": []}, "evidence"),
    ],
)
def test_cpe_ready_requires_trustworthy_exact_version(
    override: dict[str, object], message: str
) -> None:
    with pytest.raises(ValidationError, match=message):
        TechnologyObservation.model_validate(apache_observation(**override))


def test_ready_flag_and_reason_must_agree() -> None:
    with pytest.raises(ValidationError, match="reason"):
        TechnologyObservation.model_validate(
            apache_observation(
                cpe={
                    "ready": True,
                    "reason": "no_cpe_mapping",
                    "cpe23": "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*",
                }
            )
        )


def test_unknown_fields_are_rejected() -> None:
    with pytest.raises(ValidationError, match="Extra inputs"):
        TechnologyObservation.model_validate(apache_observation(risk_score=9.8))


def test_observations_are_immutable() -> None:
    obs = TechnologyObservation.model_validate(apache_observation())
    with pytest.raises(ValidationError):
        obs.version = "2.4.50"  # type: ignore[misc]


def test_coverage_entry_cannot_list_a_ready_technology() -> None:
    with pytest.raises(ValidationError, match="not a coverage gap"):
        CoverageEntry(
            observation_id=uuid4(),
            organization_id=ORG,
            scan_id=SCAN,
            technology="Apache",
            reason="exact_version_with_cpe_mapping",
            recorded_at=NOW,
        )


def test_coverage_entry_accepts_vers_reasons() -> None:
    entry = CoverageEntry(
        observation_id=uuid4(),
        organization_id=ORG,
        scan_id=SCAN,
        technology="Drupal",
        version=None,
        reason="range_not_exact",
        detail="9.5.0-9.5.11",
        recorded_at=NOW,
    )
    assert entry.reason == "range_not_exact"
