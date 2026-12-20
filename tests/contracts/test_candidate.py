from __future__ import annotations

from uuid import uuid4

import pytest
from pydantic import ValidationError

from darkwatch.contracts import CandidateMatch, VersionBounds
from tests.contracts.factories import candidate


def test_valid_candidate() -> None:
    c = CandidateMatch.model_validate(candidate())
    assert c.matched.vulnerable is True


@pytest.mark.parametrize("cve", ["CVE-21-1", "cve-2021-41773", "GHSA-xxxx-yyyy-zzzz", ""])
def test_cve_id_format(cve: str) -> None:
    with pytest.raises(ValidationError):
        CandidateMatch.model_validate(candidate(cve_id=cve))


def test_non_vulnerable_criterion_cannot_be_a_candidate() -> None:
    with pytest.raises(ValidationError):
        CandidateMatch.model_validate(
            candidate(
                matched={
                    "criteria": "cpe:2.3:o:canonical:ubuntu_linux:20.04:*:*:*:lts:*:*:*",
                    "match_criteria_id": uuid4(),
                    "vulnerable": False,
                }
            )
        )


def test_bounds_allow_only_one_per_side() -> None:
    with pytest.raises(ValidationError, match="lower bound"):
        VersionBounds(start_including="2.4.0", start_excluding="2.4.0")
    with pytest.raises(ValidationError, match="upper bound"):
        VersionBounds(end_including="2.4.50", end_excluding="2.4.51")


def test_platform_conditions_need_an_and_configuration() -> None:
    condition = {
        "criteria": "cpe:2.3:o:canonical:ubuntu_linux:20.04:*:*:*:lts:*:*:*",
        "match_criteria_id": uuid4(),
    }
    with pytest.raises(ValidationError, match="AND"):
        CandidateMatch.model_validate(candidate(platform_conditions=[condition]))
    ok = CandidateMatch.model_validate(
        candidate(
            platform_conditions=[condition],
            path={"configuration_index": 0, "node_index": 0, "configuration_operator": "AND"},
        )
    )
    assert len(ok.platform_conditions) == 1


@pytest.mark.parametrize(
    "cpe",
    [
        "cpe:2.3:a:apache:http_server",
        "cpe:/a:apache:http_server:2.4.49",
        "cpe:2.3:x:apache:http_server:2.4.49:*:*:*:*:*:*:*",
    ],
)
def test_malformed_cpe_rejected(cpe: str) -> None:
    with pytest.raises(ValidationError):
        CandidateMatch.model_validate(candidate(observed_cpe23=cpe))


def test_escaped_colon_in_cpe_component_is_accepted() -> None:
    c = CandidateMatch.model_validate(
        candidate(observed_cpe23=r"cpe:2.3:a:vendor:prod\:uct:1.0:*:*:*:*:*:*:*")
    )
    assert "prod" in c.observed_cpe23
