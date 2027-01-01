from __future__ import annotations

import pytest
from pydantic import ValidationError

from darkwatch.contracts import Remediation, VulnerabilityFinding
from tests.contracts.factories import finding


def test_valid_finding_without_cvss() -> None:
    f = VulnerabilityFinding.model_validate(finding())
    assert f.cvss is None
    assert f.priority.rules_version == 3


@pytest.mark.parametrize("change", [{"level": "informational"}, {"because": ""}])
def test_priority_needs_a_known_level_and_a_reason(change: dict[str, str]) -> None:
    with pytest.raises(ValidationError):
        VulnerabilityFinding.model_validate(finding(priority=finding()["priority"] | change))


def test_cvss_base_score_range() -> None:
    cvss = {
        "version": "3.1",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "base_score": 11.0,
        "source": "nvd@nist.gov",
        "source_type": "Primary",
    }
    with pytest.raises(ValidationError):
        VulnerabilityFinding.model_validate(finding(cvss=cvss))


def test_upgrade_remediation_needs_nvd_bound() -> None:
    with pytest.raises(ValidationError, match="versionEndExcluding"):
        Remediation(kind="upgrade_beyond_affected_range")
    ok = Remediation(kind="upgrade_beyond_affected_range", first_unaffected_version="2.4.51")
    assert ok.first_unaffected_version == "2.4.51"


def test_advisory_remediation_needs_url() -> None:
    with pytest.raises(ValidationError, match="URL"):
        Remediation(kind="vendor_advisory")
    ok = Remediation.model_validate(
        {"kind": "patch", "url": "https://httpd.apache.org/security/vulnerabilities_24.html"}
    )
    assert ok.url is not None
