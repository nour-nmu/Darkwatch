from __future__ import annotations

import pytest
from pydantic import ValidationError

from darkwatch.contracts import Remediation, VulnerabilityFinding
from tests.contracts.factories import finding


def test_valid_finding_without_cvss() -> None:
    f = VulnerabilityFinding.model_validate(finding())
    assert f.cvss is None
    assert f.risk.formula_version == 1


def test_risk_score_needs_factor_breakdown() -> None:
    with pytest.raises(ValidationError):
        VulnerabilityFinding.model_validate(
            finding(risk={"score": 50, "band": "medium", "formula_version": 1, "factors": []})
        )


@pytest.mark.parametrize("score", [-1, 100.1])
def test_risk_score_range(score: float) -> None:
    with pytest.raises(ValidationError):
        VulnerabilityFinding.model_validate(
            finding(
                risk={
                    "score": score,
                    "band": "low",
                    "formula_version": 1,
                    "factors": [{"name": "x", "value": 1}],
                }
            )
        )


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
