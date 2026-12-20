from __future__ import annotations

import pytest
from pydantic import ValidationError

from darkwatch.kb.nvd_models import parse_cve
from tests.kb.conftest import ALL_FIXTURE_IDS, load_raw_cve


@pytest.mark.parametrize("cve_id", ALL_FIXTURE_IDS)
def test_real_nvd_records_parse(cve_id: str) -> None:
    cve = parse_cve(load_raw_cve(cve_id))
    assert cve.id == cve_id
    assert cve.configurations
    assert cve.description_en()


def test_heartbleed_has_and_configurations_with_platform_criteria() -> None:
    cve = parse_cve(load_raw_cve("CVE-2014-0160"))
    and_configs = [c for c in cve.configurations if c.operator == "AND"]
    assert and_configs
    platform = [m for n in and_configs[0].nodes for m in n.cpe_match if not m.vulnerable]
    assert platform, "AND configurations carry non-vulnerable platform criteria"


def test_heartbleed_openssl_range_and_kev() -> None:
    cve = parse_cve(load_raw_cve("CVE-2014-0160"))
    openssl = [
        m
        for c in cve.configurations
        for n in c.nodes
        for m in n.cpe_match
        if m.criteria.startswith("cpe:2.3:a:openssl:openssl:")
    ]
    assert any(
        m.version_start_including == "1.0.1" and m.version_end_excluding == "1.0.1g"
        for m in openssl
    )
    assert cve.cisa_exploit_add is not None


def test_cvss_v2_severity_outside_cvss_data() -> None:
    cve = parse_cve(load_raw_cve("CVE-2014-0160"))
    v2 = cve.metrics.cvss_v2[0]
    assert v2.cvss_data.base_severity is None
    assert v2.base_severity == "MEDIUM"


def test_bad_cve_id_rejected() -> None:
    raw = load_raw_cve("CVE-2021-41773")
    raw["id"] = "CVE-21-1"
    with pytest.raises(ValidationError):
        parse_cve(raw)
