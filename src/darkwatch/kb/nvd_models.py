"""Models for the parts of the NVD CVE API 2.0 response that we use.

Reference: https://nvd.nist.gov/developers/vulnerabilities
Unknown keys are ignored (NVD adds fields over time), but every field we read
is validated. The complete CVE object is also kept as raw JSON in the
knowledge base, so nothing is lost if we need another field later.
"""

from __future__ import annotations

from datetime import date, datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator


class _Nvd(BaseModel):
    model_config = ConfigDict(extra="ignore", frozen=True, populate_by_name=True)


class LangString(_Nvd):
    lang: str
    value: str


class CpeMatch(_Nvd):
    vulnerable: bool
    criteria: str
    match_criteria_id: str = Field(alias="matchCriteriaId")
    version_start_including: str | None = Field(default=None, alias="versionStartIncluding")
    version_start_excluding: str | None = Field(default=None, alias="versionStartExcluding")
    version_end_including: str | None = Field(default=None, alias="versionEndIncluding")
    version_end_excluding: str | None = Field(default=None, alias="versionEndExcluding")


class Node(_Nvd):
    operator: Literal["AND", "OR"]
    negate: bool = False
    cpe_match: list[CpeMatch] = Field(default=[], alias="cpeMatch")


class Configuration(_Nvd):
    operator: Literal["AND", "OR"] | None = None
    negate: bool = False
    nodes: list[Node]


class CvssData(_Nvd):
    version: str
    vector_string: str = Field(alias="vectorString")
    base_score: float = Field(alias="baseScore", ge=0, le=10)
    base_severity: str | None = Field(default=None, alias="baseSeverity")


class CvssMetric(_Nvd):
    source: str
    type: Literal["Primary", "Secondary"]
    cvss_data: CvssData = Field(alias="cvssData")
    # In v2 metrics the severity sits outside cvssData.
    base_severity: str | None = Field(default=None, alias="baseSeverity")
    exploitability_score: float | None = Field(default=None, alias="exploitabilityScore")
    impact_score: float | None = Field(default=None, alias="impactScore")


class Metrics(_Nvd):
    cvss_v40: list[CvssMetric] = Field(default=[], alias="cvssMetricV40")
    cvss_v31: list[CvssMetric] = Field(default=[], alias="cvssMetricV31")
    cvss_v30: list[CvssMetric] = Field(default=[], alias="cvssMetricV30")
    cvss_v2: list[CvssMetric] = Field(default=[], alias="cvssMetricV2")

    def all(self) -> list[CvssMetric]:
        """Every score once. NVD sometimes repeats one."""
        unique: dict[tuple[str, ...], CvssMetric] = {}
        for m in (*self.cvss_v40, *self.cvss_v31, *self.cvss_v30, *self.cvss_v2):
            key = (m.source, m.type, m.cvss_data.version, m.cvss_data.vector_string)
            unique.setdefault(key, m)
        return list(unique.values())


class Weakness(_Nvd):
    source: str
    type: str
    description: list[LangString]


class Reference(_Nvd):
    url: str
    source: str | None = None
    tags: list[str] = []


class Cve(_Nvd):
    id: str = Field(pattern=r"^CVE-\d{4}-\d{4,}$")
    source_identifier: str | None = Field(default=None, alias="sourceIdentifier")
    published: datetime
    last_modified: datetime = Field(alias="lastModified")
    vuln_status: str = Field(alias="vulnStatus")
    descriptions: list[LangString] = []
    metrics: Metrics = Metrics()
    weaknesses: list[Weakness] = []
    configurations: list[Configuration] = []
    references: list[Reference] = []
    cisa_exploit_add: date | None = Field(default=None, alias="cisaExploitAdd")
    cisa_action_due: date | None = Field(default=None, alias="cisaActionDue")
    cisa_required_action: str | None = Field(default=None, alias="cisaRequiredAction")
    cisa_vulnerability_name: str | None = Field(default=None, alias="cisaVulnerabilityName")

    @field_validator("references")
    @classmethod
    def _each_link_once(cls, references: list[Reference]) -> list[Reference]:
        """NVD repeats a link for every publisher that names it. Keep the first, with all tags."""
        unique: dict[str, Reference] = {}
        for r in references:
            first = unique.get(r.url, r)
            tags = list(dict.fromkeys([*first.tags, *r.tags]))
            unique[r.url] = first.model_copy(update={"tags": tags})
        return list(unique.values())

    def description_en(self) -> str:
        for d in self.descriptions:
            if d.lang == "en":
                return d.value
        return self.descriptions[0].value if self.descriptions else ""


class CveApiResponse(_Nvd):
    results_per_page: int = Field(alias="resultsPerPage", ge=0)
    start_index: int = Field(alias="startIndex", ge=0)
    total_results: int = Field(alias="totalResults", ge=0)
    timestamp: datetime
    vulnerabilities: list[dict[str, Any]]


def parse_cve(raw_cve: dict[str, Any]) -> Cve:
    """Validate one CVE object (the value of vulnerabilities[i]['cve'])."""
    return Cve.model_validate(raw_cve)
