"""Strict reader for the Vers report format (schema 1.0, Vers 3.x).

These models describe the *input* we accept from Vers. They are deliberately
separate from the Dark Watch contracts: if Vers changes its format, only this
file and the mapping in ingest.py change.

Unknown keys are ignored so a newer Vers can add fields without breaking
ingest, but every field we do use is type-checked. A Vers report is untrusted
input: it is produced by tools that parse responses from the scanned target.
"""

from __future__ import annotations

from typing import Annotated, Literal

from pydantic import AwareDatetime, BaseModel, BeforeValidator, ConfigDict, Field, StringConstraints

from darkwatch.contracts.common import ConfidenceLevel

MAX_REPORT_BYTES = 20 * 1024 * 1024
MAX_TECHNOLOGIES = 2000
MAX_EVIDENCE_PER_TECHNOLOGY = 50
MAX_TEXT = 2000


def _clip(value: object) -> object:
    return value[:MAX_TEXT] if isinstance(value, str) else value


# Long free text (banners, page snippets) is cut, not rejected.
Clipped = Annotated[str, BeforeValidator(_clip)]


Name = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=200)]


class _VersModel(BaseModel):
    model_config = ConfigDict(extra="ignore", frozen=True)


class VersEvidence(_VersModel):
    type: str = Field(min_length=1, max_length=100)
    location: Clipped = ""
    value: Clipped = ""
    url: Clipped = ""


class VersCpe(_VersModel):
    type: str = ""
    vendor: str = ""
    product: str = ""
    cpe23: str = ""
    ready: bool
    reason: str = ""


class VersTechnology(_VersModel):
    category: str = ""
    technology: Name
    vendor: str = ""
    product: str = ""
    version: str = Field(max_length=200)
    version_type: Literal["Exact", "Major", "Range", "Unknown"]
    version_confidence: ConfidenceLevel
    detection_confidence: ConfidenceLevel
    range: str = ""
    observed_versions: list[str] = []
    sources: list[str] = []
    evidence: list[VersEvidence] = []
    conflict: bool = False
    conflict_detail: Clipped = ""
    conflict_versions: list[str] = []
    cpe: VersCpe


class VersVulnerability(_VersModel):
    """A vulnerability hint from Retire.js / WPScan / CMS scanners. Not a finding."""

    technology: Name
    version: str = ""
    version_type: str = ""
    source: str = ""
    vulnerability_ids: list[str] = []
    detail: Clipped = ""
    evidence_url: Clipped = ""
    observed_at: AwareDatetime | None = None


class VersReport(_VersModel):
    schema_version: Literal["1.0"]
    tool: Literal["vers"]
    version: str = Field(min_length=1, max_length=50)
    generated_at: AwareDatetime
    started_at: AwareDatetime | None = None
    finished_at: AwareDatetime
    target: str
    host: str = Field(min_length=1, max_length=253)
    mode: Literal["passive", "standard", "deep"]
    waf_detected: bool = False
    # Technologies are validated one by one in ingest.py, so a single bad entry
    # is reported instead of rejecting the whole report.
    technologies: list[dict[str, object]] = Field(max_length=MAX_TECHNOLOGIES)
    cve_ready: list[dict[str, object]] = []
    vulnerabilities: list[dict[str, object]] = []
