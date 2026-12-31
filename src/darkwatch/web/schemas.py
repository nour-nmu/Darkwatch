"""What the web API returns. frontend/src/api/schema.ts is generated from these."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal, Self
from uuid import UUID

from pydantic import BaseModel

from darkwatch.contracts import TechnologyObservation
from darkwatch.platform.models import Scan, Website
from darkwatch.platform.service import Changes, Mark, Patched, is_ready
from darkwatch.scanner.ownership import DNS_LABEL, FILE_PATH

ScanStatus = Literal["queued", "running", "done", "failed"]


class NewWebsite(BaseModel):
    url: str
    authorized: bool = False


class KnownVersion(BaseModel):
    technology: str
    version: str | None  # None forgets it


class MarkCves(BaseModel):
    technology: str
    cve_ids: list[str]
    mark: Mark


class PatchedOut(BaseModel):
    technology: str
    cve_id: str
    marked_at: datetime
    seen_again: bool

    @classmethod
    def of(cls, patched: Patched) -> Self:
        return cls.model_validate(patched, from_attributes=True)


class VersionChange(BaseModel):
    technology: str
    before: str | None
    now: str | None


class ChangesOut(BaseModel):
    since: datetime
    new_cves: list[str]
    gone_cves: list[str]
    versions: list[VersionChange]

    @classmethod
    def of(cls, changes: Changes) -> Self:
        versions = [
            VersionChange(technology=name, before=before, now=now)
            for name, before, now in changes.versions
        ]
        return cls(
            since=changes.since,
            new_cves=changes.new_cves,
            gone_cves=changes.gone_cves,
            versions=versions,
        )


class Choice(BaseModel):
    key: str
    label: str


class Meta(BaseModel):
    """Texts and names that belong to the engine, so the website does not repeat them."""

    stages: list[Choice]
    states: list[Choice]
    levels: list[Choice]  # most serious first
    coverage_reasons: dict[str, str]
    lab_targets: list[Choice]
    technologies: list[str]  # the ones the owner can state a version for


class Status(BaseModel):
    worker: bool
    scanner: bool
    cves: int
    kb_as_of: datetime | None


class ScanSummary(BaseModel):
    technologies: int
    checked: int | None = None  # compared with CVE data; scans before this field: unknown
    matched: int
    findings: int
    ruled_out: int
    patched: int = 0
    known_exploited: int
    levels: dict[str, int]  # of the CVSS scores, see Meta.levels
    not_checked: int


class LogEntry(BaseModel):
    at: datetime
    stage: str | None
    text: str


class ScanOut(BaseModel):
    id: UUID
    website_id: UUID
    status: ScanStatus
    stage: str | None
    error: str | None
    queued_at: datetime
    started_at: datetime | None
    finished_at: datetime | None
    summary: ScanSummary | None

    @classmethod
    def of(cls, scan: Scan, **extra: Any) -> Self:
        return cls.model_validate({**_columns(scan, cls), **extra})


class ScanDetail(ScanOut):
    url: str
    known_versions: dict[str, str]
    log: list[LogEntry]
    warnings: list[str]
    technologies: list[TechnologyObservation] | None
    patched: list[PatchedOut]


class Verification(BaseModel):
    """What a public website must show to prove who owns it. Either one is enough."""

    token: str
    file_url: str
    dns_name: str


class WebsiteOut(BaseModel):
    id: UUID
    url: str
    host: str
    kind: Literal["public", "lab"]
    created_at: datetime
    verified_at: datetime | None
    ready: bool  # may be scanned now
    verified_by: str | None
    verification: Verification
    scans: list[ScanOut]

    @classmethod
    def of(cls, website: Website) -> WebsiteOut:
        scheme, _, rest = website.url.partition("://")
        return cls.model_validate(
            {
                **_columns(website, cls),
                "ready": is_ready(website),
                "verification": Verification(
                    token=website.verify_token,
                    file_url=f"{scheme}://{rest.split('/')[0]}{FILE_PATH}",
                    dns_name=f"{DNS_LABEL}.{website.host}",
                ),
                "scans": [ScanOut.of(s) for s in website.scans],
            }
        )


def _columns(row: Scan | Website, model: type[BaseModel]) -> dict[str, Any]:
    names = row.__table__.columns.keys() & model.model_fields.keys()
    return {name: getattr(row, name) for name in names}
