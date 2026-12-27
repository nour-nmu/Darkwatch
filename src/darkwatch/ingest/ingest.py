"""Turn a Vers report into TechnologyObservations, CoverageEntries and scanner leads.

Rules:

- Tenant, asset and scan IDs come from the ScanContext (the scan job), never
  from the report.
- The report's host must match the host the job was authorized for, otherwise
  the whole report is rejected.
- Every technology becomes an observation. Those that are not CPE-ready also
  get a CoverageEntry with Vers's reason, so nothing disappears silently.
- An entry that cannot be read becomes an `ingest_rejected` CoverageEntry; one
  bad entry never discards the rest of the report.
- Versions are copied as observed. "Unknown" becomes None; nothing is guessed.
- Retire.js / WPScan vulnerability IDs are kept as scanner leads for CAVIE to
  cross-check later. They are never findings by themselves.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from darkwatch.contracts import CoverageEntry, TechnologyObservation
from darkwatch.contracts.common import CveId
from darkwatch.ingest.vers_report import (
    MAX_EVIDENCE_PER_TECHNOLOGY,
    MAX_REPORT_BYTES,
    VersReport,
    VersTechnology,
    VersVulnerability,
)

_CVE = re.compile(r"^CVE-\d{4}-\d{4,}$")


class IngestError(Exception):
    """The report as a whole cannot be accepted."""


@dataclass(frozen=True)
class ScanContext:
    """What the scan job knows. These values are trusted; the report is not."""

    organization_id: UUID
    asset_id: UUID
    scan_id: UUID
    authorized_host: str


class ScannerLead(BaseModel):
    """A vulnerability ID reported by a scanner (Retire.js, WPScan, ...).

    Used by CAVIE as possible supporting evidence. Never a finding on its own.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    organization_id: UUID
    scan_id: UUID
    technology: str
    version: str | None
    source: str
    cve_ids: tuple[CveId, ...] = ()
    other_ids: tuple[str, ...] = Field(default=(), description="GHSA, EDB, ... ids.")
    detail: str = ""
    evidence_url: str = ""


@dataclass
class IngestResult:
    report: VersReport
    observations: list[TechnologyObservation] = field(default_factory=list)
    coverage: list[CoverageEntry] = field(default_factory=list)
    scanner_leads: list[ScannerLead] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    @property
    def cve_ready(self) -> list[TechnologyObservation]:
        return [o for o in self.observations if o.cpe.ready]


def _normalize_host(host: str) -> str:
    return host.strip().rstrip(".").lower()


def _short_error(exc: ValidationError) -> str:
    parts = []
    for err in exc.errors()[:3]:
        loc = ".".join(str(p) for p in err["loc"]) or "entry"
        parts.append(f"{loc}: {err['msg']}")
    return "; ".join(parts)[:500]


def parse_report(raw: bytes | str) -> VersReport:
    """Parse and validate the report envelope. Raises IngestError."""
    data = raw.encode("utf-8") if isinstance(raw, str) else raw
    if len(data) > MAX_REPORT_BYTES:
        raise IngestError(f"report is larger than {MAX_REPORT_BYTES} bytes")
    try:
        decoded = json.loads(data)
    except (ValueError, RecursionError) as exc:  # also huge integers and absurd nesting
        raise IngestError(f"report is not valid JSON: {exc}") from exc
    if not isinstance(decoded, dict):
        raise IngestError("report must be a JSON object")
    try:
        return VersReport.model_validate(decoded)
    except ValidationError as exc:
        raise IngestError(f"not a Vers 1.0 report: {_short_error(exc)}") from exc


def _observation(
    tech: VersTechnology, report: VersReport, ctx: ScanContext
) -> TechnologyObservation:
    vt = tech.version_type
    cpe = tech.cpe
    return TechnologyObservation.model_validate(
        {
            "observation_id": uuid4(),
            "organization_id": ctx.organization_id,
            "asset_id": ctx.asset_id,
            "scan_id": ctx.scan_id,
            "technology": tech.technology,
            "category": tech.category,
            "version": None if vt == "Unknown" else tech.version,
            "version_range": (tech.range or tech.version) if vt == "Range" else None,
            "version_type": vt,
            "version_confidence": tech.version_confidence,
            "detection_confidence": tech.detection_confidence,
            "conflict": tech.conflict,
            "conflict_versions": tech.conflict_versions,
            "cpe": {
                "ready": cpe.ready,
                "reason": cpe.reason,
                "cpe23": cpe.cpe23 or None,
                "vendor": cpe.vendor or None,
                "product": cpe.product or None,
            },
            "evidence": [e.model_dump() for e in tech.evidence[:MAX_EVIDENCE_PER_TECHNOLOGY]],
            "sources": tech.sources,
            "source_tool_version": report.version,
            "source_schema_version": report.schema_version,
            "observed_at": report.finished_at,
        }
    )


def ingest_report(
    raw: bytes | str, ctx: ScanContext, *, now: datetime | None = None
) -> IngestResult:
    """Validate a Vers report and map it to Dark Watch contracts."""
    now = now or datetime.now(UTC)
    report = parse_report(raw)

    if _normalize_host(report.host) != _normalize_host(ctx.authorized_host):
        raise IngestError(
            f"report host {report.host!r} does not match the authorized host "
            f"{ctx.authorized_host!r}"
        )

    result = IngestResult(report=report)
    seen: set[str] = set()

    def reject(name: str, detail: str) -> None:
        result.coverage.append(
            CoverageEntry(
                observation_id=None,
                organization_id=ctx.organization_id,
                scan_id=ctx.scan_id,
                technology=name.strip() or "(unnamed entry)",
                reason="ingest_rejected",
                detail=detail,
                recorded_at=now,
            )
        )

    for index, entry in enumerate(report.technologies):
        raw_name = entry.get("technology")
        name = str(raw_name)[:200] if isinstance(raw_name, str) else f"technologies[{index}]"
        try:
            tech = VersTechnology.model_validate(entry)
        except ValidationError as exc:
            reject(name, _short_error(exc))
            continue

        key = tech.technology.casefold()
        if key in seen:
            reject(tech.technology, "duplicate technology entry in report; first one kept")
            continue
        seen.add(key)

        try:
            obs = _observation(tech, report, ctx)
        except ValidationError as exc:
            # Vers produced something inconsistent, e.g. cpe.ready with a CPE
            # whose version differs from the observed one. Do not match it.
            reject(tech.technology, _short_error(exc))
            continue

        result.observations.append(obs)
        if not obs.cpe.ready:
            result.coverage.append(
                CoverageEntry(
                    observation_id=obs.observation_id,
                    organization_id=ctx.organization_id,
                    scan_id=ctx.scan_id,
                    technology=obs.technology,
                    version=obs.version_range or obs.version,
                    reason=obs.cpe.reason,
                    detail=tech.conflict_detail if obs.conflict else "",
                    recorded_at=now,
                )
            )

    _check_cve_ready_list(report, result)
    _collect_leads(report, ctx, result)
    return result


def _check_cve_ready_list(report: VersReport, result: IngestResult) -> None:
    """Vers writes its own cve_ready list; it should agree with cpe.ready."""
    listed = {
        str(e.get("technology", "")).casefold() for e in report.cve_ready if isinstance(e, dict)
    }
    ours = {o.technology.casefold() for o in result.cve_ready}
    if listed != ours:
        only_listed, only_ours = sorted(listed - ours), sorted(ours - listed)
        result.warnings.append(
            "Vers cve_ready list differs from technologies marked cpe.ready: "
            f"only in cve_ready={only_listed}, only in technologies={only_ours}"
        )


def _collect_leads(report: VersReport, ctx: ScanContext, result: IngestResult) -> None:
    for index, entry in enumerate(report.vulnerabilities):
        try:
            vuln = VersVulnerability.model_validate(entry)
        except ValidationError as exc:
            result.warnings.append(f"vulnerabilities[{index}] ignored: {_short_error(exc)}")
            continue
        ids = [i.strip() for i in vuln.vulnerability_ids if i.strip()]
        version = vuln.version if vuln.version and vuln.version != "Unknown" else None
        result.scanner_leads.append(
            ScannerLead(
                organization_id=ctx.organization_id,
                scan_id=ctx.scan_id,
                technology=vuln.technology,
                version=version,
                source=vuln.source.strip() or "unknown",
                cve_ids=tuple(i for i in ids if _CVE.match(i)),
                other_ids=tuple(i for i in ids if not _CVE.match(i))[:50],
                detail=vuln.detail,
                evidence_url=vuln.evidence_url,
            )
        )
