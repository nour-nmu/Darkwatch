"""What a user can do with websites and scans. The web API and the command line both use this."""

from __future__ import annotations

import os
import secrets
from collections import Counter
from collections.abc import Collection
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Literal
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, selectinload

from darkwatch.contracts import AssessmentReport
from darkwatch.ingest.owner import KnownVersion, is_version, known_technologies
from darkwatch.platform.models import ACTIVE, Organization, PatchedCve, Scan, Website
from darkwatch.platform.scanner_client import ScannerClient
from darkwatch.platform.targets import parse_target

REPORT_VERSION = AssessmentReport.model_fields["contract_version"].default

# There is no login yet: everything belongs to this one organization.
DEMO_ORGANIZATION = UUID("00000000-0000-4000-8000-00000000d001")

# Domains whose owner agreed to be scanned, comma-separated, with their subdomains. They need
# no ownership code. For the demo; set by the deployment, never on the website.
APPROVED_ENV = "DARKWATCH_APPROVED_DOMAINS"

STAGES: tuple[tuple[str, str], ...] = (
    ("permission", "Check permission"),
    ("detect", "Detect technologies"),
    ("cve_data", "Get CVE data"),
    ("match", "Match versions to CVEs"),
    ("assess", "Assess applicability"),
    ("score", "Score and report"),
)


class NotFoundError(LookupError):
    pass


class ConflictError(RuntimeError):
    """The request does not fit the current state. The message is shown to the user."""


def ensure_organization(session: Session) -> None:
    if session.get(Organization, DEMO_ORGANIZATION) is None:
        session.add(Organization(id=DEMO_ORGANIZATION, name="Demo organization"))
        session.commit()


def list_websites(session: Session, org: UUID) -> list[Website]:
    query = (
        select(Website)
        .where(Website.organization_id == org)
        .options(selectinload(Website.scans))
        .order_by(Website.created_at)
    )
    return list(session.scalars(query))


def get_website(session: Session, org: UUID, website_id: UUID) -> Website:
    website = session.get(Website, website_id)
    if website is None or website.organization_id != org:
        raise NotFoundError("website not found")
    return website


def get_scan(session: Session, org: UUID, scan_id: UUID) -> Scan:
    scan = session.get(Scan, scan_id)
    if scan is None or scan.organization_id != org:
        raise NotFoundError("scan not found")
    return scan


def owner_approved(website: Website) -> bool:
    names = (n.strip().lower() for n in os.environ.get(APPROVED_ENV, "").split(","))
    return any(website.host == n or website.host.endswith(f".{n}") for n in names if n)


def is_ready(website: Website) -> bool:
    """May it be scanned? The permission itself (authorized_at) is always needed to add it."""
    return website.verified_at is not None or owner_approved(website)


def add_website(session: Session, org: UUID, address: str, *, authorized: bool) -> Website:
    """Add a website. A lab target is ready to scan; a public one must be verified first."""
    if not authorized:
        raise ConflictError("Confirm that you are allowed to scan this website.")
    target = parse_target(address)
    now = datetime.now(UTC)
    lab = target.kind == "lab"
    website = Website(
        organization_id=org,
        url=target.url,
        host=target.host,
        kind=target.kind,
        created_at=now,
        authorized_at=now,
        verify_token=f"darkwatch-verify-{secrets.token_hex(16)}",
        verified_at=now if lab else None,
        verified_by="lab" if lab else None,
    )
    session.add(website)
    try:
        session.commit()
    except IntegrityError as exc:
        session.rollback()
        raise ConflictError("This website was already added.") from exc
    return website


def verify_website(session: Session, website: Website, scanner: ScannerClient) -> bool:
    """Look for the ownership proof and record the outcome.

    Raises ScannerError if it could not be checked. An earlier outcome then stays.
    """
    if website.kind == "lab":
        return True
    method = scanner.find_proof(website.url, website.verify_token)
    website.verified_by = method
    website.verified_at = datetime.now(UTC) if method else None
    session.commit()
    return method is not None


def delete_website(session: Session, website: Website) -> None:
    """Delete a website with all its scans and reports."""
    # Locked, so the worker cannot start one of these scans between the check and the delete.
    locked = session.scalars(
        select(Scan.status).where(Scan.website_id == website.id).with_for_update()
    )
    if "running" in locked.all():
        session.rollback()
        raise ConflictError("A scan is running. Wait until it has finished.")
    session.delete(website)
    session.commit()


def set_known_version(
    session: Session, website: Website, technology: str, version: str | None
) -> None:
    """Store the version the owner states for one technology, or forget it (None)."""
    versions = {k: v for k, v in website.known_versions.items() if k != technology}
    if version is not None:
        version = version.strip()
        if technology not in known_technologies():
            raise ConflictError(f"{technology} is not a technology we can check.")
        if not is_version(version):
            raise ConflictError("Enter the version as numbers, for example 9.0.65.")
        versions[technology] = version
    website.known_versions = versions
    session.commit()


def known_versions(website: Website) -> list[KnownVersion]:
    names = known_technologies()
    return [
        KnownVersion(technology, *names[technology], version)
        for technology, version in website.known_versions.items()
        if technology in names
    ]


def summarize(report: AssessmentReport) -> dict[str, Any]:
    findings = report.findings
    return {
        "technologies": report.scan.technologies_seen,
        "checked": report.technologies_checked,
        "matched": len(report.items),
        "findings": len(findings),
        "ruled_out": sum(i.ruled_out for i in report.items),
        "patched": sum(i.patched_at is not None for i in report.items if i.finding),
        "known_exploited": sum(i.kev_added is not None for i in findings),
        "levels": dict(Counter(i.finding.priority.level for i in findings if i.finding)),
        "not_checked": len(report.technologies_not_checked),
    }


def _patched(website: Website) -> dict[tuple[str, str], datetime]:
    return {(p.technology, p.cve_id): p.marked_at for p in website.patched}


def store_report(scan: Scan, report: AssessmentReport) -> dict[str, Any]:
    """Keep the report as the engine made it. Only the summary leaves out what is patched."""
    scan.report = report.model_dump(mode="json")
    scan.summary = summarize(report.with_patched(_patched(scan.website)))
    return scan.summary


def _is_current(scan: Scan) -> bool:
    return scan.report is not None and scan.report["contract_version"] == REPORT_VERSION


def read_report(scan: Scan) -> AssessmentReport:
    """The report as it stands today: with what members marked as patched."""
    if scan.report is None:
        raise NotFoundError("this scan has no report")
    if not _is_current(scan):
        raise ConflictError(
            'This result was made with earlier rules. Use "Check CVEs again" to see it with the '
            "rules of today. Nothing is sent to the website."
        )
    return AssessmentReport.model_validate(scan.report).with_patched(_patched(scan.website))


@dataclass(frozen=True)
class Patched:
    technology: str
    cve_id: str
    marked_at: datetime
    seen_again: bool
    """A look at the website after that day still found it, and nobody hid that note."""


def patched_cves(scan: Scan) -> list[Patched]:
    marked = scan.website.patched
    if not marked or not _is_current(scan):
        return []
    report = read_report(scan)
    found = {(i.technology, i.evaluation.cve_id) for i in report.items if i.patched_at}
    looked_at = report.scan.started_at or report.scan.finished_at
    return [
        Patched(
            p.technology,
            p.cve_id,
            p.marked_at,
            seen_again=looked_at > p.marked_at
            and (p.technology, p.cve_id) in found
            and not p.note_hidden,
        )
        for p in marked
    ]


Mark = Literal["patched", "quiet", "open"]


def mark_cves(
    session: Session, scan: Scan, technology: str, cve_ids: Collection[str], mark: Mark
) -> None:
    """Mark findings as already patched, stop the note about them (quiet), or open them again."""
    website = scan.website
    items = read_report(scan).items
    wanted = set(cve_ids)
    listed = {p.cve_id: p for p in website.patched if p.technology == technology}
    if mark == "open":
        for cve_id in wanted & listed.keys():
            website.patched.remove(listed[cve_id])
    elif mark == "quiet":
        for cve_id in wanted & listed.keys():
            listed[cve_id].note_hidden = True
    else:
        found = {i.evaluation.cve_id for i in items if i.finding and i.technology == technology}
        if wanted - found:
            raise ConflictError(f"Not found in {technology}: {', '.join(sorted(wanted - found))}.")
        website.patched += [
            PatchedCve(
                technology=technology,
                cve_id=cve_id,
                organization_id=website.organization_id,
                marked_at=datetime.now(UTC),
                note_hidden=False,
            )
            for cve_id in sorted(wanted - listed.keys())
        ]
    last = next((s for s in website.scans if s.status == "done"), scan)  # the overview counts it
    for affected in {scan, last}:
        if _is_current(affected):
            affected.summary = summarize(read_report(affected))
    try:
        session.commit()
    except IntegrityError as exc:
        session.rollback()
        raise ConflictError("Someone changed this list at the same moment. Try again.") from exc


def queue_recheck(session: Session, scan: Scan) -> Scan:
    """Assess a finished scan again, with today's CVE data and the versions the owner stated.

    It uses the stored detection, so nothing is sent to the website.
    """
    if scan.vers_report is None:
        raise ConflictError("This scan has no result to check again. Scan the website instead.")
    return _queue(session, scan.website, reuses_scan_id=scan.id)


def queue_scan(session: Session, website: Website) -> Scan:
    if not is_ready(website):
        raise ConflictError("Verify that you own this website before scanning it.")
    return _queue(session, website)


def _queue(session: Session, website: Website, reuses_scan_id: UUID | None = None) -> Scan:
    scan = Scan(
        reuses_scan_id=reuses_scan_id,
        organization_id=website.organization_id,
        website_id=website.id,
        status="queued",
        queued_at=datetime.now(UTC),
        log=[],
        warnings=[],
    )
    session.add(scan)
    try:
        session.commit()
    except IntegrityError as exc:  # uq_scan_one_active_per_website
        session.rollback()
        raise ConflictError("A scan of this website is already in progress.") from exc
    return scan


@dataclass(frozen=True)
class Changes:
    """What differs from the website's previous finished scan."""

    since: datetime
    new_cves: list[str]
    gone_cves: list[str]
    versions: list[tuple[str, str | None, str | None]]  # technology, before, now


def _findings(scan: Scan) -> set[str]:
    items = (scan.report or {}).get("items", [])
    patched = _patched(scan.website)
    found = {(i["technology"], i["evaluation"]["cve_id"]) for i in items if i["finding"]}
    return {cve_id for technology, cve_id in found if (technology, cve_id) not in patched}


def _versions(scan: Scan) -> dict[str, str | None]:
    return {t["technology"]: t["version_range"] or t["version"] for t in scan.technologies or []}


def changes(session: Session, scan: Scan) -> Changes | None:
    """None if there is no earlier finished scan to compare with."""
    before = session.scalar(
        select(Scan)
        .where(
            Scan.website_id == scan.website_id,
            Scan.status == "done",
            Scan.queued_at < scan.queued_at,
        )
        .order_by(Scan.queued_at.desc())
        .limit(1)
    )
    if before is None or scan.report is None:
        return None
    old, new = _findings(before), _findings(scan)
    was, now = _versions(before), _versions(scan)
    return Changes(
        since=before.queued_at,
        new_cves=sorted(new - old),
        gone_cves=sorted(old - new),
        versions=[
            (name, was.get(name), now.get(name))
            for name in sorted(was.keys() | now.keys())
            if (name in was, was.get(name)) != (name in now, now.get(name))
        ],
    )


def is_active(scan: Scan) -> bool:
    return scan.status in ACTIVE
