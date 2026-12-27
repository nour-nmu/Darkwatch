"""What a user can do with websites and scans. The web API and the command line both use this."""

from __future__ import annotations

import os
import secrets
from datetime import UTC, datetime
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, selectinload

from darkwatch.platform.models import ACTIVE, Organization, Scan, Website
from darkwatch.platform.scanner_client import ScannerClient
from darkwatch.platform.targets import parse_target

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


def queue_scan(session: Session, website: Website) -> Scan:
    if not is_ready(website):
        raise ConflictError("Verify that you own this website before scanning it.")
    scan = Scan(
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


def is_active(scan: Scan) -> bool:
    return scan.status in ACTIVE
