"""The worker: takes queued scans from the database, one at a time, and runs the pipeline.

    permission -> detect (scanner) -> cve_data (live NVD) -> match -> assess -> score

PostgreSQL is the queue, so there is no second system to run. An advisory lock makes
sure that only one worker is active. That also makes recovery simple: when a
worker starts, a scan still marked "running" was interrupted. It is marked failed, not
repeated, because a scan sends traffic and only the user may start one.

Between scans it keeps the CVE data of the catalog products current.
"""

from __future__ import annotations

import json
import logging
import time
from collections import Counter
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from functools import cache
from typing import Any
from uuid import UUID

import httpx
from sqlalchemy import Connection, Engine, select, text, update
from sqlalchemy.orm import Session, sessionmaker

from darkwatch.config import nvd_settings
from darkwatch.contracts import AssessmentReport
from darkwatch.ingest import IngestError, ScanContext, apply_known_versions, ingest_report
from darkwatch.kb import cve_program_sync
from darkwatch.kb.catalog import MVP_CATALOG, get_product
from darkwatch.kb.db import freeze
from darkwatch.kb.nvd_client import NvdClient, NvdError, RateLimiter
from darkwatch.kb.on_demand import ClientFactory, fetch_missing_products
from darkwatch.kb.runs import complete_until
from darkwatch.kb.source import LocalKbSource
from darkwatch.kb.sync import MAX_REREADS, sync_products
from darkwatch.pipeline import run_pipeline
from darkwatch.platform.models import Scan, Website
from darkwatch.platform.scanner_client import ScannerClient, ScannerError
from darkwatch.platform.service import known_versions, owner_approved, verify_website
from darkwatch.reporting import build_report

log = logging.getLogger(__name__)

PROOF_MAX_AGE = timedelta(days=7)
REFRESH_AFTER = timedelta(days=1)
RETRY_AFTER_S = 3600.0
CHECK_EVERY_S = 60.0
OLD_DATA = timedelta(days=7)
_NEVER = datetime.min.replace(tzinfo=UTC)
_LOCK = 0x4441524B  # "DARK"


@cache
def _rate_limiter(keyed: bool) -> RateLimiter:
    """One for the whole process: NVD counts requests per address, not per client."""
    return RateLimiter.for_nvd(keyed)


def _live_client() -> NvdClient:
    """An NVD client for use while someone waits: it gives up sooner than a sync."""
    nvd = nvd_settings()
    return NvdClient(
        rate_limiter=_rate_limiter(nvd.keyed),
        api_key=nvd.api_key,
        key_added_by_proxy=nvd.key_added_by_proxy,
        max_attempts=2,
        backoff_min=3,
        backoff_max=6,
        timeout=30,
    )


@contextmanager
def only_worker(engine: Engine) -> Iterator[Connection | None]:
    """Hold the worker lock, as long as the connection lives. None if another worker has it."""
    with engine.connect() as conn:
        got = bool(conn.scalar(text("SELECT pg_try_advisory_lock(:k)"), {"k": _LOCK}))
        conn.commit()  # keep the lock (it belongs to the session), not a transaction
        try:
            yield conn if got else None
        finally:
            if got and not conn.invalidated:
                conn.execute(text("SELECT pg_advisory_unlock(:k)"), {"k": _LOCK})


def worker_is_running(session: Session) -> bool:
    # Only looks: taking the lock, even for a moment, could stop a worker that is starting.
    query = text(
        "SELECT EXISTS (SELECT FROM pg_locks WHERE locktype = 'advisory' AND granted "
        "AND classid = 0 AND objid = :k AND objsubid = 1 "
        "AND database = (SELECT oid FROM pg_database WHERE datname = current_database()))"
    )
    return bool(session.scalar(query, {"k": _LOCK}))


def _age_warning(kb: LocalKbSource) -> str | None:
    if kb.as_of is None:
        unknown = "The age of the CVE data is not known, so newer CVEs may be missing."
        return unknown if kb.covered else None  # without data, everything is "not checked"
    if datetime.now(UTC) - kb.as_of > OLD_DATA:
        return f"The CVE data was last updated on {kb.as_of:%Y-%m-%d}, so newer CVEs are missing."
    return None


def summarize(report: AssessmentReport) -> dict[str, Any]:
    findings = [i.finding for i in report.items if i.finding]
    return {
        "technologies": report.scan.technologies_seen,
        "checked": report.technologies_checked,
        "matched": len(report.items),
        "findings": len(findings),
        "ruled_out": len(report.items) - len(findings),
        "known_exploited": sum(i.kev_added is not None for i in report.items if i.finding),
        "cvss": dict(
            Counter(((f.cvss and f.cvss.severity) or "not scored").lower() for f in findings)
        ),
        "bands": dict(Counter(f.risk.band for f in findings)),
        "not_checked": len(report.technologies_not_checked),
    }


class Worker:
    def __init__(
        self,
        sessions: sessionmaker[Session],
        scanner: ScannerClient,
        nvd_client: ClientFactory = _live_client,
        lock: Connection | None = None,
        update_cve_program: Callable[[Session, httpx.Client], list[str]] = cve_program_sync.update,
    ) -> None:
        """`lock`: the connection from only_worker. The worker stops when it is lost."""
        self._sessions = sessions
        self._scanner = scanner
        self._nvd_client = nvd_client
        self._lock = lock
        self._update_cve_program = update_cve_program
        self._check_at = 0.0
        self._retry_at: dict[str, float] = {}  # catalog products whose last refresh failed

    def _check_lock(self) -> None:
        """Raises if the lock is lost, for example after a database restart.

        Another worker may be running then, and both would scan the same websites.
        """
        if self._lock is not None:
            self._lock.execute(text("SELECT 1"))
            self._lock.rollback()

    def fail_interrupted(self) -> None:
        with self._sessions() as session:
            session.execute(
                update(Scan)
                .where(Scan.status == "running")
                .values(
                    status="failed",
                    error="The scan was interrupted. Start it again.",
                    finished_at=datetime.now(UTC),
                )
            )
            session.commit()

    def run_next(self) -> bool:
        """Run the oldest queued scan. Returns False if there is none."""
        with self._sessions() as session:
            scan = session.scalar(
                select(Scan)
                .where(Scan.status == "queued")
                .order_by(Scan.queued_at)
                .limit(1)
                .with_for_update()  # see delete_website
            )
            if scan is None:
                return False
            scan.status = "running"
            scan.started_at = datetime.now(UTC)
            session.commit()
            scan_id = scan.id
            try:
                self._run(session, scan)
                scan.status = "done"
            except (ScannerError, IngestError) as exc:
                self._fail(session, scan_id, str(exc))
            except Exception:
                log.exception("scan %s failed", scan_id)
                self._fail(session, scan_id, "Something went wrong. The worker log has details.")
            else:
                scan.finished_at = datetime.now(UTC)
                session.commit()
        return True

    @staticmethod
    def _fail(session: Session, scan_id: UUID, error: str) -> None:
        session.rollback()
        session.execute(
            update(Scan)
            .where(Scan.id == scan_id)
            .values(status="failed", error=error, finished_at=datetime.now(UTC))
        )
        session.commit()

    def _check_permission(self, session: Session, website: Website) -> str:
        """Say why the website may be scanned. Raises ScannerError if it may not."""
        if website.kind == "lab":
            return "Lab target, allowed"
        if owner_approved(website):
            return "On the list of approved domains"
        proven = website.verified_at
        if proven is None or datetime.now(UTC) - proven > PROOF_MAX_AGE:
            verify_website(session, website, self._scanner)
        if website.verified_at is None:
            raise ScannerError("The ownership proof is no longer there. Verify the website again.")
        return "Ownership and permission checked"

    def _run(self, session: Session, scan: Scan) -> None:
        website = scan.website

        def note(message: str) -> None:
            self._check_lock()
            entry = {"at": datetime.now(UTC).isoformat(), "stage": scan.stage, "text": message}
            scan.log = [*scan.log, entry]  # a new list, so SQLAlchemy sees the change
            session.commit()

        def enter(stage: str) -> None:
            scan.stage = stage
            session.commit()

        earlier = session.get(Scan, scan.reuses_scan_id) if scan.reuses_scan_id else None
        if earlier is not None and earlier.vers_report is not None:
            enter("detect")
            note("Nothing is sent to the website: the technologies of an earlier scan are used")
            vers_report, warnings = earlier.vers_report, list(earlier.scanner_warnings)
        else:
            enter("permission")
            note(self._check_permission(session, website))

            enter("detect")
            result = self._scanner.scan(
                url=website.url,
                host=website.host,
                website_id=website.id,
                verified_at=website.verified_at or website.authorized_at,
                on_stage=note,
            )
            vers_report, warnings = result.report, result.warnings
        context = ScanContext(scan.organization_id, website.id, scan.id, website.host)
        ingest = apply_known_versions(
            ingest_report(json.dumps(vers_report), context), known_versions(website), context
        )
        scan.vers_report, scan.scanner_warnings = vers_report, warnings
        scan.warnings = [*warnings, *ingest.warnings]
        scan.technologies = [o.model_dump(mode="json") for o in ingest.observations]
        found, usable = len(ingest.observations), len(ingest.cve_ready)
        note(f"{found} technologies found, {usable} with a version that can be checked")

        enter("cve_data")
        with httpx.Client(timeout=30) as http:
            scan.warnings = [*scan.warnings, *self._update_cve_program(session, http)]
        fetched = fetch_missing_products(self._sessions, self._nvd_client, ingest.observations)
        scan.warnings = [*scan.warnings, *fetched.warnings]
        for vendor, product in sorted(fetched.available):
            note(f"{vendor}:{product} read from the NVD API")

        with self._sessions() as kb_session:  # `session` commits at every step
            freeze(kb_session)
            kb = LocalKbSource(kb_session, on_demand=fetched.available)
            if warning := _age_warning(kb):
                scan.warnings = [*scan.warnings, warning]
            pipeline = run_pipeline(ingest, kb, on_step=enter)
            report = build_report(pipeline, kb, context)
        scan.report = report.model_dump(mode="json")
        scan.summary = summarize(report)
        note(f"{scan.summary['matched']} CVEs matched, {scan.summary['ruled_out']} ruled out")

    def refresh_next(self) -> bool:
        """Read the catalog product with the oldest CVE data again. Returns False if none is due.

        One product at a time, so that a new scan waits seconds, not for the whole catalog.
        Always a full read: it is small, and only that notices CVEs that NVD has rejected.
        """
        clock = time.monotonic()
        if clock < self._check_at:
            return False
        with self._sessions() as session:
            read_at = complete_until(session, snapshots=True)
        now = datetime.now(UTC)
        waiting = {key for key, retry_at in self._retry_at.items() if clock < retry_at}
        ages = {p.key: now - (read_at.get(p.key) or _NEVER) for p in MVP_CATALOG}
        due = {k: age for k, age in ages.items() if age > REFRESH_AFTER and k not in waiting}
        if not due:
            self._check_at = clock + CHECK_EVERY_S
            return False
        key = max(due, key=lambda k: due[k])
        try:
            with self._nvd_client() as client:
                sync_products(self._sessions, client, [get_product(key)], max_rereads=MAX_REREADS)
            log.info("CVE data for %s is up to date", key)
        except Exception as exc:  # a scan with older data is better than no worker
            expected = isinstance(exc, NvdError | httpx.HTTPError)
            log.warning("could not refresh %s: %s", key, exc, exc_info=not expected)
            self._retry_at[key] = time.monotonic() + RETRY_AFTER_S
        return True

    def run_forever(self, poll_s: float = 1.0) -> None:
        self.fail_interrupted()
        log.info("worker ready")
        while True:
            self._check_lock()
            if not self.run_next() and not self.refresh_next():
                time.sleep(poll_s)
