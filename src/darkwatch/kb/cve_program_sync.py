"""Load and update the CVE Program records in the knowledge base.

`data/cve_program/` holds the records as they were when the files were built. After that,
the CVE Program publishes one small file per day with every record that changed, for all
products at once, so staying current needs one download per day and no API key.
"""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import logging
import zipfile
from collections.abc import Iterable
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from darkwatch.kb.cve_program import NOT_ANALYSED, Converter
from darkwatch.kb.models import KbCve, KbSyncRun
from darkwatch.kb.setup import FILE_NAME as SETUPS
from darkwatch.kb.setup import needed_setup, read_setups, store_setups
from darkwatch.kb.store import lock_for_writing, utc, write_cve

log = logging.getLogger(__name__)

SOURCE = "cve-program-v5"
DATA = Path("data/cve_program")
RELEASES = "https://github.com/CVEProject/cvelistV5/releases/download"
MAX_DAYS = 120
"""Older data is not caught up day by day. The files in DATA have to be rebuilt then."""
_MAX_FILE = 200 * 1024 * 1024


def _scopes(session: Session) -> list[dict[str, Any]]:
    """What each successful run read, oldest first."""
    runs = select(KbSyncRun).where(KbSyncRun.source == SOURCE, KbSyncRun.status == "succeeded")
    return [run.scope for run in session.scalars(runs.order_by(KbSyncRun.id))]


def current_until(session: Session) -> date | None:
    """The last day whose changes were read. Loading a rebuilt file goes back to its day."""
    scopes = _scopes(session)
    return date.fromisoformat(scopes[-1]["until"]) if scopes else None


def _apply(
    session: Session,
    records: Iterable[tuple[str, dict[str, Any] | None]],
    until: date,
    file_sha256: str | None = None,
) -> int:
    """Store converted records. Where NVD has said what is affected, its record stays, and so
    does a newer one from the CVE Program.
    """
    lock_for_writing(session)
    now = datetime.now(UTC)
    run = KbSyncRun(
        source=SOURCE,
        started_at=now,
        status="running",
        scope={"until": until.isoformat(), "file_sha256": file_sha256},
        cves_seen=0,
        cves_written=0,
    )
    session.add(run)
    session.flush()
    for cve_id, raw in records:
        run.cves_seen += 1
        stored = session.get(KbCve, cve_id, populate_existing=True)
        ours = stored is not None and stored.vuln_status == NOT_ANALYSED
        if raw is None:
            if ours:
                session.delete(stored)  # withdrawn, or no longer about a product we know
        elif stored is None:
            run.cves_written += write_cve(session, raw, run.id, now)
        elif ours:
            if stored.last_modified <= utc(datetime.fromisoformat(raw["lastModified"])):
                run.cves_written += write_cve(session, raw, run.id, now)
        elif not (stored.nodes or stored.vuln_status == "Rejected"):
            run.cves_written += write_cve(session, raw, run.id, now)
    run.status, run.finished_at = "succeeded", datetime.now(UTC)
    session.commit()
    return run.cves_written


def load_files(session: Session, directory: Path = DATA) -> int:
    """Load the files shipped with Dark Watch, once for each time they were rebuilt.

    Rebuilt files can name more products. The daily changes since then are read again after
    that, because changes for those products were skipped the first time.
    """
    data = (directory / "records.jsonl.gz").read_bytes()
    setups = (directory / SETUPS).read_bytes()
    digest = hashlib.sha256(data + setups).hexdigest()
    if any(scope.get("file_sha256") == digest for scope in _scopes(session)):
        return 0
    built = date.fromisoformat((directory / "until.txt").read_text(encoding="utf-8").strip())
    records = map(json.loads, gzip.decompress(data).splitlines())
    store_setups(session, read_setups(setups))
    return _apply(session, ((raw["id"], raw) for raw in records), built, digest)


def _changed(archive: bytes) -> Iterable[dict[str, Any]]:
    with zipfile.ZipFile(io.BytesIO(archive)) as files:
        if sum(f.file_size for f in files.infolist()) > _MAX_FILE:
            raise ValueError("the file with the changed CVEs is larger than expected")
        for name in files.namelist():
            if name.endswith(".json"):
                yield json.loads(files.read(name))


def update(
    session: Session,
    http: httpx.Client,
    *,
    directory: Path = DATA,
    today: date | None = None,
) -> list[str]:
    """Read every finished day that is still missing. Returns warnings, never raises for them."""
    today = today or datetime.now(UTC).date()
    known = current_until(session)
    if known is None or known >= today - timedelta(days=1):
        return []
    if (today - known).days > MAX_DAYS:
        return [f"The CVE Program data is from {known} and too old to update. Update Dark Watch."]
    converter = Converter.from_file(directory / "products.tsv")
    day = known
    while (day := day + timedelta(days=1)) < today:
        url = f"{RELEASES}/cve_{day}_at_end_of_day/{day}_delta_CVEs_at_end_of_day.zip"
        try:
            response = http.get(url, follow_redirects=True)
            response.raise_for_status()
            changed = {r["cveMetadata"]["cveId"]: r for r in _changed(response.content)}
            records = [(cve_id, converter.convert(r)) for cve_id, r in changed.items()]
            stated = {cve_id: needed_setup(r) for cve_id, r in changed.items()}
        except (httpx.HTTPError, ValueError, KeyError, zipfile.BadZipFile) as exc:
            log.warning("CVE Program changes of %s: %s", day, exc)
            known_until = day - timedelta(days=1)
            return [f"The newest CVE Program records could not be read, used until {known_until}."]
        setups = {cve_id: setup for cve_id, setup in stated.items() if setup}
        store_setups(session, setups, replaces=changed.keys())
        written = _apply(session, records, day)
        log.info("CVE Program changes of %s: %d of %d stored", day, written, len(changed))
    return []
