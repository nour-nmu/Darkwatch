"""EPSS: how likely it is that attackers try to use a CVE in the next 30 days.

EPSS is a machine learning model of FIRST (https://www.first.org/epss). We do not run or
train it: a file with the scores of all CVEs is published every day, and this reads it from
the official archive. A score is about the whole world, not about the scanned website.
"""

from __future__ import annotations

import csv
import gzip
import io
import logging
import zlib
from collections.abc import Container, Mapping
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from typing import NamedTuple, cast

import httpx
import psycopg
from sqlalchemy import delete, select, text
from sqlalchemy.orm import Session

from darkwatch.kb.models import KbEpss, KbSyncRun
from darkwatch.kb.store import lock_for_writing

log = logging.getLogger(__name__)

SOURCE = "epss"
ARCHIVE = "https://raw.githubusercontent.com/empiricalsec/epss_scores/main"
FILE_NAME = "epss.csv.gz"  # in a snapshot
LOOK_BACK_DAYS = 3  # today's file appears around noon UTC
OLD_AFTER_DAYS = 7
_MAX_BYTES = 200 * 1024 * 1024


class Epss(NamedTuple):
    probability: float  # 0-1, in the next 30 days
    percentile: float  # 0-1, the share of all CVEs with the same or a lower probability
    day: date


@dataclass(frozen=True)
class EpssScores:
    day: date
    model: str
    scores: Mapping[str, tuple[float, float]]

    def get(self, cve_id: str) -> Epss | None:
        found = self.scores.get(cve_id)
        return Epss(*found, self.day) if found else None


def read_scores(data: bytes) -> EpssScores:
    """Read one daily file. ValueError if it is not one."""
    try:
        with gzip.open(io.BytesIO(data)) as file:
            content = file.read(_MAX_BYTES + 1)
    except (OSError, EOFError, zlib.error) as exc:
        raise ValueError(f"not a gzip file: {exc}") from exc
    if len(content) > _MAX_BYTES:
        raise ValueError("the EPSS file is larger than expected")
    first, _, table = content.decode("utf-8").partition("\n")
    # For example  #model_version:v2026.06.15,score_date:2026-12-31T12:00:20Z
    about = dict(part.split(":", 1) for part in first.lstrip("#").split(",") if ":" in part)
    if not {"model_version", "score_date"} <= about.keys():
        raise ValueError("the EPSS file does not name its model and day")
    scores = {}
    for row in csv.DictReader(io.StringIO(table)):
        pair = float(row["epss"]), float(row["percentile"])
        if not all(0 <= value <= 1 for value in pair):
            raise ValueError(f"the EPSS score of {row['cve']} is out of range")
        scores[row["cve"]] = pair
    if not scores:
        raise ValueError("the EPSS file has no scores")
    day = datetime.fromisoformat(about["score_date"].strip()).date()
    return EpssScores(day, about["model_version"], scores)


def write_scores(scores: EpssScores, only: Container[str]) -> bytes:
    """A file like the daily one, with some of the CVEs. The same scores give the same bytes."""
    lines = [f"#model_version:{scores.model},score_date:{scores.day}", "cve,epss,percentile"]
    lines += [f"{c},{p},{q}" for c, (p, q) in sorted(scores.scores.items()) if c in only]
    return gzip.compress(("\n".join(lines) + "\n").encode(), mtime=0)


def _last_run(session: Session) -> KbSyncRun | None:
    runs = select(KbSyncRun).where(KbSyncRun.source == SOURCE, KbSyncRun.status == "succeeded")
    return session.scalar(runs.order_by(KbSyncRun.id.desc()).limit(1))


def current_day(session: Session) -> date | None:
    """The day of the stored scores."""
    run = _last_run(session)
    return date.fromisoformat(run.scope["day"]) if run else None


def stored_scores(session: Session) -> EpssScores | None:
    run = _last_run(session)
    if run is None:
        return None
    rows = session.execute(select(KbEpss.cve_id, KbEpss.probability, KbEpss.percentile))
    scores = {cve_id: (probability, percentile) for cve_id, probability, percentile in rows}
    return EpssScores(date.fromisoformat(run.scope["day"]), run.scope["model"], scores)


def store_scores(session: Session, scores: EpssScores) -> None:
    """Replace all stored scores. Readers see the old ones until this is committed."""
    lock_for_writing(session)
    now = datetime.now(UTC)
    session.execute(delete(KbEpss))
    connection = cast("psycopg.Connection", session.connection().connection.driver_connection)
    with (
        connection.cursor() as cursor,
        cursor.copy("COPY kb_epss (cve_id, probability, percentile) FROM STDIN") as copy,
    ):
        for cve_id, pair in scores.scores.items():
            copy.write_row((cve_id, *pair))
    session.add(
        KbSyncRun(
            source=SOURCE,
            started_at=now,
            finished_at=datetime.now(UTC),
            status="succeeded",
            scope={"day": scores.day.isoformat(), "model": scores.model},
            cves_seen=len(scores.scores),
            cves_written=len(scores.scores),
        )
    )
    session.commit()
    session.execute(text("ANALYZE kb_epss"))
    session.commit()


def update(session: Session, http: httpx.Client, *, today: date | None = None) -> list[str]:
    """Read the newest daily file if there is one. Returns warnings, never raises for them."""
    today = today or datetime.now(UTC).date()
    known = current_day(session)
    for back in range(LOOK_BACK_DAYS):
        day = today - timedelta(days=back)
        if known and known >= day:
            return []
        try:
            url = f"{ARCHIVE}/{day.year}/epss_scores-{day}.csv.gz"
            response = http.get(url, follow_redirects=True)
            if response.status_code == httpx.codes.NOT_FOUND:
                continue
            response.raise_for_status()
            scores = read_scores(response.content)
        except (httpx.HTTPError, ValueError, KeyError) as exc:
            log.warning("EPSS scores of %s: %s", day, exc)
            break
        store_scores(session, scores)
        log.info("EPSS scores of %s stored for %d CVEs", scores.day, len(scores.scores))
        return []
    if known is None:
        return ["The EPSS scores could not be read, so the chance of attacks is not shown."]
    if (today - known).days > OLD_AFTER_DAYS:
        return [f"The newest EPSS scores could not be read. Those of {known} are used."]
    return []
