"""The daily EPSS file: reading, storing, updating, and how a finding gets its score."""

from __future__ import annotations

import gzip
from datetime import date, timedelta
from pathlib import Path

import httpx
import pytest
from sqlalchemy.orm import Session

from darkwatch.kb.epss import (
    Epss,
    EpssScores,
    current_day,
    read_scores,
    store_scores,
    stored_scores,
    update,
    write_scores,
)
from darkwatch.kb.snapshot import export_snapshot, read_snapshot_epss
from darkwatch.kb.source import InMemoryKbSource, LocalKbSource
from darkwatch.kb.store import write_cve
from tests.kb.conftest import NOW, load_raw_cve, needs_db

TODAY = date(2026, 12, 31)
HEADER = "#model_version:v2026.06.15,score_date:2026-12-31T12:00:20Z\ncve,epss,percentile\n"
FILE = gzip.compress((HEADER + "CVE-2021-41773,0.99999,1.0\nCVE-2024-0001,0.0004,0.02\n").encode())
SCORES = {"CVE-2021-41773": (0.99999, 1.0), "CVE-2024-0001": (0.0004, 0.02)}


def test_a_daily_file_is_read_and_a_part_of_it_written() -> None:
    scores = read_scores(FILE)
    assert (scores.day, scores.model, scores.scores) == (TODAY, "v2026.06.15", SCORES)
    assert scores.get("CVE-2024-0001") == Epss(0.0004, 0.02, TODAY)
    assert scores.get("CVE-1999-0001") is None

    part = write_scores(scores, {"CVE-2024-0001", "CVE-1999-0001"})
    assert part == write_scores(scores, {"CVE-2024-0001"})
    assert read_scores(part) == EpssScores(
        TODAY, "v2026.06.15", {"CVE-2024-0001": SCORES["CVE-2024-0001"]}
    )


@pytest.mark.parametrize(
    "content",
    [
        "<html>not found</html>",
        "cve,epss,percentile\nCVE-2024-0001,0.1,0.2\n",  # no model and day
        HEADER,
        HEADER + "CVE-2024-0001,1.5,0.2\n",
        HEADER + "CVE-2024-0001,high,0.2\n",
    ],
)
def test_a_wrong_file_is_refused(content: str) -> None:
    with pytest.raises(ValueError):  # noqa: PT011  # each reason has its own message
        read_scores(gzip.compress(content.encode()))
    with pytest.raises(ValueError, match="not a gzip file"):
        read_scores(content.encode())


def _http(files: dict[date, bytes], asked: list[str], missing: int = 404) -> httpx.Client:
    def handler(request: httpx.Request) -> httpx.Response:
        asked.append(request.url.path.rsplit("_scores-")[-1].removesuffix(".csv.gz"))
        found = [data for day, data in files.items() if str(day) in request.url.path]
        return httpx.Response(200, content=found[0]) if found else httpx.Response(missing)

    return httpx.Client(transport=httpx.MockTransport(handler))


@needs_db
def test_the_newest_file_is_stored_once(session: Session) -> None:
    asked: list[str] = []
    http = _http({TODAY: FILE}, asked)
    assert LocalKbSource(session).epss("CVE-2021-41773") is None

    # The file of the next day is not there yet, so the one of the day before is used.
    assert update(session, http, today=TODAY + timedelta(days=1)) == []
    assert asked == ["2027-01-01", "2026-12-31"]
    assert current_day(session) == TODAY
    assert stored_scores(session) == EpssScores(TODAY, "v2026.06.15", SCORES)
    assert LocalKbSource(session).epss("CVE-2021-41773") == Epss(0.99999, 1.0, TODAY)
    assert LocalKbSource(session).epss("CVE-1999-0001") is None

    asked.clear()
    assert update(session, http, today=TODAY) == []
    assert asked == []


@needs_db
def test_new_scores_replace_all_old_ones(session: Session) -> None:
    store_scores(session, EpssScores(TODAY - timedelta(days=1), "old", {"CVE-2020-0001": (1, 1)}))
    assert update(session, _http({TODAY: FILE}, []), today=TODAY) == []
    assert stored_scores(session) == EpssScores(TODAY, "v2026.06.15", SCORES)


@needs_db
@pytest.mark.parametrize("status", [404, 503])
def test_a_failed_update_never_stops_a_scan(session: Session, status: int) -> None:
    asked: list[str] = []
    http = _http({}, asked, status)
    [warning] = update(session, http, today=TODAY)
    assert "could not be read" in warning

    store_scores(session, read_scores(FILE))
    assert update(session, http, today=TODAY + timedelta(days=7)) == []
    [warning] = update(session, http, today=TODAY + timedelta(days=8))
    assert "2026-12-31" in warning
    ninth = TODAY + timedelta(days=9)
    assert update(session, _http({ninth: b"broken"}, []), today=ninth)
    assert stored_scores(session) == read_scores(FILE)


@needs_db
def test_a_snapshot_keeps_the_scores_of_its_cves(
    session: Session, run_id: int, tmp_path: Path
) -> None:
    raw = load_raw_cve("CVE-2021-41773")
    write_cve(session, raw, run_id, NOW)
    session.commit()
    before = export_snapshot(session, tmp_path / "a")
    assert read_snapshot_epss(tmp_path / "a") is None

    store_scores(session, read_scores(FILE))
    after = export_snapshot(session, tmp_path / "b")
    assert after.snapshot_id == before.snapshot_id  # the scores change daily, the CVEs do not
    scores = read_snapshot_epss(tmp_path / "b")
    assert scores is not None
    assert set(scores.scores) == {"CVE-2021-41773"}
    memory = InMemoryKbSource([raw], epss=scores)
    assert memory.epss("CVE-2021-41773") == LocalKbSource(session).epss("CVE-2021-41773")
