"""CVE Program records rewritten as NVD records, and how they are loaded and updated."""

from __future__ import annotations

import gzip
import io
import json
import zipfile
from concurrent.futures import ThreadPoolExecutor
from datetime import date
from pathlib import Path
from typing import Any

import httpx
import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from darkwatch.kb.cve_program import NOT_ANALYSED, Converter, Range, affected_ranges
from darkwatch.kb.cve_program_sync import current_until, load_files, update
from darkwatch.kb.models import KbCve, KbSyncRun
from darkwatch.kb.setup import NeededSetup, stored_setups, write_setups
from darkwatch.kb.source import LocalKbSource, record_from_raw
from darkwatch.kb.store import lock_for_writing, write_cve
from tests.kb.conftest import NOW, load_raw_cve, needs_db

FIXTURE = Path(__file__).parent.parent / "fixtures/cve_program/CVE-2026-149803.json"
OLD_SETUP = NeededSetup("moodle", "Chat is enabled.")
MOODLE = Converter({("moodle", "moodle"): ("moodle:moodle",)})


def moodle_record() -> dict[str, Any]:
    record: dict[str, Any] = json.loads(FIXTURE.read_text(encoding="utf-8"))
    return record


def ranges(*versions: dict[str, Any], default: str = "unaffected") -> list[Range]:
    entries = [{"status": "affected", **v} for v in versions]
    return affected_ranges({"defaultStatus": default, "versions": entries})


@pytest.mark.parametrize(
    ("entry", "expected"),
    [
        ({"version": "1.2.3"}, Range(version="1.2.3")),
        ({"version": "v1.2.3"}, Range(version="1.2.3")),
        ({"version": "5.1.0", "lessThan": "5.1.10"}, Range("*", "5.1.0", None, None, "5.1.10")),
        ({"version": "0", "lessThanOrEqual": "2.1"}, Range(end_including="2.1")),
        ({"version": ">= 5.0.0, < 5.0.3"}, Range("*", "5.0.0", None, None, "5.0.3")),
        ({"version": "<= 4.2"}, Range(end_including="4.2")),
        ({"version": "= 4.2"}, Range(version="4.2")),
        ({"version": "1.0 through 1.5"}, Range("*", "1.0", None, "1.5")),
        ({"version": "3.0.0-5.4.3"}, Range("*", "3.0.0", None, "5.4.3")),
        ({"version": "8.0.0-rc1"}, Range(version="8.0.0-rc1")),
        ({"version": "3.11.x"}, Range("*", "3.11", None, None, "3.12")),
        ({"version": "5.1", "lessThanOrEqual": "5.1.*"}, Range("*", "5.1", None, None, "5.2")),
        (
            {"version": "7", "lessThan": "8", "changes": [{"at": "7.2", "status": "unaffected"}]},
            Range("*", "7", None, None, "7.2"),
        ),
    ],
)
def test_version_statements_that_can_be_read(entry: dict[str, Any], expected: Range) -> None:
    assert ranges(entry) == [expected]


@pytest.mark.parametrize(
    "entry",
    [
        {"version": "n/a"},
        {"version": "all versions"},
        {"version": "0", "lessThan": "*"},  # every version: not something to assume
        {"version": "before the patch of May"},
        {"version": ">= 1.0, except 1.2"},
        {"version": "1.0", "lessThan": "the fix"},
        {"version": "a1b2c3d", "lessThan": "f00ba47", "versionType": "git"},
        {"version": "1.0", "status": "unaffected"},
    ],
)
def test_other_statements_are_left_out(entry: dict[str, Any]) -> None:
    assert ranges(entry) == []


def test_everything_before_the_fixed_version() -> None:
    fixed = {"version": "2.5.1", "status": "unaffected"}
    assert ranges(fixed, default="affected") == [Range(end_excluding="2.5.1")]


def test_a_record_becomes_an_nvd_record() -> None:
    raw = MOODLE.convert(moodle_record())
    assert raw is not None
    record = record_from_raw(raw)  # the same validation as for NVD
    assert (record.cve_id, record.vuln_status) == ("CVE-2026-149803", NOT_ANALYSED)
    matches = record.configurations[0].nodes[0].matches
    assert [(m.start_including, m.end_excluding) for m in matches] == [
        ("5.1.0", "5.1.10"),
        ("5.2.0", "5.2.6"),
        ("5.3.0", "5.3.2"),
    ]
    assert record.description
    assert MOODLE.convert(moodle_record()) == raw  # stable, so an unchanged record is skipped


def test_unknown_products_and_withdrawn_records_are_ignored() -> None:
    assert Converter({}).convert(moodle_record()) is None
    record = moodle_record()
    record["cveMetadata"]["state"] = "REJECTED"
    assert MOODLE.convert(record) is None


def test_the_kev_date_is_kept() -> None:
    record = moodle_record()
    kev = {"other": {"type": "kev", "content": {"dateAdded": "2026-12-01"}}}
    record["containers"]["adp"] = [{"metrics": [kev]}]
    raw = MOODLE.convert(record)
    assert raw is not None
    assert record_from_raw(raw).cisa_exploit_add == date(2026, 12, 1)


# --- loading and updating ---------------------------------------------------


def write_records(directory: Path, *records: dict[str, Any] | None) -> None:
    lines = "".join(json.dumps(raw) + "\n" for raw in records)
    (directory / "records.jsonl.gz").write_bytes(gzip.compress(lines.encode()))


@pytest.fixture
def files(tmp_path: Path) -> Path:
    write_records(tmp_path, MOODLE.convert(moodle_record()))
    (tmp_path / "setups.jsonl.gz").write_bytes(write_setups({"CVE-2026-149803": OLD_SETUP}))
    (tmp_path / "products.tsv").write_text("# head\nmoodle\tmoodle\tmoodle:moodle\n")
    (tmp_path / "until.txt").write_text("2026-12-24\n")
    return tmp_path


def daily(days: dict[str, list[dict[str, Any]]], asked: list[str]) -> httpx.Client:
    def handler(request: httpx.Request) -> httpx.Response:
        day = request.url.path.split("/")[-1][:10]
        asked.append(day)
        if day not in days:
            return httpx.Response(404)
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            for i, record in enumerate(days[day]):
                archive.writestr(f"deltaCves/{i}.json", json.dumps(record))
        return httpx.Response(200, content=buffer.getvalue())

    return httpx.Client(transport=httpx.MockTransport(handler))


@needs_db
def test_files_are_loaded_once(sessions: sessionmaker[Session], files: Path) -> None:
    with sessions() as session:
        assert load_files(session, files) == 1
        assert load_files(session, files) == 0
        assert current_until(session) == date(2026, 12, 24)
        found = LocalKbSource(session).cves_for_product("moodle", "moodle")
        assert [r.cve_id for r in found] == ["CVE-2026-149803"]


@needs_db
def test_rebuilt_files_reach_a_database_in_use(
    sessions: sessionmaker[Session], files: Path
) -> None:
    """Even if they are not newer than the data. What a later day changed stays."""
    old = MOODLE.convert(moodle_record())
    assert old is not None
    changed = moodle_record()
    changed["cveMetadata"]["dateUpdated"] = "2026-12-25T10:00:00.000Z"
    asked: list[str] = []
    http = daily({"2026-12-25": [changed]}, asked)
    with sessions() as session:
        load_files(session, files)
        update(session, http, directory=files, today=date(2026, 12, 26))

        write_records(files, old, old | {"id": "CVE-2026-99999"})
        assert load_files(session, files) == 1
        assert load_files(session, files) == 0
        assert session.get(KbCve, "CVE-2026-99999") is not None
        assert session.get_one(KbCve, "CVE-2026-149803").last_modified.day == 25

        # A product that is new in the files was skipped in the days read before.
        update(session, http, directory=files, today=date(2026, 12, 26))
        assert asked == ["2026-12-25", "2026-12-25"]
        assert current_until(session) == date(2026, 12, 25)


@needs_db
def test_a_database_that_did_not_note_its_file_loads_it_again(
    sessions: sessionmaker[Session], files: Path
) -> None:
    with sessions() as session:
        load_files(session, files)
        run = session.scalars(select(KbSyncRun)).one()
        run.scope = {"until": "2026-12-24"}
        session.commit()
        write_records(files, (MOODLE.convert(moodle_record()) or {}) | {"id": "CVE-2026-99999"})
        assert load_files(session, files) == 1


@needs_db
def test_each_missing_day_is_read_once(sessions: sessionmaker[Session], files: Path) -> None:
    withdrawn = moodle_record()
    withdrawn["cveMetadata"]["state"] = "REJECTED"
    asked: list[str] = []
    http = daily({"2026-12-25": [], "2026-12-26": [withdrawn]}, asked)
    with sessions() as session:
        load_files(session, files)
        assert update(session, http, directory=files, today=date(2026, 12, 27)) == []
        assert update(session, http, directory=files, today=date(2026, 12, 27)) == []
        assert asked == ["2026-12-25", "2026-12-26"]
        assert session.get(KbCve, "CVE-2026-149803") is None


@needs_db
def test_a_failed_day_is_reported_and_tried_again(
    sessions: sessionmaker[Session], files: Path
) -> None:
    with sessions() as session:
        load_files(session, files)
        warnings = update(session, daily({}, []), directory=files, today=date(2026, 12, 27))
        assert "2026-12-24" in warnings[0]
        assert current_until(session) == date(2026, 12, 24)


@needs_db
def test_the_nvd_analysis_wins(sessions: sessionmaker[Session], files: Path) -> None:
    analysed = load_raw_cve("CVE-2021-41773") | {"id": "CVE-2026-149803"}
    with sessions() as session:
        load_files(session, files)
        run_id = session.get_one(KbCve, "CVE-2026-149803").sync_run_id
        write_cve(session, analysed, run_id, NOW)
        session.commit()
        http = daily({"2026-12-25": [moodle_record()]}, [])
        update(session, http, directory=files, today=date(2026, 12, 26))
        assert session.get_one(KbCve, "CVE-2026-149803").vuln_status == analysed["vulnStatus"]


def test_loading_waits_for_another_writer(sessions: sessionmaker[Session], files: Path) -> None:
    with sessions() as other, sessions() as session, ThreadPoolExecutor() as pool:
        lock_for_writing(other)
        loading = pool.submit(load_files, session, files)
        with pytest.raises(TimeoutError):
            loading.result(timeout=0.5)
        other.commit()
        assert loading.result(timeout=10) > 0


@needs_db
def test_the_stated_setup_is_loaded_and_kept_up_to_date(
    sessions: sessionmaker[Session], files: Path
) -> None:
    """Also for a CVE that NVD has analysed, because NVD does not pass the setup on."""
    changed, silent = moodle_record(), moodle_record()
    changed["containers"]["cna"]["configurations"] = [{"lang": "en", "value": "Quiz is enabled."}]
    days = {"2026-12-25": [changed], "2026-12-26": [silent]}
    with sessions() as session:
        load_files(session, files)
        record = LocalKbSource(session).get_cve("CVE-2026-149803")
        assert record is not None
        assert record.setup == OLD_SETUP
        run_id = session.get_one(KbCve, "CVE-2026-149803").sync_run_id
        write_cve(session, load_raw_cve("CVE-2021-41773") | {"id": "CVE-2026-149803"}, run_id, NOW)
        session.commit()

        update(session, daily(days, []), directory=files, today=date(2026, 12, 26))
        assert [s.text for s in stored_setups(session).values()] == ["Quiz is enabled."]
        update(session, daily(days, []), directory=files, today=date(2026, 12, 27))
        assert stored_setups(session) == {}
