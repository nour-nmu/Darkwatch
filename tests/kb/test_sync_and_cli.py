from __future__ import annotations

from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from darkwatch.kb.__main__ import main as kb_main
from darkwatch.kb.catalog import MVP_CATALOG, get_product, on_demand_key
from darkwatch.kb.db import freeze
from darkwatch.kb.models import KbCve, KbSyncRun
from darkwatch.kb.nvd_client import NvdClient, NvdError, RateLimiter
from darkwatch.kb.source import LocalKbSource
from darkwatch.kb.store import lock_for_writing, write_cve
from darkwatch.kb.sync import OVERLAP, sync_products
from tests.kb.conftest import NOW, TEST_DB, load_raw_cve, needs_db

pytestmark = needs_db

BY_MATCH = {
    "cpe:2.3:a:apache:http_server": ["CVE-2021-41773", "CVE-2021-42013"],
    "cpe:2.3:a:openssl:openssl": ["CVE-2014-0160"],
}

BY_ID: dict[str, dict[str, Any]] = {}


def _client(requests: list[httpx.Request], fail: bool = False) -> NvdClient:
    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        if fail:
            return httpx.Response(400)
        if cve_id := request.url.params.get("cveId"):
            cves = [{"cve": BY_ID[cve_id]}]
        else:
            ids = BY_MATCH.get(request.url.params.get("virtualMatchString", ""), [])
            cves = [{"cve": load_raw_cve(i)} for i in ids]
        body: dict[str, Any] = {
            "resultsPerPage": len(cves),
            "startIndex": 0,
            "totalResults": len(cves),
            "timestamp": "2026-12-20T12:00:00.000",
            "vulnerabilities": cves,
        }
        return httpx.Response(200, json=body)

    return NvdClient(
        transport=httpx.MockTransport(handler),
        rate_limiter=RateLimiter(1000, sleep=lambda s: None),
        backoff_min=0,
        backoff_max=0,
    )


PRODUCTS = [get_product("apache_http_server"), get_product("openssl")]


def test_full_sync_records_run(sessions: sessionmaker[Session]) -> None:
    requests: list[httpx.Request] = []
    summary = sync_products(sessions, _client(requests), PRODUCTS, now=lambda: NOW)
    assert summary.status == "succeeded"
    assert (summary.cves_seen, summary.cves_written) == (3, 3)
    assert all("lastModStartDate" not in r.url.params for r in requests)
    with sessions() as s:
        run = s.get(KbSyncRun, summary.run_id)
        assert run is not None
        assert run.status == "succeeded"
        assert run.scope["products"] == ["apache_http_server", "openssl"]
        assert len(s.scalars(select(KbCve)).all()) == 3

    again = sync_products(sessions, _client([]), PRODUCTS, now=lambda: NOW)
    assert (again.cves_seen, again.cves_written) == (3, 0)


def test_incremental_sync_starts_from_last_success_minus_overlap(
    sessions: sessionmaker[Session],
) -> None:
    sync_products(sessions, _client([]), PRODUCTS, now=lambda: NOW)
    requests: list[httpx.Request] = []
    later = NOW + timedelta(days=3)
    summary = sync_products(
        sessions, _client(requests), PRODUCTS, incremental=True, now=lambda: later
    )
    assert summary.since == NOW - OVERLAP
    assert requests[0].url.params["lastModStartDate"] == "2026-12-19T12:00:00.000+00:00"


def test_incremental_without_history_falls_back_to_full(sessions: sessionmaker[Session]) -> None:
    requests: list[httpx.Request] = []
    summary = sync_products(sessions, _client(requests), PRODUCTS, incremental=True)
    assert summary.since is None
    assert "lastModStartDate" not in requests[0].url.params


def test_failed_sync_is_recorded(sessions: sessionmaker[Session]) -> None:
    with pytest.raises(Exception, match="400"):
        sync_products(sessions, _client([], fail=True), PRODUCTS, now=lambda: NOW)
    with sessions() as s:
        run = s.scalars(select(KbSyncRun)).one()
        assert run.status == "failed"
        assert run.error
        assert "400" in run.error
        assert run.finished_at is not None


def test_catalog_match_strings() -> None:
    joomla = get_product("joomla")
    assert joomla.match_strings() == [
        "cpe:2.3:a:joomla:joomla\\!",
        "cpe:2.3:a:joomla:joomla",
    ]
    assert len(MVP_CATALOG) == 7
    with pytest.raises(KeyError):
        get_product("nope")


def test_cli_stats_show_export(
    sessions: sessionmaker[Session], tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert TEST_DB is not None
    sync_products(sessions, _client([]), PRODUCTS, now=lambda: datetime.now(UTC))

    assert kb_main(["--database-url", TEST_DB, "stats"]) == 0
    out = capsys.readouterr().out
    assert "CVEs stored: 3" in out
    assert "apache:http_server=2" in out

    assert kb_main(["--database-url", TEST_DB, "show", "CVE-2014-0160"]) == 0
    out = capsys.readouterr().out
    assert "vulnerable cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:* >=1.0.1 <1.0.1g" in out
    assert "platform" in out
    assert "CISA KEV" in out

    assert kb_main(["--database-url", TEST_DB, "export", str(tmp_path)]) == 0
    assert "3 CVEs" in capsys.readouterr().out


def test_cli_needs_a_database(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.delenv("DARKWATCH_DATABASE_URL", raising=False)
    assert kb_main(["stats"]) == 2
    assert "DARKWATCH_DATABASE_URL" in capsys.readouterr().err


def test_full_sync_notices_a_cve_that_nvd_rejected(
    sessions: sessionmaker[Session], monkeypatch: pytest.MonkeyPatch
) -> None:
    """NVD drops the products of a rejected CVE, so the match string stops returning it."""
    sync_products(sessions, _client([]), PRODUCTS, now=lambda: NOW)
    monkeypatch.setitem(BY_MATCH, "cpe:2.3:a:apache:http_server", ["CVE-2021-41773"])
    rejected = load_raw_cve("CVE-2021-42013") | {"vulnStatus": "Rejected", "configurations": []}
    monkeypatch.setitem(BY_ID, "CVE-2021-42013", rejected)

    incremental: list[httpx.Request] = []
    sync_products(sessions, _client(incremental), PRODUCTS, incremental=True, now=lambda: NOW)
    assert not any("cveId" in r.url.params for r in incremental)

    sync_products(sessions, _client([]), PRODUCTS, now=lambda: NOW)
    with sessions() as s:
        stored = LocalKbSource(s)
        assert [r.cve_id for r in stored.cves_for_product("apache", "http_server")] == [
            "CVE-2021-41773"
        ]
        record = stored.get_cve("CVE-2021-42013")
        assert record is not None
        assert record.vuln_status == "Rejected"


def test_interrupted_sync_is_recorded_as_failed(sessions: sessionmaker[Session]) -> None:
    times: Iterator[datetime | KeyboardInterrupt] = iter([NOW, KeyboardInterrupt(), NOW])

    def clock() -> datetime:
        value = next(times)
        if isinstance(value, KeyboardInterrupt):
            raise value
        return value

    with pytest.raises(KeyboardInterrupt):
        sync_products(sessions, _client([]), PRODUCTS, now=clock)
    with sessions() as s:
        run = s.scalars(select(KbSyncRun)).one()
        assert (run.status, run.error) == ("failed", "interrupted")


def test_data_date_is_the_oldest_product_sync(sessions: sessionmaker[Session]) -> None:
    apache, openssl = PRODUCTS
    later = NOW + timedelta(days=30)
    with sessions() as s:
        assert LocalKbSource(s).as_of is None
    sync_products(sessions, _client([]), [apache], now=lambda: NOW)
    sync_products(sessions, _client([]), [openssl], now=lambda: later)
    with sessions() as s:
        assert LocalKbSource(s).as_of == NOW
    sync_products(sessions, _client([]), [apache], now=lambda: later)
    with sessions() as s:
        assert LocalKbSource(s).as_of == later


@pytest.mark.parametrize("args", [["export", "x", "--product", "nope"], ["sync", "--product", "x"]])
def test_cli_unknown_product(args: list[str], capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit, match="2"):
        kb_main(["--database-url", "unused", *args])
    assert "invalid choice" in capsys.readouterr().err


def test_cli_import_errors_are_one_line(
    sessions: sessionmaker[Session], tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    assert TEST_DB is not None
    assert kb_main(["--database-url", TEST_DB, "import", str(tmp_path / "none")]) == 2
    assert capsys.readouterr().err.startswith("error: ")


def test_partial_sync_does_not_hide_a_gap(sessions: sessionmaker[Session]) -> None:
    """`--since` after a gap must not move the date an incremental sync continues from."""
    first = NOW - timedelta(days=30)
    sync_products(sessions, _client([]), PRODUCTS, now=lambda: first)
    recent = NOW - timedelta(days=2)
    sync_products(sessions, _client([]), PRODUCTS, since=recent, now=lambda: NOW)
    with sessions() as s:
        assert LocalKbSource(s).as_of == first
    summary = sync_products(sessions, _client([]), PRODUCTS, incremental=True, now=lambda: NOW)
    assert summary.since == first - OVERLAP
    with sessions() as s:
        assert LocalKbSource(s).as_of == NOW


def test_incremental_after_only_a_partial_sync_is_full(sessions: sessionmaker[Session]) -> None:
    sync_products(sessions, _client([]), PRODUCTS, since=NOW - OVERLAP, now=lambda: NOW)
    with sessions() as s:
        assert LocalKbSource(s).as_of is None
    assert sync_products(sessions, _client([]), PRODUCTS, incremental=True).since is None


def test_incremental_continues_products_synced_separately(sessions: sessionmaker[Session]) -> None:
    apache, openssl = PRODUCTS
    sync_products(sessions, _client([]), [apache], now=lambda: NOW)
    sync_products(sessions, _client([]), [openssl], now=lambda: NOW + timedelta(days=1))
    assert sync_products(sessions, _client([]), PRODUCTS, incremental=True).since == NOW - OVERLAP


def test_only_completely_read_products_are_covered(sessions: sessionmaker[Session]) -> None:
    apache, openssl = PRODUCTS
    sync_products(sessions, _client([]), [apache], now=lambda: NOW)
    sync_products(sessions, _client([]), [openssl], since=NOW - OVERLAP, now=lambda: NOW)
    with pytest.raises(NvdError):
        sync_products(sessions, _client([], fail=True), [openssl], now=lambda: NOW)
    with sessions() as s:
        assert LocalKbSource(s).covered == frozenset(apache.nvd_products)


def test_an_old_lookup_does_not_make_other_data_look_old(
    sessions: sessionmaker[Session],
) -> None:
    old = NOW - timedelta(days=60)
    pair = ("getbootstrap", "bootstrap")
    bootstrap = replace(PRODUCTS[0], key=on_demand_key(*pair), nvd_products=(pair,))
    sync_products(sessions, _client([]), [bootstrap], now=lambda: old)
    sync_products(sessions, _client([]), PRODUCTS, now=lambda: NOW)
    with sessions() as s:
        assert LocalKbSource(s).as_of == NOW
        used = LocalKbSource(s, on_demand=[pair])
        assert (used.as_of, pair in used.covered) == (old, True)


def test_vanished_cves_are_re_read_over_several_runs(
    sessions: sessionmaker[Session], monkeypatch: pytest.MonkeyPatch
) -> None:
    sync_products(sessions, _client([]), PRODUCTS, now=lambda: NOW)
    for cve_id in ("CVE-2021-41773", "CVE-2021-42013", "CVE-2014-0160"):
        rejected = load_raw_cve(cve_id) | {"vulnStatus": "Rejected", "configurations": []}
        monkeypatch.setitem(BY_ID, cve_id, rejected)
    for match in BY_MATCH:
        monkeypatch.setitem(BY_MATCH, match, [])
    later = NOW + timedelta(days=1)
    requests: list[httpx.Request] = []
    with pytest.raises(NvdError, match="3 stored CVEs"):
        sync_products(sessions, _client(requests), PRODUCTS, max_rereads=2, now=lambda: later)
    assert sum("cveId" in r.url.params for r in requests) == 2
    with sessions() as s:
        assert LocalKbSource(s).as_of == NOW
    sync_products(sessions, _client([]), PRODUCTS, max_rereads=2, now=lambda: later)
    with sessions() as s:
        assert LocalKbSource(s).as_of == later
        assert LocalKbSource(s).cves_for_product("openssl", "openssl") == []


def test_a_new_nvd_name_needs_a_full_read(sessions: sessionmaker[Session]) -> None:
    """Older CVEs under a name that was added to the catalog would be missed otherwise."""
    nginx = get_product("nginx")
    before = replace(nginx, nvd_products=nginx.nvd_products[:1])
    sync_products(sessions, _client([]), [before])
    with sessions() as s:
        assert not LocalKbSource(s).covered
    assert sync_products(sessions, _client([]), [nginx], incremental=True).since is None
    with sessions() as s:
        assert LocalKbSource(s).covered == set(nginx.nvd_products)


def test_two_writers_take_turns(sessions: sessionmaker[Session]) -> None:
    """Both add the same CVEs. Without the lock, one fails on the duplicate key."""
    with sessions() as other, ThreadPoolExecutor() as pool:
        lock_for_writing(other)
        write_cve(other, load_raw_cve("CVE-2014-0160"), _run_row(other), NOW)
        other.flush()
        sync = pool.submit(sync_products, sessions, _client([]), PRODUCTS)
        with pytest.raises(TimeoutError):
            sync.result(timeout=0.5)
        other.commit()
        assert sync.result(timeout=10).cves_written == 2


def _run_row(session: Session) -> int:
    run = KbSyncRun(source="test", started_at=NOW, status="running", scope={})
    run.cves_seen = run.cves_written = 0
    session.add(run)
    session.flush()
    return run.id


def test_a_frozen_session_does_not_see_a_later_sync(sessions: sessionmaker[Session]) -> None:
    with sessions() as reader:
        freeze(reader)
        kb = LocalKbSource(reader)
        sync_products(sessions, _client([]), PRODUCTS)
        assert kb.cves_for_product("openssl", "openssl") == []
        reader.rollback()
        assert len(kb.cves_for_product("openssl", "openssl")) == 1


def test_what_was_read_before_an_error_is_kept(sessions: sessionmaker[Session]) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if "openssl" in request.url.params["virtualMatchString"]:
            return httpx.Response(400)
        cves = [{"cve": load_raw_cve("CVE-2021-41773")}]
        body = {"resultsPerPage": 1, "startIndex": 0, "totalResults": 1, "vulnerabilities": cves}
        return httpx.Response(200, json=body | {"timestamp": "2026-12-20T12:00:00.000"})

    client = NvdClient(transport=httpx.MockTransport(handler), rate_limiter=RateLimiter(1000))
    with pytest.raises(NvdError):
        sync_products(sessions, client, PRODUCTS)
    with sessions() as s:
        assert s.scalars(select(KbCve.cve_id)).all() == ["CVE-2021-41773"]
