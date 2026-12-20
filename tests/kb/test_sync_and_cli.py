from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from darkwatch.kb.__main__ import main as kb_main
from darkwatch.kb.catalog import MVP_CATALOG, get_product
from darkwatch.kb.models import KbCve, KbSyncRun
from darkwatch.kb.nvd_client import NvdClient, RateLimiter
from darkwatch.kb.sync import OVERLAP, sync_products
from tests.kb.conftest import NOW, TEST_DB, load_raw_cve, needs_db

pytestmark = needs_db

BY_MATCH = {
    "cpe:2.3:a:apache:http_server": ["CVE-2021-41773", "CVE-2021-42013"],
    "cpe:2.3:a:openssl:openssl": ["CVE-2014-0160"],
}


def _client(requests: list[httpx.Request], fail: bool = False) -> NvdClient:
    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        if fail:
            return httpx.Response(400)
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
