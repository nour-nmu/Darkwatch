from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import pytest

from darkwatch.kb.nvd_client import NvdClient, NvdError, RateLimiter, date_windows
from tests.kb.conftest import load_raw_cve


def _page(cves: list[dict[str, Any]], start: int, total: int) -> dict[str, Any]:
    return {
        "resultsPerPage": len(cves),
        "startIndex": start,
        "totalResults": total,
        "format": "NVD_CVE",
        "version": "2.0",
        "timestamp": "2026-12-20T12:00:00.000",
        "vulnerabilities": [{"cve": c} for c in cves],
    }


def _client(handler: Any, **kw: Any) -> NvdClient:
    return NvdClient(
        transport=httpx.MockTransport(handler),
        rate_limiter=RateLimiter(1000, sleep=lambda s: None),
        backoff_min=0,
        backoff_max=0,
        **kw,
    )


CVES = [load_raw_cve(c) for c in ("CVE-2021-41773", "CVE-2021-42013", "CVE-2014-0160")]


def test_paginates_until_total() -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        start = int(request.url.params["startIndex"])
        return httpx.Response(200, json=_page(CVES[start : start + 2], start, len(CVES)))

    with _client(handler, page_size=2) as client:
        ids = [c["id"] for c in client.iter_cves(virtual_match_string="cpe:2.3:a:x:y")]
    assert ids == [c["id"] for c in CVES]
    assert [r.url.params["startIndex"] for r in seen] == ["0", "2"]
    assert seen[0].url.params["virtualMatchString"] == "cpe:2.3:a:x:y"
    assert seen[0].url.params["resultsPerPage"] == "2"


def test_total_changing_mid_pagination_fails_loudly() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        start = int(request.url.params["startIndex"])
        total = 3 if start == 0 else 4
        return httpx.Response(200, json=_page(CVES[start : start + 2], start, total))

    with _client(handler, page_size=2) as client, pytest.raises(NvdError, match="changed"):
        list(client.iter_cves(virtual_match_string="cpe:2.3:a:x:y"))


@pytest.mark.parametrize("status", [403, 429, 503])
def test_rate_limit_and_server_errors_are_retried(status: int) -> None:
    calls = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        if calls["n"] < 3:
            return httpx.Response(status)
        return httpx.Response(200, json=_page(CVES[:1], 0, 1))

    with _client(handler) as client:
        assert len(list(client.iter_cves(cve_id="CVE-2021-41773"))) == 1
    assert calls["n"] == 3


def test_gives_up_after_max_attempts() -> None:
    with (
        _client(lambda r: httpx.Response(503), max_attempts=2) as client,
        pytest.raises(NvdError, match="503"),
    ):
        list(client.iter_cves(cve_id="CVE-2021-41773"))


def test_client_errors_are_not_retried() -> None:
    calls = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        return httpx.Response(404, headers={"message": "Invalid cveId"})

    with _client(handler) as client, pytest.raises(NvdError, match="404 Invalid cveId"):
        list(client.iter_cves(cve_id="CVE-2021-41773"))
    assert calls["n"] == 1


def test_malformed_response_is_an_error() -> None:
    with (
        _client(lambda r: httpx.Response(200, json={"nope": 1})) as client,
        pytest.raises(NvdError, match="unexpected"),
    ):
        list(client.iter_cves(cve_id="CVE-2021-41773"))


def test_api_key_goes_in_header_not_url() -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json=_page([], 0, 0))

    with _client(handler, api_key="secret-key") as client:
        list(client.iter_cves(cve_id="CVE-2021-41773"))
    assert seen[0].headers["apiKey"] == "secret-key"
    assert "secret-key" not in str(seen[0].url)


def test_long_date_range_is_split_into_windows() -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json=_page([], 0, 0))

    start = datetime(2026, 1, 1, tzinfo=UTC)
    end = start + timedelta(days=300)
    with _client(handler) as client:
        list(
            client.iter_cves(
                virtual_match_string="cpe:2.3:a:x:y",
                last_modified_since=start,
                last_modified_until=end,
            )
        )
    assert len(seen) == 3
    assert seen[0].url.params["lastModStartDate"] == "2026-01-01T00:00:00.000+00:00"
    assert seen[-1].url.params["lastModEndDate"] == "2026-10-28T00:00:00.000+00:00"


def test_date_windows() -> None:
    start = datetime(2026, 1, 1, tzinfo=UTC)
    windows = date_windows(start, start + timedelta(days=121))
    assert len(windows) == 2
    assert all(hi - lo <= timedelta(days=120) for lo, hi in windows)
    with pytest.raises(ValueError, match="after"):
        date_windows(start, start)


def test_rate_limiter_waits_for_the_window() -> None:
    now = {"t": 0.0}
    slept: list[float] = []

    def sleep(s: float) -> None:
        slept.append(s)
        now["t"] += s

    limiter = RateLimiter(5, window=30, clock=lambda: now["t"], sleep=sleep)
    for _ in range(5):
        limiter.acquire()
        now["t"] += 1
    assert slept == []
    limiter.acquire()  # 6th call at t=5 must wait until the first one ages out
    assert slept
    assert 25 <= slept[0] <= 25.2


def test_empty_page_before_the_end_fails_loudly() -> None:
    """Otherwise a sync would be recorded as complete with CVEs missing."""

    def handler(request: httpx.Request) -> httpx.Response:
        start = int(request.url.params["startIndex"])
        return httpx.Response(200, json=_page(CVES[:2] if start == 0 else [], start, 3))

    with _client(handler, page_size=2) as client, pytest.raises(NvdError, match="empty page"):
        list(client.iter_cves(virtual_match_string="cpe:2.3:a:x:y"))
