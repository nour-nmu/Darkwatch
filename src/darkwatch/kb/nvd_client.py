"""Client for the NVD CVE API 2.0.

- Rate limited to NVD's published limits: 5 requests per rolling 30 seconds
  without an API key, 50 with one. We stay a little under both.
- Retries on network errors, HTTP 403/429 (NVD's rate-limit answers) and 5xx,
  with exponential backoff.
- Paginates with startIndex/resultsPerPage and stops if totalResults changes
  mid-way, so a sync never silently mixes two different result sets.
- Date windows longer than NVD's 120-day limit are split automatically.

The API key is sent in the `apiKey` header, never in the URL, and is never
logged.

This product uses the NVD API but is not endorsed or certified by the NVD.
"""

from __future__ import annotations

import time
from collections import deque
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
from tenacity import (
    Retrying,
    retry_if_exception,
    stop_after_attempt,
    wait_exponential,
)

from darkwatch.kb.nvd_models import CveApiResponse

BASE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
PAGE_SIZE = 2000  # NVD maximum for the CVE API
MAX_WINDOW = timedelta(days=120)
WINDOW_S = 30.0


class NvdError(Exception):
    pass


class _RetryableHttpError(NvdError):
    def __init__(self, status: int) -> None:
        super().__init__(f"NVD answered HTTP {status}")
        self.status = status


class RateLimiter:
    """At most `limit` calls in any rolling `window` seconds."""

    def __init__(
        self,
        limit: int,
        window: float = WINDOW_S,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self.limit = limit
        self.window = window
        self._clock = clock
        self._sleep = sleep
        self._calls: deque[float] = deque()

    @classmethod
    def for_nvd(cls, keyed: bool) -> RateLimiter:
        """With an API key NVD allows 50 requests / 30 s, without one 5. Stay a little under."""
        return cls(45 if keyed else 5)

    def acquire(self) -> None:
        now = self._clock()
        while self._calls and now - self._calls[0] >= self.window:
            self._calls.popleft()
        if len(self._calls) >= self.limit:
            wait = self.window - (now - self._calls[0]) + 0.1
            self._sleep(wait)
            now = self._clock()
            while self._calls and now - self._calls[0] >= self.window:
                self._calls.popleft()
        self._calls.append(now)


@dataclass(frozen=True)
class Page:
    start_index: int
    total_results: int
    cves: list[dict[str, Any]]  # raw CVE objects (vulnerabilities[i]["cve"])


def _is_retryable(exc: BaseException) -> bool:
    return isinstance(exc, _RetryableHttpError | httpx.TransportError)


def _iso(value: datetime) -> str:
    return value.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.000+00:00")


def date_windows(start: datetime, end: datetime) -> list[tuple[datetime, datetime]]:
    """Split [start, end] into windows no longer than NVD's 120-day limit."""
    if end <= start:
        raise ValueError("end must be after start")
    windows = []
    cursor = start
    while cursor < end:
        nxt = min(cursor + MAX_WINDOW, end)
        windows.append((cursor, nxt))
        cursor = nxt
    return windows


class NvdClient:
    def __init__(
        self,
        api_key: str | None = None,
        *,
        transport: httpx.BaseTransport | None = None,
        rate_limiter: RateLimiter | None = None,
        max_attempts: int = 6,
        backoff_min: float = 6.0,
        backoff_max: float = 120.0,
        timeout: float = 60.0,
        page_size: int = PAGE_SIZE,
        key_added_by_proxy: bool = False,
    ) -> None:
        headers = {"User-Agent": "darkwatch-kb-sync/0.1"}
        if api_key:
            headers["apiKey"] = api_key
        self._http = httpx.Client(
            base_url=BASE_URL, headers=headers, timeout=timeout, transport=transport
        )
        # key_added_by_proxy: the cloud environment injects the apiKey header itself.
        keyed = bool(api_key) or key_added_by_proxy
        self._limiter = rate_limiter or RateLimiter.for_nvd(keyed)
        self._retrying = Retrying(
            retry=retry_if_exception(_is_retryable),
            stop=stop_after_attempt(max_attempts),
            wait=wait_exponential(multiplier=backoff_min, min=backoff_min, max=backoff_max),
            reraise=True,
        )
        self._page_size = page_size

    def close(self) -> None:
        self._http.close()

    def __enter__(self) -> NvdClient:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def _get(self, params: dict[str, str | int]) -> CveApiResponse:
        for attempt in self._retrying:
            with attempt:
                self._limiter.acquire()
                response = self._http.get("", params=params)
                if response.status_code in (403, 429) or response.status_code >= 500:
                    raise _RetryableHttpError(response.status_code)
                if response.status_code != 200:
                    message = response.headers.get("message", "")
                    raise NvdError(f"NVD answered HTTP {response.status_code} {message}".strip())
                try:
                    return CveApiResponse.model_validate(response.json())
                except ValueError as exc:
                    raise NvdError(f"unexpected NVD response: {exc}") from exc
        raise NvdError("unreachable")  # pragma: no cover

    def iter_pages(self, params: dict[str, str | int]) -> Iterator[Page]:
        """Yield every page for one query. Raises NvdError if results shift mid-way."""
        start = 0
        expected_total: int | None = None
        while True:
            data = self._get({**params, "resultsPerPage": self._page_size, "startIndex": start})
            if expected_total is None:
                expected_total = data.total_results
            elif data.total_results != expected_total:
                raise NvdError(
                    f"totalResults changed during pagination ({expected_total} -> "
                    f"{data.total_results}); run the sync again"
                )
            cves = [v["cve"] for v in data.vulnerabilities]
            yield Page(start, data.total_results, cves)
            start += len(cves)
            if start >= data.total_results:
                return
            if not cves:
                raise NvdError(
                    f"NVD returned an empty page at {start} of {data.total_results}; "
                    "run the sync again"
                )

    def iter_cves(
        self,
        *,
        virtual_match_string: str | None = None,
        cve_id: str | None = None,
        last_modified_since: datetime | None = None,
        last_modified_until: datetime | None = None,
    ) -> Iterator[dict[str, Any]]:
        """Yield raw CVE objects for a product match string or one CVE id."""
        base: dict[str, str | int] = {}
        if virtual_match_string:
            base["virtualMatchString"] = virtual_match_string
        if cve_id:
            base["cveId"] = cve_id
        if not base:
            raise ValueError("give virtual_match_string or cve_id")

        if last_modified_since is None:
            for page in self.iter_pages(base):
                yield from page.cves
            return

        until = last_modified_until or datetime.now(UTC)
        for lo, hi in date_windows(last_modified_since, until):
            params = {**base, "lastModStartDate": _iso(lo), "lastModEndDate": _iso(hi)}
            for page in self.iter_pages(params):
                yield from page.cves
