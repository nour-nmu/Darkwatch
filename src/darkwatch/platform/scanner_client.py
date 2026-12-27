"""Talks to the scanner service. The only way the platform reaches a scanned website."""

from __future__ import annotations

import json
import os
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from typing import Any
from uuid import UUID

import httpx

from darkwatch.scanner.service import TOKEN_ENV

URL_ENV = "DARKWATCH_SCANNER_URL"


class ScannerError(Exception):
    """The scanner is unreachable or the scan failed. The message is shown to the user."""


@dataclass(frozen=True)
class ScanResult:
    report: dict[str, Any]
    warnings: list[str]


class ScannerClient:
    def __init__(self, *, transport: httpx.BaseTransport | None = None) -> None:
        self._http = httpx.Client(
            base_url=os.environ.get(URL_ENV, "http://scanner:9000"),
            headers={"X-Scanner-Token": os.environ.get(TOKEN_ENV, "")},
            timeout=httpx.Timeout(30, connect=5),
            transport=transport,
            trust_env=False,  # an internal address: never through a proxy
        )

    def is_up(self) -> bool:
        try:
            return self._http.post("/ping", timeout=2).is_success
        except httpx.HTTPError:
            return False

    def find_proof(self, url: str, token: str) -> str | None:
        try:
            response = self._http.post("/ownership", json={"url": url, "token": token})
            response.raise_for_status()
        except httpx.HTTPError as exc:
            raise ScannerError("The scanner is not running, so nothing could be checked.") from exc
        answer = response.json()
        if not answer["checked"]:
            raise ScannerError(
                "The website or its DNS did not answer as expected, so the ownership proof "
                "could not be checked. Try again later."
            )
        method: str | None = answer["method"]
        return method

    def scan(
        self,
        *,
        url: str,
        host: str,
        website_id: UUID,
        verified_at: datetime,
        on_stage: Callable[[str], None],
    ) -> ScanResult:
        body = {
            "url": url,
            "host": host,
            "website_id": str(website_id),
            "verified_at": verified_at.isoformat(),
        }
        try:
            with self._http.stream("POST", "/scan", json=body) as response:
                response.raise_for_status()
                for line in response.iter_lines():
                    event = json.loads(line)
                    if event["type"] == "stage":
                        on_stage(event["text"])
                    elif event["type"] == "result":
                        if event["report"] is None:
                            raise ScannerError(event["error"])
                        return ScanResult(event["report"], event["warnings"])
        except httpx.ConnectError as exc:
            raise ScannerError("The scanner is not running. Start it and scan again.") from exc
        except (httpx.HTTPError, ValueError) as exc:
            raise ScannerError("The connection to the scanner was lost.") from exc
        raise ScannerError("The scanner stopped before the scan was finished.")
