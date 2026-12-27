"""The scanner container's internal HTTP service: runs Vers for the worker.

It has no database access and no tenant data. Only the worker and the web app hold the
shared token. `/scan` streams one JSON object per line while Vers runs:

    {"type": "stage", "text": "WhatWeb"}     a scanning tool started
    {"type": "alive"}                        nothing new, still running
    {"type": "result", "report": {...} | null, "warnings": [...], "error": "" }

If the worker goes away, the scan is killed.
"""

from __future__ import annotations

import json
import os
import queue
import re
import secrets
import socket
import threading
from collections.abc import Generator
from datetime import datetime
from pathlib import Path
from typing import Annotated, Any
from urllib.parse import urlsplit
from uuid import UUID

from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.responses import Response, StreamingResponse
from pydantic import BaseModel
from starlette.types import Receive, Scope, Send

from darkwatch.scanner.ownership import ProofUnavailableError, find_proof
from darkwatch.scanner.vers_runner import (
    ScanAuthorization,
    ScanRefusedError,
    VersRunConfig,
    VersRunResult,
    run_vers,
)

TOKEN_ENV = "DARKWATCH_SCANNER_TOKEN"  # noqa: S105 - the variable's name
_NDJSON = "application/x-ndjson"
_ALIVE_EVERY_S = 5.0
_SKIP_NOTICE_S = 0.3
_STAGE = re.compile(r"━━ (?:Stage[\s\d]*·\s*)?(.+?) ━━")
# Hints for someone who runs Vers by hand. The image leaves these tools out on purpose.
_NOT_FOR_USERS = re.compile(r"skipped \(optional\)|--show-unresolved")
_SKIPPED = re.compile(r"\bskipp(?:ed|ing)\b")


class ProofRequest(BaseModel):
    url: str
    token: str


class ProofResponse(BaseModel):
    method: str | None
    checked: bool = True  # False: no usable answer, so the proof may still be there


class ScanRequest(BaseModel):
    url: str
    host: str
    website_id: UUID
    verified_at: datetime


def run_config() -> VersRunConfig:
    """Where the container image keeps Vers, its tools and their data (docker/scanner)."""
    return VersRunConfig(
        vers_path=Path(os.environ.get("DARKWATCH_VERS", "/opt/vers/vers")),
        extra_path=(os.environ.get("DARKWATCH_TOOLS", "/opt/tools/bin"),),
        tool_home=Path(os.environ.get("DARKWATCH_TOOL_HOME", "/opt/tool-home")),
        total_timeout_s=600,
    )


def _check_token(x_scanner_token: Annotated[str, Header()] = "") -> None:
    expected = os.environ.get(TOKEN_ENV, "")
    if not expected or not secrets.compare_digest(x_scanner_token.encode(), expected.encode()):
        raise HTTPException(401, "wrong scanner token")


def _failed(error: str) -> dict[str, Any]:
    return {"type": "result", "report": None, "warnings": [], "error": error}


def can_connect(url: str) -> bool:
    """Without this, every tool waits for a website that is down, and the scan finds nothing."""
    parts = urlsplit(url)
    port = parts.port or {"http": 80, "https": 443}[parts.scheme]
    try:
        socket.create_connection((parts.hostname or "", port), timeout=10).close()
    except OSError:
        return False
    return True


def _result(result: VersRunResult) -> dict[str, Any]:
    error, report = "", None
    if result.timed_out:
        error = "The scan took too long and was stopped."
    elif not result.ok or result.report is None:
        lines = [line for line in result.stderr_tail.splitlines() if line.strip()]
        error = f"Vers failed: {lines[-1].strip() if lines else f'exit code {result.exit_code}'}"
    else:
        try:
            report = json.loads(result.report)
        except ValueError:
            error = "Vers wrote a report that is not valid JSON."
    warnings = [w for w in result.warnings if not _NOT_FOR_USERS.search(w)]
    return {"type": "result", "report": report, "warnings": warnings, "error": error}


def stream_scan(request: ScanRequest, config: VersRunConfig) -> Generator[str]:
    events: queue.Queue[dict[str, Any]] = queue.Queue()
    stop = threading.Event()
    authorization = ScanAuthorization(
        asset_id=request.website_id,
        host=request.host,
        verified=True,  # the worker checked this; the runner checks the host again
        verified_at=request.verified_at,
        allowed_modes=frozenset({"standard"}),
        allow_cms_scanners=False,
    )

    def on_line(line: str) -> None:
        if match := _STAGE.search(line):
            events.put({"type": "stage", "text": match[1]})
        elif _SKIPPED.search(line):
            events.put({"type": "skipped"})

    def scan() -> None:
        try:
            result = run_vers(
                request.url, "standard", authorization, config, on_line=on_line, stop=stop
            )
            events.put(_result(result))
        except (OSError, ScanRefusedError) as exc:
            events.put(_failed(str(exc)))

    threading.Thread(target=scan, daemon=True).start()
    # Vers announces a stage before it decides to skip it. Hold each stage for a moment, so
    # that the user never reads about a tool that did not run.
    held: dict[str, Any] | None = None
    try:
        while True:
            try:
                event = events.get(timeout=_SKIP_NOTICE_S if held else _ALIVE_EVERY_S)
            except queue.Empty:
                event = {"type": "alive"}
            if held and event["type"] != "skipped":
                yield json.dumps(held) + "\n"
            held = event if event["type"] == "stage" else None
            if event["type"] in ("alive", "result"):
                yield json.dumps(event) + "\n"
            if event["type"] == "result":
                return
    finally:  # also when the worker disconnected
        stop.set()


class _ScanResponse(StreamingResponse):
    """Ends the scan with the response. Starlette alone leaves the generator open when the
    worker disconnects, and the scan would go on for nobody.
    """

    def __init__(self, events: Generator[str]) -> None:
        super().__init__(events, media_type=_NDJSON)
        self._events = events

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        try:
            await super().__call__(scope, receive, send)
        finally:
            # No thread is inside the generator now: a cancelled response waits for it.
            self._events.close()


app = FastAPI(title="Dark Watch scanner", docs_url=None, redoc_url=None, openapi_url=None)


@app.post("/ping", dependencies=[Depends(_check_token)])
def ping() -> dict[str, bool]:
    return {"ok": True}


@app.post("/ownership", dependencies=[Depends(_check_token)])
def ownership(request: ProofRequest) -> ProofResponse:
    try:
        return ProofResponse(method=find_proof(request.url, request.token))
    except ProofUnavailableError:
        return ProofResponse(method=None, checked=False)


@app.post("/scan", dependencies=[Depends(_check_token)])
def scan(request: ScanRequest) -> Response:
    if can_connect(request.url):
        return _ScanResponse(stream_scan(request, run_config()))
    error = "The website did not answer. Check the address and that the website is online."
    return Response(json.dumps(_failed(error)) + "\n", media_type=_NDJSON)
