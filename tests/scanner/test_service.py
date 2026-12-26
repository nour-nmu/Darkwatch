from __future__ import annotations

import json
import socket
import threading
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import uuid4

import httpx
import pytest
from fastapi.testclient import TestClient

from darkwatch.scanner import VersRunConfig, ownership, run_vers
from darkwatch.scanner.ownership import find_proof
from darkwatch.scanner.service import TOKEN_ENV, ScanRequest, app, stream_scan

from .test_vers_runner import WRITE_REPORT, _fake_vers, auth, posix_only

STAGES = """
import sys
print("\\n━━ Stage 5  ·  WhatWeb (standard, non-aggressive) ━━", file=sys.stderr, flush=True)
print("━━ Stage 9  ·  nmap ━━\\n[INFO] --no-nmap set — skipping nmap", file=sys.stderr, flush=True)
print("[WARN]  a tool is missing", file=sys.stderr)
print("[WARN]  Wappy skipped (optional): go install ...", file=sys.stderr)
"""


def _scan(tmp_path: Path, body: str, **config: Any) -> list[dict[str, Any]]:
    request = ScanRequest(
        url="https://example.com",
        host="example.com",
        website_id=uuid4(),
        verified_at=datetime.now(UTC),
    )
    settings = VersRunConfig(vers_path=_fake_vers(tmp_path, body), **config)
    return [json.loads(line) for line in stream_scan(request, settings)]


@posix_only
def test_progress_and_report_are_streamed(tmp_path: Path) -> None:
    *progress, result = _scan(tmp_path, STAGES + WRITE_REPORT)
    assert {"type": "stage", "text": "WhatWeb (standard, non-aggressive)"} in progress
    assert "nmap" not in str(progress)  # it was announced and then skipped
    assert result["report"]["tool"] == "vers"
    assert result["warnings"] == ["a tool is missing"]
    assert result["error"] == ""


@posix_only
@pytest.mark.parametrize(
    ("body", "config", "message"),
    [
        ("import sys; sys.exit('no target')", {}, "no target"),
        ("import time; time.sleep(30)", {"total_timeout_s": 1}, "too long"),
    ],
)
def test_a_failed_scan_has_a_reason(
    tmp_path: Path, body: str, config: dict[str, Any], message: str
) -> None:
    [result] = _scan(tmp_path, body, **config)
    assert result["report"] is None
    assert message in result["error"]


@posix_only
def test_stop_kills_the_scan(tmp_path: Path) -> None:
    stop = threading.Event()
    threading.Timer(0.3, stop.set).start()
    start = time.monotonic()
    config = VersRunConfig(vers_path=_fake_vers(tmp_path, "import time; time.sleep(30)"))
    result = run_vers("https://example.com", "standard", auth(), config, stop=stop)
    assert not result.ok
    assert time.monotonic() - start < 5


def test_every_endpoint_needs_the_token(monkeypatch: pytest.MonkeyPatch) -> None:
    client = TestClient(app)
    monkeypatch.delenv(TOKEN_ENV, raising=False)
    assert client.post("/ping", headers={"X-Scanner-Token": ""}).status_code == 401
    monkeypatch.setenv(TOKEN_ENV, "secret")
    assert client.post("/ping", headers={"X-Scanner-Token": "wrong"}).status_code == 401
    assert client.post("/ping", headers={"X-Scanner-Token": "secret"}).status_code == 200
    for path in ("/scan", "/ownership"):
        assert client.post(path, json={}).status_code == 401


def test_a_website_that_is_down_is_not_scanned(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(TOKEN_ENV, "secret")
    with socket.socket() as reserved:  # bound but not listening, so a connection is refused
        reserved.bind(("127.0.0.1", 0))
        body = {
            "url": f"http://127.0.0.1:{reserved.getsockname()[1]}",
            "host": "127.0.0.1",
            "website_id": str(uuid4()),
            "verified_at": datetime.now(UTC).isoformat(),
        }
        response = TestClient(app).post("/scan", json=body, headers={"X-Scanner-Token": "secret"})
    assert response.json()["report"] is None
    assert "did not answer" in response.json()["error"]


def _site(status: int = 200, text: str = "", **headers: str) -> httpx.MockTransport:
    return httpx.MockTransport(lambda _: httpx.Response(status, text=text, headers=headers))


def test_ownership_proof(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ownership, "_dns_has_token", lambda host, token: False)
    url = "https://example.com/app"
    assert find_proof(url, "tok", transport=_site(text=" tok\n")) == "file"
    assert find_proof(url, "tok", transport=_site(text="page with tok in it")) is None
    assert find_proof(url, "tok", transport=_site(404, "tok")) is None
    assert find_proof(url, "tok", transport=_site(302, location="https://evil/tok")) is None
    assert find_proof(url, "tok", transport=_site(text="tok" + " " * 2000)) is None
    monkeypatch.setattr(ownership, "_dns_has_token", lambda host, token: host == "example.com")
    assert find_proof(url, "tok", transport=_site(404)) == "dns"
