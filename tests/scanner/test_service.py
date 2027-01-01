from __future__ import annotations

import json
import os
import socket
import threading
import time
from collections.abc import Callable
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any
from uuid import uuid4

import dns.resolver
import httpx
import pytest
import uvicorn
from fastapi.testclient import TestClient

from darkwatch.scanner import VersRunConfig, ownership, run_vers, service
from darkwatch.scanner.ownership import ProofUnavailableError, find_proof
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


def _wait_for(condition: Callable[[], bool], timeout_s: float = 10) -> None:
    deadline = time.monotonic() + timeout_s
    while not condition():
        assert time.monotonic() < deadline, "timed out"
        time.sleep(0.05)


def _is_running(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    return True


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


@posix_only
def test_a_scan_ends_when_the_worker_disconnects(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Over real HTTP: the web server, not the test, has to notice that nobody is listening."""
    pid_file = tmp_path / "pid"
    body = f"import os, time; open({str(pid_file)!r}, 'w').write(str(os.getpid())); time.sleep(60)"
    config = VersRunConfig(vers_path=_fake_vers(tmp_path, body))
    monkeypatch.setattr(service, "run_config", lambda: config)
    monkeypatch.setattr(service, "outage", lambda url: "")
    monkeypatch.setattr(service, "_ALIVE_EVERY_S", 0.2)
    monkeypatch.setenv(TOKEN_ENV, "secret")

    server = uvicorn.Server(uvicorn.Config(app, port=0, log_level="error"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    try:
        _wait_for(lambda: server.started)
        port = server.servers[0].sockets[0].getsockname()[1]
        request = {
            "url": "https://example.com",
            "host": "example.com",
            "website_id": str(uuid4()),
            "verified_at": datetime.now(UTC).isoformat(),
        }
        with httpx.stream(
            "POST",
            f"http://127.0.0.1:{port}/scan",
            json=request,
            headers={"X-Scanner-Token": "secret"},
            trust_env=False,
        ) as response:
            next(response.iter_lines())
            _wait_for(lambda: pid_file.exists() and pid_file.read_text() != "")
            pid = int(pid_file.read_text())
            os.kill(pid, 0)  # the scan is running
        _wait_for(lambda: not _is_running(pid))
    finally:
        server.should_exit = True
        thread.join(timeout=10)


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


@pytest.mark.parametrize(
    ("answers", "down"),
    [
        ({"/": [503]}, True),
        ({"/": [302], "/login": [502]}, True),
        ({"/": [503, 200]}, False),  # it was only restarting
        ({"/": [500]}, False),  # the website is there, and its error page can name software
        ({"/": [404]}, False),
        ({"/": ["elsewhere"]}, False),
    ],
)
def test_an_error_page_is_not_scanned(
    monkeypatch: pytest.MonkeyPatch, answers: dict[str, list[int | str]], down: bool
) -> None:
    class Website(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            queued = answers[self.path]
            answer = queued.pop(0) if len(queued) > 1 else queued[0]
            self.send_response(302 if answer == "elsewhere" else int(answer))
            if answer == "elsewhere":
                self.send_header("Location", "http://other.invalid/")
            elif answer == 302:
                self.send_header("Location", "/login")
            self.end_headers()

        def log_message(self, *args: object) -> None:
            pass

    monkeypatch.setattr(service, "_OUTAGE_RETRIES_S", (0, 0))
    monkeypatch.setenv("NO_PROXY", "127.0.0.1")
    with HTTPServer(("127.0.0.1", 0), Website) as server:
        threading.Thread(target=server.serve_forever, daemon=True).start()
        error = service.outage(f"http://127.0.0.1:{server.server_port}/")
        server.shutdown()
    assert ("not available" in error) is down
    if down:
        assert str(answers.get("/login", answers["/"])[0]) in error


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


@pytest.mark.parametrize("dns_works", [True, False])
def test_no_answer_is_not_a_missing_proof(monkeypatch: pytest.MonkeyPatch, dns_works: bool) -> None:
    def resolve(*_: object, **__: object) -> object:
        raise dns.resolver.NXDOMAIN if dns_works else dns.resolver.LifetimeTimeout

    monkeypatch.setattr(dns.resolver, "resolve", resolve)
    with pytest.raises(ProofUnavailableError):
        find_proof("https://example.com", "tok", transport=_site(503 if dns_works else 404))
    if dns_works:
        assert find_proof("https://example.com", "tok", transport=_site(404)) is None
