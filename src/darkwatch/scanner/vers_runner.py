"""Run Vers as a subprocess against one verified, authorized asset.

Safety rules enforced here (see docs/vers-runner.md):

- Refuses to run unless the asset's ownership is verified and the target URL's
  host is exactly the authorized host.
- Builds a fixed argument list. Never passes --include-discovered,
  --force-intrusive or --force-nmap. nmap and CMS scanners are disabled unless
  the authorization allows them. Deep mode needs explicit authorization.
- No shell. stdin is /dev/null, so Vers's interactive prompts take their safe
  "no" default.
- Minimal environment. The WPScan token is passed by environment variable, not
  on the command line, and is redacted from captured output.
- A hard wall-clock timeout kills every process of the scan, including tools that
  moved to their own process group (GNU timeout does that).
- The report is read with a size limit and returned as bytes. Validation is the
  ingest step's job; the runner never touches the database.
"""

from __future__ import annotations

import contextlib
import os
import re
import signal
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import IO, Literal
from urllib.parse import urlsplit
from uuid import UUID

from darkwatch.ingest.vers_report import MAX_REPORT_BYTES

Mode = Literal["passive", "standard", "deep"]

# Same shape Vers itself accepts (validate_target in vers).
_VERS_URL = re.compile(r"https?://[A-Za-z0-9._~-]+(:[0-9]+)?(/.*)?")
_OUTPUT_TAIL = 20_000


class UnsupportedPlatformError(RuntimeError):
    """The runner was started on an OS it cannot run Vers on (native Windows)."""


class ScanRefusedError(Exception):
    """The scan request is not allowed. Nothing was run."""


@dataclass(frozen=True)
class ScanAuthorization:
    """The asset's verification and scan authorization, from the database.

    Only the platform creates these, after ownership verification
    (DNS TXT or HTTP file) and the owner's explicit scan authorization.
    """

    asset_id: UUID
    host: str
    verified: bool
    verified_at: datetime | None
    allowed_modes: frozenset[Mode] = frozenset({"passive", "standard"})
    allow_nmap: bool = False
    allow_cms_scanners: bool = True


@dataclass(frozen=True)
class VersRunConfig:
    vers_path: Path
    per_tool_timeout_s: int = 30
    total_timeout_s: int = 1800
    wpscan_token: str | None = field(default=None, repr=False)
    work_root: Path | None = None
    extra_path: tuple[str, ...] = ()
    # HOME for the tools, holding data they need: nuclei-templates/ (without it nuclei
    # finds nothing) and .wpscan/. Default: an empty directory per scan.
    tool_home: Path | None = None


@dataclass(frozen=True)
class VersRunResult:
    command: tuple[str, ...]
    exit_code: int | None
    timed_out: bool
    duration_s: float
    report: bytes | None
    stdout_tail: str
    stderr_tail: str

    @property
    def ok(self) -> bool:
        return self.exit_code == 0 and not self.timed_out and self.report is not None

    @property
    def warnings(self) -> tuple[str, ...]:
        """Vers's warnings, e.g. a missing tool or a redirect it did not follow."""
        lines = (line.partition("[WARN]") for line in self.stderr_tail.splitlines())
        return tuple(dict.fromkeys(text.strip() for _, mark, text in lines if mark))


def _check_target(target_url: str, auth: ScanAuthorization) -> None:
    if not auth.verified or auth.verified_at is None:
        raise ScanRefusedError("asset ownership is not verified")
    if not _VERS_URL.fullmatch(target_url):
        raise ScanRefusedError("target URL is not a plain http(s) URL")
    parts = urlsplit(target_url)
    if parts.username or parts.password:
        raise ScanRefusedError("target URL must not contain credentials")
    host = (parts.hostname or "").rstrip(".").lower()
    if host != auth.host.rstrip(".").lower():
        raise ScanRefusedError(f"target host {host!r} is not the authorized host {auth.host!r}")


def build_command(
    target_url: str,
    mode: Mode,
    auth: ScanAuthorization,
    config: VersRunConfig,
    output_path: Path,
    artifacts_dir: Path,
) -> list[str]:
    """Return the exact Vers argument list for an authorized scan."""
    _check_target(target_url, auth)
    if mode not in auth.allowed_modes:
        raise ScanRefusedError(f"mode {mode!r} is not authorized for this asset")
    if not 1 <= config.per_tool_timeout_s <= 600:
        raise ScanRefusedError("per-tool timeout must be between 1 and 600 seconds")

    cmd = [
        str(config.vers_path),
        "--url",
        target_url,
        "--mode",
        mode,
        "--output",
        str(output_path),
        "--artifacts-dir",
        str(artifacts_dir),
        "--timeout",
        str(config.per_tool_timeout_s),
    ]
    if not auth.allow_nmap:
        cmd.append("--no-nmap")
    if not auth.allow_cms_scanners:
        cmd.append("--skip-cms")
    if mode == "deep":
        # Only reached when the owner explicitly authorized deep mode.
        cmd.append("--i-have-permission")
    return cmd


def _env(config: VersRunConfig, home: Path) -> dict[str, str]:
    path_parts = [*config.extra_path, "/usr/local/bin", "/usr/bin", "/bin"]
    env = {
        "PATH": os.pathsep.join(path_parts),
        "HOME": str(home),
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "NO_COLOR": "1",
    }
    if config.wpscan_token:
        env["WPSCAN_API_TOKEN"] = config.wpscan_token
    return env


class _OutputReader(threading.Thread):
    """Reads one output pipe to its end, keeping the last part and reporting each line."""

    def __init__(
        self, pipe: IO[bytes], secret: str | None, on_line: Callable[[str], None] | None = None
    ) -> None:
        super().__init__(daemon=True)
        self._pipe, self._secret, self._on_line = pipe, secret, on_line
        self._data = b""
        self.start()

    def _text(self, data: bytes) -> str:
        text = data.decode("utf-8", errors="replace")
        return text.replace(self._secret, "***") if self._secret else text

    def run(self) -> None:
        # A bounded readline: a line without an end must not fill the memory.
        while line := self._pipe.readline(_OUTPUT_TAIL):
            self._data = (self._data + line)[-_OUTPUT_TAIL:]
            if self._on_line:
                self._on_line(self._text(line).rstrip())

    def tail(self) -> str:
        """Everything read, once the pipe has closed (at most its last part)."""
        self.join(timeout=5)
        return self._text(self._data)


def _kill_scan(proc: subprocess.Popen[bytes]) -> None:
    """Kill the scan's whole session. start_new_session made proc its leader."""
    pids = [proc.pid]
    for stat in Path("/proc").glob("[0-9]*/stat"):  # Linux and WSL; no matches on macOS
        try:
            # pid (comm) state ppid pgrp session ...; comm may contain spaces and ")"
            session = int(stat.read_text().rpartition(")")[2].split()[3])
        except (OSError, ValueError, IndexError):
            continue  # it ended meanwhile
        if session == proc.pid:
            pids.append(int(stat.parent.name))
    with contextlib.suppress(ProcessLookupError):
        os.killpg(proc.pid, signal.SIGKILL)
    for pid in pids[1:]:
        with contextlib.suppress(ProcessLookupError):
            os.kill(pid, signal.SIGKILL)


def _read_report(path: Path) -> bytes | None:
    if not path.is_file():
        return None
    if path.stat().st_size > MAX_REPORT_BYTES:
        return None
    return path.read_bytes()


def run_vers(
    target_url: str,
    mode: Mode,
    auth: ScanAuthorization,
    config: VersRunConfig,
    *,
    on_line: Callable[[str], None] | None = None,
    stop: threading.Event | None = None,
) -> VersRunResult:
    """Run one Vers scan. Raises ScanRefusedError before running anything if not allowed.

    `on_line` gets each line of Vers's progress log (stderr) as it is written, from
    another thread. Setting `stop` kills the scan; the result is then not ok.
    """
    with tempfile.TemporaryDirectory(prefix="vers-run-", dir=config.work_root) as tmp:
        work = Path(tmp)
        output = work / "report.json"
        artifacts = work / "artifacts"
        home = config.tool_home or work / "home"
        home.mkdir(exist_ok=True)
        cmd = build_command(target_url, mode, auth, config, output, artifacts)
        if sys.platform == "win32":
            # Vers is a Bash tool and the timeout kills a POSIX process group.
            raise UnsupportedPlatformError(
                "the Vers runner needs Linux, macOS or WSL; on Windows run it inside WSL"
            )

        start = time.monotonic()
        timed_out = False
        proc = subprocess.Popen(  # noqa: S603 - fixed argument list, no shell
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd=work,
            env=_env(config, home),
            start_new_session=True,
        )
        assert proc.stdout is not None  # noqa: S101 - it is PIPE
        assert proc.stderr is not None  # noqa: S101 - it is PIPE
        stdout = _OutputReader(proc.stdout, config.wpscan_token)
        stderr = _OutputReader(proc.stderr, config.wpscan_token, on_line)
        deadline = start + config.total_timeout_s
        while proc.poll() is None:
            stopped = stop is not None and stop.is_set()
            timed_out = time.monotonic() >= deadline
            if stopped or timed_out:
                _kill_scan(proc)
                proc.wait()
                break
            with contextlib.suppress(subprocess.TimeoutExpired):
                proc.wait(timeout=min(0.5, max(0.01, deadline - time.monotonic())))
        duration = time.monotonic() - start

        return VersRunResult(
            command=tuple(cmd),
            exit_code=None if timed_out else proc.returncode,
            timed_out=timed_out,
            duration_s=round(duration, 3),
            report=None if timed_out else _read_report(output),
            stdout_tail=stdout.tail(),
            stderr_tail=stderr.tail(),
        )
