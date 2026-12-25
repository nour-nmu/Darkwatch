from __future__ import annotations

import shutil
import stat
import sys
from datetime import UTC, datetime
from pathlib import Path

import pytest

from darkwatch.scanner import (
    ScanAuthorization,
    ScanRefusedError,
    UnsupportedPlatformError,
    VersRunConfig,
    build_command,
    run_vers,
)
from tests.contracts.factories import ASSET, FIXTURES

VERIFIED = datetime(2026, 12, 1, tzinfo=UTC)

# Running Vers needs bash and POSIX process groups: Linux, macOS or WSL.
posix_only = pytest.mark.skipif(sys.platform == "win32", reason="Vers runs only on POSIX/WSL")


def auth(**overrides: object) -> ScanAuthorization:
    base: dict[str, object] = {
        "asset_id": ASSET,
        "host": "example.com",
        "verified": True,
        "verified_at": VERIFIED,
    }
    base.update(overrides)
    return ScanAuthorization(**base)  # type: ignore[arg-type]


def cmd(
    target: str = "https://example.com", mode: str = "standard", **auth_kw: object
) -> list[str]:
    return build_command(
        target,
        mode,  # type: ignore[arg-type]
        auth(**auth_kw),
        VersRunConfig(vers_path=Path("/opt/vers/vers")),
        Path("/tmp/out.json"),  # noqa: S108
        Path("/tmp/art"),  # noqa: S108
    )


def test_default_command_is_conservative() -> None:
    c = cmd()
    assert c[:5] == [
        str(Path("/opt/vers/vers")),
        "--url",
        "https://example.com",
        "--mode",
        "standard",
    ]
    assert "--no-nmap" in c
    for forbidden in ("--include-discovered", "--force-intrusive", "--force-nmap"):
        assert forbidden not in c
    assert "--i-have-permission" not in c


def test_nmap_and_cms_follow_the_authorization() -> None:
    assert "--no-nmap" not in cmd(allow_nmap=True)
    assert "--skip-cms" in cmd(allow_cms_scanners=False)


def test_deep_mode_needs_explicit_authorization() -> None:
    with pytest.raises(ScanRefusedError, match="not authorized"):
        cmd(mode="deep")
    c = cmd(mode="deep", allowed_modes=frozenset({"deep"}))
    assert "--i-have-permission" in c


@pytest.mark.parametrize(
    ("kw", "message"),
    [
        ({"verified": False}, "not verified"),
        ({"verified_at": None}, "not verified"),
    ],
)
def test_unverified_asset_is_refused(kw: dict[str, object], message: str) -> None:
    with pytest.raises(ScanRefusedError, match=message):
        cmd(**kw)


@pytest.mark.parametrize(
    "target",
    [
        "https://other.com",
        "https://sub.example.com",
        "https://example.com.evil.net",
        "https://user:pw@example.com",
        "ftp://example.com",
        "https://example.com; rm -rf /",
        "example.com",
        "https://exa mple.com",
    ],
)
def test_target_must_be_the_authorized_host(target: str) -> None:
    with pytest.raises(ScanRefusedError):
        cmd(target=target)


def test_port_and_path_are_allowed_on_the_authorized_host() -> None:
    assert cmd(target="http://example.com:8081/app")[2] == "http://example.com:8081/app"


# --- running a fake Vers --------------------------------------------------------


def _fake_vers(tmp_path: Path, body: str) -> Path:
    script = tmp_path / "vers"
    script.write_text(f"#!{sys.executable}\n{body}", encoding="utf-8")
    script.chmod(script.stat().st_mode | stat.S_IXUSR)
    return script


WRITE_REPORT = f"""
import os, shutil, sys
args = sys.argv[1:]
out = args[args.index("--output") + 1]
shutil.copy({str(FIXTURES / "vers" / "sample-output.json")!r}, out)
print("stdin is tty:", os.isatty(0))
print("token:", os.environ.get("WPSCAN_API_TOKEN"))
print("leaked:", os.environ.get("AWS_SECRET_ACCESS_KEY"))
print("args:", " ".join(args))
"""


@posix_only
def test_run_returns_report_and_passes_safe_environment(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "should-not-leak")
    config = VersRunConfig(
        vers_path=_fake_vers(tmp_path, WRITE_REPORT), wpscan_token="tok-123", work_root=tmp_path
    )
    result = run_vers("https://example.com", "standard", auth(), config)

    assert result.ok
    assert result.report is not None
    assert b'"tool": "vers"' in result.report
    assert "stdin is tty: False" in result.stdout_tail
    assert "token: ***" in result.stdout_tail  # passed via env, redacted in output
    assert "tok-123" not in " ".join(result.command)
    assert "leaked: None" in result.stdout_tail
    # temporary work directory is cleaned up
    assert not any(p.name.startswith("vers-run-") for p in tmp_path.iterdir())


@posix_only
def test_missing_report_is_not_ok(tmp_path: Path) -> None:
    config = VersRunConfig(vers_path=_fake_vers(tmp_path, "import sys; sys.exit(0)\n"))
    result = run_vers("https://example.com", "standard", auth(), config)
    assert result.exit_code == 0
    assert result.report is None
    assert not result.ok


@posix_only
def test_failure_exit_code_is_reported(tmp_path: Path) -> None:
    body = "import sys; print('boom', file=sys.stderr); sys.exit(3)\n"
    config = VersRunConfig(vers_path=_fake_vers(tmp_path, body))
    result = run_vers("https://example.com", "standard", auth(), config)
    assert result.exit_code == 3
    assert "boom" in result.stderr_tail
    assert not result.ok


@posix_only
@pytest.mark.skipif(shutil.which("sleep") is None, reason="needs sleep")
def test_timeout_kills_the_process_group(tmp_path: Path) -> None:
    # The fake Vers starts a child that would outlive it if only the parent died.
    body = "import subprocess, time\nsubprocess.Popen(['sleep', '30'])\ntime.sleep(30)\n"
    config = VersRunConfig(vers_path=_fake_vers(tmp_path, body), total_timeout_s=1)
    result = run_vers("https://example.com", "standard", auth(), config)
    assert result.timed_out
    assert result.exit_code is None
    assert result.report is None
    assert result.duration_s < 10


@pytest.mark.skipif(sys.platform != "win32", reason="Windows-only behaviour")
def test_native_windows_is_refused_with_a_clear_message(tmp_path: Path) -> None:
    config = VersRunConfig(vers_path=_fake_vers(tmp_path, "pass\n"))
    with pytest.raises(UnsupportedPlatformError, match="WSL"):
        run_vers("https://example.com", "standard", auth(), config)


def test_refused_scan_runs_nothing(tmp_path: Path) -> None:
    marker = tmp_path / "ran"
    body = f"open({str(marker)!r}, 'w').write('x')\n"
    config = VersRunConfig(vers_path=_fake_vers(tmp_path, body))
    with pytest.raises(ScanRefusedError):
        run_vers("https://other.com", "standard", auth(), config)
    assert not marker.exists()


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="reads /proc")
def test_timeout_kills_tools_in_their_own_process_group(tmp_path: Path) -> None:
    """GNU timeout moves itself to a new group, which killing Vers's group misses."""
    body = (
        "import subprocess, time\n"
        "subprocess.Popen(['sleep', '31.7'], process_group=0)\n"
        "time.sleep(30)\n"
    )
    config = VersRunConfig(vers_path=_fake_vers(tmp_path, body), total_timeout_s=1)
    result = run_vers("https://example.com", "standard", auth(), config)
    assert result.timed_out
    assert result.duration_s < 10
    commands = [p.read_bytes() for p in Path("/proc").glob("[0-9]*/cmdline") if p.exists()]
    assert b"sleep\x0031.7\x00" not in commands


@posix_only
def test_tool_home_is_passed_as_home(tmp_path: Path) -> None:
    body = "import os, sys; print('home:', os.environ['HOME'])\n"
    config = VersRunConfig(vers_path=_fake_vers(tmp_path, body), tool_home=tmp_path)
    result = run_vers("https://example.com", "standard", auth(), config)
    assert f"home: {tmp_path}" in result.stdout_tail


def test_trailing_newline_in_url_is_refused(tmp_path: Path) -> None:
    config = VersRunConfig(vers_path=tmp_path / "vers")
    with pytest.raises(ScanRefusedError):
        run_vers("https://example.com\n", "standard", auth(), config)
