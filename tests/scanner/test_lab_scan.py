"""darkwatch-scan may only ever reach this machine."""

from __future__ import annotations

from pathlib import Path

import pytest

from darkwatch.scanner import ScanRefusedError
from darkwatch.scanner.__main__ import lab_authorization, main

from .test_vers_runner import _fake_vers, posix_only


@pytest.mark.parametrize(
    "url",
    [
        "http://example.com",
        "http://localhost:80",
        "http://10.0.0.5",
        "http://0.0.0.0",
        "nonsense",
        "http://127.0.0.1.example.com",
        "http://127.0.0.1@example.com",
    ],
)
def test_only_loopback_addresses(url: str, tmp_path: Path) -> None:
    with pytest.raises(ScanRefusedError, match="loopback"):
        lab_authorization(url)
    vers = tmp_path / "must-not-run"
    assert main([url, "--vers", str(vers), "--out", str(tmp_path / "r.json")]) == 2


def test_deep_mode_is_never_authorized() -> None:
    assert "deep" not in lab_authorization("http://127.0.0.1:8081").allowed_modes


@posix_only
def test_scan_saves_the_report(tmp_path: Path) -> None:
    body = 'import sys; a = sys.argv; open(a[a.index("--output") + 1], "w").write("{}")'
    out = tmp_path / "scans" / "t2.json"
    vers = _fake_vers(tmp_path, body)
    assert main(["http://127.0.0.1:8082", "--vers", str(vers), "--out", str(out)]) == 0
    assert out.read_text().strip() == "{}"
    assert (
        main(
            [
                "http://127.0.0.1:8082",
                "--vers",
                str(_fake_vers(tmp_path, "raise SystemExit(3)")),
                "--out",
                str(tmp_path / "x.json"),
            ]
        )
        == 1
    )


@posix_only
def test_vers_warnings_are_shown(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    body = (
        'import sys; a = sys.argv; open(a[a.index("--output") + 1], "w").write("{}")\n'
        'print("[2026-12-23] [WARN] Target redirects to another host", file=sys.stderr)'
    )
    args = ["http://127.0.0.1:8082", "--vers", str(_fake_vers(tmp_path, body))]
    assert main([*args, "--out", str(tmp_path / "r.json")]) == 0
    assert "vers: Target redirects to another host" in capsys.readouterr().err
