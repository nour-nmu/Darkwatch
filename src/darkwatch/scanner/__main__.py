"""darkwatch-scan: run Vers on a lab target on this machine and save its report.

    darkwatch-scan http://127.0.0.1:8082 --vers ../vers/vers --out scans/t2.json

Only loopback addresses are accepted. Ownership verification and scan
authorization live in the platform, which does not exist yet, so this command
must not be able to reach anyone else's system. Linux, macOS or WSL only.
"""

from __future__ import annotations

import argparse
import sys
from datetime import UTC, datetime
from ipaddress import ip_address
from pathlib import Path
from urllib.parse import urlsplit
from uuid import UUID

from darkwatch.scanner.vers_runner import (
    ScanAuthorization,
    ScanRefusedError,
    UnsupportedPlatformError,
    VersRunConfig,
    run_vers,
)

_LAB_ASSET = UUID("00000000-0000-4000-8000-00000000d001")


def lab_authorization(url: str) -> ScanAuthorization:
    """Authorization for a target on this machine. Refuses everything else."""
    host = urlsplit(url).hostname or ""
    try:
        loopback = ip_address(host).is_loopback
    except ValueError:  # a name, which DNS could point anywhere
        loopback = False
    if not loopback:
        raise ScanRefusedError(
            f"{host or url!r} is not a loopback address; use http://127.0.0.1:PORT"
        )
    return ScanAuthorization(
        asset_id=_LAB_ASSET,
        host=host,
        verified=True,
        verified_at=datetime.now(UTC),
        allowed_modes=frozenset({"passive", "standard"}),
    )


def _warnings(log: str) -> list[str]:
    """Vers's warnings, e.g. a missing tool or a redirect it did not follow."""
    return [
        "vers: " + line.partition("[WARN]")[2].strip()
        for line in log.splitlines()
        if "[WARN]" in line
    ]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="darkwatch-scan", description=__doc__, formatter_class=argparse.RawTextHelpFormatter
    )
    parser.add_argument("url")
    parser.add_argument("--vers", type=Path, required=True, help="path to the vers script")
    parser.add_argument("--out", type=Path, required=True, help="where to save the JSON report")
    parser.add_argument("--mode", choices=("passive", "standard"), default="standard")
    parser.add_argument("--tools", action="append", default=[], help="extra folder with scanners")
    parser.add_argument(
        "--tool-home",
        type=Path,
        default=Path.home(),
        help="HOME for the scanners: nuclei-templates/ and .wpscan/ live there (default: yours)",
    )
    args = parser.parse_args(argv)

    try:
        config = VersRunConfig(
            vers_path=args.vers.resolve(), extra_path=tuple(args.tools), tool_home=args.tool_home
        )
        result = run_vers(args.url, args.mode, lab_authorization(args.url), config)
    except (OSError, ScanRefusedError, UnsupportedPlatformError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if not result.ok or result.report is None:
        reason = "timed out" if result.timed_out else f"exit code {result.exit_code}"
        print(f"error: Vers failed ({reason})\n{result.stderr_tail}", file=sys.stderr)
        return 1
    for line in dict.fromkeys(_warnings(result.stderr_tail)):
        print(line, file=sys.stderr)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_bytes(result.report)
    print(f"wrote {args.out} ({result.duration_s:.0f} s)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
