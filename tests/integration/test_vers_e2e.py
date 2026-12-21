"""Runs the real Vers script, with Vers's own fake tools, through runner + ingest.

No network traffic: every external tool is Vers's test double, which replays
Vers's fixtures. Opt in by pointing VERS_REPO at a Vers checkout:

    VERS_REPO=../vers pytest tests/integration
"""

from __future__ import annotations

import os
import shutil
import stat
import sys
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

import pytest

from darkwatch.ingest import ScanContext, ingest_report
from darkwatch.scanner import ScanAuthorization, VersRunConfig, run_vers

VERS_REPO = os.environ.get("VERS_REPO")
FAKE_TOOLS = [
    "amass",
    "httpx",
    "wappy",
    "whatweb",
    "retire",
    "testssl.sh",
    "testssl",
    "nuclei",
    "nmap",
    "wpscan",
    "droopescan",
    "cmsmap",
    "joomscan",
    "joomscan.pl",
    "curl",
]

pytestmark = pytest.mark.skipif(
    not VERS_REPO or shutil.which("jq") is None or sys.platform == "win32",
    reason="set VERS_REPO to a Vers checkout (needs bash and jq)",
)


@pytest.fixture
def fake_vers(tmp_path: Path) -> tuple[Path, Path]:
    assert VERS_REPO is not None
    repo = Path(VERS_REPO).resolve()
    bindir = tmp_path / "bin"
    bindir.mkdir()
    for tool in FAKE_TOOLS:
        (bindir / tool).symlink_to(repo / "tests" / "fakebin" / "fake-tool")
    wrapper = tmp_path / "vers-wrapper"
    wrapper.write_text(
        "#!/usr/bin/env bash\n"
        f"export VERS_FIXTURES={repo / 'tests' / 'fixtures'}\n"
        f'exec bash {repo / "vers"} "$@"\n',
        encoding="utf-8",
    )
    wrapper.chmod(wrapper.stat().st_mode | stat.S_IXUSR)
    return wrapper, bindir


def test_vers_run_ingests_cleanly(fake_vers: tuple[Path, Path]) -> None:
    wrapper, bindir = fake_vers
    auth = ScanAuthorization(
        asset_id=uuid4(), host="example.com", verified=True, verified_at=datetime.now(UTC)
    )
    config = VersRunConfig(vers_path=wrapper, extra_path=(str(bindir),), total_timeout_s=300)

    run = run_vers("https://example.com", "standard", auth, config)
    assert run.ok, run.stderr_tail
    assert "--no-nmap set" in run.stdout_tail + run.stderr_tail

    assert run.report is not None
    ctx = ScanContext(uuid4(), auth.asset_id, uuid4(), "example.com")
    result = ingest_report(run.report, ctx)

    assert result.warnings == []
    assert not [c for c in result.coverage if c.reason == "ingest_rejected"]
    ready = {(o.technology, o.version) for o in result.cve_ready}
    assert ("Apache", "2.4.49") in ready
    assert ("Nginx", "1.18.0") in ready
