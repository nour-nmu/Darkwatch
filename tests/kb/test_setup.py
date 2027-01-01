"""What publishers say about the setup a CVE needs, from record to snapshot."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import text
from sqlalchemy.orm import Session

from darkwatch.kb.setup import (
    MAX_CHARS,
    NeededSetup,
    needed_setup,
    read_setups,
    store_setups,
    stored_setups,
    write_setups,
)
from darkwatch.kb.snapshot import (
    export_snapshot,
    import_snapshot,
    kb_fingerprint,
    read_snapshot_setups,
)
from darkwatch.kb.source import InMemoryKbSource, LocalKbSource
from darkwatch.kb.store import write_cve
from tests.kb.conftest import NOW, load_raw_cve, needs_db

CVE = "CVE-2021-41773"
SETUP = NeededSetup("acme", "mod_x is enabled.")


def record(*stated: dict[str, Any], state: str = "PUBLISHED") -> dict[str, Any]:
    return {
        "cveMetadata": {"cveId": CVE, "state": state, "assignerShortName": "acme"},
        "containers": {"cna": {"configurations": list(stated)}},
    }


def test_the_statement_is_kept_in_its_own_words() -> None:
    stated = [
        {"lang": "en", "value": "mod_x\n  is enabled."},
        {"lang": "es", "value": "mod_x activado"},
        {"lang": "en-US", "value": "mod_x is enabled."},
    ]
    assert needed_setup(record(*stated)) == SETUP
    assert needed_setup(record(*stated, state="REJECTED")) is None
    for nothing in ("N/A", " ", "-"):
        assert needed_setup(record({"lang": "en", "value": nothing})) is None
    assert needed_setup({"cveMetadata": {"state": "PUBLISHED"}, "containers": {}}) is None
    long = needed_setup(record({"lang": "en", "value": "word " * MAX_CHARS}))
    assert long is not None
    assert len(long.text) <= MAX_CHARS + 2
    assert long.text.endswith("word …")


@pytest.mark.parametrize(
    ("statement", "none_needed"),
    [
        ("No special configuration is required to be affected by this issue.", True),
        ("No specific configuration is required to be vulnerable to CVE-2024-8100.", True),
        ("There are no special settings needed", True),
        ("No special configuration is required if mod_x is enabled.", False),
        ("No special configuration is required. HTTP/2 must be enabled.", False),
        ("mod_x is enabled.", False),
    ],
)
def test_only_a_plain_no_means_that_nothing_is_needed(statement: str, none_needed: bool) -> None:
    assert NeededSetup("acme", statement).none_needed is none_needed


def test_the_file_gives_back_what_was_written() -> None:
    setups = {"CVE-2026-2": SETUP, "CVE-2026-1": NeededSetup("é", "“x”")}
    assert read_setups(write_setups(setups)) == setups
    assert write_setups(setups) == write_setups(dict(reversed(setups.items())))


@needs_db
def test_a_snapshot_has_the_setups_of_its_cves(
    session: Session, run_id: int, tmp_path: Path
) -> None:
    raw = load_raw_cve(CVE)
    write_cve(session, raw, run_id, NOW)
    session.commit()
    without = kb_fingerprint(session)
    store_setups(session, {"CVE-1999-0001": SETUP})
    session.commit()
    assert kb_fingerprint(session) == without  # a CVE that is not in the knowledge base

    store_setups(session, {CVE: SETUP}, replaces=[CVE])
    session.commit()
    manifest = export_snapshot(session, tmp_path)
    assert manifest.snapshot_id == kb_fingerprint(session) != without
    assert read_snapshot_setups(tmp_path) == {CVE: SETUP}

    memory = InMemoryKbSource([raw], setups=read_snapshot_setups(tmp_path))
    assert memory.snapshot_id == manifest.snapshot_id
    assert memory.get_cve(CVE) == LocalKbSource(session).get_cve(CVE)

    session.execute(text("TRUNCATE kb_cve, kb_setup, kb_sync_run CASCADE"))
    session.commit()
    session.expunge_all()
    import_snapshot(session, tmp_path)
    assert stored_setups(session) == {CVE: SETUP}
