from __future__ import annotations

from datetime import timedelta
from pathlib import Path

import pytest
from sqlalchemy import text
from sqlalchemy.orm import Session, sessionmaker

from darkwatch.kb.models import KbSyncRun
from darkwatch.kb.snapshot import (
    data_as_of,
    export_snapshot,
    import_snapshot,
    kb_fingerprint,
)
from darkwatch.kb.store import write_cve
from tests.kb.conftest import ALL_FIXTURE_IDS, NOW, load_raw_cve, needs_db

pytestmark = needs_db


def _fill(session: Session, run_id: int) -> None:
    for cve_id in ALL_FIXTURE_IDS:
        write_cve(session, load_raw_cve(cve_id), run_id, NOW)
    session.commit()


def _wipe(session: Session) -> None:
    session.execute(
        text(
            "TRUNCATE kb_cpe_match, kb_config_node, kb_reference, kb_weakness, kb_cvss, "
            "kb_cve, kb_sync_run RESTART IDENTITY CASCADE"
        )
    )
    session.commit()


def test_export_is_deterministic(session: Session, run_id: int, tmp_path: Path) -> None:
    _fill(session, run_id)
    a = export_snapshot(session, tmp_path / "a")
    b = export_snapshot(session, tmp_path / "b")
    assert a.snapshot_id == b.snapshot_id == kb_fingerprint(session)
    assert a.sha256 == b.sha256
    assert a.cve_count == len(ALL_FIXTURE_IDS)
    data_a = (tmp_path / "a" / "snapshot.jsonl.gz").read_bytes()
    assert data_a == (tmp_path / "b" / "snapshot.jsonl.gz").read_bytes()


def test_import_reproduces_the_kb(
    sessions: sessionmaker[Session], run_id: int, tmp_path: Path
) -> None:
    with sessions() as s:
        _fill(s, run_id)
        manifest = export_snapshot(s, tmp_path)
        _wipe(s)
    with sessions() as s:
        imported = import_snapshot(s, tmp_path)
        assert imported.snapshot_id == manifest.snapshot_id
        assert kb_fingerprint(s) == manifest.snapshot_id


def test_tampered_snapshot_is_rejected(session: Session, run_id: int, tmp_path: Path) -> None:
    _fill(session, run_id)
    export_snapshot(session, tmp_path)
    _wipe(session)
    data = tmp_path / "snapshot.jsonl.gz"
    data.write_bytes(data.read_bytes() + b"x")
    with pytest.raises(ValueError, match="sha256"):
        import_snapshot(session, tmp_path)


def test_import_refuses_non_empty_kb(session: Session, run_id: int, tmp_path: Path) -> None:
    _fill(session, run_id)
    export_snapshot(session, tmp_path)
    with pytest.raises(ValueError, match="not empty"):
        import_snapshot(session, tmp_path)


def test_snapshot_keeps_the_date_nvd_was_read(
    sessions: sessionmaker[Session], run_id: int, tmp_path: Path
) -> None:
    """Exporting or importing later must not make old data look new."""
    synced = NOW - timedelta(days=90)
    with sessions() as s:
        run = s.get(KbSyncRun, run_id)
        assert run is not None
        run.scope = {"products": ["openssl"]}
        run.started_at = synced
        _fill(s, run_id)
        assert export_snapshot(s, tmp_path).data_as_of == data_as_of(s).isoformat()  # type: ignore[union-attr]
        _wipe(s)
    with sessions() as s:
        import_snapshot(s, tmp_path)
        assert data_as_of(s) == synced
