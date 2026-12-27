from __future__ import annotations

import json
from dataclasses import replace
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import text
from sqlalchemy.orm import Session, sessionmaker

from darkwatch.kb.catalog import MVP_CATALOG, catalog_pairs, get_product
from darkwatch.kb.models import KbSyncRun
from darkwatch.kb.runs import data_as_of
from darkwatch.kb.snapshot import (
    export_snapshot,
    import_snapshot,
    kb_fingerprint,
    read_manifest,
)
from darkwatch.kb.source import LocalKbSource
from darkwatch.kb.store import canonical_json, write_cve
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
        assert LocalKbSource(s).covered == {("openssl", "openssl")}


def test_an_export_of_some_products_covers_only_those(
    session: Session, run_id: int, tmp_path: Path
) -> None:
    session.get_one(KbSyncRun, run_id).scope = {"products": ["nginx", "openssl"]}
    _fill(session, run_id)
    assert export_snapshot(session, tmp_path).products == ["nginx", "openssl"]
    some = [*get_product("nginx").nvd_products, ("joomla", "joomla")]
    assert export_snapshot(session, tmp_path, some).products == ["nginx"]
    assert export_snapshot(session, tmp_path, [("f5", "nginx")]).products == []


def test_a_snapshot_without_a_product_list_covers_nothing(
    sessions: sessionmaker[Session], run_id: int, tmp_path: Path
) -> None:
    with sessions() as s:
        s.get_one(KbSyncRun, run_id).scope = {"products": ["openssl"]}
        _fill(s, run_id)
        export_snapshot(s, tmp_path)
        _wipe(s)
    path = tmp_path / "snapshot.json"
    manifest = json.loads(path.read_text("utf-8"))
    del manifest["products"]
    path.write_text(json.dumps(manifest), "utf-8")
    with sessions() as s:
        import_snapshot(s, tmp_path)
        assert LocalKbSource(s).covered == frozenset()


def test_the_shipped_snapshots_say_what_they_cover() -> None:
    root = Path(__file__).resolve().parents[2]
    everything = {p.key for p in MVP_CATALOG}
    assert set(read_manifest(root / "data/kb").products) == everything
    assert set(read_manifest(root / "demo/kb").products) == {"apache_http_server", "nginx"}
    assert read_manifest(root / "data/kb").covered == catalog_pairs(everything)


def test_a_snapshot_does_not_cover_a_name_it_never_read(
    sessions: sessionmaker[Session], run_id: int, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    with sessions() as s:
        s.get_one(KbSyncRun, run_id).scope = {"products": ["openssl"]}
        _fill(s, run_id)
        export_snapshot(s, tmp_path)
        _wipe(s)
    with sessions() as s:
        import_snapshot(s, tmp_path)
        assert LocalKbSource(s).covered == {("openssl", "openssl")}
        old = get_product("openssl")
        new = replace(old, nvd_products=(*old.nvd_products, ("openssl", "new_name")))
        monkeypatch.setattr("darkwatch.kb.runs.MVP_CATALOG", (new,))
        assert LocalKbSource(s).covered == frozenset()
        assert read_manifest(tmp_path).covered == frozenset()


def test_an_export_of_one_product_has_the_date_of_that_product(
    session: Session, run_id: int, tmp_path: Path
) -> None:
    session.get_one(KbSyncRun, run_id).scope = {"products": ["openssl"]}
    newer = KbSyncRun(source="test", started_at=NOW + timedelta(days=5), status="succeeded")
    newer.scope, newer.cves_seen, newer.cves_written = {"products": ["nginx"]}, 0, 0
    session.add(newer)
    _fill(session, run_id)
    pairs = get_product("nginx").nvd_products
    assert export_snapshot(session, tmp_path, pairs).data_as_of == newer.started_at.isoformat()


def test_a_sync_during_an_export_does_not_break_the_snapshot(
    sessions: sessionmaker[Session],
    run_id: int,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    ids = iter(ALL_FIXTURE_IDS)

    def write_meanwhile(raw: dict[str, Any]) -> str:
        with sessions() as other:
            if new := next(ids, None):
                write_cve(other, load_raw_cve(new), run_id, NOW)
                other.commit()
        return canonical_json(raw)

    with sessions() as s:
        write_cve(s, load_raw_cve(next(ids)), run_id, NOW)
        s.commit()
        monkeypatch.setattr("darkwatch.kb.snapshot.canonical_json", write_meanwhile)
        assert export_snapshot(s, tmp_path).cve_count == 1
        _wipe(s)
    with sessions() as s:
        assert import_snapshot(s, tmp_path).cve_count == 1
