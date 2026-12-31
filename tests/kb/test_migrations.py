from __future__ import annotations

import json
from pathlib import Path
from uuid import uuid4

from alembic import command
from alembic.autogenerate import compare_metadata
from alembic.migration import MigrationContext
from sqlalchemy import Engine, select, text
from sqlalchemy.orm import Session, sessionmaker

from darkwatch.kb.__main__ import alembic_config
from darkwatch.kb.models import Base, KbCvss, KbReference, KbSyncRun
from darkwatch.kb.snapshot import read_manifest
from darkwatch.kb.store import write_cve
from tests.kb.conftest import NOW, load_raw_cve, needs_db

pytestmark = needs_db


def test_migrations_match_the_models(engine: Engine) -> None:
    """Fails if a model changed without a new Alembic migration."""
    with engine.connect() as conn:
        diff = compare_metadata(MigrationContext.configure(conn), Base.metadata)
    assert diff == []


def test_databases_with_a_shipped_snapshot_keep_their_coverage(
    sessions: sessionmaker[Session], engine: Engine
) -> None:
    """Snapshots did not say which products they cover when these were imported."""
    root = Path(__file__).resolve().parents[2]
    manifests = [read_manifest(root / name) for name in ("data/kb", "demo/kb")]
    scopes = [{"snapshot_id": m.snapshot_id, "data_as_of": None} for m in manifests]
    scopes.append({"snapshot_id": "nvd-other"})
    with sessions() as s:
        for scope in scopes:
            run = KbSyncRun(source="snapshot", started_at=NOW, status="succeeded", scope=scope)
            run.cves_seen = run.cves_written = 0
            s.add(run)
        s.commit()
    config = alembic_config(engine.url.render_as_string(hide_password=False))
    command.downgrade(config, "0002")
    command.upgrade(config, "head")
    with sessions() as s:
        products = [r.scope.get("products") for r in s.scalars(select(KbSyncRun).order_by("id"))]
    assert products == [manifests[0].products, manifests[1].products, None]


def test_a_database_of_the_test_version_can_be_upgraded(
    sessions: sessionmaker[Session], engine: Engine
) -> None:
    """It has the columns of 0004 already, under the number 0003, and no list of products."""
    manifest = read_manifest(Path(__file__).resolve().parents[2] / "data/kb")
    with sessions() as s:
        scope = {"snapshot_id": manifest.snapshot_id}
        run = KbSyncRun(source="snapshot", started_at=NOW, status="succeeded", scope=scope)
        run.cves_seen = run.cves_written = 0
        s.add(run)
        s.commit()
    config = alembic_config(engine.url.render_as_string(hide_password=False))
    command.downgrade(config, "0004")
    command.stamp(config, "0003")
    command.upgrade(config, "head")
    with engine.connect() as conn:
        assert compare_metadata(MigrationContext.configure(conn), Base.metadata) == []
    with sessions() as s:
        assert s.scalars(select(KbSyncRun)).one().scope["products"] == manifest.products


def test_old_scan_summaries_get_the_new_level_counts(
    sessions: sessionmaker[Session], engine: Engine
) -> None:
    config = alembic_config(engine.url.render_as_string(hide_password=False))
    command.downgrade(config, "0005")
    old = {"findings": 3, "cvss": {"critical": 1, "medium": 2}, "bands": {"low": 3}}
    ids = {"o": uuid4(), "w": uuid4(), "s": uuid4(), "now": NOW, "old": json.dumps(old)}
    with engine.begin() as conn:
        for statement in (
            "TRUNCATE organization CASCADE",
            "INSERT INTO organization (id, name) VALUES (:o, 'x')",
            "INSERT INTO website (id, organization_id, url, host, kind, created_at, authorized_at, "
            "verify_token, known_versions) "
            "VALUES (:w, :o, 'http://x', 'x', 'lab', :now, :now, 't', '{}')",
            "INSERT INTO scan (id, organization_id, website_id, status, queued_at, log, warnings, "
            "scanner_warnings, summary) "
            "VALUES (:s, :o, :w, 'done', :now, '[]', '[]', '[]', cast(:old AS jsonb))",
        ):
            conn.execute(text(statement), ids)
    summary = text("SELECT summary FROM scan")
    command.upgrade(config, "head")
    with engine.connect() as conn:
        assert conn.scalar(summary) == {"findings": 3, "levels": old["cvss"]}
    command.downgrade(config, "0005")
    with engine.begin() as conn:
        assert conn.scalar(summary) == {"findings": 3, "cvss": old["cvss"], "bands": {}}
        conn.execute(text("TRUNCATE organization CASCADE"))
    command.upgrade(config, "head")


def test_repeated_links_and_scores_are_removed(
    sessions: sessionmaker[Session], engine: Engine, run_id: int
) -> None:
    config = alembic_config(engine.url.render_as_string(hide_password=False))
    with sessions() as s:
        write_cve(s, load_raw_cve("CVE-2021-23017"), run_id, NOW)
        s.commit()
        links, scores = (len(s.scalars(select(t)).all()) for t in (KbReference, KbCvss))
        first = s.scalars(select(KbReference).order_by(KbReference.id)).first()
        assert first is not None
    command.downgrade(config, "0004")
    with engine.begin() as conn:
        for copies in (
            "INSERT INTO kb_reference (cve_id, url, source, tags) "
            "SELECT cve_id, url, source, tags FROM kb_reference",
            "INSERT INTO kb_cvss (cve_id, version, source, type, vector, base_score) "
            "SELECT cve_id, version, source, type, vector, base_score FROM kb_cvss",
        ):
            conn.execute(text(copies))
        conn.execute(
            text("""UPDATE kb_reference SET tags = '["Extra"]' WHERE url = :url AND id <> :id"""),
            {"url": first.url, "id": first.id},
        )
    command.upgrade(config, "head")
    with sessions() as s:
        assert len(s.scalars(select(KbReference)).all()) == links
        assert len(s.scalars(select(KbCvss)).all()) == scores
        kept = s.get(KbReference, first.id)
        assert kept is not None
        assert set(kept.tags) == {*first.tags, "Extra"}
