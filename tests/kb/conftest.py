"""Knowledge base test fixtures.

DB tests need PostgreSQL. Point DARKWATCH_TEST_DATABASE_URL at an empty,
disposable database (CI provides one). Its tables are dropped and recreated.
"""

from __future__ import annotations

import json
import os
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from alembic import command
from sqlalchemy import Engine, create_engine, text
from sqlalchemy.orm import Session, sessionmaker

from darkwatch.kb.__main__ import alembic_config
from darkwatch.kb.models import KbSyncRun

NVD_FIXTURES = Path(__file__).resolve().parent.parent / "fixtures" / "nvd"
TEST_DB = os.environ.get("DARKWATCH_TEST_DATABASE_URL")
NOW = datetime(2026, 12, 20, 12, 0, tzinfo=UTC)

needs_db = pytest.mark.skipif(not TEST_DB, reason="set DARKWATCH_TEST_DATABASE_URL")


def load_raw_cve(cve_id: str) -> dict[str, Any]:
    data = json.loads((NVD_FIXTURES / f"{cve_id}.json").read_text(encoding="utf-8"))
    cve: dict[str, Any] = data["vulnerabilities"][0]["cve"]
    return cve


ALL_FIXTURE_IDS = sorted(p.stem for p in NVD_FIXTURES.glob("CVE-*.json"))


def _reset(engine: Engine) -> None:
    with engine.begin() as conn:
        conn.execute(text("DROP SCHEMA public CASCADE"))
        conn.execute(text("CREATE SCHEMA public"))


@pytest.fixture(scope="session")
def engine() -> Iterator[Engine]:
    if not TEST_DB:
        pytest.skip("set DARKWATCH_TEST_DATABASE_URL")
    eng = create_engine(TEST_DB)
    _reset(eng)
    command.upgrade(alembic_config(TEST_DB), "head")
    yield eng
    eng.dispose()


@pytest.fixture
def sessions(engine: Engine) -> Iterator[sessionmaker[Session]]:
    with engine.begin() as conn:
        conn.execute(
            text(
                "TRUNCATE kb_cpe_match, kb_config_node, kb_reference, kb_weakness, kb_cvss, "
                "kb_cve, kb_epss, kb_setup, kb_sync_run RESTART IDENTITY CASCADE"
            )
        )
    return sessionmaker(engine, expire_on_commit=False)


@pytest.fixture
def session(sessions: sessionmaker[Session]) -> Iterator[Session]:
    with sessions() as s:
        yield s


@pytest.fixture
def run_id(session: Session) -> int:
    run = KbSyncRun(
        source="test",
        started_at=NOW,
        status="succeeded",
        scope={},
        cves_seen=0,
        cves_written=0,
    )
    session.add(run)
    session.commit()
    return run.id
