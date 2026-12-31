from __future__ import annotations

from datetime import UTC, datetime

import pytest
from sqlalchemy import Engine, text
from sqlalchemy.orm import Session, sessionmaker

from darkwatch.kb import epss
from darkwatch.platform.service import ensure_organization
from darkwatch.platform.targets import LAB_ENV
from tests.kb.conftest import engine
from tests.kb.conftest import sessions as empty_kb

__all__ = ["empty_kb", "engine"]

LAB = "shop.lab.local"


@pytest.fixture
def sessions(empty_kb: sessionmaker[Session], engine: Engine) -> sessionmaker[Session]:
    with engine.begin() as conn:
        conn.execute(text("TRUNCATE scan, website, organization CASCADE"))
    with empty_kb() as session:
        ensure_organization(session)
        # The scores of today are there, so no scan downloads them.
        today = datetime.now(UTC).date()
        epss.store_scores(session, epss.EpssScores(today, "test", {"CVE-2021-41773": (0.9, 0.99)}))
    return empty_kb


@pytest.fixture(autouse=True)
def lab(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(LAB_ENV, f"{LAB}=old nginx; ")
