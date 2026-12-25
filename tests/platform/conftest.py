from __future__ import annotations

import pytest
from sqlalchemy import Engine, text
from sqlalchemy.orm import Session, sessionmaker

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
    return empty_kb


@pytest.fixture(autouse=True)
def lab(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(LAB_ENV, f"{LAB}=old nginx; ")
