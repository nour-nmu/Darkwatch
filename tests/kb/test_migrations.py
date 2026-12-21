from __future__ import annotations

from alembic.autogenerate import compare_metadata
from alembic.migration import MigrationContext
from sqlalchemy import Engine

from darkwatch.kb.models import Base
from tests.kb.conftest import needs_db

pytestmark = needs_db


def test_migrations_match_the_models(engine: Engine) -> None:
    """Fails if a model changed without a new Alembic migration."""
    with engine.connect() as conn:
        diff = compare_metadata(MigrationContext.configure(conn), Base.metadata)
    assert diff == []
