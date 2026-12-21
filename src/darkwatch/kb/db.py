"""Database connection helpers."""

from __future__ import annotations

import os

from sqlalchemy import Engine, create_engine
from sqlalchemy.orm import sessionmaker

ENV_VAR = "DARKWATCH_DATABASE_URL"


def database_url(url: str | None = None) -> str:
    """Return the database URL from the argument or DARKWATCH_DATABASE_URL."""
    value = url or os.environ.get(ENV_VAR)
    if not value:
        raise RuntimeError(
            f"no database configured: pass --database-url or set {ENV_VAR}, e.g. "
            "postgresql+psycopg://darkwatch:PASSWORD@127.0.0.1:5432/darkwatch"
        )
    return value


def make_engine(url: str | None = None) -> Engine:
    return create_engine(database_url(url), pool_pre_ping=True)


def make_sessionmaker(engine: Engine) -> sessionmaker:  # type: ignore[type-arg]
    return sessionmaker(engine, expire_on_commit=False)
