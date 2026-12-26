"""Database connection helpers."""

from __future__ import annotations

import os

from sqlalchemy import Engine, create_engine
from sqlalchemy.exc import OperationalError, ProgrammingError, SQLAlchemyError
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


def describe_error(exc: SQLAlchemyError) -> str:
    """One line for the command line instead of a traceback."""
    if isinstance(exc, ProgrammingError):
        return "the knowledge base tables are missing or outdated; run: darkwatch-kb migrate"
    if isinstance(exc, OperationalError):
        return f"cannot reach the database: {str(exc.orig).splitlines()[0]}"
    return f"database error: {type(exc).__name__}"


def make_engine(url: str | None = None) -> Engine:
    return create_engine(database_url(url), pool_pre_ping=True)


def make_sessionmaker(engine: Engine) -> sessionmaker:  # type: ignore[type-arg]
    return sessionmaker(engine, expire_on_commit=False)
