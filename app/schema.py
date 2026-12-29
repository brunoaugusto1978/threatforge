"""Creates missing tables at startup and marks a new database with the current migration."""
from __future__ import annotations

import logging
from pathlib import Path

from sqlalchemy import inspect

import app.models  # noqa: F401 — registers every table
from app.database import Base

LOG = logging.getLogger("threatforge.schema")
MIGRATIONS = Path(__file__).resolve().parents[1] / "migrations"


def create_schema(engine) -> None:
    new = not inspect(engine).has_table("tenants")
    Base.metadata.create_all(bind=engine)
    if new and MIGRATIONS.is_dir():
        # Without this mark, the next "alembic upgrade head" would start from the first migration.
        from alembic.runtime.migration import MigrationContext
        from alembic.script import ScriptDirectory
        with engine.begin() as conn:
            MigrationContext.configure(conn).stamp(ScriptDirectory(str(MIGRATIONS)), "head")
        LOG.info("new database created")
