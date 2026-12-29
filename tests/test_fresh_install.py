"""A new installation must create its schema on PostgreSQL and be ready for the next upgrade."""
from __future__ import annotations

import re
from pathlib import Path


def test_every_table_is_valid_for_postgresql(fresh_app):
    from sqlalchemy.dialects import postgresql
    from sqlalchemy.schema import CreateTable
    from app.database import Base
    for table in Base.metadata.sorted_tables:
        ddl = str(CreateTable(table).compile(dialect=postgresql.dialect()))
        assert not re.search(r"BOOLEAN DEFAULT '?[01]", ddl), ddl


def test_a_new_database_is_marked_with_the_current_migration(fresh_app):
    from alembic.script import ScriptDirectory
    from sqlalchemy import text
    from app.database import engine
    from app.schema import create_schema
    head = ScriptDirectory(str(Path(__file__).resolve().parents[1] / "migrations")).get_current_head()
    with engine.begin() as conn:
        assert conn.execute(text("select version_num from alembic_version")).scalars().all() == [head]
        conn.execute(text("update alembic_version set version_num = 'older'"))
    create_schema(engine)  # an existing database keeps its own mark
    with engine.connect() as conn:
        assert conn.execute(text("select version_num from alembic_version")).scalar() == "older"
