"""Where ThreatForge Enterprise separates the customers inside the database.

An installation of one organization needs nothing here: every function does nothing until
:func:`use` receives the barrier of the private package, in SaaS mode.

With it, the session of a request (:func:`enter`) or of a background job (:func:`only`,
:func:`sessions_of`) reaches a single customer. Login, operators and the queues of the
workers see the whole installation. Code of a customer that needs that for one query uses
:func:`platform`.
"""
from __future__ import annotations

import logging
from contextlib import contextmanager

from sqlalchemy import event, text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.database import SessionLocal

LOG = logging.getLogger("threatforge.tenant_guard")
_KEY = "tenant_guard"
_barrier = None


def use(barrier, engine=None) -> None:
    """Turn it on. With ``engine``, create or complete it first; raises if it is not effective."""
    global _barrier
    if engine is not None:
        from app.database import Base
        tables = {t.name: set(t.columns.keys()) for t in Base.metadata.sorted_tables}
        with engine.begin() as conn:
            def query(sql: str, params: dict | None = None) -> list:
                result = conn.execute(text(sql), params or {})
                return list(result) if result.returns_rows else []
            LOG.info("customers are separated in the database: %s tables", barrier.install(query, tables))
    _barrier = barrier


def _set(conn, tenant_id: int | None) -> None:
    sql, params = _barrier.session(tenant_id)
    conn.execute(text(sql), params)


def enter(db: Session, tenant_id: int) -> None:
    """From here on, this session only sees one customer."""
    if _barrier is None:
        return
    if db.info.get(_KEY, tenant_id) != tenant_id:
        raise RuntimeError("the session already belongs to another customer")
    db.info[_KEY] = tenant_id
    _set(db.connection(), tenant_id)


@contextmanager
def platform(db: Session):
    """One step about the whole installation. Never return a row of another customer."""
    tenant_id = db.info.pop(_KEY, None)
    if tenant_id is None:
        yield
        return
    try:
        _set(db.connection(), None)
        yield
    finally:
        db.info[_KEY] = tenant_id
        try:
            _set(db.connection(), tenant_id)
        except SQLAlchemyError:
            pass  # the transaction already failed; the next one starts restricted


@contextmanager
def only(db: Session, tenant_id: int):
    """One job of a customer, in a session that serves several. The job commits.

    Objects loaded before cannot be used inside, and the ones of the job end with it.
    """
    if _barrier is None:
        yield
        return
    _clear(db)
    enter(db, tenant_id)
    try:
        yield
    finally:
        _clear(db)
        db.info.pop(_KEY, None)


def _clear(db: Session) -> None:
    db.rollback()
    db.expunge_all()


def sessions_of(session_factory, owner):
    """The same factory, limited to one customer. ``owner`` selects its ``tenant_id``.

    When the row no longer exists nothing is reachable, so the job finds nothing to do.
    """
    if _barrier is None:
        return session_factory
    with session_factory() as db:
        tenant_id = db.scalar(owner)
    return lambda: session_factory(info={_KEY: tenant_id if tenant_id is not None else 0})


@event.listens_for(SessionLocal, "after_begin")
def _restrict(session, _transaction, connection) -> None:
    tenant_id = session.info.get(_KEY)
    if tenant_id is not None:
        _set(connection, tenant_id)
