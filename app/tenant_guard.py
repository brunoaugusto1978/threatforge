"""Second barrier between customers, inside PostgreSQL (row-level security).

The first barrier is the ``tenant_id`` filter of every query. If one is forgotten,
this one still hides the rows of the other customers. It is active in SaaS mode.

When a request belongs to a customer, :func:`enter` makes each transaction run as the
role ``threatforge_tenant``, which only reaches the rows of that customer. Login,
operators and workers keep the normal role: they need to see the whole installation.
Code of a request that needs it for one query uses :func:`platform`.

This protects against a mistake in the application. Someone able to run any SQL in the
connection of the application could leave the role.
"""
from __future__ import annotations

import logging
from contextlib import contextmanager

from sqlalchemy import event, text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app import config
from app.database import SessionLocal

LOG = logging.getLogger("threatforge.tenant_guard")

ENABLED: bool = config.SAAS_MODE
ROLE = "threatforge_tenant"
SETTING = "threatforge.tenant_id"
POLICY = "threatforge_tenant_v1"  # a change in the rule needs a new name
_KEY = "tenant_guard"
_LOCK = 0x54464756  # "TFGV"

# Same content for all customers: they read it and never write.
SHARED = {"attack_techniques", "kev_entries", "password_key", "sync_state"}
# Rows without tenant_id that belong to the customer of another row.
THROUGH = {"enrichments": ("observable_id", "observables"),
           "password_check": ("finding_id", "exposure_finding"),
           "password_reset": ("user_id", "users"),
           "user_mfa": ("user_id", "users")}
# Used only before entering a customer or by operators.
PLATFORM_ONLY = {"api_keys", "auth_attempt", "operator_tenant_access", "password_reset", "tenant_invites"}
APPEND_ONLY = {"audit_logs"}

_CURRENT = f"NULLIF(current_setting('{SETTING}', true), '')::integer"


def rules(tables: dict[str, set[str]]) -> dict[str, tuple[str, str]]:
    """``table -> (privileges, condition)``. An unknown kind of table stops the startup."""
    out = {}
    for name, columns in tables.items():
        if name in SHARED:
            out[name] = ("SELECT", "")
        elif name == "tenants":
            out[name] = ("SELECT", f"id = {_CURRENT}")
        elif name in THROUGH:
            column, parent = THROUGH[name]  # the policy of the parent also applies here
            out[name] = ("" if name in PLATFORM_ONLY else "SELECT, INSERT, UPDATE, DELETE",
                         f'EXISTS (SELECT 1 FROM "{parent}" p WHERE p.id = "{name}"."{column}")')
        elif "tenant_id" in columns:
            privileges = ("" if name in PLATFORM_ONLY else "SELECT, INSERT" if name in APPEND_ONLY
                          else "SELECT, INSERT, UPDATE, DELETE")
            out[name] = (privileges, f"tenant_id = {_CURRENT}")
        elif name in PLATFORM_ONLY:
            out[name] = ("", "false")
        else:
            raise RuntimeError(f"table {name} has no rule to separate customers")
    return out


def grants(schema: str, table_rules: dict[str, tuple[str, str]]) -> list[str]:
    out = [f'REVOKE ALL ON ALL TABLES IN SCHEMA "{schema}" FROM {ROLE}',
           f'GRANT USAGE ON SCHEMA "{schema}" TO {ROLE}',
           f'GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA "{schema}" TO {ROLE}']
    return out + [f'GRANT {privileges} ON "{schema}"."{name}" TO {ROLE}'
                  for name, (privileges, _) in table_rules.items() if privileges]


def policy(schema: str, name: str, condition: str) -> str:
    return (f'CREATE POLICY {POLICY} ON "{schema}"."{name}" FOR ALL TO {ROLE} '
            f"USING ({condition}) WITH CHECK ({condition})")


def install(engine) -> None:
    """Create or complete the barrier. Safe to repeat; raises if it is not effective."""
    from app.database import Base
    table_rules = rules({t.name: set(t.columns.keys()) for t in Base.metadata.sorted_tables})
    protected = {name: condition for name, (_, condition) in table_rules.items() if condition}
    with engine.begin() as conn:
        run = conn.exec_driver_sql
        run(f"SELECT pg_advisory_xact_lock({_LOCK})")  # several servers may start together
        schema = run("SELECT current_schema()").scalar_one()
        found = run(f"SELECT rolsuper OR rolbypassrls FROM pg_roles WHERE rolname = '{ROLE}'").scalar()
        if found is None:
            run(f"CREATE ROLE {ROLE} NOLOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE")
        elif found:
            raise RuntimeError(f"the database role {ROLE} must not be able to ignore the barrier")
        if not run("SELECT rolsuper FROM pg_roles WHERE rolname = current_user").scalar():
            run(f"GRANT {ROLE} TO CURRENT_USER")
        for statement in grants(schema, table_rules):
            run(statement)
        ready = {row[0] for row in conn.execute(text(
            "SELECT c.relname FROM pg_class c JOIN pg_policy p ON p.polrelid = c.oid "
            "WHERE c.relnamespace = to_regnamespace(quote_ident(:schema)) AND c.relrowsecurity "
            "AND p.polname = :policy"), {"schema": schema, "policy": POLICY})}
        for name, condition in protected.items():
            if name not in ready:
                run(f'DROP POLICY IF EXISTS {POLICY} ON "{schema}"."{name}"')
                run(policy(schema, name, condition))
                run(f'ALTER TABLE "{schema}"."{name}" ENABLE ROW LEVEL SECURITY')
        run(f"SET LOCAL ROLE {ROLE}")
        for name in protected:
            if not conn.execute(text("SELECT row_security_active(CAST(:name AS text))"),
                                {"name": f'"{schema}"."{name}"'}).scalar():
                raise RuntimeError(f"the barrier is not active in table {name}")
    LOG.info("customers are separated in the database: %s tables", len(protected))


def _applies(db: Session) -> bool:
    return ENABLED and db.get_bind().dialect.name == "postgresql"


def _set(conn, tenant_id: int | None) -> None:
    """For the current transaction only, so nothing stays in a reused connection."""
    conn.execute(text(f"SELECT set_config('role', :role, true), set_config('{SETTING}', :tenant, true)"),
                 {"role": ROLE if tenant_id is not None else "none",
                  "tenant": "" if tenant_id is None else str(int(tenant_id))})


def enter(db: Session, tenant_id: int) -> None:
    """From here on, this session only sees one customer."""
    if not _applies(db):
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


@event.listens_for(SessionLocal, "after_begin")
def _restrict(session, _transaction, connection) -> None:
    tenant_id = session.info.get(_KEY)
    if tenant_id is not None:
        _set(connection, tenant_id)
