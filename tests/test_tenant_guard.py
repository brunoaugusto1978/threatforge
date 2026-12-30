"""The barrier between customers inside PostgreSQL, as in a real SaaS installation.

These tests make the mistake that the barrier exists for: queries without ``tenant_id``.
"""
from __future__ import annotations

import base64
import os
import sys
import threading

import pytest
from sqlalchemy import delete, func, select, text, update
from sqlalchemy.exc import DBAPIError

from tests.test_collection_routes import _enable, _pw, _register_fake

URL = os.environ.get("TEST_DATABASE_URL", "")
postgres = pytest.mark.skipif(not URL, reason="set TEST_DATABASE_URL to run on PostgreSQL")


def test_every_table_has_a_rule():
    import app.models  # noqa: F401
    from app import tenant_guard as guard
    from app.database import Base
    tables = {t.name: set(t.columns.keys()) for t in Base.metadata.sorted_tables}
    rules = guard.rules(tables)
    assert set(rules) == set(tables)
    assert {name for name, (_, condition) in rules.items() if not condition} == guard.SHARED
    assert {parent for _, parent in guard.THROUGH.values()} <= set(tables)
    assert guard.SHARED | set(guard.THROUGH) | guard.PLATFORM_ONLY | guard.APPEND_ONLY <= set(tables)
    with pytest.raises(RuntimeError, match="new_table"):
        guard.rules({"new_table": {"id", "name"}})


@pytest.fixture()
def saas(monkeypatch, tmp_path):
    """The application started in SaaS mode, with two customers: (operator, a, b, id_a, id_b)."""
    from tests import conftest
    before = {name: module for name, module in sys.modules.items() if name == "app" or name.startswith("app.")}
    conftest._purge_app_modules()
    key = tmp_path / "vault.key"
    key.write_text(base64.b64encode(os.urandom(32)).decode())
    for name, value in {
        "DATABASE_URL": conftest._empty_postgres(), "THREATFORGE_SAAS_MODE": "true", "COOKIE_SECURE": "true",
        "THREATFORGE_EDITION": "enterprise",
        "APP_BASE_URL": "https://cti.example", "JWT_SECRET": "j" * 40, "API_KEY": "k" * 40,
        "THREATFORGE_VAULT_KEY_FILE": str(key), "EVIDENCE_STORAGE_DIR": str(tmp_path / "evidence"),
        "BOOTSTRAP_OPERATOR_EMAIL": "op@plat.com", "BOOTSTRAP_OPERATOR_PASSWORD": _pw("Operator"),
        "THREATFORGE_INTEGRATION_ALLOWED_NETWORKS": "", "THREATFORGE_WEBHOOK_ALLOWED_NETWORKS": "",
        "TRUSTED_PROXY_HOPS": "1", "SMTP_HOST": "mail.invalid", "SMTP_FROM": "noreply@example.com",
    }.items():
        monkeypatch.setenv(name, value)
    from app import enterprise_adapter
    monkeypatch.setattr(enterprise_adapter, "get_enterprise_status", lambda: {
        "available": True, "valid": True, "reason": None, "limits": {}, "features": []})
    from fastapi.testclient import TestClient
    from app import config
    from app.main import app
    assert config.REQUIRE_MFA is True
    monkeypatch.setattr(config, "REQUIRE_MFA", False)  # tested in test_account_security.py

    def signed_in(email, password):
        client = TestClient(app, base_url="https://testserver")
        assert client.post("/auth/login", json={"email": email, "password": password}).status_code == 200
        return client

    op = signed_in("op@plat.com", _pw("Operator"))
    people, ids = [], []
    for name in "ab":
        r = op.post("/tenants", json={"name": name, "admin_email": f"{name}@test.com",
                                      "admin_password": _pw("TenantAdmin")})
        assert r.status_code == 201, r.text
        ids.append(r.json()["id"])
        people.append(signed_in(f"{name}@test.com", _pw("TenantAdmin")))
        assert people[-1].post("/brands", json={
            "name": f"Brand-{name}", "official_domains": [f"{name}-corp.example"]}).status_code == 201
        assert people[-1].post("/observables", json={"type": "domain", "value": f"{name}.example"}).status_code == 201
    yield (op, *people, *ids)
    from app.database import engine
    engine.dispose()
    # The next test files must not receive modules started in SaaS mode.
    conftest._purge_app_modules()
    sys.modules.update(before)


@postgres
def test_query_without_the_filter_only_reaches_the_own_customer(saas):
    *_, id_a, id_b = saas
    from app import tenant_guard as guard
    from app.database import Base, SessionLocal
    from app.models import AuditLog, Brand, Enrichment, Observable, Tenant, User
    with SessionLocal() as db:
        everything = {o.tenant_id: o.id for o in db.scalars(select(Observable))}
        brand_b = db.scalar(select(Brand.id).where(Brand.tenant_id == id_b))
        assert set(everything) == {id_a, id_b}
        for obs in everything.values():
            db.add(Enrichment(observable_id=obs, source="test", data={}))
        db.commit()

    with SessionLocal() as db:
        guard.enter(db, id_a)

        def only_a():
            assert [b.name for b in db.scalars(select(Brand))] == ["Brand-a"]
            assert db.get(Brand, brand_b) is None
            assert set(db.scalars(select(Enrichment.observable_id))) == {everything[id_a]}
            assert db.scalars(select(Tenant.id)).all() == [id_a]
            assert db.scalars(select(User.email)).all() == ["a@test.com"]
            assert set(db.scalars(select(AuditLog.tenant_id))) == {id_a}
            for table in Base.metadata.sorted_tables:
                if "tenant_id" in table.columns and table.name not in guard.PLATFORM_ONLY:
                    assert set(db.scalars(select(table.c.tenant_id))) <= {id_a}, table.name

        only_a()
        db.commit()   # a new transaction starts restricted too
        only_a()
        db.rollback()
        only_a()
        with db.begin_nested():
            only_a()
        assert db.execute(update(Brand).values(name="changed")).rowcount == 1
        assert db.execute(delete(Observable)).rowcount == 1
        db.commit()

    with SessionLocal() as db:  # the same connection, back from the pool
        assert db.execute(text("SELECT current_user")).scalar() != guard.ROLE
        assert set(db.scalars(select(Brand.name))) == {"changed", "Brand-b"}
        assert db.scalars(select(Observable.tenant_id)).all() == [id_b]


@postgres
def test_what_a_customer_session_can_never_do(saas):
    *_, id_a, id_b = saas
    from app import tenant_guard as guard
    from app.database import SessionLocal
    for sql in ("INSERT INTO brands (tenant_id, name) VALUES (:b, 'intruder')",
                "UPDATE brands SET tenant_id = :b",
                "DELETE FROM audit_logs", "UPDATE audit_logs SET actor = 'x'",
                "SELECT * FROM api_keys", "SELECT * FROM tenant_invites",
                "UPDATE tenants SET status = 'active'", "DELETE FROM password_key",
                "SELECT * FROM alembic_version"):
        with SessionLocal() as db:
            guard.enter(db, id_a)
            with pytest.raises(DBAPIError, match="row-level security|permission denied"):
                db.execute(text(sql), {"b": id_b} if ":b" in sql else {})
            db.rollback()
    with SessionLocal() as db:
        guard.enter(db, id_a)
        with pytest.raises(RuntimeError):
            guard.enter(db, id_b)


@postgres
def test_rules_of_the_whole_installation_still_see_everyone(saas, monkeypatch):
    _, a, b, *_ = saas
    from app import license_limits
    person = {"email": "b@test.com", "password": _pw("Someone"), "role": "viewer"}
    assert a.post("/users", json=person).status_code == 409  # used by the other customer
    monkeypatch.setattr(license_limits, "_limit", lambda name: 3)
    assert a.post("/users", json={**person, "email": "a2@test.com"}).status_code == 201
    assert b.post("/users", json={**person, "email": "b2@test.com"}).status_code == 402
    assert [u["email"] for u in b.get("/users").json()] == ["b@test.com"]


@postgres
def test_one_bot_serves_a_single_customer(saas, monkeypatch):
    _, a, b, *_ = saas
    _enable(monkeypatch)
    _register_fake()
    codes = []
    for client in (a, b):
        r = client.post("/collection/connections", json={"name": "bot", "bot_token": "123456:only-for-this-test"})
        assert r.status_code == 201, r.text
        codes.append(client.post(f"/collection/connections/{r.json()['id']}/test", json={}).status_code)
    assert codes == [200, 409]


@postgres
def test_requests_of_two_customers_at_the_same_time(saas):
    op, a, b, id_a, id_b = saas
    wrong = []

    def ask(client, name, headers=None):
        for _ in range(25):
            r = client.get("/brands", headers=headers or {})
            if r.status_code != 200 or [x["name"] for x in r.json()] != [name]:
                wrong.append((name, r.status_code, r.text[:200]))

    jobs = [threading.Thread(target=ask, args=args) for args in (
        (a, "Brand-a"), (b, "Brand-b"), (a, "Brand-a"), (b, "Brand-b"))]
    for job in jobs:
        job.start()
    for job in jobs:
        job.join()
    ask(op, "Brand-a", {"X-Tenant-Id": str(id_a)})
    ask(op, "Brand-b", {"X-Tenant-Id": str(id_b)})
    assert wrong == []


@postgres
def test_installing_again_completes_what_is_missing_and_refuses_an_unsafe_role(saas):
    from app import tenant_guard as guard
    from app.database import SessionLocal, engine
    from app.models import Brand
    *_, id_a, _ = saas
    guard.install(engine)
    with engine.begin() as conn:
        conn.exec_driver_sql("ALTER TABLE brands DISABLE ROW LEVEL SECURITY")
        conn.exec_driver_sql(f"DROP POLICY {guard.POLICY} ON observables")
    guard.install(engine)
    with SessionLocal() as db:
        guard.enter(db, id_a)
        assert db.scalar(select(func.count()).select_from(Brand)) == 1
    with engine.begin() as conn:
        conn.exec_driver_sql(f"ALTER ROLE {guard.ROLE} BYPASSRLS")
    try:
        with pytest.raises(RuntimeError, match="must not be able"):
            guard.install(engine)
    finally:
        with engine.begin() as conn:
            conn.exec_driver_sql(f"ALTER ROLE {guard.ROLE} NOBYPASSRLS")
