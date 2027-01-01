"""Domains of each customer: registered with it, counted, and charged each month."""
from __future__ import annotations

import csv
import importlib.util
import io
import re
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest

from tests.test_collection_routes import _pw


class Rules:
    """Stands in for the private package."""

    @staticmethod
    def clean(domains, price_cents=None, extra_cents=None, currency="BRL"):
        if domains < 1 or (extra_cents is not None and price_cents is None):
            raise ValueError("invalid contract")
        return {"domains": domains, "price_cents": price_cents, "extra_cents": extra_cents, "currency": currency}

    @staticmethod
    def extra(used, contracted):
        return max(0, used - contracted) if contracted else 0

    @staticmethod
    def bill(used, contracted, price, extra):
        above = Rules.extra(used, contracted)
        if not contracted or price is None:
            return {"extra": above, "contracted_cents": None, "extra_total_cents": None, "total_cents": None}
        more = above * (price if extra is None else extra)
        return {"extra": above, "contracted_cents": contracted * price, "extra_total_cents": more,
                "total_cents": contracted * price + more}

    @staticmethod
    def month(now):
        return now.strftime("%Y-%m")

    @staticmethod
    def is_new_peak(previous, current):
        return previous is None or current > previous


@pytest.fixture()
def lab(tenant_admin_client, monkeypatch):
    """``op`` is the operator and ``create`` registers a customer with its administrator signed in."""
    from fastapi.testclient import TestClient
    from app import config, enterprise_adapter
    from app.main import app
    box = SimpleNamespace(valid=True, package=SimpleNamespace(contract=Rules), op=TestClient(app))
    monkeypatch.setattr(config, "EDITION", "enterprise")
    monkeypatch.setattr(enterprise_adapter, "get_enterprise_status", lambda: {
        "available": True, "valid": box.valid, "reason": None, "limits": {}, "features": ["feeds.realtime"]})
    monkeypatch.setattr(enterprise_adapter, "load_saas", lambda: box.package)
    login = lambda c, mail, pw: c.post("/auth/login", json={"email": mail, "password": pw}).status_code  # noqa: E731
    assert login(box.op, "op@plat.com", _pw("Operator")) == 200

    def create(name, domains, **extra):
        mail = f"{re.sub(r'[^a-z0-9]', '', name.lower())}@test.com"
        r = box.op.post("/tenants", json={"name": name, "admin_email": mail,
                                          "admin_password": _pw("Customer"), "domains": domains, **extra})
        if r.status_code != 201:
            return r
        client = TestClient(app)
        assert login(client, mail, _pw("Customer")) == 200
        client.id, client.created = r.json()["id"], r.json()
        return client
    box.create = create
    return box


def _brand(client, name, *domains):
    return client.post("/brands", json={"name": name, "official_domains": list(domains)})


def _count(client):
    view = client.get("/organization/domains").json()
    return view["used"], view["contracted"]


def test_one_tenant_with_all_the_domains_of_the_customer(lab):
    a = lab.create("Aurora", ["Aurora.example", "aurora.com", "loja-aurora.example"], contracted_domains=3, monitor=True)
    assert a.created["domains"] == ["aurora.com", "aurora.example", "loja-aurora.example"]
    assert a.created["contracted_domains"] == 3
    # Each different name is searched on its own.
    brands = {b["name"]: b["official_domains"] for b in a.get("/brands").json()}
    assert brands == {"Aurora": "aurora.example,aurora.com", "loja-aurora.example": "loja-aurora.example"}
    assert all(m["enabled"] for m in a.get("/brands/monitor").json()["monitors"])
    assert len(a.get("/brands/monitor").json()["monitors"]) == 2
    assert _count(a) == (3, 3)
    listed = next(t for t in lab.op.get("/tenants").json() if t["id"] == a.id)
    assert listed["domains"] == a.created["domains"] and listed["contracted_domains"] == 3


def test_registration_is_refused_as_a_whole(lab):
    lab.create("Aurora", ["aurora.example"])
    before = len(lab.op.get("/tenants").json())
    again = lab.create("Other", ["new.example", "www.aurora.example"])
    assert again.status_code == 409 and "already belongs to Aurora" in again.json()["detail"]
    assert lab.create("Other", ["not a domain"]).status_code == 422
    assert lab.create("Other", [], contracted_domains=0).status_code == 422
    assert len(lab.op.get("/tenants").json()) == before
    assert _count(lab.create("Other", [])) == (0, None)


def test_nothing_is_blocked_above_the_contract(lab):
    a = lab.create("Aurora", ["aurora.example", "loja-aurora.example"], contracted_domains=1)
    assert a.get("/organization/domains").json() == {
        "domains": ["aurora.example", "loja-aurora.example"], "subdomains": [], "used": 2, "contracted": 1, "extra": 1}
    assert _brand(a, "Three", "three.example").status_code == 201
    assert _brand(a, "Same", "www.three.example", "aurora.example").status_code == 201  # not another domain
    assert _count(a) == (3, 1)
    for brand in a.get("/brands").json():
        if brand["name"] != "Aurora":
            a.post(f"/brands/{brand['id']}/archive")
    assert _count(a) == (1, 1)


def test_a_subdomain_is_part_of_its_domain(lab):
    a = lab.create("Aurora", ["aurora.com.br", "www.aurora.com.br", "loja.aurora.com.br"], contracted_domains=1)
    assert a.created["domains"] == ["aurora.com.br"] and len(a.get("/brands").json()) == 1
    assert _brand(a, "App", "app.aurora.com.br").status_code == 201
    view = a.get("/organization/domains").json()
    assert (view["used"], view["extra"]) == (1, 0)
    assert view["subdomains"] == ["app.aurora.com.br", "loja.aurora.com.br", "www.aurora.com.br"]
    # It belongs to the same customer, never to a second one.
    assert lab.create("Other", ["pix.aurora.com.br"]).status_code == 409
    # Names given by a hosting service, or cities of one state, are different owners.
    lab.create("Boreal", ["boreal.vercel.app", "boreal.sp.gov.br"])
    assert lab.create("Calda", ["calda.vercel.app", "calda.sp.gov.br"]).created["domains"] == [
        "calda.sp.gov.br", "calda.vercel.app"]


def test_who_defines_the_contract(lab):
    a = lab.create("Aurora", ["aurora.example"])
    put = lambda client, value, **more: client.put(  # noqa: E731
        f"/tenants/{a.id}/contract", json={"domains": value, **more})
    assert put(a, 99).status_code == 403 and a.get(f"/tenants/{a.id}/domains").status_code == 403
    assert put(lab.op, 0).status_code == 422 and put(lab.op, "5").status_code == 422
    assert put(lab.op, 5, extra_cents=10).status_code == 422 and put(lab.op, 5, price_cents=1.5).status_code == 422
    saved = put(lab.op, 5, price_cents=4990, extra_cents=5990).json()
    assert saved["contracted"] == 5 and saved["terms"] == {"price_cents": 4990, "extra_cents": 5990, "currency": "BRL"}
    assert "price" not in a.get("/organization/domains").text
    assert lab.op.put("/tenants/9999/contract", json={"domains": 1}).status_code == 404
    lab.valid = False
    assert put(lab.op, 9).status_code == 402 and _count(a) == (1, 5)
    assert lab.create("Other", ["other.example"], contracted_domains=2).status_code == 402
    assert lab.create("Other", ["other.example"], monitor=True).status_code == 402
    assert put(lab.op, None).json()["contracted"] is None  # always possible
    assert "tenant.set_contract" in [e["action"] for e in a.get("/audit").json()]


@pytest.fixture()
def measure(lab, monkeypatch):
    """Runs the worker's measurement on a day of a month of 2027."""
    from app import contracts
    from app.database import SessionLocal

    def run(month):
        monkeypatch.setattr(contracts, "utcnow", lambda: datetime(2027, month, 5, tzinfo=timezone.utc))
        with SessionLocal() as db:
            count = contracts.record_month(db)
            db.commit()
        return count
    return run


def _row(client, month, name):
    return next((c for c in client.get(f"/billing?month={month}").json()["customers"] if c["name"] == name), None)


def test_month_keeps_the_most_domains_and_its_own_contract(lab, measure):
    measure(1)
    a = lab.create("Aurora", ["aurora.example", "loja-aurora.example"])
    put = lambda **terms: lab.op.put(f"/tenants/{a.id}/contract", json=terms).status_code  # noqa: E731
    assert put(domains=1, price_cents=1000, extra_cents=1500) == 200
    row = _row(lab.op, "2027-01", "Aurora")
    assert (row["domains"], row["extra"], row["contracted_cents"], row["extra_total_cents"], row["total_cents"]) == (
        2, 1, 1000, 1500, 2500)
    brand = next(b for b in a.get("/brands").json() if b["name"] == "loja-aurora.example")
    a.post(f"/brands/{brand['id']}/archive")
    measure(1)
    row = _row(lab.op, "2027-01", "Aurora")
    assert row["domains"] == 2 and row["names"] == ["aurora.example", "loja-aurora.example"]

    measure(2)
    assert put(domains=3, price_cents=2000) == 200
    january, february = _row(lab.op, "2027-01", "Aurora"), _row(lab.op, "2027-02", "Aurora")
    assert january["total_cents"] == 2500 and january["contracted"] == 1  # the past does not change
    assert (february["domains"], february["extra"], february["total_cents"]) == (1, 0, 6000)
    assert [m["month"] for m in lab.op.get(f"/tenants/{a.id}/domains").json()["months"]] == ["2027-02", "2027-01"]

    lab.op.patch(f"/tenants/{a.id}", params={"status": "suspended"})
    measure(3)
    assert _row(lab.op, "2027-03", "Aurora") is None and _row(lab.op, "2027-02", "Aurora")["status"] == "suspended"
    report = lab.op.get("/billing").json()
    assert report["month"] == "2027-03" and report["closed"] is False
    assert lab.op.get("/billing?month=2027-01").json()["closed"] is True
    lab.package = None
    assert measure(4) == 0 and lab.op.get("/billing").status_code == 402


def test_billing_report_and_spreadsheet(lab, measure):
    measure(1)
    a = lab.create("=Aurora;1", ["aurora.example", "other.example"])
    b = lab.create("Boreal", ["boreal.example"])
    lab.op.put(f"/tenants/{a.id}/contract", json={"domains": 1, "price_cents": 4990})
    lab.op.put(f"/tenants/{b.id}/contract", json={"domains": 2, "price_cents": 1005, "currency": "USD"})
    lab.create("Calda", ["calda.example"])
    report = lab.op.get("/billing").json()
    assert report["totals"] == {"BRL": 9980, "USD": 2010}
    assert _row(lab.op, "2027-01", "Calda")["total_cents"] is None and report["without_price"] >= 1
    assert a.get("/billing").status_code == 403 and a.get("/billing.csv").status_code == 403
    for wrong in ("2027-13", "x", "2027-1"):
        assert lab.op.get(f"/billing?month={wrong}").status_code == 422

    def sheet(decimal, delimiter):
        r = lab.op.get(f"/billing.csv?month=2027-01&decimal={decimal}")
        assert r.status_code == 200 and "threatforge-billing-2027-01.csv" in r.headers["content-disposition"]
        lines = csv.DictReader(io.StringIO(r.content.decode("utf-8-sig")), delimiter=delimiter)
        return {line["customer"]: line for line in lines}

    comma, point = sheet("comma", ";"), sheet("point", ",")
    first = comma["'=Aurora;1"]  # never a formula
    assert (first["extra_domains"], first["price_per_extra_domain"], first["total"]) == ("1", "49,90", "99,80")
    assert first["domains"] == "aurora.example other.example" and first["closed"] == "no"
    assert point["Boreal"]["total"] == "20.10" and point["Calda"]["total"] == ""


def test_in_saas_mode_the_license_is_not_shown_to_the_customer(lab, monkeypatch):
    from app import config
    a = lab.create("Aurora", ["aurora.example"])
    assert a.get("/license/status").status_code == 200
    monkeypatch.setattr(config, "SAAS_MODE", True)
    assert a.get("/license/status").status_code == 403
    assert a.get("/license/notice").json()["state"] == "none"
    assert lab.op.get("/license/status").status_code == 200


def test_migration_matches_the_models_and_is_idempotent(tmp_path, fresh_app):
    import sqlalchemy as sa
    from alembic.migration import MigrationContext
    from alembic.operations import Operations
    from app.database import Base
    path = Path(__file__).resolve().parents[1] / "migrations/versions/20270102_01_contract.py"
    spec = importlib.util.spec_from_file_location("contract_migration", path)
    migration = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(migration)
    names = ("tenant_contract", "tenant_usage")
    with sa.create_engine(f"sqlite:///{tmp_path / 'm.db'}").begin() as conn:
        Base.metadata.create_all(conn, tables=[t for t in Base.metadata.sorted_tables if t.name not in names])
        migration.op = Operations(MigrationContext.configure(conn))
        migration.upgrade()
        migration.upgrade()
        for name in names:
            model = Base.metadata.tables[name]
            assert {c["name"]: c["nullable"] for c in sa.inspect(conn).get_columns(name)} == {
                c.name: c.nullable for c in model.columns}
            assert sa.inspect(conn).get_pk_constraint(name)["constrained_columns"] == [
                c.name for c in model.primary_key.columns]
        migration.downgrade()
        assert not set(names) & set(sa.inspect(conn).get_table_names())
