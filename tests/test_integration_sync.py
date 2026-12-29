"""Import runs, vault use and API with a scripted connector on the real application."""
from __future__ import annotations

import base64
import os
from datetime import timedelta

import pytest

CONFIG = {"base_url": "https://misp.example/", "api_key": "key-one-secret", "sync_interval_minutes": 30}


class Server:
    """A small MISP: {attribute id: (event, type, value)}; publishing bumps the event time."""

    def __init__(self):
        self.items, self.published, self.clock = {}, {}, 1_700_000_000
        self.size, self.calls, self.error, self.on_page = 2, [], None, None

    def publish(self, event, **attributes):
        self.clock += 10
        self.published[event] = self.clock
        self.items = {k: v for k, v in self.items.items() if v[0] != event}
        self.items.update({key: (event, *value) for key, value in attributes.items()})

    def test(self, http, config, secrets):
        if self.error:
            raise self.error
        return {"product": "MISP", "version": "3.0.2"}

    def page(self, http, config, secrets, *, since, page):
        self.calls.append((config["base_url"], secrets["api_key"], since, page))
        if self.on_page:
            self.on_page(page)
        if self.error:
            raise self.error
        rows = [(k, *v) for k, v in sorted(self.items.items()) if self.published[v[0]] >= since]
        rows = rows[(page - 1) * self.size:page * self.size]
        return {"rows": len(rows), "first": rows[0][0] if rows else "", "skipped": {},
                "newest": max([self.published[event] for _, event, _, _ in rows], default=0),
                "items": [{"external_id": key, "event_ref": event, "indicators": [(kind, value)],
                           "data": {"event_title": event, "organization": "LAB", "tags": ["tlp:green"]}}
                          for key, event, kind, value in rows]}


class Refused(Exception):
    code = "access_denied"


@pytest.fixture()
def misp(tenant_admin_client, monkeypatch, tmp_path):
    from app import features, integrations
    from app.alerting import sender
    from app.database import SessionLocal
    from app.integrations import worker

    key = tmp_path / "vault.key"
    key.write_text(base64.b64encode(os.urandom(32)).decode())
    monkeypatch.setenv("THREATFORGE_VAULT_KEY_FILE", str(key))
    monkeypatch.setattr(features, "entitlements", lambda: {features.Feature.INTEGRATION_MISP})

    def resolve(url, resolver=None, networks_env=""):
        dest = sender.parse(url)
        if dest.host.startswith("internal"):
            raise sender.SendError("address_not_allowed", permanent=True)
        return dest

    monkeypatch.setattr(sender, "resolve", resolve)
    server = Server()
    integrations.register_connector("misp", server)
    server.client, server.db = tenant_admin_client, SessionLocal
    server.run = lambda: list(worker.run_once(SessionLocal).values())
    server.save = lambda **kw: server.client.post("/integrations/misp/connections", json={**CONFIG, **kw})
    server.status = lambda: server.client.get("/integrations/misp/connections").json()
    return server


def _again(misp, **changes):
    """Make the next run due, optionally changing the stored state."""
    from app.models import IntegrationSync, utcnow
    with misp.db() as db:
        state = db.query(IntegrationSync).one()
        state.next_run_at = utcnow() - timedelta(seconds=1)
        for name, value in changes.items():
            setattr(state, name, value)
        db.commit()
    return misp.run()


def _origin(misp, value):
    found = misp.client.get("/observables", params={"q": value}).json()
    assert len(found) == 1, found
    return misp.client.get(f"/observables/{found[0]['id']}").json()


def test_import_records_origin_without_a_verdict(misp):
    misp.publish("ev1", a1=("ip", "203.0.113.10"), a2=("ip", "2001:DB8::10"), a3=("domain", "Evil.Example"),
                 a4=("domain", "evil.example"), a5=("ip", "203.0.113.0/24"))
    r = misp.save()
    assert r.status_code == 200, r.text
    assert r.json()["ready"] is True and "key-one" not in r.text
    assert misp.run() == ["done"] and misp.run() == []
    status = misp.status()["sync"]
    assert status["result"] == {"read": 5, "new_iocs": 3, "withdrawn": 0, "skipped": {"invalid_value": 1}, "full": True}
    assert status["error_code"] is None and status["running"] is False
    assert [call[3] for call in misp.calls] == [1, 2, 3, 4]  # the run ends on an empty page
    assert misp.calls[0][:2] == ("https://misp.example", "key-one-secret")
    ioc = _origin(misp, "evil.example")
    assert ioc["verdict"] == "unknown" and ioc["score"] == 0 and len(ioc["sources"]) == 2
    assert ioc["sources"][0]["data"]["organization"] == "LAB"
    assert _origin(misp, "2001:db8::10")["type"] == "ip"
    assert len(misp.client.get("/observables", params={"source": "misp"}).json()) == 3
    assert misp.client.get("/observables", params={"q": "%"}).json() == []
    overview = misp.client.get("/dashboard/overview").json()
    assert overview["summary"]["integrations_connected"] == 1


def test_incremental_run_finds_changes_and_withdrawals(misp):
    from app.models import IntegrationSync, utcnow
    misp.publish("ev1", a1=("ip", "203.0.113.1"), a2=("ip", "203.0.113.2"))
    misp.publish("ev2", b1=("ip", "203.0.113.3"))
    misp.save()
    misp.run()
    with misp.db() as db:
        cursor = db.query(IntegrationSync).one().cursor
    assert cursor == misp.published["ev2"]
    misp.publish("ev1", a1=("ip", "203.0.113.1"), a9=("ip", "203.0.113.9"))  # a2 was removed
    assert _again(misp) == ["done"]
    assert misp.calls[-1][2] == cursor
    assert misp.status()["sync"]["result"]["withdrawn"] == 1
    assert _origin(misp, "203.0.113.2")["sources"][0]["withdrawn_at"]
    assert _origin(misp, "203.0.113.9")["sources"][0]["withdrawn_at"] is None
    # An event that disappears is only noticed by the weekly complete run.
    misp.items.pop("b1")
    assert _again(misp) == ["done"] and _origin(misp, "203.0.113.3")["sources"][0]["withdrawn_at"] is None
    _again(misp, last_full_at=utcnow() - timedelta(days=8))
    assert _origin(misp, "203.0.113.3")["sources"][0]["withdrawn_at"]
    # Listed again: the mark goes away.
    misp.publish("ev2", b1=("ip", "203.0.113.3"))
    _again(misp)
    assert _origin(misp, "203.0.113.3")["sources"][0]["withdrawn_at"] is None


def test_empty_server_does_not_withdraw_everything(misp):
    misp.publish("ev1", a1=("ip", "203.0.113.1"))
    misp.save()
    misp.run()
    misp.items.clear()
    _again(misp, last_full_at=None)
    assert _origin(misp, "203.0.113.1")["sources"][0]["withdrawn_at"] is None


def test_cursor_never_passes_the_start_of_the_run(misp):
    from app.models import IntegrationSync, utcnow
    misp.clock = int(utcnow().timestamp()) + 3600
    misp.publish("ev1", a1=("ip", "203.0.113.1"))
    misp.save()
    misp.run()
    with misp.db() as db:
        assert db.query(IntegrationSync).one().cursor <= int(utcnow().timestamp()) - 590


def test_large_import_continues_in_the_next_turn(misp, monkeypatch):
    from app.integrations import sync
    monkeypatch.setattr(sync, "PAGES_PER_TURN", 2)
    misp.publish("ev1", **{f"a{i}": ("ip", f"203.0.113.{i}") for i in range(1, 8)})
    misp.save()
    assert misp.run() == ["continue"] and misp.status()["sync"]["running"] is True
    assert misp.run() == ["continue"] and misp.run() == ["done"]
    assert misp.status()["sync"]["result"]["read"] == 7
    assert [call[3] for call in misp.calls] == [1, 2, 3, 4, 5]


def test_failure_is_reported_and_retried_from_the_same_page(misp):
    misp.publish("ev1", a1=("ip", "203.0.113.1"), a2=("ip", "203.0.113.2"), a3=("ip", "203.0.113.3"))
    misp.save()

    def fail(page):
        misp.error = Refused("server text with key-one-secret") if page == 2 else None
    misp.on_page = fail
    assert misp.run() == ["failed"]
    status = misp.status()
    assert status["sync"]["error_code"] == "access_denied" and "server text" not in str(status)
    assert misp.run() == []  # waits before trying again
    misp.on_page = misp.error = None
    assert _again(misp) == ["done"]
    assert [call[3] for call in misp.calls] == [1, 2, 2, 3] and misp.status()["sync"]["result"]["read"] == 3


def test_server_that_ignores_paging(misp, monkeypatch):
    misp.publish("ev1", a1=("ip", "203.0.113.1"), a2=("ip", "203.0.113.2"))
    misp.save()
    original = misp.page
    monkeypatch.setattr(misp, "page", lambda *a, **kw: original(*a, **{**kw, "page": 1}))
    assert misp.run() == ["failed"] and misp.status()["sync"]["error_code"] == "pagination_ignored"


def test_ioc_limit_stops_the_import(misp, monkeypatch):
    from app.integrations import sync
    monkeypatch.setattr(sync, "MAX_IOCS", 1)
    misp.publish("ev1", a1=("ip", "203.0.113.1"), a2=("ip", "203.0.113.2"))
    misp.save()
    assert misp.run() == ["failed"] and misp.status()["sync"]["error_code"] == "ioc_limit_reached"
    assert misp.client.get("/observables").json() == []


def test_reconfiguration_during_a_page_discards_it(misp):
    misp.publish("ev1", a1=("ip", "203.0.113.1"))
    misp.save()

    def change(page):
        misp.on_page = None
        assert misp.save(base_url="https://other.example", api_key="key-two").status_code == 200
    misp.on_page = change
    assert misp.run() == ["changed"]
    assert misp.client.get("/observables").json() == []
    assert misp.run() == ["done"] and misp.calls[-1][:2] == ("https://other.example", "key-two")


def test_stored_key_is_not_sent_to_a_new_address(misp):
    misp.save()
    keep = {"base_url": "https://misp.example", "sync_interval_minutes": 60}
    post = lambda body: misp.client.post("/integrations/misp/connections", json=body)
    assert post(keep).status_code == 200  # same address, key kept
    assert post({**keep, "base_url": "https://attacker.example"}).status_code == 422
    assert misp.status()["config"]["base_url"] == "https://misp.example"
    assert post({**keep, "base_url": "https://attacker.example", "api_key": "new"}).status_code == 200


def test_input_is_validated(misp, monkeypatch):
    assert misp.save(base_url="https://internal.example").status_code == 422
    assert misp.save(base_url="http://misp.example").status_code == 422
    assert misp.save(sync_interval_minutes=1).status_code == 422
    assert misp.save(verify_tls=False).status_code == 422
    assert misp.save(api_key=" ").status_code == 422
    assert misp.status() is None
    monkeypatch.setenv("THREATFORGE_VAULT_KEY_FILE", os.devnull)
    assert misp.save().status_code == 503 and misp.status() is None


def test_connection_saved_before_the_vault_needs_the_key_again(misp):
    from app.models import IntegrationConnection, Tenant
    with misp.db() as db:
        db.add(IntegrationConnection(tenant_id=db.query(Tenant).one().id, name="misp", enabled=True,
                                     config_json={"base_url": "https://misp.example"},
                                     secrets_metadata={"api_key": {"present": True, "masked": "***"}}))
        db.commit()
    assert misp.status()["ready"] is False and misp.run() == []
    assert misp.client.post("/integrations/misp/test").json()["status"] == "not_configured"
    assert misp.client.post("/integrations/misp/sync").json()["accepted"] is False
    assert misp.client.post("/integrations/misp/connections", json={"base_url": "https://misp.example"}).status_code == 422
    assert misp.save().status_code == 200 and misp.run() == ["done"]


def test_test_and_sync_endpoints(misp):
    misp.save()
    assert misp.client.post("/integrations/misp/test").json()["message"] == "Connected to MISP 3.0.2."
    misp.error = Refused("server text")
    failed = misp.client.post("/integrations/misp/test").json()
    assert (failed["status"], failed["error_code"]) == ("failed", "access_denied") and "server text" not in str(failed)
    misp.error = None
    misp.run()
    assert misp.run() == []
    assert misp.client.post("/integrations/misp/sync").json()["status"] == "queued" and misp.run() == ["done"]


def test_disconnect_removes_key_and_origin_but_not_indicators(misp):
    from app.models import IntegrationSync, ObservableSource, VaultSecret
    misp.publish("ev1", a1=("ip", "203.0.113.1"))
    misp.save()
    misp.run()
    assert misp.client.delete("/integrations/misp/connections").status_code == 204
    assert misp.client.delete("/integrations/misp/connections").status_code == 404
    with misp.db() as db:
        assert [db.query(m).count() for m in (VaultSecret, IntegrationSync, ObservableSource)] == [0, 0, 0]
    assert _origin(misp, "203.0.113.1")["sources"] == []


def test_no_run_without_license_or_for_a_suspended_tenant(misp, monkeypatch):
    from app import features
    from app.models import Tenant
    misp.save()
    monkeypatch.setattr(features, "entitlements", lambda: set())
    assert misp.run() == []
    monkeypatch.setattr(features, "entitlements", lambda: {features.Feature.INTEGRATION_MISP})
    with misp.db() as db:
        db.query(Tenant).one().status = "suspended"
        db.commit()
    assert misp.run() == []


def test_origin_is_isolated_between_tenants(misp):
    from fastapi.testclient import TestClient
    from app.main import app
    misp.publish("ev1", a1=("ip", "203.0.113.1"))
    misp.save()
    misp.run()
    op, other = TestClient(app), TestClient(app)
    op.post("/auth/login", json={"email": "op@plat.com", "password": "OperatorAa12345!"})
    assert op.post("/tenants", json={"name": "Other", "admin_email": "b@other.com",
                                     "admin_password": "TenantAdminAa12345!"}).status_code == 201
    other.post("/auth/login", json={"email": "b@other.com", "password": "TenantAdminAa12345!"})
    ioc = misp.client.get("/observables").json()[0]["id"]
    assert other.get(f"/observables/{ioc}").status_code == 404
    assert other.get("/observables", params={"source": "misp"}).json() == []
    assert other.get("/integrations/misp/connections").json() is None
    assert other.delete("/integrations/misp/connections").status_code == 404


def test_catalog_offers_what_has_a_connector(misp):
    catalog = {item["name"]: item for item in misp.client.get("/integrations").json()}
    assert catalog["misp"]["available"] is True and not any(item["planned"] for item in catalog.values())
    for name in ("opencti", "generic"):  # this test registers only MISP
        assert catalog[name]["available"] is False


def test_cursor_paging_and_immediate_withdrawal(misp, monkeypatch):
    """The way OpenCTI pages, and how it says that an indicator is no longer valid."""
    pages = {"": ("p2", [("x1", "203.0.113.1"), ("x2", "203.0.113.2")], []), "p2": ("p3", [("x3", "203.0.113.3")], []),
             "p3": ("", [], [])}
    seen = []

    def page(http, config, secrets, *, since, page, after):
        seen.append(after)
        following, rows, gone = pages[after]
        return {"rows": len(rows) + len(gone), "first": (rows or [("", "")])[0][0] or "".join(gone), "newest": 1_700_000_100,
                "next": following, "skipped": {}, "gone": gone,
                "items": [{"external_id": k, "event_ref": k, "indicators": [("ip", v)], "data": {}} for k, v in rows]}
    monkeypatch.setattr(misp, "cursor_paging", True, raising=False)
    monkeypatch.setattr(misp, "page", page)
    misp.save()
    assert misp.run() == ["done"] and seen == ["", "p2", "p3"]
    assert misp.status()["sync"]["result"]["withdrawn"] == 0
    pages.update({"": ("p2", [("x1", "203.0.113.9")], []), "p2": ("p3", [], ["x3", "unknown"])})
    assert _again(misp) == ["done"]
    assert misp.status()["sync"]["result"]["withdrawn"] == 2  # x3 said so, x1 has another value now
    assert _origin(misp, "203.0.113.3")["sources"][0]["withdrawn_at"]
    assert _origin(misp, "203.0.113.1")["sources"][0]["withdrawn_at"]
    assert _origin(misp, "203.0.113.2")["sources"][0]["withdrawn_at"] is None


def test_migration_matches_the_models_and_is_idempotent(tmp_path, fresh_app):
    import importlib.util
    from pathlib import Path
    import sqlalchemy as sa
    from alembic.migration import MigrationContext
    from alembic.operations import Operations
    from app.database import Base

    path = Path(__file__).resolve().parents[1] / "migrations/versions/20261229_02_integration_sync.py"
    spec = importlib.util.spec_from_file_location("sync_migration", path)
    mig = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mig)
    assert mig.down_revision == "20261229_01_vault"
    ours = ("integration_sync", "observable_source")
    with sa.create_engine(f"sqlite:///{tmp_path / 'm.db'}").begin() as conn:
        Base.metadata.create_all(conn, tables=[t for t in Base.metadata.sorted_tables if t.name not in ours])
        mig.op = Operations(MigrationContext.configure(conn))
        mig.upgrade()
        mig.upgrade()
        found = sa.inspect(conn)
        for name in ours:
            table = Base.metadata.tables[name]
            assert {c["name"]: c["nullable"] for c in found.get_columns(name)} == {
                c.name: c.nullable for c in table.columns}
            assert {i["name"] for i in found.get_indexes(name)} == {i.name for i in table.indexes}
