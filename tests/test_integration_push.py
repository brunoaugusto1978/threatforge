"""Delivery of indicators with a scripted connector on the real application."""
from __future__ import annotations

import base64
import os
from datetime import timedelta

import pytest

CONFIG = {"endpoint_url": "https://sink.example/objects/", "format": "stix2", "minimum_verdict": "suspicious",
          "token": "tok-one", "sync_interval_minutes": 30}


class Refused(Exception):
    code = "http_503"


class Sink:
    def __init__(self):
        self.batches, self.seen, self.error = [], [], None

    def types(self, config):
        return ("ip", "domain")

    def test(self, http, config, secrets):
        return {"product": "sink", "version": "1"}

    def push(self, http, config, secrets, items, *, now):
        if self.error:
            raise self.error
        self.seen.append((config["endpoint_url"], dict(secrets)))
        self.batches.append({i["value"]: (i["active"], i["reference"]) for i in items})


@pytest.fixture()
def sink(tenant_admin_client, monkeypatch, tmp_path):
    from app import features, integrations
    from app.alerting import sender
    from app.database import SessionLocal
    from app.integrations import worker

    key = tmp_path / "vault.key"
    key.write_text(base64.b64encode(os.urandom(32)).decode())
    monkeypatch.setenv("THREATFORGE_VAULT_KEY_FILE", str(key))
    monkeypatch.setattr(features, "entitlements", lambda: {
        features.Feature.INTEGRATION_GENERIC, features.Feature.INTEGRATION_OPENCTI})
    monkeypatch.setattr(sender, "resolve", lambda url, resolver=None, networks_env="": sender.parse(url))
    server = Sink()
    integrations.register_connector("generic", server)
    server.client, server.db = tenant_admin_client, SessionLocal
    server.run = lambda: list(worker.run_once(SessionLocal).values())
    server.save = lambda **kw: server.client.post("/integrations/generic/connections", json={**CONFIG, **kw})
    server.status = lambda: server.client.get("/integrations/generic/connections").json()
    return server


def _ioc(sink, value, verdict="malicious", score=80, kind="domain"):
    from app.models import Observable, Tenant
    with sink.db() as db:
        row = Observable(tenant_id=db.query(Tenant).one().id, type=kind, value=value, verdict=verdict, score=score)
        db.add(row)
        db.commit()
        return row.id


def _change(sink, ioc, **values):
    from app.models import Observable
    with sink.db() as db:
        row = db.get(Observable, ioc)
        for name, value in values.items():
            setattr(row, name, value)
        db.commit()


def _again(sink):
    from app.models import IntegrationSync, utcnow
    with sink.db() as db:
        db.query(IntegrationSync).one().next_run_at = utcnow() - timedelta(seconds=1)
        db.commit()
    return sink.run()


def test_sends_what_qualifies_and_only_once(sink):
    bad = _ioc(sink, "bad.example")
    _ioc(sink, "odd.example", "suspicious", 45)
    _ioc(sink, "unknown.example", "unknown", 0)
    _ioc(sink, "CVE-2021-44228", kind="cve")
    r = sink.save()
    assert r.status_code == 200, r.text
    assert r.json()["ready"] is True and r.json()["config"]["endpoint_url"].endswith("/objects/") and "tok-one" not in r.text
    assert sink.run() == ["done"]
    assert set(sink.batches[0]) == {"bad.example", "odd.example"} and sink.seen[0] == (CONFIG["endpoint_url"], {"token": "tok-one"})
    assert sink.status()["sync"]["result"] == {"sent": 2, "revoked": 0, "total": 2}
    assert _again(sink) == ["done"] and len(sink.batches) == 1
    _change(sink, bad, score=90)
    _again(sink)
    assert sink.batches[1] == {"bad.example": (True, sink.batches[0]["bad.example"][1])}


def test_revokes_what_no_longer_qualifies_or_was_deleted(sink):
    from app.models import Observable
    one, two = _ioc(sink, "one.example"), _ioc(sink, "two.example")
    sink.save()
    sink.run()
    _change(sink, one, verdict="low", score=5)
    with sink.db() as db:
        db.delete(db.get(Observable, two))
        db.commit()
    assert _again(sink) == ["done"]
    revoked = {k: v for batch in sink.batches[1:] for k, v in batch.items()}
    assert {k: v[0] for k, v in revoked.items()} == {"one.example": False, "two.example": False}
    assert revoked["two.example"][1] == sink.batches[0]["two.example"][1]
    assert sink.status()["sync"]["result"] == {"sent": 0, "revoked": 2, "total": 0}
    count = len(sink.batches)
    assert _again(sink) == ["done"] and len(sink.batches) == count
    _ioc(sink, "two.example")  # created again: same identifier, active
    _again(sink)
    assert sink.batches[-1] == {"two.example": (True, revoked["two.example"][1])}


def test_any_verdict_follows_the_origin(sink):
    from app.models import IntegrationConnection, ObservableSource, Tenant, utcnow
    ioc = _ioc(sink, "listed.example", "unknown", 0)
    with sink.db() as db:
        tid = db.query(Tenant).one().id
        origin = IntegrationConnection(tenant_id=tid, name="misp", enabled=False, config_json={}, secrets_metadata={})
        db.add(origin)
        db.flush()
        db.add(ObservableSource(tenant_id=tid, connection_id=origin.id, observable_id=ioc, source="misp",
                                external_id="e", event_ref="e", data={}, seen_run="r"))
        db.commit()
    sink.save(minimum_verdict="any")
    sink.run()
    assert sink.batches[0]["listed.example"][0] is True
    with sink.db() as db:
        db.query(ObservableSource).one().withdrawn_at = utcnow()
        db.commit()
    _again(sink)
    assert sink.batches[1]["listed.example"][0] is False


def test_failed_delivery_is_repeated(sink):
    _ioc(sink, "bad.example")
    sink.save()
    sink.error = Refused("text of the server")
    assert sink.run() == ["failed"]
    assert sink.status()["sync"]["error_code"] == "http_503" and "text of" not in str(sink.status())
    sink.error = None
    assert _again(sink) == ["done"] and set(sink.batches[0]) == {"bad.example"}
    assert sink.status()["sync"]["error_code"] is None


def test_many_indicators_take_several_turns(sink, monkeypatch):
    from app.integrations import push
    monkeypatch.setattr(push, "BATCH", 2)
    monkeypatch.setattr(push, "BATCHES_PER_TURN", 2)
    for i in range(5):
        _ioc(sink, f"n{i}.example")
    sink.save()
    assert sink.run() == ["continue"] and sink.status()["sync"]["running"] is True
    assert sink.run() == ["done"]
    assert [len(b) for b in sink.batches] == [2, 2, 1]


def test_new_address_gets_everything_and_never_the_old_token(sink):
    _ioc(sink, "bad.example")
    sink.save()
    sink.run()
    body = {k: v for k, v in CONFIG.items() if k != "token"}
    assert sink.client.post("/integrations/generic/connections", json={**body, "sync_interval_minutes": 60}).status_code == 200
    _again(sink)
    assert len(sink.batches) == 1  # same address: nothing to repeat
    other = sink.client.post("/integrations/generic/connections", json={**body, "endpoint_url": "https://other.example/in"})
    assert other.status_code == 200 and other.json()["secrets_metadata"] == {}
    sink.run()
    assert len(sink.batches) == 2 and sink.seen[1] == ("https://other.example/in", {})


def test_input_is_validated(sink):
    assert sink.save(format="xml").status_code == 422
    assert sink.save(minimum_verdict="low").status_code == 422
    assert sink.save(endpoint_url="http://sink.example/").status_code == 422
    assert sink.status() is None


def test_same_server_cannot_be_both_origin_and_destination(sink):
    from app import integrations

    class Origin:
        def page(self, *a, **kw): ...
    integrations.register_connector("opencti", Origin())
    pull = {"base_url": "https://sink.example", "api_token": "t"}
    sink.save()
    refused = sink.client.post("/integrations/opencti/connections", json=pull)
    assert refused.status_code == 422 and "already connected" in refused.json()["detail"]["message"]
    assert sink.client.post("/integrations/opencti/connections", json={**pull, "base_url": "https://cti.example"}).status_code == 200
    assert sink.save(endpoint_url="https://cti.example/x/objects/").status_code == 422


def test_disconnect_removes_the_record(sink):
    from app.models import IntegrationOutbound
    _ioc(sink, "bad.example")
    sink.save()
    sink.run()
    assert sink.client.delete("/integrations/generic/connections").status_code == 204
    with sink.db() as db:
        assert db.query(IntegrationOutbound).count() == 0


def test_version_needs_a_session(sink):
    from fastapi.testclient import TestClient
    from app import config
    from app.main import app
    assert sink.client.get("/version").json()["community"] == config.APP_VERSION
    assert TestClient(app).get("/version").status_code == 401


def test_migration_matches_the_model_and_is_idempotent(tmp_path, fresh_app):
    import importlib.util
    from pathlib import Path
    import sqlalchemy as sa
    from alembic.migration import MigrationContext
    from alembic.operations import Operations
    from app.database import Base

    path = Path(__file__).resolve().parents[1] / "migrations/versions/20261230_01_integration_outbound.py"
    spec = importlib.util.spec_from_file_location("outbound_migration", path)
    mig = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mig)
    table = Base.metadata.tables[mig.TABLE]
    with sa.create_engine(f"sqlite:///{tmp_path / 'm.db'}").begin() as conn:
        Base.metadata.create_all(conn, tables=[t for t in Base.metadata.sorted_tables if t.name != mig.TABLE])
        mig.op = Operations(MigrationContext.configure(conn))
        mig.upgrade()
        mig.upgrade()
        found = sa.inspect(conn)
        assert {c["name"]: c["nullable"] for c in found.get_columns(mig.TABLE)} == {c.name: c.nullable for c in table.columns}
        assert {i["name"] for i in found.get_indexes(mig.TABLE)} == {i.name for i in table.indexes}
