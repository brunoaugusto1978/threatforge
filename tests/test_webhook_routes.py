"""Webhook API, queue, worker and vault against the real application."""
from __future__ import annotations

import base64
import os
from datetime import timedelta

import pytest

URL = "https://hooks.example/in?token=url-token-123"
EVENTS = ["brand_abuse.detected", "phishing.detected", "takedown.status_changed", "credential.vip_exposed"]


def _key() -> str:
    return base64.b64encode(os.urandom(32)).decode()


@pytest.fixture()
def hooks(tenant_admin_client, monkeypatch, tmp_path):
    """Admin client with a vault and a scripted network. ``hooks.sent`` keeps deliveries."""
    from app.alerting import sender, worker
    from app.database import SessionLocal

    key_file = tmp_path / "vault.key"
    key_file.write_text(_key())
    monkeypatch.setenv("THREATFORGE_VAULT_KEY_FILE", str(key_file))

    class Hooks:
        client, keys, db = tenant_admin_client, key_file, staticmethod(SessionLocal)
        sent, error = [], None

        @staticmethod
        def run():
            return worker.run_once(SessionLocal)

        @staticmethod
        def create(client=tenant_admin_client, **extra):
            return client.post("/webhooks", json={"name": "SIEM", "url": URL, "events": EVENTS, **extra})

    def resolve(url, resolver=None):
        dest = sender.parse(url)
        if dest.host.startswith("internal"):
            raise sender.SendError("address_not_allowed", permanent=True)
        return dest

    def send(url, secret, event, *, delivery_id, **kw):
        Hooks.sent.append((url, secret, event, delivery_id))
        if Hooks.error:
            raise Hooks.error
        return 200

    Hooks.sent.clear()
    monkeypatch.setattr(sender, "resolve", resolve)
    monkeypatch.setattr(sender, "send", send)
    return Hooks


def _login(email, label):
    from fastapi.testclient import TestClient
    from app.main import app
    client = TestClient(app)
    assert client.post("/auth/login", json={"email": email, "password": f"{label}Aa12345!"}).status_code == 200
    return client


def _emit(hooks, channel_id, key="1", event_type="brand_abuse.detected"):
    from app.alerting import service
    from app.models import TenantAlertChannel
    with hooks.db() as db:
        tid = db.get(TenantAlertChannel, channel_id).tenant_id
        queued = service.emit(db, tenant_id=tid, event_type=event_type, key=key, data={"k": key})
        db.commit()
    return queued


def _make_due(hooks):
    from app.models import AlertOutbox, utcnow
    with hooks.db() as db:
        for row in db.query(AlertOutbox).filter(AlertOutbox.next_attempt_at.isnot(None)):
            row.next_attempt_at = utcnow() - timedelta(seconds=1)
        db.commit()


def test_secrets_are_shown_once_and_never_stored_in_clear(hooks, tmp_path):
    r = hooks.create()
    assert r.status_code == 201, r.text
    secret = r.json()["signing_secret"]
    assert secret.startswith("tfwh_") and r.json()["host"] == "hooks.example"
    listed = hooks.client.get("/webhooks")
    assert listed.json()["vault_ready"] is True
    audit = hooks.client.get("/audit")
    for text in (listed.text, audit.text):
        assert secret not in text and "url-token-123" not in text
    assert any(e["action"] == "webhook.create" for e in audit.json())
    raw = b"".join(p.read_bytes() for p in tmp_path.glob("threatforge_test.db*"))
    assert secret.encode() not in raw and b"url-token-123" not in raw


def test_test_event_is_delivered_with_the_stored_url_and_secret(hooks):
    created = hooks.create().json()
    base = f"/webhooks/{created['id']}"
    assert hooks.client.post(f"{base}/test").status_code == 202
    assert hooks.client.post(f"{base}/test").status_code == 409  # one at a time
    assert hooks.run() == {"delivered": 1}
    url, secret, event, delivery_id = hooks.sent[0]
    assert (url, secret) == (URL, created["signing_secret"])
    assert event["type"] == "webhook.test" and event["id"] == delivery_id
    assert hooks.client.get(f"{base}/deliveries").json()[0]["status"] == "delivered"
    assert hooks.run() == {}


def test_failures_are_retried_then_abandoned_and_can_be_resent(hooks):
    from app.alerting import sender, service
    cid = hooks.create().json()["id"]
    assert _emit(hooks, cid) == 1 and _emit(hooks, cid) == 0  # same fact, one event
    hooks.error = sender.SendError("http_500")
    for _ in service.RETRY_MINUTES:
        assert hooks.run() == {"failed": 1}
        assert hooks.run() == {}  # waits for the next attempt time
        _make_due(hooks)
    assert hooks.run() == {"dead_letter": 1}
    row = hooks.client.get(f"/webhooks/{cid}/deliveries").json()[0]
    assert (row["status"], row["error_code"], row["attempts"]) == ("dead_letter", "http_500", 7)
    assert len({d[3] for d in hooks.sent}) == 1  # the receiver can recognise repeats
    hooks.error = None
    retry = f"/webhooks/{cid}/deliveries/{row['id']}/retry"
    assert hooks.client.post(retry).status_code == 202
    assert hooks.run() == {"delivered": 1}
    assert hooks.client.post(retry).status_code == 409


def test_permanent_refusal_and_crashed_worker(hooks):
    from app.alerting import sender, service
    cid = hooks.create().json()["id"]
    _emit(hooks, cid)
    with hooks.db() as db:
        assert len(service.claim(db)) == 1  # the worker dies here
    assert hooks.run() == {}
    _make_due(hooks)  # lease expired
    hooks.error = sender.SendError("http_410", permanent=True)
    assert hooks.run() == {"dead_letter": 1}


def test_only_chosen_events_and_enabled_channels(hooks):
    cid = hooks.create(events=["phishing.detected"]).json()["id"]
    assert _emit(hooks, cid) == 0
    assert _emit(hooks, cid, event_type="phishing.detected") == 1
    assert hooks.client.patch(f"/webhooks/{cid}", json={"enabled": False}).status_code == 200
    assert _emit(hooks, cid, "2", "phishing.detected") == 0
    assert hooks.run() == {}
    assert hooks.client.post(f"/webhooks/{cid}/test").status_code == 409
    hooks.client.patch(f"/webhooks/{cid}", json={"enabled": True})
    assert hooks.run() == {"delivered": 1}


def test_update_rotate_and_delete_replace_the_stored_secrets(hooks):
    from app.models import VaultSecret
    created = hooks.create().json()
    base = f"/webhooks/{created['id']}"
    assert hooks.client.patch(base, json={"url": "https://new.example/x"}).json()["host"] == "new.example"
    new = hooks.client.post(f"{base}/rotate-secret").json()["signing_secret"]
    assert new != created["signing_secret"]
    with hooks.db() as db:
        assert db.query(VaultSecret).count() == 2  # old values are gone
    _emit(hooks, created["id"])
    assert hooks.run() == {"delivered": 1}
    assert hooks.sent[0][:2] == ("https://new.example/x", new)
    _emit(hooks, created["id"], "2")
    assert hooks.client.delete(base).status_code == 204
    assert hooks.client.get("/webhooks").json()["webhooks"] == [] and hooks.run() == {}
    with hooks.db() as db:
        assert db.query(VaultSecret).count() == 0
    assert hooks.create().status_code == 201  # the name is free again


def test_input_and_vault_errors(hooks, monkeypatch):
    assert hooks.create(url="https://internal.example/").status_code == 422
    assert hooks.create(url="ftp://x.example/").status_code == 422
    assert hooks.create(events=["nope"]).status_code == 422
    assert hooks.create(name="  ").status_code == 422
    assert hooks.create().status_code == 201
    assert hooks.create().status_code == 409
    monkeypatch.setenv("THREATFORGE_VAULT_KEY_FILE", os.devnull)
    assert hooks.client.get("/webhooks").json()["vault_ready"] is False
    r = hooks.create(name="Other")
    assert r.status_code == 503 and "THREATFORGE_VAULT_KEY_FILE" in r.json()["detail"]
    assert len(hooks.client.get("/webhooks").json()["webhooks"]) == 1


def test_only_admins_of_the_same_tenant(hooks):
    cid = hooks.create().json()["id"]
    assert hooks.client.post("/users", json={"email": "an@test.com", "password": "AnalystAa12345!",
                                             "role": "analyst"}).status_code == 201
    analyst = _login("an@test.com", "Analyst")
    assert analyst.get("/webhooks").status_code == 403 and hooks.create(analyst).status_code == 403
    op = _login("op@plat.com", "Operator")
    assert op.post("/tenants", json={"name": "Other", "admin_email": "b@other.com",
                                     "admin_password": "TenantAdminAa12345!"}).status_code == 201
    other = _login("b@other.com", "TenantAdmin")
    assert other.get("/webhooks").json()["webhooks"] == []
    base = f"/webhooks/{cid}"
    for method, path in (("patch", base), ("delete", base), ("post", f"{base}/test"), ("get", f"{base}/deliveries"),
                         ("post", f"{base}/rotate-secret"), ("post", f"{base}/deliveries/1/retry")):
        kw = {"json": {"enabled": False}} if method == "patch" else {}
        assert getattr(other, method)(path, **kw).status_code == 404, path
    _emit(hooks, cid)
    with hooks.db() as db:
        from app.alerting import service
        from app.models import Tenant
        other_id = db.query(Tenant).filter(Tenant.name == "Other").one().id
        assert service.emit(db, tenant_id=other_id, event_type="phishing.detected", key="1", data={}) == 0


def test_vault_binds_tenant_and_rotates(hooks):
    from app import vault
    from app.models import VaultSecret
    created = hooks.create().json()
    with hooks.db() as db:
        row = db.query(VaultSecret).filter(VaultSecret.name == "signing_secret").one()
        ref, tid = vault.REF_PREFIX + row.id, row.tenant_id
        assert vault.load(db, tenant_id=tid, ref=ref) == created["signing_secret"]
        with pytest.raises(vault.VaultError, match="vault_secret_not_found"):
            vault.load(db, tenant_id=tid + 1, ref=ref)
        row.scope = "webhook:999"  # a row moved to another purpose does not open
        with pytest.raises(vault.VaultError, match="vault_decrypt_failed"):
            vault.load(db, tenant_id=tid, ref=ref)
        db.rollback()
        old = hooks.keys.read_text()
        hooks.keys.write_text(_key())
        with pytest.raises(vault.VaultError, match="vault_key_missing"):
            vault.load(db, tenant_id=tid, ref=ref)
        hooks.keys.write_text(f"{hooks.keys.read_text()}\n{old}\n")
        # Two secrets of the webhook and the key of the password references.
        assert vault.rotate(db) == 3 and vault.rotate(db) == 0
        hooks.keys.write_text(hooks.keys.read_text().splitlines()[0])
        assert vault.load(db, tenant_id=tid, ref=ref) == created["signing_secret"]


def test_phishing_and_takedown_queue_events(hooks, monkeypatch):
    from app import config
    from app.phishing import safe_fetch
    page = b"""<title>Banco Aurora</title><p>Banco Aurora</p><form action="https://c.example/p"><input name="cpf">
    <input type="password" name="senha"><input name="cartao_numero"></form>"""

    def fetch(url, **kw):
        target = safe_fetch.parse_target(url)
        if target.host != "evil.example" or target.path == "/favicon.ico":
            raise safe_fetch.FetchError("connection_failed")
        return safe_fetch.FetchResult(url, target.url, target.host, "93.184.215.14", 200, {"content-type": "text/html"},
                                      page, redirects=[{"url": "https://t.example/", "status": 302, "ip": "93.184.215.14"}])

    monkeypatch.setattr(safe_fetch, "fetch", fetch)
    monkeypatch.setattr(config, "COLLECTION_ORIGIN", "Lab SP")
    hooks.create()
    brand = hooks.client.post("/brands", json={"name": "Banco Aurora", "official_domains": ["bancoaurora.example"]}).json()
    a = hooks.client.post("/phishing/analyses", json={"url": "https://evil.example/", "brand_id": brand["id"]}).json()
    assert a["verdict"] == "phishing_likely" and a["evidence"]["collected_from"] == "Lab SP"
    t = hooks.client.post(f"/phishing/analyses/{a['id']}/takedown", json={"language": "pt"}).json()
    assert "A página pede dados de cartão" in t["notice_body"] and "The page asks" not in t["notice_body"]
    base = f"/phishing/takedowns/{t['id']}"
    hooks.client.patch(base, json={"status": "notified"})
    last = hooks.client.post(f"{base}/recheck").json()["history"][-1]
    assert last["collected_from"] == "Lab SP" and last["redirects"] == [{"url": "https://t.example/", "status": 302}]
    assert hooks.run() == {"delivered": 2}
    events = [s[2] for s in hooks.sent]
    assert [e["type"] for e in events] == ["phishing.detected", "takedown.status_changed"]
    assert events[0]["data"]["url"] == "https://evil.example/"
    assert (events[1]["data"]["previous_status"], events[1]["data"]["status"]) == ("draft", "notified")


def test_brand_and_vip_alerts_queue_events(hooks):
    from app import alerts
    from app.models import Brand, BrandFinding, CredentialIdentity, MonitoredAsset
    hooks.create()
    brand = hooks.client.post("/brands", json={"name": "Aurora", "official_domains": ["aurora.example"]}).json()
    with hooks.db() as db:
        row = db.get(Brand, brand["id"])
        finding = BrandFinding(tenant_id=row.tenant_id, brand_id=row.id, domain="aur0ra.example", verdict="malicious",
                               score=90, similarity=88, source="permutation")
        db.add(finding)
        db.flush()
        assert alerts.queue_finding_event(db, row, finding) == 1
        assert alerts.queue_finding_event(db, row, finding) == 0
        asset = MonitoredAsset(id=5, tenant_id=row.tenant_id, label="CEO", criticality="critical")
        identity = CredentialIdentity(id=7, tenant_id=row.tenant_id, email="ceo@aurora.example",
                                      domain="aurora.example", leak_count=2, max_risk=90, identity_hash="h")
        assert alerts.queue_vip_event(db, asset, identity) == 1
        assert alerts.queue_vip_event(db, asset, identity) == 0
        db.commit()
    assert hooks.run() == {"delivered": 2}
    data = {s[2]["type"]: s[2]["data"] for s in hooks.sent}
    assert data["brand_abuse.detected"]["domain"] == "aur0ra.example"
    assert data["brand_abuse.detected"]["reason"] == "new"
    assert data["credential.vip_exposed"]["email"] == "ceo@aurora.example"
    assert "password" not in str(data["credential.vip_exposed"])


def test_migration_matches_the_model_and_is_idempotent(tmp_path, fresh_app):
    import importlib.util
    from pathlib import Path
    import sqlalchemy as sa
    from alembic.migration import MigrationContext
    from alembic.operations import Operations
    from app.database import Base

    path = Path(__file__).resolve().parents[1] / "migrations/versions/20261229_01_vault_secret.py"
    spec = importlib.util.spec_from_file_location("vault_migration", path)
    mig = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mig)
    assert mig.down_revision == "20261227_01_phishing"
    with sa.create_engine(f"sqlite:///{tmp_path / 'm.db'}").begin() as conn:
        Base.metadata.create_all(conn, tables=[Base.metadata.tables["tenants"]])
        mig.op = Operations(MigrationContext.configure(conn))
        mig.upgrade()
        mig.upgrade()
        found, table = sa.inspect(conn), Base.metadata.tables["vault_secret"]
        assert {c["name"]: c["nullable"] for c in found.get_columns("vault_secret")} == {
            c.name: c.nullable for c in table.columns}
        assert {i["name"] for i in found.get_indexes("vault_secret")} == {i.name for i in table.indexes}
