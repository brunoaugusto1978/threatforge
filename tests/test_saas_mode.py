"""SaaS mode: the rules that only make sense with several customers in one installation."""
from __future__ import annotations

import base64
import os
from pathlib import Path

import pytest

from tests.test_collection_routes import _create_admin, _enable, _pw, _register_fake

TOKEN = "123456789:AAF-only-for-this-test-xyz"


@pytest.fixture()
def vault_key(monkeypatch, tmp_path):
    path = tmp_path / "vault.key"
    path.write_text(base64.b64encode(os.urandom(32)).decode())
    monkeypatch.setenv("THREATFORGE_VAULT_KEY_FILE", str(path))
    return path


@pytest.fixture()
def two(fresh_app, monkeypatch, vault_key):
    """Operator and the administrators of two customers."""
    _enable(monkeypatch)
    _register_fake()
    assert fresh_app.post("/setup/operator", json={"email": "op@plat.com", "password": _pw("Operator")}
                          ).status_code == 201
    return fresh_app, _create_admin(fresh_app, "A", "a@test.com"), _create_admin(fresh_app, "B", "b@test.com")


def _connect(client, **secret):
    return client.post("/collection/connections", json={"name": "bot", "provider": "telegram", **secret})


# ---------- startup ----------
def test_startup_lists_everything_that_is_unsafe(fresh_app, monkeypatch, vault_key):
    from app import config, license_limits, saas
    saas.check_at_startup()  # off: nothing is required
    monkeypatch.setattr(config, "SAAS_MODE", True)
    monkeypatch.setattr(config, "DATABASE_URL", "sqlite:///x.db")
    monkeypatch.setattr(config, "API_KEY", "short-key")
    monkeypatch.setenv("JWT_SECRET", "short-secret")
    monkeypatch.setenv("THREATFORGE_VAULT_KEY_FILE", "")
    monkeypatch.setenv("THREATFORGE_INTEGRATION_ALLOWED_NETWORKS", "10.0.0.0/8")
    monkeypatch.setenv("THREATFORGE_WEBHOOK_ALLOWED_NETWORKS", "10.0.0.0/8")
    with pytest.raises(RuntimeError) as error:
        saas.check_at_startup()
    message = str(error.value)
    for name in ("Enterprise license", "DATABASE_URL", "COOKIE_SECURE", "APP_BASE_URL", "JWT_SECRET", "API_KEY must have",
                 "THREATFORGE_VAULT_KEY_FILE", "REQUIRE_MFA", "TRUSTED_PROXY_HOPS", "SMTP_HOST",
                 "INTEGRATION_ALLOWED_NETWORKS", "WEBHOOK_ALLOWED_NETWORKS"):
        assert name in message
    assert "short-" not in message and "10.0.0.0" not in message

    monkeypatch.setattr(config, "DATABASE_URL", "postgresql+psycopg2://u:p@db/x")
    monkeypatch.setattr(config, "COOKIE_SECURE", True)
    monkeypatch.setattr(config, "APP_BASE_URL", "https://cti.example")
    monkeypatch.setattr(license_limits, "can_serve_several_organizations", lambda: True)
    monkeypatch.setattr(config, "API_KEY", "a" * 32)
    monkeypatch.setattr(config, "REQUIRE_MFA", True)
    monkeypatch.setattr(config, "TRUSTED_PROXY_HOPS", 1)
    monkeypatch.setattr(config, "SMTP_HOST", "mail.example")
    monkeypatch.setattr(config, "SMTP_FROM", "noreply@example.com")
    monkeypatch.setenv("JWT_SECRET", "j" * 32)
    monkeypatch.setenv("THREATFORGE_VAULT_KEY_FILE", str(vault_key))
    monkeypatch.delenv("THREATFORGE_INTEGRATION_ALLOWED_NETWORKS")
    monkeypatch.delenv("THREATFORGE_WEBHOOK_ALLOWED_NETWORKS")
    assert saas.problems() == []


def test_first_operator_is_not_created_by_a_visitor(fresh_app, monkeypatch):
    from app import config
    monkeypatch.setattr(config, "SAAS_MODE", True)
    r = fresh_app.post("/setup/operator", json={"email": "x@evil.example", "password": _pw("Operator")})
    assert r.status_code == 403 and "BOOTSTRAP_OPERATOR_EMAIL" in r.text
    assert fresh_app.get("/setup/status").json()["has_users"] is False


def test_the_services_that_apply_the_rules_receive_the_mode():
    root = Path(__file__).resolve().parents[1]
    line = "THREATFORGE_SAAS_MODE: ${THREATFORGE_SAAS_MODE:-false}"
    assert line in (root / "docker-compose.yml").read_text().split("webhook-worker:")[0]
    text = (root / "docker-compose.enterprise.yml").read_text()
    collector = text.split("\n  collector:")[1].split("\n  takedown-worker:")[0]
    assert line in collector and "threatforge-vault.key:ro" in collector
    assert line in text.split("\n  brand-worker:")[1]


# ---------- alerts ----------
def test_alert_channels_of_the_server_stay_silent(fresh_app, monkeypatch):
    from app import alerts, config
    from app.models import Brand, BrandFinding, CredentialIdentity, MonitoredAsset
    sent = []

    class Response:
        def raise_for_status(self):
            return None

    class Smtp:
        def __init__(self, *a, **kw): sent.append("smtp")
        def __enter__(self): return self
        def __exit__(self, *a): return False
        def starttls(self): return None
        def login(self, *a): return None
        def send_message(self, *a): return None

    monkeypatch.setattr(alerts.httpx, "post", lambda url, **kw: (sent.append(url.split("/")[2]), Response())[1])
    monkeypatch.setattr(alerts.smtplib, "SMTP", Smtp)
    for name, value in {"TELEGRAM_BOT_TOKEN": "t", "TELEGRAM_CHAT_ID": "1", "ALERT_WEBHOOK_URL": "https://hook.example/x",
                        "SMTP_HOST": "mail.example", "SMTP_FROM": "a@b.example", "SMTP_TO": ["c@d.example"]}.items():
        monkeypatch.setattr(config, name, value)
    finding = BrandFinding(id=1, domain="aur0ra.example", verdict="malicious", score=90, similarity=90,
                           source="scan", evidence={}, score_factors=[])
    asset = MonitoredAsset(id=1, label="CEO", criticality="high")
    identity = CredentialIdentity(id=1, email="ceo@a.example", domain="a.example", leak_count=1, sources=[],
                                  stealer_families=[], max_risk=90, identity_hash="h")

    def both():
        sent.clear()
        alerts.send_finding_alert(Brand(name="Aurora"), finding)
        alerts.send_vip_credential_alert(asset, identity)
        return sorted(sent)

    assert both() == sorted(["api.telegram.org", "hook.example", "smtp"] * 2)
    monkeypatch.setattr(config, "SAAS_MODE", True)
    assert both() == []


# ---------- secrets ----------
def test_token_typed_by_a_customer_is_encrypted_and_only_serves_that_customer(two):
    _, a, b = two
    created = _connect(a, bot_token=TOKEN)
    assert created.status_code == 201, created.text
    assert TOKEN not in created.text and "secretref" not in created.text
    assert a.post(f"/collection/connections/{created.json()['id']}/test", json={}).json()["ok"] is True

    from app.collection import secrets
    from app.database import Base, SessionLocal
    from app.models import CollectionConnection, Tenant
    with SessionLocal() as db:
        everything = "\n".join(repr(tuple(r)) for t in Base.metadata.sorted_tables for r in db.execute(t.select()))
        assert TOKEN not in everything
        ref = db.query(CollectionConnection).one().secret_refs["bot_token"]
        first, second = [t.id for t in db.query(Tenant).order_by(Tenant.id)]
        with secrets.tenant_vault(db, first):
            assert secrets.resolve_opaque_ref(ref) == TOKEN
        with secrets.tenant_vault(db, second):
            assert secrets.resolve_opaque_ref(ref) is None
        assert secrets.resolve_opaque_ref(ref) is None
    # Knowing the reference does not help another customer.
    assert _connect(b, bot_token_ref=ref).status_code == 403


@pytest.mark.parametrize("ref", ["secretref://file/telegram-collection-bot-token", "secretref://env/THREATFORGE_X"])
def test_secret_of_the_server_is_refused_with_several_customers(two, monkeypatch, ref):
    _, a, _ = two
    assert _connect(a, bot_token_ref=ref).status_code == 403
    assert a.get("/collection/connections").json() == []


def test_secret_of_the_server_in_saas_mode(tenant_admin_client, monkeypatch, vault_key):
    from app import config
    from app.collection import secrets
    _enable(monkeypatch)
    _register_fake()
    ref = "secretref://env/THREATFORGE_TEST_TOKEN"
    monkeypatch.setenv("THREATFORGE_TEST_TOKEN", "value")
    assert tenant_admin_client.get("/collection/catalog").json()[0]["server_secrets"] is True
    assert _connect(tenant_admin_client, bot_token_ref=ref).status_code == 201
    assert secrets.resolve_opaque_ref(ref) == "value"

    monkeypatch.setattr(config, "SAAS_MODE", True)
    assert _connect(tenant_admin_client, bot_token_ref=ref).status_code == 403
    assert secrets.resolve_opaque_ref(ref) is None  # nor for a connection created before
    item = tenant_admin_client.get("/collection/catalog").json()[0]
    assert (item["server_secrets"], item["vault_ready"]) == (False, True)


def test_one_token_source_is_required_and_the_vault_must_exist(tenant_admin_client, monkeypatch):
    _enable(monkeypatch)
    _register_fake()
    monkeypatch.setenv("THREATFORGE_VAULT_KEY_FILE", "")
    assert _connect(tenant_admin_client).status_code == 422
    both = _connect(tenant_admin_client, bot_token=TOKEN, bot_token_ref="secretref://env/THREATFORGE_X")
    assert both.status_code == 422 and TOKEN not in both.text
    assert _connect(tenant_admin_client, bot_token=TOKEN).status_code == 409


# ---------- suspended customer ----------
def test_suspended_customer_has_no_access(two):
    from fastapi.testclient import TestClient
    from app.main import app
    op, a, b = two
    first = op.get("/tenants").json()[0]["id"]
    key = op.post(f"/tenants/{first}/api-keys", json={"label": "ci", "role": "viewer"}).json()["api_key"]
    by_key = lambda: TestClient(app).get("/brands", headers={"X-API-Key": key}).status_code  # noqa: E731
    login = lambda: TestClient(app).post(  # noqa: E731
        "/auth/login", json={"email": "a@test.com", "password": _pw("TenantAdmin")}).status_code
    assert (a.get("/brands").status_code, by_key(), login()) == (200, 200, 200)

    assert op.patch(f"/tenants/{first}", params={"status": "suspended"}).status_code == 200
    assert (a.get("/brands").status_code, a.get("/auth/me").status_code, by_key(), login()) == (403,) * 4
    assert b.get("/brands").status_code == 200
    assert op.get("/brands", headers={"X-Tenant-Id": str(first)}).status_code == 200

    assert op.patch(f"/tenants/{first}", params={"status": "active"}).status_code == 200
    assert (a.get("/brands").status_code, by_key(), login()) == (200, 200, 200)


def test_collector_skips_a_suspended_customer(two, monkeypatch):
    from app.collection import worker
    from app.database import SessionLocal
    op, a, b = two
    from app.collection import registry
    names = iter(("111", "222"))
    provider = registry.providers.get("telegram")
    original = type(provider).test_connection

    def other_bot(self, ref, config=None):
        from dataclasses import replace
        result = original(self, ref, config)
        return replace(result, identity=replace(result.identity, account_ref=next(names)))

    monkeypatch.setattr(type(provider), "test_connection", other_bot)
    ids = []
    for client in (a, b):
        ids.append(_connect(client, bot_token=TOKEN).json()["id"])
        assert client.post(f"/collection/connections/{ids[-1]}/test", json={}).json()["ok"] is True
    polled = []
    monkeypatch.setattr(worker, "run_connection_once",
                        lambda db, *, tenant_id, connection_id: polled.append(connection_id))
    first = op.get("/tenants").json()[0]["id"]
    op.patch(f"/tenants/{first}", params={"status": "suspended"})
    with SessionLocal() as db:
        worker.run_all_once(db)
    assert polled == [ids[1]]


def test_password_change_is_in_the_audit_of_the_customer(tenant_admin_client):
    r = tenant_admin_client.post("/auth/change-password", json={
        "current_password": _pw("TenantAdmin"), "new_password": _pw("Changed")})
    assert r.status_code == 200, r.text
    assert "auth.change_password" in [e["action"] for e in tenant_admin_client.get("/audit").json()]
