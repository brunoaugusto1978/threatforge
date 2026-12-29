"""API contract: phishing analysis, takedown, isolation and the v0.12.0 fixes."""
from __future__ import annotations

import logging
from datetime import timedelta

import pytest

PAGE = b"""<html><head><title>Banco Aurora</title></head><body><p>Banco Aurora</p>
<form action="https://collector.example/p"><input name="cpf"><input type="password" name="senha">
<input name="cartao_numero"></form></body></html>"""


def _pw(label: str) -> str:
    return f"{label}Aa12345!"


@pytest.fixture()
def web(tenant_admin_client, monkeypatch):
    """Admin client plus a scripted web: ``web.page`` is what the URL returns."""
    from app.phishing import safe_fetch

    class Web:
        client = tenant_admin_client
        page = (200, PAGE)
        error = None

    def fake_fetch(url, **kw):
        target = safe_fetch.parse_target(url)
        if target.host == "rdap.org":
            body = (b'{"entities":[{"roles":["abuse"],"vcardArray":["vcard",'
                    b'[["email",{},"text","abuse@host.example"]]]}]}')
            return safe_fetch.FetchResult(url, url, target.host, "93.184.215.14", 200, {}, body)
        if target.host.endswith("bancoaurora.example") or target.path == "/favicon.ico":
            raise safe_fetch.FetchError("connection_failed")
        if Web.error:
            raise safe_fetch.FetchError(Web.error)
        status, body = Web.page
        return safe_fetch.FetchResult(url, target.url, target.host, "93.184.215.14", status,
                                      {"content-type": "text/html"}, body)

    monkeypatch.setattr(safe_fetch, "fetch", fake_fetch)
    r = Web.client.post("/brands", json={"name": "Banco Aurora", "official_domains": ["bancoaurora.example"]})
    assert r.status_code == 201, r.text
    Web.brand_id = r.json()["id"]
    return Web


def _analyze(web, **extra):
    return web.client.post("/phishing/analyses", json={
        "url": "hxxps://evil[.]example/login", "brand_id": web.brand_id, **extra})


def _second_tenant():
    from fastapi.testclient import TestClient
    from app.main import app

    op = TestClient(app)
    assert op.post("/auth/login", json={"email": "op@plat.com", "password": _pw("Operator")}).status_code == 200
    assert op.post("/tenants", json={"name": "Other", "admin_email": "b@other.com",
                                     "admin_password": _pw("TenantAdmin")}).status_code == 201
    other = TestClient(app)
    assert other.post("/auth/login", json={"email": "b@other.com",
                                           "password": _pw("TenantAdmin")}).status_code == 200
    return other


def test_analysis_opens_case_and_preserves_html(web):
    r = _analyze(web, open_case=True)
    assert r.status_code == 201, r.text
    a = r.json()
    assert a["verdict"] == "phishing_likely" and a["url"] == "https://evil.example/login"
    evidence = web.client.get(f"/cases/{a['case_id']}/evidence").json()
    assert evidence[0]["sha256"] == a["content_sha256"] and evidence[0]["mime_type"] == "text/plain"
    assert any(e["action"] == "phishing.analyze" for e in web.client.get("/audit").json())


def test_takedown_lifecycle(web):
    a = _analyze(web).json()
    r = web.client.post(f"/phishing/analyses/{a['id']}/takedown", json={"language": "pt"})
    assert r.status_code == 201, r.text
    t = r.json()
    assert t["status"] == "draft"
    assert {c["email"] for c in t["contacts"]} == {"abuse@host.example"}
    dup = web.client.post(f"/phishing/analyses/{a['id']}/takedown", json={})
    assert dup.status_code == 409 and dup.json()["detail"]["existing_takedown_id"] == t["id"]

    base = f"/phishing/takedowns/{t['id']}"
    assert web.client.post(f"{base}/recheck").status_code == 409
    assert web.client.patch(base, json={"status": "notified"}).json()["notify_count"] == 1
    assert web.client.post(f"{base}/recheck").json()["check"]["outcome"] == "online"

    web.page = (404, b"")
    assert web.client.post(f"{base}/recheck").json()["status"] == "notified"
    from app.database import SessionLocal
    from app.models import TakedownRequest, utcnow
    with SessionLocal() as db:
        db.get(TakedownRequest, t["id"]).offline_since = utcnow() - timedelta(hours=1)
        db.commit()
    removed = web.client.post(f"{base}/recheck").json()
    assert removed["status"] == "removed" and removed["monitor_until"]
    web.page = (200, PAGE)
    assert web.client.post(f"{base}/recheck").json()["status"] == "reappeared"
    assert web.client.patch(base, json={"status": "closed"}).json()["status"] == "closed"
    assert web.client.patch(base, json={"status": "notified"}).status_code == 409


def test_removal_is_not_recorded_while_the_page_answers_elsewhere(web, monkeypatch):
    from app.database import SessionLocal
    from app.models import TakedownRequest, utcnow
    from app.phishing import removal
    a = _analyze(web).json()
    t = web.client.post(f"/phishing/analyses/{a['id']}/takedown", json={}).json()
    base = f"/phishing/takedowns/{t['id']}"
    web.client.patch(base, json={"status": "notified"})
    asked, answer = [], {"confirmed_by": [], "elsewhere": ["US"], "not_checked": []}
    monkeypatch.setattr(removal, "confirm", lambda url, host, **kw: asked.append((host, kw)) or answer)
    web.client.post(f"{base}/recheck")
    assert asked == []  # online here: nothing to confirm
    with SessionLocal() as db:
        db.get(TakedownRequest, t["id"]).offline_since = utcnow() - timedelta(hours=1)
        db.commit()
    web.error = "dns_failure"
    seen = web.client.post(f"{base}/recheck").json()
    assert (seen["status"], seen["last_outcome"]) == ("notified", "inconclusive")
    assert asked == [("evil.example", {"local_dns_failed": True})] and seen["history"][-1]["elsewhere"] == ["US"]
    answer = {"confirmed_by": ["registry"], "elsewhere": [], "not_checked": []}
    seen = web.client.post(f"{base}/recheck").json()
    assert seen["status"] == "removed" and seen["history"][-1]["confirmed_by"] == ["registry"]


def test_contacts_tell_nobody_published_from_nobody_answered(web, monkeypatch):
    from app.phishing import rdap
    a = _analyze(web).json()

    def silent(*args):
        raise rdap.NoAnswer
    monkeypatch.setattr(rdap, "domain", silent)
    monkeypatch.setattr(rdap, "network", lambda ip: None)
    t = web.client.post(f"/phishing/analyses/{a['id']}/takedown", json={}).json()
    assert t["contacts"] == [] and t["history"][0]["contacts_failed"] == ["registrar"]
    monkeypatch.setattr(rdap, "domain", lambda host: {"entities": [{"roles": ["abuse"], "vcardArray": [
        "vcard", [["email", {}, "text", "abuse@registrar.example"]]]}]})
    monkeypatch.setattr(rdap, "network", silent)
    again = web.client.post(f"/phishing/takedowns/{t['id']}/contacts").json()
    assert [c["email"] for c in again["contacts"]] == ["abuse@registrar.example"]
    assert again["history"][-1]["contacts_failed"] == ["hosting"]


def test_private_targets_are_refused_and_dead_pages_recorded(tenant_admin_client):
    brand = tenant_admin_client.post("/brands", json={
        "name": "B", "official_domains": ["b.example"]}).json()["id"]
    for url in ("http://127.0.0.1/", "http://169.254.169.254/latest/meta-data/", "http://10.0.0.1/"):
        r = tenant_admin_client.post("/phishing/analyses", json={"url": url, "brand_id": brand})
        assert r.status_code == 422, r.text
    assert tenant_admin_client.get("/phishing/analyses").json() == []


def test_unavailable_page_cannot_start_a_takedown(web):
    web.error = "timeout"
    a = _analyze(web).json()
    assert a["verdict"] == "unavailable" and a["error_code"] == "timeout"
    assert web.client.post(f"/phishing/analyses/{a['id']}/takedown", json={}).status_code == 422


def test_tenant_isolation(web):
    a = _analyze(web).json()
    t = web.client.post(f"/phishing/analyses/{a['id']}/takedown", json={}).json()
    other = _second_tenant()
    assert other.get("/phishing/analyses").json() == [] and other.get("/phishing/takedowns").json() == []
    assert other.get(f"/phishing/analyses/{a['id']}").status_code == 404
    assert other.post(f"/phishing/analyses/{a['id']}/takedown", json={}).status_code == 404
    assert other.get(f"/phishing/takedowns/{t['id']}").status_code == 404
    assert other.patch(f"/phishing/takedowns/{t['id']}", json={"status": "cancelled"}).status_code == 404
    assert other.post(f"/phishing/takedowns/{t['id']}/recheck").status_code == 404
    assert _analyze(type("W", (), {"client": other, "brand_id": web.brand_id})).status_code == 404


def test_viewer_reads_but_cannot_act(web):
    from fastapi.testclient import TestClient
    from app.main import app

    assert web.client.post("/users", json={"email": "v@test.com", "password": _pw("Viewer"),
                                           "role": "viewer"}).status_code == 201
    viewer = TestClient(app)
    viewer.post("/auth/login", json={"email": "v@test.com", "password": _pw("Viewer")})
    assert viewer.get("/phishing/analyses").status_code == 200
    assert _analyze(type("W", (), {"client": viewer, "brand_id": web.brand_id})).status_code == 403


def test_rate_limit(web):
    codes = [_analyze(web).status_code for _ in range(11)]
    assert codes[:10] == [201] * 10 and codes[10] == 429


def test_worker_uses_planner_and_skips_suspended_tenants(web):
    a = _analyze(web).json()
    t = web.client.post(f"/phishing/analyses/{a['id']}/takedown", json={}).json()
    web.client.patch(f"/phishing/takedowns/{t['id']}", json={"status": "notified"})
    from app.database import SessionLocal
    from app.models import TakedownRequest, Tenant
    from app.phishing import worker

    class Planner:
        def plan(self, state, now):
            assert state["last_outcome"] == "online"
            return {"next_check_at": now + timedelta(hours=2), "renotify": True, "reason": "x"}

    with SessionLocal() as db:
        assert worker.run_once(db, Planner()) == 1
        assert worker.run_once(db, Planner()) == 0  # not due yet
        row = db.get(TakedownRequest, t["id"])
        assert row.history[-1]["kind"] == "renotify_suggested" and row.notify_count == 1
        row.next_check_at = None
        db.get(Tenant, row.tenant_id).status = "suspended"
        db.commit()
        assert worker.run_once(db, Planner()) == 0


def test_automation_is_licensed_by_its_exact_key(fresh_app):
    from app import features
    assert not features.is_enabled(features.Feature.TAKEDOWN_AUTOMATION)
    assert features._ENTERPRISE_ALIASES["takedown.automation"] == {"takedown.automation"}


# ---------- hardening shipped in v0.12.0 ----------
def test_login_verifies_a_hash_even_for_unknown_accounts(fresh_app, monkeypatch):
    from app.routers import auth_routes
    seen = []
    monkeypatch.setattr(auth_routes, "verify_password", lambda p, h: bool(seen.append(h)))
    r = fresh_app.post("/auth/login", json={"email": "nobody@x.com", "password": "whatever123"})
    assert r.status_code == 401 and seen == [auth_routes._DUMMY_HASH]


@pytest.mark.parametrize("hops,expected", [(0, "testclient"), (1, "203.0.113.9"), (2, "6.6.6.6"), (3, "testclient")])
def test_audit_ip_ignores_forged_forwarded_for(fresh_app, monkeypatch, hops, expected):
    from types import SimpleNamespace
    from app import audit, config
    monkeypatch.setattr(config, "TRUSTED_PROXY_HOPS", hops)
    request = SimpleNamespace(headers={"x-forwarded-for": "6.6.6.6, 203.0.113.9"},
                              client=SimpleNamespace(host="testclient"))
    assert audit._client_ip(request) == expected


def test_http_client_does_not_log_urls_with_tokens(fresh_app):
    assert logging.getLogger("httpx").getEffectiveLevel() >= logging.WARNING


def test_migration_matches_models_and_is_idempotent(tmp_path, fresh_app):
    import importlib.util
    from pathlib import Path
    import sqlalchemy as sa
    from alembic.migration import MigrationContext
    from alembic.operations import Operations
    from app.database import Base

    path = Path(__file__).resolve().parents[1] / "migrations/versions/20261227_01_phishing_takedown.py"
    spec = importlib.util.spec_from_file_location("phishing_migration", path)
    mig = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mig)
    assert mig.down_revision == "20260718_01_tgcoll"
    engine = sa.create_engine(f"sqlite:///{tmp_path / 'm.db'}")
    ours = ("phishing_analysis", "takedown_request")
    with engine.begin() as conn:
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
