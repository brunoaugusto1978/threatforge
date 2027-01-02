"""Fixes of 0.22.1. Each test fails in 0.22.0."""
from __future__ import annotations

import json
import smtplib
import ssl
import time

import pytest

from tests._setup import setup_code
from tests.conftest import _pw

ADMIN = {"email": "admin@test.com", "password": _pw("TenantAdmin")}


def _client():
    from fastapi.testclient import TestClient
    from app.main import app
    return TestClient(app, raise_server_exceptions=False)


def _operator():
    op = _client()
    assert op.post("/auth/login", json={"email": "op@plat.com", "password": _pw("Operator")}).status_code == 200
    return op


# ---------- secrets ----------
@pytest.mark.parametrize("api_key, jwt, refused", [
    ("change-this-key", "", True), ("change-this-key", "x" * 32, True), ("x" * 32, "change-this-secret", True),
    ("short", "x" * 32, True), ("x" * 32, "short", True), ("", "", True),
    ("x" * 32, "", False), ("", "x" * 32, False), ("x" * 32, "y" * 32, False)])
def test_known_or_short_secrets_stop_the_start(fresh_app, monkeypatch, api_key, jwt, refused):
    from app import config, security
    monkeypatch.setattr(config, "API_KEY", api_key)
    monkeypatch.setattr(config, "JWT_SECRET", jwt or api_key)
    if refused:
        with pytest.raises(RuntimeError) as error:
            security.check_secrets_at_startup()
        assert not api_key or api_key == "short" or api_key not in str(error.value)
    else:
        security.check_secrets_at_startup()


def test_the_example_file_is_refused_until_it_is_edited():
    from pathlib import Path
    text = (Path(__file__).resolve().parents[1] / ".env.example").read_text(encoding="utf-8")
    values = dict(line.split("=", 1) for line in text.splitlines() if "=" in line and not line.startswith("#"))
    for name in ("API_KEY", "JWT_SECRET", "POSTGRES_PASSWORD"):
        assert values[name].startswith("change-this"), name


# ---------- first access ----------
def test_first_operator_needs_the_code_of_the_log(fresh_app, caplog):
    from app.bootstrap import ensure_operator
    body = {"email": "op@plat.com", "password": _pw("Operator")}
    assert fresh_app.post("/setup/operator", json=body).status_code == 403
    assert fresh_app.post("/setup/operator", json={**body, "setup_code": "AAAA-AAAA-AAAA"}).status_code == 403
    with caplog.at_level("WARNING"):
        ensure_operator()
    assert setup_code() in caplog.text
    typed = setup_code().lower().replace("-", " ")
    assert fresh_app.post("/setup/operator", json={**body, "setup_code": typed}).status_code == 201
    assert fresh_app.post("/setup/operator", json={**body, "setup_code": typed}).status_code == 409
    caplog.clear()
    ensure_operator()
    assert "Setup code" not in caplog.text


def test_the_code_cannot_be_guessed(fresh_app):
    body = {"email": "op@plat.com", "password": _pw("Operator"), "setup_code": "no"}
    answers = [fresh_app.post("/setup/operator", json=body).status_code for _ in range(21)]
    assert answers[:20] == [403] * 20 and answers[20] == 429


# ---------- session ----------
def test_signing_out_ends_copies_of_the_session(tenant_admin_client):
    from app import config
    other = _client()
    assert other.post("/auth/login", json=ADMIN).status_code == 200
    copied = tenant_admin_client.cookies[config.COOKIE_NAME]
    thief = _client()
    thief.cookies.set(config.COOKIE_NAME, copied)
    assert thief.get("/auth/me").status_code == 200
    assert tenant_admin_client.post("/auth/logout").status_code == 200
    assert thief.get("/auth/me").status_code == 401
    assert other.get("/auth/me").status_code == 200  # the other device stays signed in


# ---------- invitations ----------
def test_support_cannot_obtain_more_access_with_an_invitation(tenant_admin_client, monkeypatch):
    from app import mailer
    op = _operator()
    tid = op.get("/tenants").json()[0]["id"]
    who = {}
    for role in ("support_viewer", "support_operator"):
        creds = {"email": f"{role}@plat.com", "password": _pw("Support")}
        sid = op.post("/operators", json={**creds, "operator_role": role}).json()["id"]
        assert op.post(f"/operators/{sid}/tenant-access", json={"tenant_id": tid}).status_code == 201
        who[role] = _client()
        assert who[role].post("/auth/login", json=creds).status_code == 200

    def invite(client, email, role):
        return client.post(f"/tenants/{tid}/invites", json={"email": email, "role": role})
    assert invite(who["support_viewer"], "a@test.com", "viewer").status_code == 403
    assert invite(who["support_operator"], "a@test.com", "admin").status_code == 403
    assert invite(who["support_operator"], "a@test.com", "analyst").json()["invite_link"]
    # a customer whose administrator did not accept yet: support sends it again, without seeing the link
    new = op.post("/tenants", json={"name": "New", "admin_email": "boss@new.com"}).json()["id"]
    sid = next(o["id"] for o in op.get("/operators").json() if o["email"] == "support_operator@plat.com")
    assert op.post(f"/operators/{sid}/tenant-access", json={"tenant_id": new}).status_code == 201
    again = lambda: who["support_operator"].post(  # noqa: E731
        f"/tenants/{new}/invites", json={"email": "boss@new.com", "role": "admin"})
    assert again().status_code == 409
    monkeypatch.setattr(mailer, "smtp_configured", lambda: True)
    monkeypatch.setattr(mailer, "send_email", lambda *a: True)
    r = again()
    assert r.status_code == 200 and r.json()["invite_link"] is None and r.json()["email_sent"] is True


def test_an_old_invitation_does_not_take_another_account(tenant_admin_client):
    op = _operator()
    tid = op.get("/tenants").json()[0]["id"]
    link = op.post(f"/tenants/{tid}/invites", json={"email": "later@plat.com", "role": "viewer"}).json()["invite_link"]
    creds = {"email": "later@plat.com", "password": _pw("Later")}
    assert op.post("/operators", json={**creds, "operator_role": "platform_admin"}).status_code == 201
    r = _client().post("/invites/accept", json={"token": link.split("token=")[1], "password": _pw("Thief")})
    assert r.status_code == 400
    assert _client().post("/auth/login", json=creds).json()["operator_role"] == "platform_admin"


# ---------- import ----------
def test_an_import_cannot_reach_an_asset_of_another_organization(tenant_admin_client):
    op = _operator()
    assert op.post("/tenants", json={"name": "Other", "admin_email": "o@other.com",
                                     "admin_password": _pw("Other")}).status_code == 201
    other = _client()
    assert other.post("/auth/login", json={"email": "o@other.com", "password": _pw("Other")}).status_code == 200
    theirs = other.post("/exposure/assets", json={"asset_type": "keyword", "label": "SECRET-PROJECT", "value": "x"}).json()
    mine = tenant_admin_client.post("/exposure/assets", json={"asset_type": "keyword", "label": "mine", "value": "y"}).json()

    def record(n, **extra):
        return {"exposure_type": "identity_exposure", "title": f"r{n}", "detail": {"email": f"p{n}@a.example"}, **extra}
    rows = [record(1, asset_id=theirs["id"]), record(2, asset_id=mine["id"]), record(3, severity="<b>"),
            record(4, title=["x"]), record(5, severity="high")]
    r = tenant_admin_client.post("/exposure/import", data={"parser": "json_findings"},
                                 files={"file": ("f.json", json.dumps(rows), "application/json")})
    assert r.status_code == 201, r.text
    assert (r.json()["created_count"], r.json()["error_count"]) == (2, 3)
    found = {f["title"]: f for f in tenant_admin_client.get("/exposure/findings").json()}
    assert set(found) == {"r2", "r5"} and found["r2"]["asset_id"] == mine["id"]


def test_a_reference_saved_by_an_older_version_shows_nothing(tenant_admin_client):
    from app.database import SessionLocal
    from app.models import ExposureFinding, MonitoredAsset, Tenant
    fid = tenant_admin_client.post("/exposure/findings/intake", json={
        "exposure_type": "identity_exposure", "title": "t", "detail": {"note": "n"}}).json()["id"]
    with SessionLocal() as db:
        other = Tenant(name="Other", slug="other")
        db.add(other)
        db.flush()
        asset = MonitoredAsset(tenant_id=other.id, asset_type="keyword", label="SECRET-PROJECT", value="x", value_hash="h")
        db.add(asset)
        db.flush()
        db.get(ExposureFinding, fid).asset_id = asset.id
        db.commit()
    case = tenant_admin_client.post(f"/exposure/findings/{fid}/case").json()["case_id"]
    assert "SECRET-PROJECT" not in tenant_admin_client.get(f"/cases/{case}").text


def test_deep_json_is_an_error_of_the_file():
    from app import exposure_ingest as ing
    assert list(ing.parse_json_findings("[" * 200_000)) == [{"_error": "invalid json", "_line": 0}]


# ---------- masking ----------
def test_masking_covers_titles_cases_timeline_and_exports(tenant_admin_client, monkeypatch):
    from app import config
    admin, secret = tenant_admin_client, "victim@acme.example"
    people = {}
    for role in ("viewer", "analyst"):
        creds = {"email": f"{role}@test.com", "password": _pw("Person")}
        assert admin.post("/users", json={**creds, "role": role}).status_code == 201
        people[role] = _client()
        assert people[role].post("/auth/login", json=creds).status_code == 200
    r = admin.post("/exposure/import", data={"parser": "combolist"},
                   files={"file": ("f.txt", f"{secret}:Passw0rd!x", "text/plain")})
    assert r.json()["created_count"] == 1
    fid = admin.get("/exposure/findings").json()[0]["id"]
    case = admin.post(f"/exposure/findings/{fid}/case").json()["case_id"]
    paths = ["/exposure/findings", f"/exposure/findings/{fid}", "/cases", f"/cases/{case}", "/timeline",
             f"/timeline?scope=case:{case}", f"/correlation?entity=finding:{fid}", "/dashboard/overview",
             f"/cases/{case}/export.md", f"/cases/{case}/export.stix.json", "/credentials/identities"]
    assert secret in people["viewer"].get(f"/cases/{case}").text  # off by default
    monkeypatch.setattr(config, "EXPOSURE_PII_MASKING", "by_role")
    for path in paths:
        answer = people["viewer"].get(path)
        assert answer.status_code == 200 and secret not in answer.text, path
    assert secret in admin.get(f"/cases/{case}").text
    # the form of an analyst sends back the masked text: it must not replace the real one
    shown = people["analyst"].get(f"/cases/{case}").json()
    r = people["analyst"].patch(f"/cases/{case}", json={"title": shown["title"], "description": shown["description"],
                                                        "severity": "baixo"})
    assert r.status_code == 200
    kept = admin.get(f"/cases/{case}").json()
    assert secret in kept["title"] and secret in kept["description"] and kept["severity"] == "baixo"


def test_masking_covers_names_documents_and_the_search(tenant_admin_client, monkeypatch):
    from app import config
    admin = tenant_admin_client
    creds = {"email": "viewer@test.com", "password": _pw("Person")}
    assert admin.post("/users", json={**creds, "role": "viewer"}).status_code == 201
    viewer = _client()
    assert viewer.post("/auth/login", json=creds).status_code == 200
    asset = admin.post("/exposure/assets", json={"asset_type": "email", "label": "Box of ceo@acme.example",
                                                 "value": "ceo@acme.example"})
    assert asset.status_code == 201, asset.text
    r = admin.post("/exposure/findings/intake", json={
        "exposure_type": "identity_exposure", "title": "Profile of Maria Teste", "asset_id": asset.json()["id"],
        "detail": {"person_label": "Maria Teste", "cpf": 12345678909, "extra": {"phone": ["21999990000"]},
                   "url": "https://x.example/?u=maria@acme.example"}})
    assert r.status_code == 201, r.text
    fid = r.json()["id"]
    case = admin.post(f"/exposure/findings/{fid}/case").json()["case_id"]
    hidden = ("Maria Teste", "12345678909", "21999990000", "maria@acme.example", "ceo@acme.example")
    full = admin.get(f"/cases/{case}").text
    assert "Maria Teste" in full and "12345678909" in full
    monkeypatch.setattr(config, "EXPOSURE_PII_MASKING", "by_role")
    for path in ("/exposure/findings", f"/exposure/findings/{fid}", "/exposure/assets", "/cases", f"/cases/{case}",
                 f"/cases/{case}/export.md", f"/cases/{case}/export.stix.json", "/dashboard/overview"):
        answer = viewer.get(path)
        assert answer.status_code == 200, path
        assert [h for h in hidden if h in answer.text] == [], path
    assert viewer.get("/cases?q=maria").json() == []
    assert [c["id"] for c in viewer.get("/cases?q=PROFILE").json()] == [case]
    assert [c["id"] for c in admin.get("/cases?q=maria").json()] == [case]


def test_masking_a_long_text_is_fast():
    from app import exposure_ingest as ing
    started = time.monotonic()
    for text in ("%" * 1_000_000, "a@" + "." * 1_000_000, "a@a." * 250_000):
        ing.mask_text(text, "viewer", "by_role")
    assert time.monotonic() - started < 10
    assert ing.mask_text("to victim@acme.example.", "viewer", "by_role") == "to v***@a***.example."


# ---------- e-mail ----------
def test_the_certificate_of_the_mail_server_is_verified(fresh_app, monkeypatch):
    from app import alerts, config, mailer
    used = []

    class Smtp:
        def __init__(self, *a, **kw): pass
        def __enter__(self): return self
        def __exit__(self, *a): return False
        def starttls(self, context=None): used.append(context)
        def send_message(self, *a): pass
    monkeypatch.setattr(smtplib, "SMTP", Smtp)
    for name, value in {"SMTP_HOST": "mail.example", "SMTP_FROM": "a@b.example", "SMTP_TO": ["c@d.example"],
                        "SMTP_USER": "", "SMTP_STARTTLS": True}.items():
        monkeypatch.setattr(config, name, value)
    assert mailer.send_email("x@y.example", "s", "b") is True
    alerts._email("s", "b")
    assert [c.verify_mode for c in used] == [ssl.CERT_REQUIRED] * 2 and all(c.check_hostname for c in used)
    monkeypatch.setattr(config, "SMTP_TLS_VERIFY", False)
    assert mailer.tls_context().verify_mode == ssl.CERT_NONE


# ---------- requests ----------
def test_large_bodies_are_refused(tenant_admin_client):
    big = "x" * 70_000
    guest = _client()
    assert guest.post("/auth/login", json={"email": "a@b.co", "password": big}).status_code == 413

    def stream():  # without Content-Length
        for _ in range(20):
            yield b"x" * 10_000
    r = guest.post("/auth/login", content=stream(), headers={"Content-Type": "application/json"})
    assert r.status_code == 413 and r.json()["detail"] == "The request is too large."
    assert guest.post("/auth/login", json={"email": "a@b.co", "password": "y" * 2000}).status_code == 422
    assert tenant_admin_client.post("/cases", json={"title": "ok", "description": big}).status_code == 201


def test_odd_values_are_not_internal_errors(tenant_admin_client, monkeypatch):
    from app import config
    monkeypatch.setattr(config, "API_KEY", "k" * 32)
    assert _client().get("/brands", headers={"X-API-Key": b"\xe9" * 20}).status_code == 401
    for path in ("/observables?limit=-1", "/seeds?limit=-1", "/audit?limit=-1", "/intel/attack?q=ab&limit=-1"):
        assert tenant_admin_client.get(path).status_code == 200, path


def test_headers_and_removed_pages(tenant_admin_client, monkeypatch):
    from app import config
    r = tenant_admin_client.get("/brands")
    assert r.headers["cache-control"] == "no-store" and "form-action 'self'" in r.headers["content-security-policy"]
    assert "strict-transport-security" not in r.headers
    assert tenant_admin_client.get("/app.js").headers["cache-control"] == "no-cache"
    assert tenant_admin_client.get("/docs").status_code == 404 and tenant_admin_client.get("/openapi.json").status_code == 200
    monkeypatch.setattr(config, "COOKIE_SECURE", True)
    assert "strict-transport-security" in tenant_admin_client.get("/health").headers


# ---------- hostile page ----------
def test_a_page_with_many_base_tags_is_fast():
    from app.phishing import analyzer
    page = ("<base href=a/>" * 75_000)[:1024 * 1024] + '<a href="x">'
    started = time.monotonic()
    found = analyzer.extract(page, "https://site.example/dir/")
    assert time.monotonic() - started < 5
    assert found.links in ([], ["https://site.example/dir/a/x"])
