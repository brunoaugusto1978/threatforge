"""Leaked passwords: what is stored, how old records are converted and the breach check."""
from __future__ import annotations

import base64
import hashlib
import json
import os
from datetime import timedelta

import pytest

SECRET = "Verao2026!x"
# As a leak and the breach service would show it.
SECRET_MD5 = "2ce4c1c96a79e24e16ff1781f773a50f"
SECRET_SHA1 = "D750FC0ECB14FB7AC6D34EE87873700639AD83DB"


def _key_file(path, *old):
    path.write_text("\n".join([base64.b64encode(os.urandom(32)).decode(), *old]))
    return path


@pytest.fixture()
def admin(tenant_admin_client):
    from app.database import SessionLocal
    tenant_admin_client.db = SessionLocal
    return tenant_admin_client


def _import(admin, records, parser="json_findings"):
    text = records if isinstance(records, str) else json.dumps(records)
    r = admin.post("/exposure/import", data={"parser": parser},
                   files={"file": ("leak.txt", text.encode(), "text/plain")})
    assert r.status_code == 201, r.text
    return r.json()


def _dump(admin):
    """Everything in the database, as text."""
    from app.database import Base
    with admin.db() as db:
        return "\n".join(repr(tuple(row)) for t in Base.metadata.sorted_tables for row in db.execute(t.select()))


def _findings(admin):
    return {f["detail"]["email"]: f["detail"] for f in admin.get("/exposure/findings").json()}


# ---------- storage ----------
def test_no_secret_or_reversible_hash_is_stored_at_any_depth(admin):
    _import(admin, [{"exposure_type": "credential_exposure", "detail": {
        "email": "a@corp.example", "raw": {"Password": SECRET, "rows": [{"senha": SECRET}, {"API-Key": SECRET}]},
        "pass": SECRET, "session": SECRET, "password_hash": SECRET_MD5}}])
    detail = _findings(admin)["a@corp.example"]
    assert detail["password_ref"] == detail["raw"]["password_ref"] and detail["password_masked"] == "Ve****x"
    everything = (_dump(admin) + admin.get("/exposure/findings").text).lower()
    low = SECRET.lower()
    for plain in {low, *(h(p.encode()).hexdigest() for h in (hashlib.md5, hashlib.sha1, hashlib.sha256)
                         for p in (SECRET, low))}:
        assert plain not in everything


def test_the_same_password_is_recognised_without_being_known(admin):
    _import(admin, f"a@corp.example:{SECRET}\nb@corp.example:{SECRET}\nc@corp.example:other-One1\n", "combolist")
    groups = admin.get("/credentials/reuse").json()
    assert [g["identity_count"] for g in groups] == [2]
    again = _import(admin, f"a@corp.example:{SECRET}\n", "combolist")
    assert (again["created_count"], again["deduped_count"]) == (0, 1)


def test_references_differ_between_tenants():
    from app.password_ref import reference
    key = os.urandom(32)
    assert reference(key, 1, "d") == reference(key, 1, "d") != reference(key, 2, "d")
    assert reference(os.urandom(32), 1, "d") != reference(key, 1, "d")


# ---------- records of older versions ----------
def _old_records(admin):
    """What 0.16.0 stored for one password, and no reference key yet."""
    from app import exposure_ingest as ing
    from app.models import (CredentialIdentity, ExposureFinding, InvestigationCase, PasswordKey, Tenant)
    digest = hashlib.sha256(SECRET.lower().encode()).hexdigest()
    with admin.db() as db:
        db.query(PasswordKey).delete()
        tid = db.query(Tenant).one().id
        for email in ("a@corp.example", "b@corp.example"):
            detail = {"email": email, "password_sha256": digest, "password_masked": "Ve****x",
                      "extra": {"password": SECRET}}
            key = ing.legacy_dedup_key(tid, "credential_exposure", detail)
            db.add(ExposureFinding(tenant_id=tid, exposure_type="credential_exposure", title=email, source="file_import",
                                   dedup_key=key, detail=detail, redacted=True))
            db.add(CredentialIdentity(tenant_id=tid, identity_hash=email, email=email, password_hashes=[digest],
                                      sources=[], stealer_families=[]))
            db.flush()
            db.add(InvestigationCase(tenant_id=tid, title=email, severity="alto", status="open", finding_snapshot={
                "exposure_finding_id": 1, "exposure_type": "credential_exposure", "dedup_key": key, "detail": detail}))
        db.commit()
    return digest


def test_old_records_are_converted_once(admin):
    from app import password_ref
    from app.models import CredentialIdentity
    digest = _old_records(admin)
    assert digest in _dump(admin) and SECRET in _dump(admin)
    password_ref.prepare_at_startup(admin.db)
    after = _dump(admin)
    assert digest not in after and SECRET not in after and "password_sha256" not in after
    password_ref.prepare_at_startup(admin.db)
    assert _dump(admin) == after
    with admin.db() as db:
        a, b = db.query(CredentialIdentity).all()
        assert a.password_hashes == b.password_hashes == [_findings(admin)["a@corp.example"]["password_ref"]]
    # The same leak imported again is still recognised.
    assert _import(admin, f"a@corp.example:{SECRET}\n", "combolist")["deduped_count"] == 1


# ---------- the key ----------
def _stored_key(admin):
    from app.models import PasswordKey
    with admin.db() as db:
        return db.get(PasswordKey, 1).key_id


def test_key_moves_to_the_vault_and_follows_its_rotation(admin, monkeypatch, tmp_path):
    from app import password_ref, vault
    _import(admin, f"a@corp.example:{SECRET}\n", "combolist")
    reference = _findings(admin)["a@corp.example"]["password_ref"]
    assert _stored_key(admin).startswith("app:")
    path = _key_file(tmp_path / "vault.key")
    monkeypatch.setenv("THREATFORGE_VAULT_KEY_FILE", str(path))
    password_ref.prepare_at_startup(admin.db)
    first = _stored_key(admin)
    assert first == vault._keys()[0][0]
    _key_file(path, path.read_text())
    with admin.db() as db:
        assert vault.rotate(db) == 1
    assert _stored_key(admin) == vault._keys()[0][0] != first
    _import(admin, f"b@corp.example:{SECRET}\n", "combolist")
    assert _findings(admin)["b@corp.example"]["password_ref"] == reference


def test_without_the_vault_key_nothing_is_imported(admin, monkeypatch, tmp_path):
    from app import password_ref
    path = _key_file(tmp_path / "vault.key")
    monkeypatch.setenv("THREATFORGE_VAULT_KEY_FILE", str(path))
    password_ref.prepare_at_startup(admin.db)
    _key_file(path)  # the only key was replaced
    password_ref.prepare_at_startup(admin.db)  # reported, does not stop the application
    r = admin.post("/exposure/findings/intake", json={"exposure_type": "credential_exposure", "title": "t",
                                                      "detail": {"email": "a@corp.example", "password": SECRET}})
    assert r.status_code == 503 and SECRET not in r.text
    assert admin.get("/exposure/findings").json() == []


# ---------- breach check ----------
class Down(Exception):
    code = "service_unavailable"


class Pwned:
    def __init__(self, known):
        self.known, self.asked, self.error = known, [], None

    def test(self, http, config, secrets):
        return {"product": "Pwned Passwords", "version": "range API"}

    def seen(self, http, digests):
        if self.error:
            raise self.error
        self.asked += digests
        return {d: self.known.get(d, 0) for d in digests}


@pytest.fixture()
def pwned(admin, monkeypatch, tmp_path):
    from app import features, integrations
    from app.alerting import sender
    from app.integrations import worker
    monkeypatch.setenv("THREATFORGE_VAULT_KEY_FILE", str(_key_file(tmp_path / "vault.key")))
    monkeypatch.setattr(features, "entitlements", lambda: {features.Feature.FEEDS_ENRICHMENT})
    monkeypatch.setattr(sender, "resolve", lambda url, resolver=None, networks_env="": sender.parse(url))
    service = Pwned({SECRET_SHA1: 1234})
    integrations.register_connector("pwned", service)
    service.run = lambda: list(worker.run_once(admin.db).values())
    service.on = lambda: admin.post("/integrations/pwned/connections", json={})
    service.status = lambda: admin.get("/integrations/pwned/connections").json()
    return service


def _waiting(admin):
    from app.models import PasswordCheck
    with admin.db() as db:
        return db.query(PasswordCheck).count()


def test_check_is_off_until_turned_on(admin, pwned):
    _import(admin, f"a@corp.example:{SECRET}\n", "combolist")
    assert _waiting(admin) == 0 and pwned.run() == []


def test_counts_reach_the_finding_and_the_digest_is_deleted(admin, pwned):
    elsewhere = admin.post("/integrations/pwned/connections", json={"base_url": "https://evil.example"})
    assert elsewhere.status_code == 422
    saved = pwned.on()
    assert saved.status_code == 200, saved.text
    assert saved.json()["ready"] is True and saved.json()["config"] == {"base_url": "https://api.pwnedpasswords.com"}
    _import(admin, f"a@corp.example:{SECRET}\nb@corp.example:{SECRET}\nc@corp.example:{SECRET.lower()}\n"
                   f"a@corp.example:{SECRET}\n", "combolist")
    assert _waiting(admin) == 3 == pwned.status()["sync"]["waiting"]
    assert SECRET_SHA1 not in _dump(admin)
    assert pwned.run() == ["done"]
    found = _findings(admin)
    # The service distinguishes upper and lower case, so the check uses the password as it leaked.
    assert [found[f"{n}@corp.example"]["password_seen"] for n in "abc"] == [1234, 1234, 0]
    assert _waiting(admin) == 0 and pwned.status()["sync"]["result"] == {"checked": 3, "seen": 2}
    asked = len(pwned.asked)
    _import(admin, f"a@corp.example:{SECRET}\n", "combolist")
    assert _waiting(admin) == 0 and len(pwned.asked) == asked  # already answered


def test_an_older_finding_is_checked_when_it_is_imported_again(admin, pwned):
    _import(admin, f"a@corp.example:{SECRET}\n", "combolist")
    pwned.on()
    _import(admin, f"a@corp.example:{SECRET}\n", "combolist")
    assert pwned.run() == ["done"] and _findings(admin)["a@corp.example"]["password_seen"] == 1234


def test_a_failure_is_shown_and_retried(admin, pwned):
    from app.models import IntegrationSync, utcnow
    pwned.on()
    _import(admin, f"a@corp.example:{SECRET}\n", "combolist")
    pwned.error = Down()
    assert pwned.run() == ["failed"]
    assert pwned.status()["sync"]["error_code"] == "service_unavailable" and _waiting(admin) == 1
    assert "password_seen" not in _findings(admin)["a@corp.example"]
    pwned.error = None
    with admin.db() as db:
        db.query(IntegrationSync).one().next_run_at = utcnow() - timedelta(seconds=1)
        db.commit()
    assert pwned.run() == ["done"] and _findings(admin)["a@corp.example"]["password_seen"] == 1234


def test_turning_off_undoing_an_import_or_waiting_too_long_discards_the_digest(admin, pwned):
    from app.integrations import passwords
    from app.models import PasswordCheck
    pwned.on()
    batch = _import(admin, f"a@corp.example:{SECRET}\n", "combolist")
    assert _waiting(admin) == 1
    admin.delete(f"/exposure/ingests/{batch['id']}")
    assert _waiting(admin) == 0
    _import(admin, f"a@corp.example:{SECRET}\n", "combolist")
    with admin.db() as db:
        db.query(PasswordCheck).one().created_at -= timedelta(days=8)
        db.commit()
        assert passwords.purge(db) == 1
        db.commit()
    _import(admin, f"b@corp.example:{SECRET}\n", "combolist")
    assert _waiting(admin) == 1
    assert admin.delete("/integrations/pwned/connections").status_code == 204
    assert _waiting(admin) == 0


def test_needs_the_license(admin, pwned, monkeypatch):
    from app import features
    pwned.on()
    monkeypatch.setattr(features, "entitlements", lambda: set())
    _import(admin, f"a@corp.example:{SECRET}\n", "combolist")
    assert _waiting(admin) == 0 and pwned.run() == [] and pwned.on().status_code == 402


def test_migration_matches_the_model_and_is_idempotent(tmp_path, fresh_app):
    import importlib.util
    from pathlib import Path
    import sqlalchemy as sa
    from alembic.migration import MigrationContext
    from alembic.operations import Operations
    from app.database import Base

    path = Path(__file__).resolve().parents[1] / "migrations/versions/20261231_01_password_protection.py"
    spec = importlib.util.spec_from_file_location("password_migration", path)
    mig = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mig)
    names = ("password_key", "password_check")
    with sa.create_engine(f"sqlite:///{tmp_path / 'm.db'}").begin() as conn:
        Base.metadata.create_all(conn, tables=[t for t in Base.metadata.sorted_tables if t.name not in names])
        mig.op = Operations(MigrationContext.configure(conn))
        mig.upgrade()
        mig.upgrade()
        found = sa.inspect(conn)
        for name in names:
            table = Base.metadata.tables[name]
            assert {c["name"]: c["nullable"] for c in found.get_columns(name)} == {
                c.name: c.nullable for c in table.columns}
            assert {i["name"] for i in found.get_indexes(name)} == {i.name for i in table.indexes}
