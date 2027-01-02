"""Two-factor sign-in, password recovery and the limit of attempts."""
from __future__ import annotations

import base64
import threading
import time
from datetime import timedelta

import pytest

from tests.conftest import _pw
from tests._setup import setup_code

ADMIN = {"email": "admin@test.com", "password": _pw("TenantAdmin")}


class Clock:
    """Moves the authenticator app forward, because each code works once."""

    def __init__(self, monkeypatch):
        from app import mfa
        self.mfa, self.now = mfa, time.time()
        monkeypatch.setattr(mfa.time, "time", lambda: self.now)

    def code(self, secret: str, skip: int = 1) -> str:
        self.now += 30 * skip
        return self.mfa.totp(base64.b32decode(secret), int(self.now // 30))


@pytest.fixture()
def clock(tenant_admin_client, monkeypatch):
    return Clock(monkeypatch)


def _client():
    from fastapi.testclient import TestClient
    from app.main import app
    return TestClient(app)


def _turn_on(client, clock, password=ADMIN["password"]):
    r = client.post("/auth/mfa/setup", json={"password": password})
    assert r.status_code == 200, r.text
    secret = r.json()["secret"]
    enabled = client.post("/auth/mfa/enable", json={"code": clock.code(secret)})
    assert enabled.status_code == 200, enabled.text
    return secret, enabled.json()["recovery_codes"]


def _login(client=None, **extra):
    return (client or _client()).post("/auth/login", json={**ADMIN, **extra})


def _actions(client):
    return [e["action"] for e in client.get("/audit").json()]


# ---------- codes ----------
def test_codes_follow_the_standard():
    from app import mfa
    secret = b"12345678901234567890"  # RFC 6238, appendix B
    for moment, expected in ((59, "287082"), (1111111109, "081804"), (1111111111, "050471"),
                             (1234567890, "005924"), (2000000000, "279037"), (20000000000, "353130")):
        assert mfa.totp(secret, moment // 30) == expected
        assert mfa.matching_step(secret, expected, now=moment) == moment // 30
        assert mfa.matching_step(secret, expected, now=moment + 30) == moment // 30
        assert mfa.matching_step(secret, expected, now=moment + 90) is None
        assert mfa.matching_step(secret, expected, now=moment, after=moment // 30) is None


def test_qr_code_has_the_expected_shape():
    from app import qr
    grid = qr.matrix("otpauth://totp/ThreatForge%3Aa%40b.example?secret=" + "A" * 32 + "&issuer=ThreatForge")
    size = len(grid)
    assert (size - 17) % 4 == 0 and all(len(row) == size for row in grid)
    finder = [[1] * 7, [1, 0, 0, 0, 0, 0, 1], *[[1, 0, 1, 1, 1, 0, 1]] * 3, [1, 0, 0, 0, 0, 0, 1], [1] * 7]
    for top, left in ((0, 0), (0, size - 7), (size - 7, 0)):
        assert [row[left:left + 7] for row in grid[top:top + 7]] == finder
    with pytest.raises(ValueError):
        qr.matrix("a" * 214)


# ---------- two-factor sign-in ----------
def test_sign_in_needs_the_second_factor_and_each_code_works_once(tenant_admin_client, clock):
    other = _client()
    assert _login(other).status_code == 200
    secret, recovery = _turn_on(tenant_admin_client, clock)
    assert len(set(recovery)) == 10
    assert tenant_admin_client.get("/brands").status_code == 200
    assert other.get("/brands").status_code == 401  # opened before, without the second factor

    first = _login()
    assert first.json() == {"mfa_required": True} and "set-cookie" not in first.headers
    code = clock.code(secret)
    assert _login(code=code[:3] + " " + code[3:]).status_code == 200
    again = _login(code=code)
    assert again.status_code == 401 and "set-cookie" not in again.headers

    assert _login(code=recovery[0].upper()).status_code == 200
    assert _login(code=recovery[0]).status_code == 401
    assert tenant_admin_client.get("/auth/mfa").json() == {
        "enabled": True, "required": False, "recovery_codes_left": 9}
    assert {"auth.mfa_enabled", "auth.mfa_failed", "auth.login"} <= set(_actions(tenant_admin_client))


def test_wrong_codes_are_limited_even_for_the_right_password(tenant_admin_client, clock):
    secret, _ = _turn_on(tenant_admin_client, clock)
    from app import throttle
    from app.database import SessionLocal
    codes = []
    for _ in range(6):
        codes.append(_login(code="000000").status_code)
        with SessionLocal() as db:  # only the limit of the codes is under test
            throttle.clear(db, "login:admin@test.com")
            db.commit()
    assert codes == [401] * 5 + [429]
    assert _login(code=clock.code(secret)).status_code == 429


def test_setup_needs_the_password_and_a_valid_code(tenant_admin_client, clock):
    c = tenant_admin_client
    assert c.post("/auth/mfa/setup", json={"password": "wrong"}).status_code == 401
    assert c.post("/auth/mfa/enable", json={"code": "123456"}).status_code == 409
    assert c.post("/auth/mfa/setup", json={"password": ADMIN["password"]}).status_code == 200
    assert c.post("/auth/mfa/enable", json={"code": "abc"}).status_code == 422
    assert _login().json().get("mfa_required") is None  # not proved yet: nothing changed
    _turn_on(c, clock)
    assert c.post("/auth/mfa/setup", json={"password": ADMIN["password"]}).status_code == 409


def test_turning_off_and_new_recovery_codes_need_both_factors(tenant_admin_client, clock):
    c = tenant_admin_client
    secret, old = _turn_on(c, clock)
    for path in ("disable", "recovery-codes"):
        assert c.post(f"/auth/mfa/{path}", json={"password": ADMIN["password"], "code": "000000"}).status_code == 401
        assert c.post(f"/auth/mfa/{path}", json={"password": "x", "code": clock.code(secret)}).status_code == 401
    new = c.post("/auth/mfa/recovery-codes", json={"password": ADMIN["password"], "code": clock.code(secret)})
    assert new.status_code == 200 and not set(new.json()["recovery_codes"]) & set(old)
    assert _login(code=old[1]).status_code == 401
    assert c.post("/auth/mfa/disable", json={"password": ADMIN["password"], "code": clock.code(secret)}).status_code == 200
    assert c.get("/brands").status_code == 200 and "mfa_required" not in _login().json()


def test_secret_and_codes_are_not_readable_in_the_database(tenant_admin_client, clock, monkeypatch, tmp_path):
    from app import mfa, vault
    from app.database import Base, SessionLocal
    secret, recovery = _turn_on(tenant_admin_client, clock)
    raw = base64.b32decode(secret)
    with SessionLocal() as db:
        text = "\n".join(repr(tuple(r)) for t in Base.metadata.sorted_tables for r in db.execute(t.select()))
    for value in (secret, raw.hex(), repr(raw)[2:-1], recovery[0], recovery[0].replace("-", "")):
        assert value not in text
    # After the vault is configured, the secret stops depending on JWT_SECRET.
    key = tmp_path / "vault.key"
    key.write_text(base64.b64encode(b"k" * 32).decode())
    monkeypatch.setenv("THREATFORGE_VAULT_KEY_FILE", str(key))
    mfa.prepare_at_startup(SessionLocal)
    with SessionLocal() as db:
        from app.models import UserMfa
        assert db.query(UserMfa).one().key_id == vault._keys()[0][0]
    assert _login(code=clock.code(secret)).status_code == 200


def test_required_two_factor_blocks_everything_else(tenant_admin_client, clock, monkeypatch):
    from app import config
    c = tenant_admin_client
    monkeypatch.setattr(config, "REQUIRE_MFA", True)
    assert c.get("/auth/me").json()["mfa_setup_required"] is True
    for path in ("/brands", "/users", "/version", "/tenant/setup-status"):
        r = c.get(path)
        assert (r.status_code, r.json()["detail"]["error"]) == (403, "mfa_setup_required"), path
    secret, _ = _turn_on(c, clock)
    assert c.get("/auth/me").json()["mfa_setup_required"] is False and c.get("/brands").status_code == 200
    r = c.post("/auth/mfa/disable", json={"password": ADMIN["password"], "code": clock.code(secret)})
    assert r.status_code == 409


def test_administrators_help_who_lost_the_phone(fresh_app, monkeypatch):
    from tests.test_collection_routes import _create_admin
    assert fresh_app.post("/setup/operator", json={"email": "op@plat.com", "password": _pw("Operator"), "setup_code": setup_code()}).status_code == 201
    a, b = (_create_admin(fresh_app, n, f"{n}@test.com") for n in "ab")
    clock = Clock(monkeypatch)
    assert a.post("/users", json={"email": "p@test.com", "password": _pw("Person"), "role": "viewer"}).status_code == 201
    person = _client()
    creds = {"email": "p@test.com", "password": _pw("Person")}
    assert person.post("/auth/login", json=creds).status_code == 200
    _turn_on(person, clock, _pw("Person"))
    listed = {u["email"]: u for u in a.get("/users").json()}
    assert (listed["p@test.com"]["mfa_enabled"], listed["a@test.com"]["mfa_enabled"]) == (True, False)
    uid = listed["p@test.com"]["id"]

    assert b.post(f"/users/{uid}/reset-mfa").status_code == 404
    assert person.post(f"/users/{uid}/reset-mfa").status_code == 403
    assert a.post(f"/users/{listed['a@test.com']['id']}/reset-mfa").status_code == 400
    assert a.post(f"/users/{uid}/reset-mfa").json()["was_on"] is True
    assert person.get("/brands").status_code == 401
    assert "mfa_required" not in _client().post("/auth/login", json=creds).json()
    assert "user.reset_mfa" in _actions(a)


def test_only_a_platform_admin_resets_an_operator_and_the_server_helps_the_last_one(tenant_admin_client, clock):
    from app import account
    op = _client()
    creds = {"email": "op@plat.com", "password": _pw("Operator")}
    assert op.post("/auth/login", json=creds).status_code == 200
    _turn_on(op, clock, _pw("Operator"))
    op_id = op.get("/operators").json()[0]["id"]
    assert op.get("/operators").json()[0]["mfa_enabled"] is True
    assert op.post(f"/operators/{op_id}/reset-mfa").status_code == 400
    assert tenant_admin_client.post(f"/operators/{op_id}/reset-mfa").status_code == 403
    assert account.main(["reset-mfa", "nobody@test.com"]) == 1
    assert account.main(["reset-mfa", "OP@plat.com"]) == 0
    assert "mfa_required" not in _client().post("/auth/login", json=creds).json()


def test_invitation_does_not_replace_the_second_factor(tenant_admin_client, clock):
    op = _client()
    assert op.post("/auth/login", json={"email": "op@plat.com", "password": _pw("Operator")}).status_code == 200
    _turn_on(tenant_admin_client, clock)
    tid = op.get("/tenants").json()[0]["id"]
    link = op.post(f"/tenants/{tid}/invites", json={"email": ADMIN["email"], "role": "admin"}).json()["invite_link"]
    guest = _client()
    r = guest.post("/invites/accept", json={"token": link.split("token=")[1], "password": _pw("Invited")})
    assert r.status_code == 200 and guest.get("/brands").status_code == 401
    assert guest.post("/auth/login", json={**ADMIN, "password": _pw("Invited")}).json() == {"mfa_required": True}


def test_support_cannot_take_an_account_with_an_invitation(tenant_admin_client):
    op, support = _client(), _client()
    assert op.post("/auth/login", json={"email": "op@plat.com", "password": _pw("Operator")}).status_code == 200
    tid = op.get("/tenants").json()[0]["id"]
    creds = {"email": "support@plat.com", "password": _pw("Support")}
    sid = op.post("/operators", json={**creds, "operator_role": "support_operator"}).json()["id"]
    assert op.post(f"/operators/{sid}/tenant-access", json={"tenant_id": tid}).status_code == 201
    assert support.post("/auth/login", json=creds).status_code == 200
    invite = lambda who, email, role="admin": who.post(  # noqa: E731
        f"/tenants/{tid}/invites", json={"email": email, "role": role}).status_code
    assert invite(support, "new@test.com", "analyst") == 200
    assert invite(support, "boss@test.com") == 403  # it would have more access than support has
    assert invite(support, ADMIN["email"], "viewer") == 409
    assert invite(support, "op@plat.com", "viewer") == invite(op, "support@plat.com") == 409
    assert _login().status_code == 200


# ---------- password recovery ----------
@pytest.fixture()
def mailbox(tenant_admin_client, monkeypatch):
    from app import config, mailer
    sent = []
    monkeypatch.setattr(config, "SMTP_HOST", "mail.example")
    monkeypatch.setattr(config, "SMTP_FROM", "noreply@example.com")
    monkeypatch.setattr(mailer, "send_email", lambda to, subject, body: sent.append((to, subject, body)) or True)
    return sent


def _token(mail):
    return mail[2].split("/reset#token=")[1].split()[0]


def test_recovery_link_works_once_and_keeps_the_second_factor(tenant_admin_client, clock, mailbox):
    secret, _ = _turn_on(tenant_admin_client, clock)
    guest = _client()
    known = guest.post("/auth/forgot", json={"email": " Admin@Test.com "})
    unknown = guest.post("/auth/forgot", json={"email": "nobody@test.com"})
    assert (known.status_code, known.json()) == (unknown.status_code, unknown.json()) == (202, known.json())
    assert [m[0] for m in mailbox] == ["admin@test.com"]
    token = _token(mailbox[0])
    from app.database import Base, SessionLocal
    with SessionLocal() as db:
        assert token not in "\n".join(repr(tuple(r)) for t in Base.metadata.sorted_tables for r in db.execute(t.select()))

    assert guest.post("/auth/reset", json={"token": token, "password": "short"}).status_code == 422
    assert guest.post("/auth/reset", json={"token": "x" * 43, "password": _pw("New")}).status_code == 400
    done = guest.post("/auth/reset", json={"token": token, "password": _pw("New")})
    assert done.status_code == 200 and "set-cookie" not in done.headers
    assert guest.post("/auth/reset", json={"token": token, "password": _pw("Other")}).status_code == 400
    assert tenant_admin_client.get("/brands").status_code == 401  # open sessions end
    assert _login().status_code == 401
    assert _login(password=_pw("New")).json() == {"mfa_required": True}
    me = _client()
    assert _login(me, password=_pw("New"), code=clock.code(secret)).status_code == 200
    assert {"auth.reset_requested", "auth.reset_password"} <= set(_actions(me))
    assert mailbox[-1][1].endswith("Your password was changed")


def test_old_expired_and_forbidden_links(tenant_admin_client, mailbox):
    from app.database import SessionLocal
    from app.models import PasswordReset, Tenant, User, utcnow
    guest = _client()
    ask = lambda: guest.post("/auth/forgot", json={"email": ADMIN["email"]}).status_code  # noqa: E731
    use = lambda token: guest.post("/auth/reset", json={"token": token, "password": _pw("New")}).status_code  # noqa: E731
    assert (ask(), ask()) == (202, 202)
    assert use(_token(mailbox[0])) == 400  # only the last one works
    with SessionLocal() as db:
        db.query(PasswordReset).one().expires_at = utcnow() - timedelta(seconds=1)
        db.commit()
    assert use(_token(mailbox[1])) == 400
    assert ask() == 202
    with SessionLocal() as db:
        db.query(Tenant).one().status = "suspended"
        db.commit()
    assert use(_token(mailbox[2])) == 400 and ask() == 202 and len(mailbox) == 3
    with SessionLocal() as db:
        db.query(Tenant).one().status = "active"
        db.query(User).filter(User.email == ADMIN["email"]).one().is_active = False
        db.commit()
    assert ask() == 202 and len(mailbox) == 3
    assert ask() == 429  # the sixth request in one hour
    assert _login().status_code == 401


def test_recovery_is_offered_only_with_a_mail_server(tenant_admin_client):
    assert _client().get("/auth/options").json() == {"password_recovery": False}
    assert _client().post("/auth/forgot", json={"email": ADMIN["email"]}).status_code == 503


# ---------- limit of attempts ----------
def test_limit_survives_a_restart_and_a_success_clears_it(tenant_admin_client):
    for _ in range(4):
        assert _login(password="wrong").status_code == 401
    assert _login().status_code == 200
    assert [_login(password="wrong").status_code for _ in range(6)] == [401] * 5 + [429]
    assert _login().status_code == 429
    from app.database import SessionLocal
    from app.models import AuthAttempt, utcnow
    with SessionLocal() as db:  # the server has no memory of its own about this
        rows = db.query(AuthAttempt).all()
        assert len(rows) == 5 and all("admin" not in row.key for row in rows)
        for row in rows:
            row.created_at = utcnow() - timedelta(seconds=301)
        db.commit()
    assert _login().status_code == 200


def test_with_a_known_proxy_one_address_does_not_block_the_person(tenant_admin_client, monkeypatch):
    from app import config
    monkeypatch.setattr(config, "TRUSTED_PROXY_HOPS", 1)
    def attempt(address, email=ADMIN["email"], password="wrong"):
        return _client().post("/auth/login", json={"email": email, "password": password},
                              headers={"X-Forwarded-For": f"1.1.1.1, {address}"}).status_code
    assert [attempt("203.0.113.9") for _ in range(6)] == [401] * 5 + [429]
    assert attempt("198.51.100.7", password=ADMIN["password"]) == 200


def test_attempts_at_the_same_time_do_not_pass_together(tenant_admin_client):
    from app import throttle
    from app.database import SessionLocal, engine
    if engine.dialect.name != "postgresql":
        pytest.skip("needs PostgreSQL")
    results = []

    def attempt():
        with SessionLocal() as db:
            results.append(throttle.allow(db, ("same", 5, 300)))

    jobs = [threading.Thread(target=attempt) for _ in range(12)]
    for job in jobs:
        job.start()
    for job in jobs:
        job.join()
    assert sorted(results) == [False] * 7 + [True] * 5


def test_migration_matches_the_models(tmp_path, fresh_app):
    import importlib.util
    from pathlib import Path
    import sqlalchemy as sa
    from alembic.migration import MigrationContext
    from alembic.operations import Operations
    from app.database import Base
    path = Path(__file__).resolve().parents[1] / "migrations/versions/20270101_01_account_security.py"
    spec = importlib.util.spec_from_file_location("account_migration", path)
    migration = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(migration)
    names = ("user_mfa", "password_reset", "auth_attempt")
    with sa.create_engine(f"sqlite:///{tmp_path / 'm.db'}").begin() as conn:
        Base.metadata.create_all(conn, tables=[t for t in Base.metadata.sorted_tables if t.name not in names])
        migration.op = Operations(MigrationContext.configure(conn))
        migration.upgrade()
        migration.upgrade()  # tables created by the application at startup are kept
        found = sa.inspect(conn)
        for name in names:
            model = Base.metadata.tables[name]
            assert {c["name"]: c["nullable"] for c in found.get_columns(name)} == {
                c.name: c.nullable for c in model.columns}, name
            assert {(i["name"], tuple(i["column_names"]), bool(i["unique"])) for i in found.get_indexes(name)} == {
                (i.name, tuple(c.name for c in i.columns), bool(i.unique)) for i in model.indexes}, name
