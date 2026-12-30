"""License expiry notice, limits on new registrations and worker shutdown."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

NOW = datetime(2027, 1, 10, 12, 0, tzinfo=timezone.utc)


def _status(**kw):
    return {"available": True, "valid": True, "reason": None, "trial": True,
            "limits": {}, "features": [], "expires_at": "2027-03-01T00:00:00Z", **kw}


@pytest.fixture()
def licensed(tenant_admin_client, monkeypatch):
    """Admin client with a stub license: ``set_limits(max_users=..., ...)``."""
    from app import config, enterprise_adapter

    def set_limits(*, valid=True, reason=None, **limits):
        monkeypatch.setattr(config, "EDITION", "enterprise")
        monkeypatch.setattr(enterprise_adapter, "get_enterprise_status",
                            lambda: _status(valid=valid, reason=reason, limits=limits))

    tenant_admin_client.set_limits = set_limits
    return tenant_admin_client


@pytest.fixture()
def operator(licensed):
    from fastapi.testclient import TestClient
    from app.main import app

    op = TestClient(app)
    r = op.post("/auth/login", json={"email": "op@plat.com", "password": _operator_pw()})
    assert r.status_code == 200, r.text
    return op


def _operator_pw():
    return "OperatorAa12345!"  # same synthetic value as tests/conftest.py


def _new_user(client, name):
    return client.post("/users", json={"email": f"{name}@test.com", "password": "Analyst12345!", "role": "analyst"})


def test_user_limit_blocks_only_new_users(licensed):
    licensed.set_limits(max_users=2)
    first = _new_user(licensed, "one")          # admin + one = 2
    assert first.status_code == 201, first.text
    refused = _new_user(licensed, "two")
    assert refused.status_code == 402
    assert "License limit reached: 2 active users" in refused.json()["detail"]
    assert len(licensed.get("/users").json()) == 2
    assert licensed.get("/auth/me").status_code == 200


def test_reactivation_uses_a_seat_and_other_edits_do_not(licensed):
    one = _new_user(licensed, "one").json()["id"]
    assert licensed.patch(f"/users/{one}", json={"is_active": False}).status_code == 200
    licensed.set_limits(max_users=1)
    assert licensed.patch(f"/users/{one}", json={"is_active": True}).status_code == 402
    assert licensed.patch(f"/users/{one}", json={"role": "viewer"}).status_code == 200
    licensed.set_limits(max_users=2)
    assert licensed.patch(f"/users/{one}", json={"is_active": True}).status_code == 200


@pytest.mark.parametrize("limits", [{}, {"max_users": 0}, {"max_users": None}, {"max_users": True}, {"max_users": "1"}])
def test_absent_or_invalid_limit_does_not_block(licensed, limits):
    licensed.set_limits(**limits)
    assert _new_user(licensed, "one").status_code == 201


def test_expired_license_and_community_have_no_limit_of_users(licensed, monkeypatch):
    from app import config
    licensed.set_limits(valid=False, reason="expired", max_users=1)
    assert _new_user(licensed, "one").status_code == 201
    licensed.set_limits(max_users=1)
    monkeypatch.setattr(config, "EDITION", "community")
    assert _new_user(licensed, "two").status_code == 201


def test_tenant_limit_on_create_and_reactivate(licensed, operator):
    body = {"name": "Second", "admin_email": "second@test.com", "admin_password": "Second12345!"}
    licensed.set_limits(max_tenants=1)
    refused = operator.post("/tenants", json=body)
    assert refused.status_code == 402 and "tenants" in refused.json()["detail"]
    licensed.set_limits(max_tenants=2)
    created = operator.post("/tenants", json=body)
    assert created.status_code == 201, created.text
    tid = created.json()["id"]
    assert operator.patch(f"/tenants/{tid}", params={"status": "suspended"}).status_code == 200
    licensed.set_limits(max_tenants=1)
    assert operator.patch(f"/tenants/{tid}", params={"status": "active"}).status_code == 402


def test_community_serves_one_organization(licensed, operator, monkeypatch):
    from app import config, license_limits
    monkeypatch.setattr(license_limits, "COMMUNITY_TENANTS", 1)
    body = lambda n: {"name": n, "admin_email": f"{n}@test.com", "admin_password": "Second12345!"}  # noqa: E731
    create = lambda n: operator.post("/tenants", json=body(n))  # noqa: E731
    refused = create("second")
    assert refused.status_code == 402 and "Community serves one organization" in refused.json()["detail"]
    assert [_new_user(licensed, f"u{i}").status_code for i in range(3)] == [201] * 3  # people have no limit

    licensed.set_limits(max_tenants=3)
    second = create("second")
    assert second.status_code == 201, second.text
    # Without a valid license nobody loses access, but nothing is added or turned on again.
    licensed.set_limits(valid=False, reason="expired", max_tenants=3)
    assert create("third").status_code == 402 and licensed.get("/brands").status_code == 200
    tid = second.json()["id"]
    assert operator.patch(f"/tenants/{tid}", params={"status": "suspended"}).status_code == 200
    assert create("third").status_code == 402
    assert operator.patch(f"/tenants/{tid}", params={"status": "active"}).status_code == 402
    monkeypatch.setattr(config, "EDITION", "community")
    assert create("third").status_code == 402


def test_only_enterprise_can_turn_on_the_saas_mode(licensed, monkeypatch):
    from app import config, enterprise_adapter, saas
    ready = type("P", (), {"problems": staticmethod(lambda settings: [])})
    monkeypatch.setattr(enterprise_adapter, "load_saas", lambda: ready)
    needs = lambda: any("ThreatForge Enterprise" in p for p in saas.problems())  # noqa: E731
    assert needs()
    licensed.set_limits()
    assert not needs()
    licensed.set_limits(valid=False, reason="expired")
    assert not needs()  # a service that is running does not stop
    licensed.set_limits(valid=False, reason="invalid_signature")
    assert needs()
    monkeypatch.setattr(config, "EDITION", "community")
    assert needs()


def test_invite_cannot_bypass_the_limit(licensed, operator):
    tid = licensed.get("/auth/me").json()["tenant_id"]
    body = {"email": "invited@test.com", "role": "analyst"}
    licensed.set_limits(max_users=2)
    link = operator.post(f"/tenants/{tid}/invites", json=body)
    assert link.status_code == 200, link.text
    token = link.json()["invite_link"].split("token=")[1]
    licensed.set_limits(max_users=1)
    assert operator.post(f"/tenants/{tid}/invites", json={**body, "email": "x@test.com"}).status_code == 402
    accept = {"token": token, "password": "Invited12345!"}
    from fastapi.testclient import TestClient
    from app.main import app
    guest = TestClient(app)
    assert guest.post("/invites/accept", json=accept).status_code == 402
    licensed.set_limits(max_users=2)
    assert guest.post("/invites/accept", json=accept).status_code == 200  # still usable


def test_invited_new_user_can_accept_and_sign_in(tenant_admin_client):
    """No license involved: the e-mail has no account before the invitation."""
    from fastapi.testclient import TestClient
    from app.main import app

    tid = tenant_admin_client.get("/auth/me").json()["tenant_id"]
    op = TestClient(app)
    op.post("/auth/login", json={"email": "op@plat.com", "password": _operator_pw()})
    r = op.post(f"/tenants/{tid}/invites", json={"email": "new@test.com", "role": "analyst"})
    token = r.json()["invite_link"].split("token=")[1]
    guest = TestClient(app)
    accepted = guest.post("/invites/accept", json={"token": token, "password": "Invited12345!"})
    assert accepted.status_code == 200, accepted.text
    assert guest.get("/auth/me").json()["tenant_id"] == tid
    login = TestClient(app).post("/auth/login", json={"email": "new@test.com", "password": "Invited12345!"})
    assert login.status_code == 200
    again = guest.post("/invites/accept", json={"token": token, "password": "Invited12345!"})
    assert again.status_code == 400


def test_notice_endpoint_is_admin_only_and_has_no_identifiers(licensed):
    licensed.set_limits(max_users=5)
    notice = licensed.get("/license/notice")
    assert notice.status_code == 200
    assert set(notice.json()) == {"state", "trial", "days_remaining", "expires_at", "contact"}
    assert _new_user(licensed, "one").status_code == 201
    from fastapi.testclient import TestClient
    from app.main import app
    analyst = TestClient(app)
    analyst.post("/auth/login", json={"email": "one@test.com", "password": "Analyst12345!"})
    assert analyst.get("/license/notice").status_code == 403
    view = licensed.get("/license/status").json()
    assert view["limits"] == {"max_tenants": None, "max_users": 5}
    assert view["usage"] == {"active_tenants": 1, "active_users": 2}


@pytest.mark.parametrize("delta,state,days", [
    (timedelta(days=30), "none", 30), (timedelta(days=14), "expiring", 14),
    (timedelta(days=14, seconds=1), "none", 15), (timedelta(hours=1), "expiring", 1),
])
def test_notice_window(delta, state, days):
    from app.license_limits import expiry_notice
    out = expiry_notice(_status(expires_at=(NOW + delta).isoformat()), now=NOW)
    assert (out["state"], out["days_remaining"]) == (state, days)


def test_notice_expired_missing_and_invalid():
    from app.license_limits import expiry_notice
    expired = _status(valid=False, reason="expired", expires_at="2027-01-01T00:00:00Z")
    assert expiry_notice(expired, now=NOW)["state"] == "expired"
    assert expiry_notice({"available": False, "valid": False, "expires_at": ""}, now=NOW)["state"] == "none"
    forged = _status(valid=False, reason="invalid_signature", expires_at="2027-01-11T00:00:00Z")
    assert expiry_notice(forged, now=NOW)["state"] == "none"


def test_collection_worker_stops_when_the_license_expires(monkeypatch):
    from app.collection import worker

    class Session:
        def __enter__(self):
            return object()

        def __exit__(self, *_):
            return False

    answers = iter([True, True, False])  # startup, first cycle, second cycle
    cycles = []
    monkeypatch.setattr(worker.runtime, "bootstrap_enterprise_extensions", lambda replace=True: None)
    monkeypatch.setattr(worker.features, "is_enabled", lambda feature: next(answers))
    monkeypatch.setenv("THREATFORGE_COLLECTION_WORKER_ENABLED", "true")
    monkeypatch.setattr(worker.healthcheck, "touch_heartbeat", lambda: None)
    monkeypatch.setattr(worker, "SessionLocal", Session)
    monkeypatch.setattr(worker, "run_all_once", lambda db: cycles.append(db) or [])
    monkeypatch.setattr(worker.intelligence_analysis, "run_analysis_once", lambda db: [])
    monkeypatch.setattr(worker.time, "sleep", lambda s: None)
    assert worker.main() == 2
    assert len(cycles) == 1
