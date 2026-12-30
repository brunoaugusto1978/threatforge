"""Alerts by e-mail for the team of an organization (ThreatForge Enterprise)."""
from __future__ import annotations

from datetime import timedelta
from types import SimpleNamespace

import pytest

from tests.test_collection_routes import _pw

ALL = ["brand_abuse.detected", "phishing.detected"]


@pytest.fixture()
def mail(tenant_admin_client, monkeypatch):
    """Licensed installation. ``mail.sent`` keeps the messages and ``mail.ok`` is the mail server."""
    from app import config, enterprise_adapter, license_limits, mailer
    from app.alerting import service, worker
    from app.database import SessionLocal
    from app.models import AlertOutbox, Tenant, utcnow
    box = SimpleNamespace(client=tenant_admin_client, sent=[], ok=True, licensed=True)
    box.package = SimpleNamespace(alert_email=SimpleNamespace(
        render=lambda events, organization, address: (f"{len(events)} for {organization}", repr(events) + address)))
    monkeypatch.setattr(enterprise_adapter, "load_saas", lambda: box.package)
    monkeypatch.setattr(license_limits, "is_licensed", lambda: box.licensed)
    monkeypatch.setattr(config, "SMTP_HOST", "mail.example")
    monkeypatch.setattr(config, "SMTP_FROM", "noreply@example.com")
    monkeypatch.setattr(mailer, "send_email", lambda to, subject, body: (box.sent.append((to, subject, body)), box.ok)[1])

    def emit(key, kind="phishing.detected"):
        with SessionLocal() as db:
            tid = db.query(Tenant).one().id
            queued = service.emit(db, tenant_id=tid, event_type=kind, key=key, data={"k": key})
            db.commit()
        return queued

    def later(minutes):
        """As if these minutes had passed."""
        with SessionLocal() as db:
            for row in db.query(AlertOutbox):
                row.created_at -= timedelta(minutes=minutes)
                if row.delivered_at:
                    row.delivered_at -= timedelta(minutes=minutes)
                if row.next_attempt_at:
                    row.next_attempt_at -= timedelta(minutes=minutes)
            db.commit()

    def states():
        with SessionLocal() as db:
            return [(r.status, r.error_code) for r in db.query(AlertOutbox).order_by(AlertOutbox.id)]

    def turn_on(people=None, events=ALL, enabled=True):
        ids = people if people is not None else [p["id"] for p in box.client.get("/email-alerts").json()["people"]]
        return box.client.put("/email-alerts", json={"enabled": enabled, "user_ids": ids, "events": events})

    box.emit, box.later, box.states, box.turn_on = emit, later, states, turn_on
    box.run = lambda: worker.run_once(SessionLocal)
    assert utcnow()
    return box


def test_it_needs_enterprise_and_a_mail_server(mail, monkeypatch):
    from app import config
    mail.licensed = False
    view = mail.client.get("/email-alerts").json()
    assert (view["available"], view["enabled"]) == (False, False)
    assert mail.turn_on().status_code == 402
    assert mail.client.post("/email-alerts/test").status_code == 402
    mail.licensed = True
    monkeypatch.setattr(config, "SMTP_HOST", "")
    assert mail.turn_on().status_code == 409
    mail.package = None
    assert mail.client.get("/email-alerts").json()["available"] is False


def test_alerts_of_the_same_moment_go_in_one_message_and_the_next_one_waits(mail):
    assert mail.emit("0") == 0  # nobody asked for it yet
    assert mail.turn_on().status_code == 200
    assert mail.run() == {}
    assert [mail.emit(k) for k in ("1", "1", "2")] == [1, 0, 1]
    assert mail.emit("3", "takedown.status_changed") == 0  # not chosen
    assert mail.run() == {"email_delivered": 1}
    (to, subject, _), = mail.sent
    assert (to, subject) == ("admin@test.com", "2 for Tenant Test")
    mail.emit("4")
    assert mail.run() == {}
    mail.later(11)
    assert mail.run() == {"email_delivered": 1} and len(mail.sent) == 2
    assert set(mail.states()) == {("delivered", None)}


def test_a_mail_server_that_fails_is_tried_again(mail):
    mail.turn_on()
    mail.ok = False
    mail.emit("1")
    assert mail.run() == {"email_failed": 1}
    assert mail.states() == [("failed", "mail_server_refused")]
    assert mail.run() == {}
    mail.ok = True
    mail.later(2)
    assert mail.run() == {"email_delivered": 1}


def test_test_message(mail):
    assert mail.client.post("/email-alerts/test").status_code == 409  # still off
    mail.turn_on()
    mail.emit("1")
    assert mail.run() == {"email_delivered": 1}
    assert mail.client.post("/email-alerts/test").status_code == 202
    assert mail.client.post("/email-alerts/test").status_code == 409
    assert mail.run() == {"email_delivered": 1}  # a test does not wait
    assert "alert.test" in mail.sent[-1][2]
    assert mail.client.get("/email-alerts").json()["last_delivery"]["status"] == "delivered"


def test_only_active_people_of_the_organization_receive(mail):
    from app.database import SessionLocal
    from app.models import User
    person = mail.client.post("/users", json={"email": "ana@test.com", "password": _pw("Someone"), "role": "viewer"})
    assert person.status_code == 201, person.text
    with SessionLocal() as db:
        operator = db.query(User).filter(User.is_operator.is_(True)).first().id
    for wrong in ([operator], [9999], []):
        assert mail.turn_on(wrong).status_code == 422
    assert mail.turn_on(events=["unknown"]).status_code == 422
    assert mail.turn_on([person.json()["id"]]).status_code == 200
    mail.emit("1")
    mail.run()
    assert mail.sent[-1][0] == "ana@test.com"
    with SessionLocal() as db:
        db.get(User, person.json()["id"]).is_active = False
        db.commit()
    mail.emit("2")
    mail.later(11)
    assert mail.run() == {"email_failed": 1}
    assert mail.states()[-1] == ("dead_letter", "no_recipients") and len(mail.sent) == 1

    from fastapi.testclient import TestClient
    from app.main import app
    with SessionLocal() as db:
        db.get(User, person.json()["id"]).is_active = True
        db.commit()
    viewer = TestClient(app)
    assert viewer.post("/auth/login", json={"email": "ana@test.com", "password": _pw("Someone")}).status_code == 200
    assert viewer.get("/email-alerts").status_code == 403


def test_turning_off_and_losing_the_license(mail):
    mail.turn_on()
    mail.emit("1")
    mail.licensed = False
    assert mail.run() == {} and mail.emit("2") == 0
    assert mail.turn_on(enabled=False).status_code == 200  # always possible
    assert mail.states() == [("dead_letter", "turned_off")]
    mail.licensed = True
    mail.turn_on()
    assert mail.run() == {} and mail.sent == []
    assert "email_alerts.update" in [e["action"] for e in mail.client.get("/audit").json()]


def test_webhooks_do_not_mix_with_the_email_channel(mail):
    mail.turn_on()
    assert mail.client.get("/webhooks").json()["webhooks"] == []
    from app.database import SessionLocal
    from app.models import TenantAlertChannel
    with SessionLocal() as db:
        channel = db.query(TenantAlertChannel).one().id
    assert mail.client.delete(f"/webhooks/{channel}").status_code == 404
