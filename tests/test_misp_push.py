"""Delivery to MISP, also when the same MISP is the origin, on the real application."""
from __future__ import annotations

import base64
import os
import uuid
from datetime import timedelta

import pytest

PUSH = {"base_url": "https://misp.example", "api_key": "write-key", "sync_interval_minutes": 30}
PULL = {"base_url": "https://misp.example", "api_key": "read-key", "sync_interval_minutes": 30}


class Destination:
    batch, verdict_only = 2, True

    def __init__(self):
        self.batches, self.targets, self.finished, self.lost, self.refuse = [], [], 0, False, set()

    def types(self, config):
        return ("ip", "domain")

    def test(self, http, config, secrets):
        return {"product": "MISP", "version": "3.0.2"}

    def push(self, http, config, secrets, items, *, now):
        assert secrets == {"api_key": "write-key"}
        created, self.lost = self.lost, False
        self.targets.append((config["event_uuid"], config["event_title"]))
        self.batches.append({i["value"]: (i["active"], i["uuid"]) for i in items})
        return {"created": created, "refused": [i["reference"] for i in items if i["value"] in self.refuse]}

    def finish(self, http, config, secrets):
        self.finished += 1


class Origin:
    """Lists ``rows``: (attribute, event, type, value)."""
    rows: list = []

    def test(self, http, config, secrets):
        return {"product": "MISP", "version": "3.0.2"}

    def page(self, http, config, secrets, *, since, page):
        rows = self.rows if page == 1 else []
        return {"rows": len(rows), "first": rows[0][0] if rows else "", "skipped": {}, "newest": 1_700_000_000,
                "items": [{"external_id": a, "event_ref": e, "indicators": [(k, v)], "data": {}} for a, e, k, v in rows]}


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
    monkeypatch.setattr(sender, "resolve", lambda url, resolver=None, networks_env="": sender.parse(url))
    there = Destination()
    there.origin, there.client, there.db = Origin(), tenant_admin_client, SessionLocal
    integrations.register_connector("misp", there.origin)
    integrations.register_connector("misp_push", there)

    def run(name=None):
        from app.models import IntegrationConnection, IntegrationSync, utcnow
        with SessionLocal() as db:
            for state in db.query(IntegrationSync):
                due = name in (None, db.get(IntegrationConnection, state.connection_id).name)
                state.next_run_at = utcnow() + timedelta(seconds=-1 if due else 600)
            db.commit()
        return list(worker.run_once(SessionLocal).values())
    there.run = run
    there.save = lambda **kw: there.client.post("/integrations/misp_push/connections", json={**PUSH, **kw})
    there.status = lambda name="misp_push": there.client.get(f"/integrations/{name}/connections").json()
    return there


def _ioc(misp, value, verdict="malicious", score=80, kind="domain"):
    from app.models import Observable, Tenant
    with misp.db() as db:
        row = Observable(tenant_id=db.query(Tenant).one().id, type=kind, value=value, verdict=verdict, score=score)
        db.add(row)
        db.commit()
        return row.id


def _change(misp, ioc, **values):
    from app.models import Observable
    with misp.db() as db:
        for name, value in values.items():
            setattr(db.get(Observable, ioc), name, value)
        db.commit()


def test_nothing_is_sent_until_it_is_configured(misp):
    _ioc(misp, "bad.example")
    assert misp.run() == [] and misp.batches == [] and misp.status() is None
    item = next(i for i in misp.client.get("/integrations").json() if i["name"] == "misp_push")
    assert item["feature"] == "integration.misp" and item["enabled"] and item["available"]


def test_sends_in_batches_to_one_stable_event(misp):
    bad = _ioc(misp, "bad.example")
    _ioc(misp, "odd.example", "suspicious", 45)
    _ioc(misp, "203.0.113.9", kind="ip")
    _ioc(misp, "unknown.example", "unknown", 0)
    r = misp.save()
    assert r.status_code == 200, r.text
    assert r.json()["sends"] is True and r.json()["config"]["publish"] is False and "write-key" not in r.text
    assert misp.run() == ["done"]
    assert [set(b) for b in misp.batches] == [{"bad.example", "odd.example"}, {"203.0.113.9"}]
    assert len(set(misp.targets)) == 1 and misp.targets[0][1] == "ThreatForge - Tenant Test"
    assert misp.status()["sync"]["result"] == {"sent": 3, "revoked": 0, "total": 3}
    _change(misp, bad, score=99)  # same verdict: MISP would lose its published mark for nothing
    assert misp.run() == ["done"] and len(misp.batches) == 2 and misp.finished == 2
    _change(misp, bad, verdict="low")
    misp.run()
    assert misp.batches[2] == {"bad.example": (False, misp.batches[0]["bad.example"][1])}
    assert uuid.UUID(misp.targets[0][0]).version == 5


def test_what_the_server_does_not_keep_is_counted_and_not_repeated(misp):
    bad = _ioc(misp, "bad.example")
    _ioc(misp, "good.example")
    misp.refuse = {"bad.example"}
    misp.save()
    misp.run()
    assert misp.status()["sync"]["result"] == {"sent": 1, "revoked": 0, "total": 1, "refused": 1}
    misp.run()
    assert len(misp.batches) == 1
    _change(misp, bad, verdict="low")  # it never got there: nothing to deactivate
    misp.run()
    assert len(misp.batches) == 1
    misp.refuse = set()
    _change(misp, bad, verdict="malicious")
    misp.run()
    assert set(misp.batches[1]) == {"bad.example"} and misp.status()["sync"]["result"]["total"] == 2


def test_an_event_that_was_lost_gets_everything_again(misp):
    for name in ("a", "b", "c"):
        _ioc(misp, f"{name}.example")
    misp.save()
    misp.run()
    _ioc(misp, "d.example")
    misp.batches.clear()
    misp.lost = True
    assert misp.run() == ["done"]
    assert {value for batch in misp.batches for value in batch} == {f"{n}.example" for n in "abcd"}
    assert misp.status()["sync"]["result"]["total"] == 4


def test_the_same_misp_as_origin_and_destination_does_not_echo(misp):
    from app.models import Observable, ObservableSource
    misp.origin.rows = [("6959e3c5-37ca-4fa5-819d-4a0a905d321a", "350bc36d-e560-419a-8124-d185610483e3",
                         "domain", "listed.example")]
    assert misp.client.post("/integrations/misp/connections", json=PULL).status_code == 200
    assert misp.save().status_code == 200
    assert misp.run("misp") == ["done"]
    with misp.db() as db:
        listed = db.query(Observable).one().id
    _change(misp, listed, verdict="malicious")
    _ioc(misp, "ours.example")
    assert misp.run("misp_push") == ["done"]
    assert [set(b) for b in misp.batches] == [{"ours.example"}]  # MISP already lists the other one
    # Somebody publishes our event and adds an indicator to it by hand.
    event, mine = misp.targets[0][0], misp.batches[0]["ours.example"][1]
    misp.origin.rows += [(mine, event, "domain", "ours.example"), (str(uuid.uuid4()), event, "domain", "manual.example")]
    assert misp.run("misp") == ["done"]
    assert misp.status("misp")["sync"]["result"]["skipped"] == {"sent_by_threatforge": 1}
    with misp.db() as db:
        found = {db.get(Observable, s.observable_id).value for s in db.query(ObservableSource)}
    assert found == {"listed.example", "manual.example"}
    misp.run("misp_push")
    assert len(misp.batches) == 1  # and ours is not deactivated


def test_when_misp_stops_listing_it_ours_is_sent(misp):
    from app.models import Observable, ObservableSource, utcnow
    misp.origin.rows = [(str(uuid.uuid4()), "ev", "domain", "listed.example")]
    misp.client.post("/integrations/misp/connections", json=PULL)
    misp.run("misp")
    with misp.db() as db:
        db.query(Observable).one().verdict = "malicious"
        db.commit()
    misp.save()
    misp.run("misp_push")
    assert misp.batches == []
    with misp.db() as db:
        db.query(ObservableSource).one().withdrawn_at = utcnow()
        db.commit()
    misp.run("misp_push")
    assert set(misp.batches[0]) == {"listed.example"}


def test_input_is_validated(misp):
    assert misp.save(minimum_verdict="any").status_code == 422
    assert misp.save(base_url="http://misp.example").status_code == 422
    assert misp.save(api_key="").status_code == 422
    assert misp.status() is None
