"""Scan, schedule and alerts against the real application, with a scripted network."""
from __future__ import annotations

from datetime import timedelta

import pytest


class Network:
    """hosts: name -> state; facts: name -> what the inspection finds."""

    def __init__(self):
        self.hosts, self.facts, self.error, self.inspected, self.on_scan = {}, {}, None, [], None

    def discover(self, own, allowed, known, http, *, beat, seconds):
        self.seconds = seconds
        if self.on_scan:
            self.on_scan()
        if self.error:
            raise self.error
        self.known = known
        hosts = {n: {"source": "typosquat", "state": s, "ips": ["192.0.2.1"] if s == "live" else [],
                     "cert_since": None, "similarity": 92} for n, s in self.hosts.items()}
        return {"checked": 1700, "not_checked": 0, "hosts": hosts, "dns_errors": 0, "certificates": "no_valid_answer",
                "ignored_endings": []}

    def inspect(self, name, state, http, *, deep, urlhaus):
        self.inspected.append(name)
        return {"unverified": [], "nameservers": [], "parked": False, "mx": False, "registered_at": None,
                "urlhaus_listed": False, **self.facts.get(name, {})} if deep else {"unverified": [], "parked": False}


class Planner:
    def __init__(self):
        self.states = []

    def next_run(self, state, now):
        self.states.append(state)
        return now + timedelta(hours=state["interval_hours"])

    def recheck_after(self, verdict):
        return timedelta(days=7)

    def reopen_after(self, page_verdict):
        return timedelta(days=1)


@pytest.fixture()
def lab(tenant_admin_client, monkeypatch):
    from contextlib import nullcontext

    from app import alerts, features
    from app.brand import discovery, subdomains, worker
    from app.database import SessionLocal

    net = Network()
    monkeypatch.setattr(discovery, "client", lambda: nullcontext())
    monkeypatch.setattr(discovery, "discover", net.discover)
    monkeypatch.setattr(discovery, "inspect", net.inspect)
    monkeypatch.setattr(subdomains, "CERTIFICATE_PAUSE", 0)
    monkeypatch.setattr(features, "entitlements", lambda: {features.Feature.FEEDS_REALTIME})
    net.alerts = []
    monkeypatch.setattr(alerts, "send_finding_alert",
                        lambda brand, f, reason="new": net.alerts.append((f.domain, reason)) or {})
    net.client, net.db, net.planner = tenant_admin_client, SessionLocal, Planner()
    net.brand = net.client.post("/brands", json={"name": "Aurora", "official_domains": ["aurora.com.br"]}).json()["id"]
    net.run = lambda: worker.run_once(SessionLocal, net.planner)
    net.turn = lambda enabled=True, hours=12, pages=False: net.client.put(
        f"/brands/{net.brand}/monitor", json={"enabled": enabled, "interval_hours": hours, "analyze_pages": pages})
    net.view = lambda: net.client.get("/brands/monitor").json()["monitors"][0]
    net.findings = lambda: {f["domain"]: f for f in net.client.get(f"/brands/{net.brand}/findings").json()}

    def again(offline_hours=0):
        from app.models import BrandFinding, BrandMonitor, utcnow
        with SessionLocal() as db:
            db.query(BrandMonitor).one().next_run_at = utcnow() - timedelta(seconds=1)
            for row in db.query(BrandFinding):
                watch = dict((row.evidence or {}).get("watch") or {})
                if offline_hours and "offline_since" in watch:
                    watch["offline_since"] = (utcnow() - timedelta(hours=offline_hours)).isoformat()
                    row.evidence = {**row.evidence, "watch": watch}
            db.commit()
        net.alerts.clear()
        net.inspected.clear()
        return net.run()
    net.again = again
    return net


RISKY = {"mx": True, "urlhaus_listed": False}
LISTED = {"mx": True, "urlhaus_listed": True}


def test_new_names_alert_once_and_quiet_ones_do_not(lab):
    lab.hosts = {"aurora.com": "live", "aur0ra.com": "live"}
    lab.facts = {"aur0ra.com": RISKY}
    assert lab.turn().status_code == 200
    assert lab.run() == {lab.brand: "done"}
    assert lab.alerts == [("aur0ra.com", "new")] and lab.seconds is None
    found = lab.findings()
    assert found["aur0ra.com"]["verdict"] == "suspicious" and found["aurora.com"]["verdict"] == "low"
    assert lab.run() == {}  # not due
    assert lab.again() == {lab.brand: "done"} and lab.alerts == [] and lab.inspected == []
    state = lab.view()
    assert state["error_code"] is None and state["late"] is False and state["running"] is False
    assert state["result"]["subdomain_search"] == "no_valid_answer"  # reported, and the scan stays valid
    assert state["result"]["checked"] == 1700 and state["result"]["certificates"] == "no_valid_answer"


def test_a_name_that_gets_worse_alerts_again_but_only_once(lab):
    lab.hosts, lab.facts = {"aur0ra.com": "live"}, {"aur0ra.com": RISKY}
    lab.turn()
    lab.run()
    lab.planner.recheck_after = lambda verdict: timedelta(0)
    lab.facts = {"aur0ra.com": LISTED}
    lab.again()
    assert lab.alerts == [("aur0ra.com", "escalated")]
    lab.facts = {"aur0ra.com": RISKY}
    lab.again()
    lab.facts = {"aur0ra.com": LISTED}
    lab.again()
    assert lab.alerts == []


def test_a_name_that_returns_after_a_day_alerts_and_a_short_failure_does_not(lab):
    lab.hosts, lab.facts = {"aur0ra.com": "live"}, {"aur0ra.com": RISKY}
    lab.turn()
    lab.run()
    for hours, expected in ((2, []), (30, [("aur0ra.com", "returned")])):
        lab.hosts = {"aur0ra.com": "absent"}
        lab.again()
        assert lab.findings()["aur0ra.com"]["evidence"]["resolves"] is False and lab.alerts == []
        lab.hosts = {"aur0ra.com": "live"}
        lab.again(offline_hours=hours)
        assert lab.alerts == expected and lab.inspected == ["aur0ra.com"]


def test_a_dismissed_name_stays_quiet(lab):
    lab.hosts = {"aur0ra.com": "live"}
    lab.turn()
    lab.run()
    finding = lab.findings()["aur0ra.com"]["id"]
    lab.client.patch(f"/brands/findings/{finding}", json={"status": "false_positive"})
    lab.facts = {"aur0ra.com": LISTED}
    lab.planner.recheck_after = lambda verdict: timedelta(0)
    lab.again()
    assert lab.alerts == [] and lab.inspected == []


def test_a_failed_source_keeps_what_was_known_and_quick_scan_does_not_erase_it(lab):
    lab.hosts, lab.facts = {"aur0ra.com": "live"}, {"aur0ra.com": {**RISKY, "registered_at": "2024-08-09T12:15:05Z"}}
    assert lab.client.post(f"/brands/{lab.brand}/scan?deep=true").json()["alerts_sent"] == 1
    assert lab.seconds == 150
    before = lab.findings()["aur0ra.com"]
    assert before["evidence"]["age_days"] > 800
    assert lab.client.post(f"/brands/{lab.brand}/scan?deep=false").status_code == 200
    after = lab.findings()["aur0ra.com"]
    assert (after["score"], after["verdict"]) == (before["score"], before["verdict"])
    assert after["evidence"]["mx"] is True


def test_a_name_with_a_missing_answer_is_examined_again_in_the_next_run(lab):
    lab.hosts, lab.facts = {"aur0ra.com": "live"}, {"aur0ra.com": {"unverified": ["registered_at"]}}
    lab.turn()
    lab.run()
    lab.facts = {"aur0ra.com": {"unverified": ["urlhaus_listed"]}}  # not configured: no hurry
    lab.again()
    assert lab.inspected == ["aur0ra.com"]
    lab.again()
    assert lab.inspected == []


def test_a_failed_run_changes_nothing_and_is_visible(lab):
    from app.brand.discovery import SourceError
    lab.hosts = {"aur0ra.com": "live"}
    lab.turn()
    lab.run()
    before = lab.findings()
    lab.error = SourceError("dns_unavailable")
    assert lab.again() == {lab.brand: "failed"}
    assert lab.findings() == before
    assert lab.view()["error_code"] == "dns_unavailable" and lab.planner.states[-1]["failures"] == 1
    assert lab.client.post(f"/brands/{lab.brand}/scan").status_code == 503
    lab.error = RuntimeError("secret detail")
    lab.again()
    assert lab.view()["error_code"] == "internal_error" and lab.planner.states[-1]["failures"] == 2
    lab.error = None
    lab.again()
    assert lab.view()["error_code"] is None


def test_editing_the_brand_during_a_scan_discards_the_result(lab):
    lab.hosts = {"aur0ra.com": "live"}
    lab.turn()
    lab.on_scan = lambda: lab.client.patch(f"/brands/{lab.brand}", json={"official_domains": ["other.com.br"]})
    assert lab.run() == {lab.brand: "failed"}
    assert lab.findings() == {} and lab.view()["error_code"] == "brand_changed"


def test_turning_off_during_a_scan_is_respected(lab):
    lab.turn()
    lab.on_scan = lambda: lab.turn(enabled=False)
    lab.run()
    assert lab.view()["enabled"] is False and lab.view()["next_run_at"] is None


def test_many_names_are_examined_in_turns(lab, monkeypatch):
    from app.brand import scanner
    monkeypatch.setattr(scanner, "MAX_DEEP", 3)
    lab.hosts = {f"aurora{i}.com": "live" for i in range(5)}
    lab.facts = {name: RISKY for name in lab.hosts}
    lab.turn()
    lab.run()
    assert len(lab.alerts) == 3 and lab.planner.states[-1]["pending"] == 2 and len(lab.findings()) == 5
    lab.again()
    assert len(lab.alerts) == 2 and lab.planner.states[-1]["pending"] == 0


def test_license_archive_and_late_service(lab, monkeypatch):
    from app import features
    from app.models import BrandMonitor, utcnow
    assert lab.turn(hours=7).status_code == 422
    lab.turn()
    with lab.db() as db:
        db.query(BrandMonitor).one().next_run_at = utcnow() - timedelta(hours=1)
        db.commit()
    assert lab.view()["late"] is True
    lab.client.post(f"/brands/{lab.brand}/archive")
    assert lab.run() == {} and lab.turn().status_code == 422
    lab.client.post(f"/brands/{lab.brand}/unarchive")
    monkeypatch.setattr(features, "entitlements", set)
    assert lab.run() == {} and lab.turn().status_code == 402
    assert lab.client.get("/brands/monitor").json()["licensed"] is False
    assert lab.turn(enabled=False).status_code == 200  # turning off never needs a license


def test_another_tenant_and_a_viewer_cannot_change_it(lab):
    from fastapi.testclient import TestClient
    from app.main import app
    _pw = "{}Aa12345!".format
    op = TestClient(app)
    op.post("/auth/login", json={"email": "op@plat.com", "password": _pw("Operator")})
    op.post("/tenants", json={"name": "Other", "admin_email": "admin@other.com", "admin_password": _pw("OtherAdmin")})
    other = TestClient(app)
    assert other.post("/auth/login", json={"email": "admin@other.com", "password": _pw("OtherAdmin")}).status_code == 200
    lab.turn()
    body = {"enabled": False, "interval_hours": 12}
    assert other.put(f"/brands/{lab.brand}/monitor", json=body).status_code == 404
    assert other.get("/brands/monitor").json()["monitors"] == []
    assert TestClient(app).put(f"/brands/{lab.brand}/monitor", json=body).status_code in (401, 403)


def test_deleting_the_brand_removes_the_schedule(lab):
    from app.models import BrandMonitor
    lab.turn()
    assert lab.client.delete(f"/brands/{lab.brand}?confirm_name=Aurora&force=true").status_code == 204
    with lab.db() as db:
        assert db.query(BrandMonitor).count() == 0


def test_the_webhook_tells_why(lab, monkeypatch):
    from app.alerting import service
    sent = []
    monkeypatch.setattr(service, "emit", lambda db, **kw: sent.append(kw) or 1)
    lab.hosts, lab.facts = {"aur0ra.com": "live"}, {"aur0ra.com": RISKY}
    lab.turn()
    lab.run()
    lab.planner.recheck_after = lambda verdict: timedelta(0)
    lab.facts = {"aur0ra.com": LISTED}
    lab.again()
    assert [s["data"]["reason"] for s in sent] == ["new", "escalated"]
    assert sent[0]["key"] != sent[1]["key"] and sent[0]["data"]["domain"] == "aur0ra.com"


def test_the_worker_does_not_start_without_a_license(monkeypatch):
    from app import features
    from app.brand import worker
    monkeypatch.setattr(features, "entitlements", set)
    assert worker.main() == 2


def test_migration_matches_the_model_and_is_idempotent(tmp_path, fresh_app):
    import importlib.util
    from pathlib import Path
    import sqlalchemy as sa
    from alembic.migration import MigrationContext
    from alembic.operations import Operations
    from app.database import Base

    steps = []
    for name in ("20261229_03_brand_monitor", "20261229_04_monitor_pages"):
        path = Path(__file__).resolve().parents[1] / f"migrations/versions/{name}.py"
        spec = importlib.util.spec_from_file_location(name, path)
        steps.append(importlib.util.module_from_spec(spec))
        spec.loader.exec_module(steps[-1])
    assert [mig.down_revision for mig in steps] == ["20261229_02_intsync", "20261229_03_brandmon"]
    table = Base.metadata.tables["brand_monitor"]
    with sa.create_engine(f"sqlite:///{tmp_path / 'm.db'}").begin() as conn:
        Base.metadata.create_all(conn, tables=[t for t in Base.metadata.sorted_tables if t is not table])
        for mig in steps * 2:
            mig.op = Operations(MigrationContext.configure(conn))
            mig.upgrade()
        found = sa.inspect(conn)
        assert {c["name"]: c["nullable"] for c in found.get_columns(table.name)} == {
            c.name: c.nullable for c in table.columns}
        assert {i["name"] for i in found.get_indexes(table.name)} == {i.name for i in table.indexes}
