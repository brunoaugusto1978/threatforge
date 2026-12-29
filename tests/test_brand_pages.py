"""Page check of look-alike domains: choice of domains, evidence, score and alerts."""
from __future__ import annotations

from datetime import timedelta

import pytest

from tests.test_brand_monitor import LISTED, RISKY, lab  # noqa: F401 — fixture

FACTORS = [{"name": "asks_password", "points": 20, "reason": "The page asks for a password.", "source": "Form"}]


@pytest.fixture()
def web(lab, monkeypatch):  # noqa: F811
    """``web.pages``: domain -> verdict, or an exception. ``web.opened`` keeps the visits."""
    from app.alerting import service as webhooks
    from app.phishing import service

    lab.pages, lab.opened, lab.events, lab.body = {}, [], [], b"<html>v1</html>"

    def inspect_site(domain, profile):
        lab.opened.append(domain)
        got = lab.pages.get(domain, "low")
        if isinstance(got, Exception):
            raise got
        import hashlib
        dead = got == "unavailable"
        return {"url": f"https://{domain}/", "final_url": "" if dead else f"https://{domain}/", "host": domain,
                "ip": "192.0.2.1", "http_status": 0 if dead else 200, "verdict": got,
                "score": 80 if got == "phishing_likely" else 10, "factors": FACTORS, "facts": {},
                "error_code": "timeout" if dead else "", "redirects": [],
                "content_sha256": "" if dead else hashlib.sha256(lab.body).hexdigest(), "body": lab.body}

    monkeypatch.setattr(service, "inspect_site", inspect_site)
    monkeypatch.setattr(webhooks, "emit", lambda db, **kw: lab.events.append(kw) or 1)
    lab.hosts = {"aur0ra.com": "live"}
    lab.facts = {"aur0ra.com": RISKY}
    lab.page = lambda name="aur0ra.com": lab.findings()[name]["evidence"].get("page")
    lab.analyses = lambda: lab.client.get("/phishing/analyses").json()
    plain = lab.again

    def tomorrow(**kw):
        from app.models import BrandFinding, utcnow
        with lab.db() as db:
            for row in db.query(BrandFinding):
                if "page" in (row.evidence or {}):
                    old = (utcnow() - timedelta(days=2)).isoformat()
                    row.evidence = {**row.evidence, "page": {**row.evidence["page"], "at": old}}
            db.commit()
        lab.opened.clear()
        lab.events.clear()
        return plain(**kw)
    lab.tomorrow = tomorrow
    return lab


def test_only_domains_with_a_risk_signal_are_opened(web):
    web.hosts = {"aur0ra.com": "live", "aurora.com": "live", "parked.com": "live", "mail.com": "registered"}
    web.facts = {"aur0ra.com": RISKY, "parked.com": {**RISKY, "parked": True}, "mail.com": RISKY}
    web.turn(pages=True)
    assert web.run() == {web.brand: "done"}
    assert web.opened == ["aur0ra.com"]
    assert web.view()["result"]["pages_opened"] == 1 and web.view()["analyze_pages"] is True


def test_nothing_is_opened_when_it_was_not_chosen_or_in_a_manual_scan(web):
    web.turn()
    web.run()
    web.client.post(f"/brands/{web.brand}/scan?deep=true")
    assert web.opened == [] and web.page() is None


def test_phishing_arrives_in_the_first_alert_and_is_preserved_once(web):
    web.pages = {"aur0ra.com": "phishing_likely"}
    web.turn(pages=True)
    web.run()
    f = web.findings()["aur0ra.com"]
    assert f["verdict"] == "malicious" and f["score"] >= 70 and web.alerts == [("aur0ra.com", "new")]
    assert [e["event_type"] for e in web.events] == ["phishing.detected", "brand_abuse.detected"]
    assert web.events[1]["data"]["page_verdict"] == "phishing_likely"
    [row] = web.analyses()
    assert row["id"] == web.page()["analysis_id"] and row["case_id"] and row["created_by"] == "brand-worker"
    [evidence] = web.client.get(f"/cases/{row['case_id']}/evidence").json()
    assert evidence["sha256"] == row["content_sha256"] and evidence["mime_type"] == "text/plain"

    web.tomorrow()  # same page: visited, not recorded again
    assert web.opened == ["aur0ra.com"] and len(web.analyses()) == 1 and web.events == [] == web.alerts
    web.body = b"<html>v2</html>"
    web.tomorrow()  # changed page: a new record, without another case or alert
    assert len(web.analyses()) == 2 and web.analyses()[0]["case_id"] is None and web.events == [] == web.alerts


def test_a_page_that_becomes_phishing_escalates(web):
    web.turn(pages=True)
    web.run()
    assert web.alerts == [("aur0ra.com", "new")] and web.findings()["aur0ra.com"]["verdict"] == "suspicious"
    web.pages = {"aur0ra.com": "phishing_likely"}
    web.body = b"<html>v2</html>"
    web.tomorrow()
    assert web.alerts == [("aur0ra.com", "escalated")]
    assert web.findings()["aur0ra.com"]["verdict"] == "malicious"


def test_a_harmless_or_missing_page_does_not_lower_the_risk(web):
    web.turn(pages=True)
    for verdict, visit in (("low", web.run), ("unavailable", web.tomorrow)):
        web.pages = {"aur0ra.com": verdict}
        visit()
        assert web.page()["verdict"] == verdict and web.findings()["aur0ra.com"]["verdict"] == "suspicious"


def test_recent_conclusions_and_closed_findings_are_left_alone(web):
    web.turn(pages=True)
    web.run()
    web.opened.clear()
    web.again()
    assert web.opened == []
    finding = web.findings()["aur0ra.com"]["id"]
    web.client.patch(f"/brands/findings/{finding}", json={"status": "takedown_requested"})
    web.tomorrow()
    assert web.opened == []


def test_the_riskiest_come_first_and_the_rest_wait(web, monkeypatch):
    from app.brand import scanner
    monkeypatch.setattr(scanner, "MAX_PAGES", 1)
    web.hosts = {"aur0ra.com": "live", "auroraa.com": "live"}
    web.facts = {"aur0ra.com": RISKY, "auroraa.com": LISTED}
    web.turn(pages=True)
    web.run()
    assert web.opened == ["auroraa.com"] and web.planner.states[-1]["pending"] == 1
    web.again()
    assert web.opened == ["auroraa.com", "aur0ra.com"] and web.planner.states[-1]["pending"] == 0


def test_an_address_that_must_not_be_visited_is_not_an_analysis(web):
    from app.phishing.safe_fetch import FetchError
    web.pages = {"aur0ra.com": FetchError("address_not_public", blocked=True)}
    web.turn(pages=True)
    assert web.run() == {web.brand: "done"}
    assert web.page()["verdict"] == "not_opened" and web.page()["error_code"] == "address_not_public"
    assert web.analyses() == []


def test_a_storage_failure_does_not_lose_the_conclusion(web, monkeypatch):
    from app import evidence_store

    def fail(*a):
        raise evidence_store.EvidenceConfigError("read-only")
    monkeypatch.setattr(evidence_store, "save_stream", fail)
    web.pages = {"aur0ra.com": "phishing_likely"}
    web.turn(pages=True)
    assert web.run() == {web.brand: "done"}
    assert web.findings()["aur0ra.com"]["verdict"] == "malicious" and web.analyses()[0]["case_id"] is None
    assert web.client.get("/cases").json() == []


def test_check_page_works_without_a_license_and_respects_roles(web, monkeypatch):
    from app import features
    from fastapi.testclient import TestClient
    from app.main import app
    web.client.post(f"/brands/{web.brand}/scan")
    monkeypatch.setattr(features, "entitlements", set)
    web.pages = {"aur0ra.com": "phishing_likely"}
    path = f"/brands/findings/{web.findings()['aur0ra.com']['id']}/page"
    got = web.client.post(path)
    assert got.status_code == 200 and got.json()["verdict"] == "malicious"
    assert web.analyses()[0]["created_by"] != "brand-worker"
    assert TestClient(app).post(path).status_code in (401, 403)
    assert web.client.post("/brands/findings/9999/page").status_code == 404
    for i in range(12):
        web.body = b"%d" % i
        last = web.client.post(path).status_code
    assert last == 429


def test_http_is_tried_when_https_does_not_answer(monkeypatch):
    from app.phishing import service
    seen = []

    def inspect(url, profile):
        seen.append(url)
        ok = url.startswith("http://")
        return {"error_code": "" if ok and answer else "connection_failed", "url": url}
    monkeypatch.setattr(service, "inspect", inspect)
    answer = True
    assert service.inspect_site("a.com", None)["url"] == "http://a.com/"
    answer = False
    assert service.inspect_site("a.com", None)["url"] == "https://a.com/" and len(seen) == 4


def test_the_message_tells_the_conclusion(fresh_app, monkeypatch):
    from app import alerts
    from app.models import Brand, BrandFinding
    sent = []
    monkeypatch.setattr(alerts, "_telegram", sent.append)
    monkeypatch.setattr(alerts, "_email", lambda subject, body: sent.append(body))
    monkeypatch.setattr(alerts, "_webhook", lambda payload: None)
    f = BrandFinding(id=1, domain="aur0ra.com", verdict="malicious", score=90, similarity=92, source="typosquat",
                     score_factors=[], evidence={"page": {"verdict": "phishing_likely"}})
    alerts.send_finding_alert(Brand(name="Aurora"), f)
    f.evidence = {}
    alerts.send_finding_alert(Brand(name="Aurora"), f)
    assert all("Page: phishing likely" in text for text in sent[:2])
    assert all("Page: not opened" in text for text in sent[2:]) and "Veredito" not in "".join(sent)
