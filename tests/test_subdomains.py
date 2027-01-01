"""Real subdomains of a brand and the list of endings, with a scripted network."""
from __future__ import annotations

import importlib.util
from contextlib import nullcontext
from datetime import timedelta
from pathlib import Path

import pytest

from tests.test_collection_routes import _pw

A, AAAA, CNAME = 1, 28, 5


class Net:
    """certificates: names, or None when the service fails. dns: name -> (status, records) or None."""

    def __init__(self):
        self.certificates, self.dns, self.asked = [], {"aurora.com.br": (0, [(A, "192.0.2.1")])}, []

    def get(self, url, params=None, timeout=None):
        class Answer:
            status_code, body = 200, None

            def json(self):
                return self.body
        out = Answer()
        if "crt.sh" in url:
            self.asked.append(params["q"])
            out.status_code = 502 if self.certificates is None else 200
            out.body = [{"name_value": n, "not_before": "2026-01-01"} for n in self.certificates or []]
            return out
        known = self.dns.get(params["name"], (3, []))
        if known is None:
            out.status_code = 500
            return out
        kind = {"A": (A, CNAME), "AAAA": (AAAA, CNAME)}[params["type"]]
        out.body = {"Status": known[0], "Answer": [{"type": t, "data": v} for t, v in known[1] if t in kind]}
        return out

    def live(self, *names):
        self.dns.update({n: (0, [(A, "192.0.2.9")]) for n in names})

    def abandoned(self, name, target):
        self.dns[name] = (3, [(CNAME, target + ".")])


@pytest.fixture()
def lab(tenant_admin_client, monkeypatch):
    from app import alerts  # imported here: each test has its own copy of the application
    from app.alerting import service
    from app.brand import discovery, subdomains
    net, sent = Net(), []
    monkeypatch.setattr(discovery, "client", lambda: nullcontext(net))
    monkeypatch.setattr(service, "emit", lambda db, **kw: sent.append((kw["event_type"], kw["data"])) or 1)
    monkeypatch.setattr(alerts, "send_subdomain_alert", lambda *a: None)
    monkeypatch.setattr(subdomains, "CERTIFICATE_PAUSE", 0)
    net.sent, net.client = sent, tenant_admin_client
    net.brand = net.client.post("/brands", json={
        "name": "Aurora", "official_domains": ["aurora.com.br"]}).json()["id"]

    def scan():
        sent.clear()
        r = net.client.post(f"/brands/{net.brand}/subdomains/scan")
        assert r.status_code == 200, r.text
        return r.json()
    net.scan = scan
    net.view = lambda: {s["host"]: s for s in net.client.get(f"/brands/{net.brand}/subdomains").json()["subdomains"]}
    return net


def test_the_first_search_records_and_the_next_ones_alert_what_is_new(lab):
    lab.certificates = ["*.aurora.com.br", "loja.aurora.com.br", "forgotten.aurora.com.br", "loja.aurora.com.br.evil.net",
                        "notaurora.com.br", "bob@aurora.com.br"]
    lab.live("loja.aurora.com.br")
    assert lab.scan() == {"subdomains": 1, "new_subdomains": 1, "abandoned": 0, "subdomain_search": "ok"}
    assert lab.sent == [] and set(lab.view()) == {"loja.aurora.com.br"} and lab.asked == ["%.aurora.com.br"]

    lab.certificates.append("app.aurora.com.br")
    lab.live("app.aurora.com.br")
    lab.scan()
    assert [(k, v["hosts"], v["domain"]) for k, v in lab.sent] == [
        ("subdomain.discovered", ["app.aurora.com.br"], "aurora.com.br")]
    lab.scan()
    assert lab.sent == []
    del lab.dns["app.aurora.com.br"]
    lab.scan()
    assert lab.sent == [] and lab.view()["app.aurora.com.br"]["state"] == "absent"
    # They are part of the domain and never change what is charged.
    assert lab.client.get("/organization/domains").json()["used"] == 1


def test_an_abandoned_subdomain_alerts_once_until_it_changes(lab):
    lab.certificates = ["promo.aurora.com.br", "intra.aurora.com.br"]
    lab.abandoned("promo.aurora.com.br", "aurora-promo.azurewebsites.net")
    lab.abandoned("intra.aurora.com.br", "gone.aurora.com.br")  # only the owner can create this one
    assert lab.scan()["abandoned"] == 1  # alerts already in the first search
    assert [(k, v["host"], v["points_to"]) for k, v in lab.sent] == [
        ("subdomain.abandoned", "promo.aurora.com.br", "aurora-promo.azurewebsites.net")]
    seen = lab.view()
    assert seen["promo.aurora.com.br"]["at_risk"] and not seen["intra.aurora.com.br"]["at_risk"]
    assert next(iter(seen)) == "promo.aurora.com.br"
    lab.scan()
    assert lab.sent == []

    lab.live("promo.aurora.com.br")
    assert lab.scan()["abandoned"] == 0 and not lab.view()["promo.aurora.com.br"]["at_risk"]
    lab.abandoned("promo.aurora.com.br", "other.example.net")
    lab.scan()
    assert len(lab.sent) == 1
    row = lab.view()["promo.aurora.com.br"]["id"]
    assert lab.client.patch(f"/surface/assets/{row}", json={"status": "ignored"}).status_code == 200
    lab.abandoned("promo.aurora.com.br", "third.example.net")
    assert lab.scan()["abandoned"] == 0 and lab.sent == []


def test_a_target_that_answers_is_not_abandoned(lab):
    lab.certificates = ["promo.aurora.com.br"]
    lab.abandoned("promo.aurora.com.br", "busy.example.net")
    lab.live("busy.example.net")
    assert lab.scan()["abandoned"] == 0 and lab.sent == []


def test_a_source_that_fails_changes_nothing_that_was_known(lab):
    lab.certificates = None
    lab.live("loja.aurora.com.br")
    assert lab.scan()["subdomain_search"] == "no_valid_answer" and lab.view() == {}
    lab.certificates = ["loja.aurora.com.br"]
    lab.scan()
    assert lab.sent == []  # the first complete search is this one
    before = lab.view()["loja.aurora.com.br"]
    lab.dns["loja.aurora.com.br"] = None
    assert lab.scan()["subdomain_search"] == "dns_incomplete"
    assert lab.view()["loja.aurora.com.br"] == before


def test_registered_subdomains_archive_and_other_customers(lab):
    from fastapi.testclient import TestClient
    from app.main import app
    lab.live("pix.aurora.com.br", "loja.aurora.com.br")
    lab.scan()
    lab.client.patch(f"/brands/{lab.brand}", json={"official_domains": ["aurora.com.br", "pix.aurora.com.br"]})
    lab.scan()
    assert lab.sent == [] and "pix.aurora.com.br" in lab.view()  # the customer itself registered it

    op = TestClient(app)
    op.post("/auth/login", json={"email": "op@plat.com", "password": _pw("Operator")})
    op.post("/tenants", json={"name": "Other", "admin_email": "admin@other.com", "admin_password": _pw("OtherAdmin")})
    other = TestClient(app)
    assert other.post("/auth/login", json={
        "email": "admin@other.com", "password": _pw("OtherAdmin")}).status_code == 200
    assert other.get(f"/brands/{lab.brand}/subdomains").status_code == 404
    assert other.post(f"/brands/{lab.brand}/subdomains/scan").status_code == 404
    lab.client.post(f"/brands/{lab.brand}/archive")
    assert lab.client.post(f"/brands/{lab.brand}/subdomains/scan").status_code == 422


# ---------- list of endings ----------
@pytest.fixture()
def endings(fresh_app, monkeypatch):
    from app.brand import public_suffix as current, suffix_updates
    from app.database import SessionLocal
    from app.models import PublicSuffixList, utcnow
    suffix_updates._state.update(digest=None, at=None)

    class Box:
        text = (Path(current.__file__).with_name("public_suffix_list.dat")).read_text(encoding="utf-8")
        calls = 0
        owner = staticmethod(lambda host: current.registered_domain(host))

        def download(self):
            self.calls += 1
            if self.text is None:
                raise OSError("offline")
            return self.text

        def run(self, later=timedelta(0)):
            with SessionLocal() as db:
                row = db.get(PublicSuffixList, 1)
                if row is not None and later:
                    row.next_check_at = utcnow() - timedelta(seconds=1)
                    db.commit()
            result = suffix_updates.update(SessionLocal)
            suffix_updates._state["at"] = None
            with SessionLocal() as db:
                suffix_updates.use_latest(db)
            return result
    box = Box()
    monkeypatch.setattr(suffix_updates, "download", box.download)
    yield box
    current.use(None)
    suffix_updates._state.update(digest=None, at=None)


def test_a_new_ending_works_without_a_new_version(endings):
    assert endings.owner("padaria.novosite.app") == "novosite.app"
    good = endings.text
    endings.text = good.replace("// ===END PRIVATE DOMAINS===", "novosite.app\n// ===END PRIVATE DOMAINS===")
    assert endings.run() == "updated"
    assert endings.owner("padaria.novosite.app") == "padaria.novosite.app"
    assert endings.run() == "current" and endings.calls == 1  # once a week

    newer = endings.text
    for bad in (None, "", "<html>blocked</html>", good[:len(good) // 2], good.replace("\ncom.br\n", "\n"),
                "\n".join(line for i, line in enumerate(newer.splitlines()) if i % 3 or line.startswith("//"))):
        endings.text = bad
        assert endings.run(later=timedelta(days=8)) == "failed"
        assert endings.owner("padaria.novosite.app") == "padaria.novosite.app"  # the last good list stays


def test_updates_can_be_turned_off(endings, monkeypatch):
    from app import config
    monkeypatch.setattr(config, "PUBLIC_SUFFIX_UPDATES", False)
    assert endings.run() == "off" and endings.calls == 0
    assert endings.owner("loja.aurora.com.br") == "aurora.com.br"


def test_migration_matches_the_model_and_is_idempotent(tmp_path, fresh_app):
    import sqlalchemy as sa
    from alembic.migration import MigrationContext
    from alembic.operations import Operations
    from app.database import Base
    path = Path(__file__).resolve().parents[1] / "migrations/versions/20270103_01_public_suffix.py"
    spec = importlib.util.spec_from_file_location("suffix_migration", path)
    migration = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(migration)
    assert migration.down_revision == "20270102_01_contract"
    table = Base.metadata.tables["public_suffix_list"]
    with sa.create_engine(f"sqlite:///{tmp_path / 'm.db'}").begin() as conn:
        migration.op = Operations(MigrationContext.configure(conn))
        migration.upgrade()
        migration.upgrade()
        assert {c["name"]: c["nullable"] for c in sa.inspect(conn).get_columns(table.name)} == {
            c.name: c.nullable for c in table.columns}


def test_the_bundled_list_is_complete():
    from app.brand import public_suffix
    assert {"com.br", "vercel.app", "*.ck", "!www.ck"} <= public_suffix.bundled()
