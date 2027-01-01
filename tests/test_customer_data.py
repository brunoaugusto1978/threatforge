"""Export and deletion of one customer. The rules stand in for the private package."""
from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import zipfile
from datetime import timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest

from tests.test_collection_routes import _pw


class Rules:
    """Exports every table of the customer, without ``hashed_password``."""

    @staticmethod
    def plan(tables):
        return {name: {"columns": [c for c in columns if c not in ("hashed_password", "sealed")],
                       "through": ("observable_id", "observables") if name == "enrichments" else None}
                for name, columns in tables.items()
                if "tenant_id" in columns or name in ("tenants", "enrichments")}

    @staticmethod
    def clean(value):
        return {k: v for k, v in value.items() if k != "password"} if isinstance(value, dict) else value

    file_name = staticmethod(lambda slug, now: f"{slug}.zip")
    readme = staticmethod(lambda name, now, missing: f"{name} {missing}")
    confirmed = staticmethod(lambda name, typed: name == typed)
    delete_after = staticmethod(lambda now: now + timedelta(days=30))
    receipt = staticmethod(lambda usage, records, files: {"records": records, "files": files})


@pytest.fixture()
def lab(tenant_admin_client, monkeypatch):
    from fastapi.testclient import TestClient
    from app import config, enterprise_adapter
    from app.database import SessionLocal
    from app.main import app
    monkeypatch.setattr(config, "EDITION", "enterprise")
    box = SimpleNamespace(package=SimpleNamespace(customer_data=Rules), db=SessionLocal, op=TestClient(app))
    monkeypatch.setattr(enterprise_adapter, "load_saas", lambda: box.package)
    monkeypatch.setattr(enterprise_adapter, "get_enterprise_status", lambda: {
        "available": True, "valid": True, "reason": None, "limits": {}, "features": ["feeds.realtime"]})
    login = lambda c, mail, pw: c.post("/auth/login", json={"email": mail, "password": pw}).status_code  # noqa: E731
    assert login(box.op, "op@plat.com", _pw("Operator")) == 200
    box.login = lambda c, name: login(c, f"{name}@test.com", _pw("Customer"))

    def customer(name):
        r = box.op.post("/tenants", json={"name": name, "admin_email": f"{name}@test.com",
                                          "admin_password": _pw("Customer"), "domains": [f"{name}.example"]})
        assert r.status_code == 201, r.text
        client = TestClient(app)
        assert box.login(client, name) == 200
        client.id = r.json()["id"]
        _fill(box, client, name)
        return client
    box.a, box.b = customer("aurora"), customer("boreal")
    return box


def _fill(box, client, name):
    """Something in each kind of table, with the ones that refuse the deletion of their parent."""
    from app.models import (AlertOutbox, CollectionConnection, CollectionEvent, CollectionSource,
                            CollectionSourceTestRequest, Enrichment, IntegrationConnection, IntegrationSync, Observable,
                            PhishingAnalysis, SurfaceAsset, TakedownRequest, TenantAlertChannel)
    assert client.post("/observables", json={"type": "domain", "value": f"bad-{name}.example"}).status_code == 201
    case = client.post("/cases", json={"title": f"Case {name}"})
    assert case.status_code == 201, case.text
    case = case.json()["id"]
    sent = client.post(f"/cases/{case}/evidence", files={"file": ("../note.txt", f"secret of {name}".encode(), "text/plain")})
    assert sent.status_code == 201, sent.text
    tid = client.id
    with box.db() as db:
        def add(row):
            db.add(row)
            db.flush()
            return row
        obs = db.query(Observable).filter_by(tenant_id=tid).one()
        add(Enrichment(observable_id=obs.id, source=f"src-{name}", data={"password": "leaked", "kept": 1}))
        bot = add(CollectionConnection(tenant_id=tid, provider="telegram", name="bot", status="active"))
        source = add(CollectionSource(tenant_id=tid, connection_id=bot.id, provider="telegram", source_ref="1"))
        add(CollectionEvent(tenant_id=tid, source_id=source.id, provider="telegram", case_id=case))
        add(CollectionSourceTestRequest(tenant_id=tid, connection_id=bot.id, source_id=source.id,
                                        provider="telegram", nonce_hash=name))
        channel = add(TenantAlertChannel(tenant_id=tid, name="hook", channel_type="webhook"))
        add(AlertOutbox(tenant_id=tid, alert_channel_id=channel.id, template="x", dedup_key=name))
        link = add(IntegrationConnection(tenant_id=tid, name="fake", config_json={}))
        add(IntegrationSync(connection_id=link.id, tenant_id=tid, secret_refs={}, progress={}, cursor=0, failures=0,
                            result={}))
        page = add(PhishingAnalysis(tenant_id=tid, brand_name=name, url="https://x.example/", host="x.example",
                                    verdict="phishing_likely", case_id=case))
        add(TakedownRequest(tenant_id=tid, analysis_id=page.id, url=page.url, host=page.host, status="notified"))
        parent = add(SurfaceAsset(tenant_id=tid, asset_type="subdomain", value=name, value_hash=name, dedup_key=name))
        add(SurfaceAsset(tenant_id=tid, asset_type="ip", value="192.0.2.1", value_hash="1", dedup_key=f"ip-{name}",
                         parent_id=parent.id))
        db.commit()


def _count(box, tid):
    from sqlalchemy import func, select
    from app.database import Base
    with box.db() as db:
        return {t.name: db.scalar(select(func.count()).select_from(t).where(t.c.tenant_id == tid))
                for t in Base.metadata.sorted_tables if "tenant_id" in t.columns and t.name != "tenant_deletion"}


def _files(box, tid):
    from app import evidence_store
    folder = evidence_store._base_dir() / str(tid)
    return [p for p in folder.rglob("*") if p.is_file()] if folder.exists() else []


def _due(box, tid):
    from app.models import TenantDeletion, utcnow
    with box.db() as db:
        db.get(TenantDeletion, tid).delete_after = utcnow() - timedelta(seconds=1)
        db.commit()


def test_export_has_everything_of_one_customer_only(lab):
    r = lab.op.get(f"/tenants/{lab.a.id}/export")
    assert r.status_code == 200 and 'filename="aurora.zip"' in r.headers["content-disposition"]
    with zipfile.ZipFile(io.BytesIO(r.content)) as archive:
        assert archive.testzip() is None
        names = archive.namelist()
        text = {n: archive.read(n) for n in names}
    manifest = json.loads(text["manifest.json"])
    for name, info in manifest["files"].items():
        assert hashlib.sha256(text[name]).hexdigest() == info["sha256"] and len(text[name]) == info["bytes"]
    for name, rows in _count(lab, lab.a.id).items():
        if name == "audit_logs":  # the export itself is recorded after it
            rows -= 1
        assert manifest["files"][f"data/{name}.json"]["records"] == rows == len(json.loads(text[f"data/{name}.json"]))
    assert json.loads(text["data/enrichments.json"])[0]["data"] == {"kept": 1}
    evidence = [n for n in names if n.startswith("evidence/")]
    assert len(evidence) == 1 and ".." not in evidence[0] and text[evidence[0]] == b"secret of aurora"
    everything = b"".join(text.values())
    assert b"boreal" not in everything and b"$argon2" not in everything and b"leaked" not in everything


def test_only_the_platform_administrator_and_only_with_the_package(lab):
    path = f"/tenants/{lab.a.id}"
    assert lab.a.get(f"{path}/export").status_code == 403
    assert lab.a.post(f"{path}/deletion", json={"confirm_name": "aurora"}).status_code == 403
    assert lab.a.delete(f"{path}/deletion").status_code == 403 and lab.a.get("/deletions").status_code == 403
    assert lab.op.get("/tenants/9999/export").status_code == 404
    lab.package = None
    assert lab.op.get(f"{path}/export").status_code == 402
    assert lab.op.post(f"{path}/deletion", json={"confirm_name": "aurora"}).status_code == 402
    assert lab.a.get("/brands").status_code == 200


def test_deletion_ends_the_access_now_and_can_be_canceled(lab):
    from app import customer_data
    path = f"/tenants/{lab.a.id}"
    assert lab.op.post(f"{path}/deletion", json={"confirm_name": "boreal"}).status_code == 422
    assert lab.a.get("/brands").status_code == 200
    asked = lab.op.post(f"{path}/deletion", json={"confirm_name": "aurora"})
    assert asked.status_code == 200, asked.text
    assert lab.a.get("/brands").status_code == 403 and lab.b.get("/brands").status_code == 200
    assert lab.op.post(f"{path}/deletion", json={"confirm_name": "aurora"}).status_code == 409
    assert lab.op.patch(path, params={"status": "active"}).status_code == 409
    listed = {t["id"]: t["delete_after"] for t in lab.op.get("/tenants").json()}
    assert listed[lab.a.id] and listed[lab.b.id] is None
    assert lab.op.get(f"{path}/export").status_code == 200  # still possible while it waits

    before = _count(lab, lab.a.id)
    assert customer_data.purge_due(lab.db) == {"deleted": 0, "failed": 0}  # not yet
    assert _count(lab, lab.a.id) == before

    back = lab.op.delete(f"{path}/deletion")
    assert back.status_code == 200 and back.json()["status"] == "active" and back.json()["delete_after"] is None
    assert lab.a.get("/brands").status_code == 200
    assert lab.op.delete(f"{path}/deletion").status_code == 404
    actions = {e["action"] for e in lab.a.get("/audit").json()}
    assert {"tenant.deletion_requested", "tenant.deletion_canceled", "tenant.export"} <= actions


def test_a_suspended_customer_stays_suspended_after_the_cancel(lab):
    path = f"/tenants/{lab.a.id}"
    lab.op.patch(path, params={"status": "suspended"})
    lab.op.post(f"{path}/deletion", json={"confirm_name": "aurora"})
    assert lab.op.delete(f"{path}/deletion").json()["status"] == "suspended"


def test_nothing_of_the_customer_stays_and_the_others_are_untouched(lab):
    from app import customer_data
    others, records = _count(lab, lab.b.id), sum(_count(lab, lab.a.id).values())
    assert all(others[t] for t in ("collection_event", "alert_outbox", "collection_source_test_request", "case_evidence"))
    lab.op.post(f"/tenants/{lab.a.id}/deletion", json={"confirm_name": "aurora"})
    _due(lab, lab.a.id)
    assert customer_data.purge_due(lab.db) == {"deleted": 1, "failed": 0}
    assert not any(_count(lab, lab.a.id).values()) and _files(lab, lab.a.id) == []
    assert _count(lab, lab.b.id) == others and len(_files(lab, lab.b.id)) == 1
    assert lab.a.id not in [t["id"] for t in lab.op.get("/tenants").json()]
    assert lab.a.get("/brands").status_code in (401, 403) and lab.login(lab.a, "aurora") == 401
    from app.models import Enrichment
    with lab.db() as db:
        assert [e.source for e in db.query(Enrichment)] == ["src-boreal"]
    proof = lab.op.get("/deletions").json()[0]
    assert proof["status"] == "done" and proof["purged_at"] and proof["requested_by"]
    assert proof["receipt"] == {"records": records + 1, "files": 1}  # the request was also recorded
    assert customer_data.purge_due(lab.db) == {"deleted": 0, "failed": 0}


def test_all_or_nothing_when_something_fails(lab, monkeypatch):
    from app import customer_data, evidence_store
    lab.op.post(f"/tenants/{lab.a.id}/deletion", json={"confirm_name": "aurora"})
    _due(lab, lab.a.id)
    before = _count(lab, lab.a.id)
    # A service without the evidence folder must not say that the files were deleted.
    with monkeypatch.context() as away:
        away.setattr(evidence_store, "exists", lambda key: False)
        assert customer_data.purge_due(lab.db) == {"deleted": 0, "failed": 1}
    assert _count(lab, lab.a.id) == before and len(_files(lab, lab.a.id)) == 1

    def busy(tenant_id):
        raise OSError("busy")
    with monkeypatch.context() as away:
        away.setattr(evidence_store, "delete_tenant", busy)
        assert customer_data.purge_due(lab.db) == {"deleted": 0, "failed": 1}
    assert lab.op.get("/deletions").json()[0]["status"] == "files"
    assert customer_data.purge_due(lab.db) == {"deleted": 1, "failed": 0}  # the files go in the next try
    assert _files(lab, lab.a.id) == []


def test_migration_matches_the_model_and_is_idempotent(tmp_path, fresh_app):
    import sqlalchemy as sa
    from alembic.migration import MigrationContext
    from alembic.operations import Operations
    from app.database import Base
    path = Path(__file__).resolve().parents[1] / "migrations/versions/20270104_01_tenant_deletion.py"
    spec = importlib.util.spec_from_file_location("deletion_migration", path)
    migration = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(migration)
    assert migration.down_revision == "20270103_01_suffix"
    table = Base.metadata.tables["tenant_deletion"]
    with sa.create_engine(f"sqlite:///{tmp_path / 'm.db'}").begin() as conn:
        migration.op = Operations(MigrationContext.configure(conn))
        migration.upgrade()
        migration.upgrade()
        assert {c["name"]: c["nullable"] for c in sa.inspect(conn).get_columns(table.name)} == {
            c.name: c.nullable for c in table.columns}
