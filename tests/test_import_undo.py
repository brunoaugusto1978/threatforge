"""Undoing an import also corrects the dossiers shown in Credentials."""
from __future__ import annotations

from datetime import timedelta


def _import(admin, text):
    r = admin.post("/exposure/import", data={"parser": "combolist"},
                   files={"file": ("leak.txt", text.encode(), "text/plain")})
    assert r.status_code == 201, r.text
    return r.json()["id"]


def _undo(admin, batch_id):
    r = admin.delete(f"/exposure/ingests/{batch_id}")
    assert r.status_code == 200, r.text
    return r.json()


def _identities(admin):
    return {i["email"]: i for i in admin.get("/credentials/identities").json()}


def test_dossiers_of_the_import_are_removed(tenant_admin_client):
    admin = tenant_admin_client
    batch = _import(admin, "a@corp.example:Verao2026!x\nb@corp.example:Outono2026!y\n")
    assert set(_identities(admin)) == {"a@corp.example", "b@corp.example"}
    answer = _undo(admin, batch)
    assert (answer["removed"], answer["identities_removed"], answer["identities_updated"]) == (2, 2, 0)
    assert _identities(admin) == {} and admin.get("/exposure/findings").json() == []
    entry = next(a for a in admin.get("/audit").json() if a["action"] == "exposure.import_rollback")
    assert entry["detail"] == {"removed": 2, "identities_removed": 2, "identities_updated": 0}
    again = _undo(admin, batch)
    assert (again["removed"], again["identities_removed"]) == (0, 0)


def test_a_person_seen_in_another_import_is_counted_again(tenant_admin_client):
    from app.database import SessionLocal
    from app.models import CredentialIdentity, ExposureFinding
    admin = tenant_admin_client
    assert admin.post("/exposure/assets", json={"asset_type": "email", "label": "CEO", "value": "a@corp.example",
                                                "criticality": "critical"}).status_code == 201
    first = _import(admin, "a@corp.example:Verao2026!x\nc@corp.example:Inverno2026!w\n")
    before = _identities(admin)
    second = _import(admin, "A@corp.example:Outono2026!y\nb@corp.example:Verao2026!x\n")
    mixed = _identities(admin)["a@corp.example"]
    assert (mixed["leak_count"], mixed["unique_passwords"], mixed["reuse_count"]) == (2, 2, 1)
    with SessionLocal() as db:
        kept = db.query(ExposureFinding).filter_by(ingest_id=first).order_by(ExposureFinding.id).first()
        kept.risk_score, seen = 41, kept.last_seen - timedelta(days=3)
        kept.last_seen = seen
        db.query(CredentialIdentity).filter_by(email="a@corp.example").one().status = "reviewing"
        db.commit()
    answer = _undo(admin, second)
    assert (answer["removed"], answer["identities_removed"], answer["identities_updated"]) == (2, 1, 1)
    after = _identities(admin)
    assert set(after) == {"a@corp.example", "c@corp.example"} and after["c@corp.example"] == before["c@corp.example"]
    person = after["a@corp.example"]
    assert (person["leak_count"], person["unique_passwords"], person["reuse_count"]) == (1, 1, 0)
    assert person["max_risk"] == 41 and person["status"] == "reviewing"
    assert person["vip_asset_id"] and person["last_seen"][:10] == seen.isoformat()[:10]
    _undo(admin, first)
    assert _identities(admin) == {}


def test_leftovers_of_older_versions_go_but_other_tenants_are_not_touched(tenant_admin_client):
    from app.database import SessionLocal
    from app.models import CredentialIdentity, Tenant
    admin = tenant_admin_client
    keep = _import(admin, "kept@corp.example:Verao2026!x\n")
    batch = _import(admin, "a@corp.example:Outono2026!y\n")
    with SessionLocal() as db:
        mine = db.query(CredentialIdentity).first().tenant_id
        other = Tenant(name="Other", slug="other")
        db.add(other)
        db.flush()
        theirs = other.id
        for tenant_id in (mine, theirs):
            db.add(CredentialIdentity(tenant_id=tenant_id, identity_hash=f"{tenant_id:064d}",
                                      email="left@corp.example", domain="corp.example", leak_count=1))
        db.commit()
    assert "left@corp.example" in _identities(admin)
    assert _undo(admin, batch)["identities_removed"] == 2
    assert set(_identities(admin)) == {"kept@corp.example"} and keep != batch
    with SessionLocal() as db:
        assert [i.email for i in db.query(CredentialIdentity).filter_by(tenant_id=theirs)] == ["left@corp.example"]
