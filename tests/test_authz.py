import uuid

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import event, select

from tenantapi import secure, vulnerable
from tenantapi.auth import issue
from tenantapi.models import Invoice, make_db, seed
from tenantapi.scanner import scan
from tenantapi.secure import CrossTenantWrite, install_tenant_guard

TOK = {"victim": issue("alice", "acme", "admin"), "victim_viewer": issue("vera", "acme", "viewer"),
       "attacker": issue("mallory", "globex", "admin")}
EXPECTED_VULNS = {"BOLA-READ", "BOLA-NESTED", "EXISTENCE-LEAK", "TIMING-LEAK", "TENANT-PARAM", "TENANT-HEADER",
                  "MASS-ASSIGNMENT", "FOREIGN-REFERENCE", "MISSING-ROLE-CHECK"}


def h(name: str) -> dict:
    return {"authorization": f"Bearer {TOK[name]}"}


def test_scanner_finds_every_flaw_in_the_vulnerable_app():
    found = {f.id for f in scan(TestClient(vulnerable.create_app()), victim_tenant="acme", **TOK)}
    assert found >= EXPECTED_VULNS


def test_secure_app_scans_clean_without_server_errors():
    # raise_server_exceptions=True (default): a 500 would fail the test instead of looking "blocked"
    assert scan(TestClient(secure.create_app()), victim_tenant="acme", **TOK) == []


# ---- the secure app still does its job ---------------------------------------------------------------
@pytest.fixture
def api():
    return TestClient(secure.create_app())


def test_owner_can_use_their_data(api):
    invs = api.get("/invoices", headers=h("victim")).json()
    assert len(invs) == 1 and invs[0]["customer_email"] == "cfo@acme.example"
    iid, pid = invs[0]["id"], invs[0]["project_id"]
    uuid.UUID(iid)  # public ids are UUIDs, not sequential
    assert api.get(f"/invoices/{iid}", headers=h("victim")).status_code == 200
    assert api.get(f"/projects/{pid}/invoices/{iid}", headers=h("victim")).status_code == 200
    assert api.patch(f"/invoices/{iid}", headers=h("victim"), json={"status": "sent"}).json()["status"] == "sent"
    new = api.post("/invoices", headers=h("victim"), json={"project_id": pid, "amount_cents": 5, "customer_email": "a@b.c"})
    assert new.status_code == 201
    assert api.delete(f"/invoices/{new.json()['id']}", headers=h("victim")).status_code == 200


def test_roles_inside_the_tenant(api):
    iid = api.get("/invoices", headers=h("victim_viewer")).json()[0]["id"]
    assert api.get(f"/invoices/{iid}", headers=h("victim_viewer")).status_code == 200
    assert api.patch(f"/invoices/{iid}", headers=h("victim_viewer"), json={"status": "void"}).status_code == 403
    assert api.delete(f"/invoices/{iid}", headers=h("victim_viewer")).status_code == 403


def test_mass_assignment_fields_are_rejected(api):
    iid = api.get("/invoices", headers=h("attacker")).json()[0]["id"]
    for field in ("tenant_id", "project_id", "id"):
        r = api.patch(f"/invoices/{iid}", headers=h("attacker"), json={field: "acme"})
        assert r.status_code == 422, field


def test_foreign_and_missing_are_byte_identical_and_run_the_same_queries():
    engine, Session = make_db()
    seed(Session)
    client = TestClient(secure.create_app(Session))
    foreign = client.get("/invoices", headers=h("victim")).json()[0]["id"]
    statements = []
    event.listen(engine, "before_cursor_execute", lambda *a: statements.append(a[2]))

    def probe(i):
        statements.clear()
        r = client.delete(f"/invoices/{i}", headers=h("attacker"))
        return r.status_code, r.content, list(statements)

    a, b = probe(foreign), probe(str(uuid.uuid4()))
    assert a[0] == b[0] == 404 and a[1] == b[1]
    assert a[2] == b[2]  # identical SQL (only the bound id differs): no timing difference by construction


def test_unauthenticated_and_forged_tokens(api):
    assert api.get("/invoices").status_code == 401
    import jwt

    forged = jwt.encode({"sub": "x", "tid": "acme", "role": "admin", "exp": 9999999999,
                         "iss": "https://auth.invoicer.example", "aud": "invoicer-api"}, "wrong-key", algorithm="HS256")
    assert api.get("/invoices", headers={"authorization": f"Bearer {forged}"}).status_code == 401
    none_alg = jwt.encode({"sub": "x", "tid": "acme", "role": "admin"}, None, algorithm="none")
    assert api.get("/invoices", headers={"authorization": f"Bearer {none_alg}"}).status_code == 401


# ---- the ORM guard catches bugs a handler might introduce -------------------------------------------------
def test_guard_hides_foreign_rows_even_without_a_filter():
    _, Session = make_db()
    seed(Session)
    install_tenant_guard(Session)
    with Session() as s:
        s.info["tenant"] = "globex"
        rows = s.scalars(select(Invoice)).all()  # a handler that "forgot" WHERE tenant_id = ...
        assert {r.tenant_id for r in rows} == {"globex"}
        assert s.get(Invoice, 1) is None  # acme's invoice by primary key: invisible


def test_guard_refuses_cross_tenant_writes_and_unscoped_sessions():
    _, Session = make_db()
    seed(Session)
    install_tenant_guard(Session)
    with Session() as s:
        s.info["tenant"] = "globex"
        inv = s.scalars(select(Invoice)).one()
        inv.tenant_id = "acme"  # buggy handler moves a row
        with pytest.raises(CrossTenantWrite):
            s.commit()
    with Session() as s, pytest.raises(RuntimeError, match="outside a tenant scope"):
        s.scalars(select(Invoice)).all()
