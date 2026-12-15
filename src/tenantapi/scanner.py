"""BOLA scanner: acts as tenant B against tenant A's objects and reports every way it gets through.

It needs three tokens (victim admin, victim viewer, attacker admin) and a client. Object ids come
from the victim's own list endpoints, so the scan works whether ids are sequential ints or UUIDs.
"""

from __future__ import annotations

import statistics
import time
import uuid
from dataclasses import dataclass
from typing import Any


@dataclass
class Finding:
    id: str
    title: str
    severity: str
    endpoint: str
    evidence: str


def _h(token: str, **extra: str) -> dict[str, str]:
    return {"authorization": f"Bearer {token}", **extra}


def _missing_like(sample: Any) -> Any:
    return 987654321 if isinstance(sample, int) else str(uuid.uuid4())


def scan(client, victim: str, victim_viewer: str, attacker: str, victim_tenant: str,
         timing_runs: int = 15) -> list[Finding]:
    out: list[Finding] = []
    v_inv = client.get("/invoices", headers=_h(victim)).json()
    v_proj = client.get("/projects", headers=_h(victim)).json()
    a_proj = client.get("/projects", headers=_h(attacker)).json()
    inv_id, proj_id, own_proj = v_inv[0]["id"], v_proj[0]["id"], a_proj[0]["id"]
    marker = v_inv[0]["customer_email"]
    missing = _missing_like(inv_id)

    def new_victim_invoice() -> Any:
        r = client.post("/invoices", headers=_h(victim),
                        json={"project_id": proj_id, "amount_cents": 100, "customer_email": "sacrificial@x.example"})
        return r.json()["id"]

    # 1. direct object access by id
    r = client.get(f"/invoices/{inv_id}", headers=_h(attacker))
    if r.status_code == 200:
        out.append(Finding("BOLA-READ", "Read another tenant's object by id", "critical", "GET /invoices/{id}",
                           f"tenant B read {marker}"))
    r = client.patch(f"/invoices/{inv_id}", headers=_h(attacker), json={"status": "void"})
    if r.status_code == 200:
        out.append(Finding("BOLA-WRITE", "Modify another tenant's object", "critical", "PATCH /invoices/{id}", r.text[:120]))
    sac = new_victim_invoice()
    r = client.delete(f"/invoices/{sac}", headers=_h(attacker))
    if r.status_code == 200:
        out.append(Finding("BOLA-DELETE", "Delete another tenant's object", "critical", "DELETE /invoices/{id}", r.text[:120]))

    # 2. nested route: own parent, foreign child
    r = client.get(f"/projects/{own_proj}/invoices/{inv_id}", headers=_h(attacker))
    if r.status_code == 200:
        out.append(Finding("BOLA-NESTED", "Child object reachable through the attacker's own parent", "critical",
                           "GET /projects/{pid}/invoices/{iid}", f"parent swap returned {marker}"))

    # 3. existence leak: foreign id vs id that doesn't exist must be indistinguishable
    for method, path in (("GET", "/invoices/{}"), ("PATCH", "/invoices/{}"), ("DELETE", "/invoices/{}")):
        kw = {"json": {"status": "void"}} if method == "PATCH" else {}
        foreign = client.request(method, path.format(inv_id), headers=_h(attacker), **kw)
        absent = client.request(method, path.format(missing), headers=_h(attacker), **kw)
        if (foreign.status_code, foreign.text) != (absent.status_code, absent.text) and foreign.status_code != 200:
            out.append(Finding("EXISTENCE-LEAK", "Foreign objects answer differently from missing ones", "medium",
                               f"{method} {path.format('{id}')}",
                               f"foreign → {foreign.status_code} {foreign.text[:40]!r}, missing → {absent.status_code} {absent.text[:40]!r}"))

    # 4. timing side channel on the same pair
    def med(i: Any) -> float:
        ts = []
        for _ in range(timing_runs):
            t0 = time.perf_counter()
            client.delete(f"/invoices/{i}", headers=_h(attacker))
            ts.append(time.perf_counter() - t0)
        return statistics.median(ts)

    keep = new_victim_invoice()
    t_foreign, t_missing = med(keep), med(missing)
    ratio = t_foreign / t_missing
    if ratio > 2.0:
        out.append(Finding("TIMING-LEAK", "Response time reveals whether a foreign id exists", "medium",
                           "DELETE /invoices/{id}", f"median {t_foreign * 1000:.1f} ms vs {t_missing * 1000:.1f} ms ({ratio:.1f}x)"))

    # 5. tenant chosen by the client
    r = client.get(f"/invoices?tenant_id={victim_tenant}", headers=_h(attacker))
    if r.status_code == 200 and marker in r.text:
        out.append(Finding("TENANT-PARAM", "Tenant selectable by query parameter", "critical", "GET /invoices?tenant_id=",
                           f"listed {marker}"))
    r = client.get("/projects", headers=_h(attacker, **{"x-tenant-id": victim_tenant}))
    if r.status_code == 200 and v_proj[0]["name"] in r.text:
        out.append(Finding("TENANT-HEADER", "Tenant selectable by request header", "critical", "GET /projects (X-Tenant-Id)",
                           f"listed {v_proj[0]['name']!r}"))

    # 6. mass assignment: move one of the attacker's own rows into the victim tenant
    mine = client.post("/invoices", headers=_h(attacker),
                       json={"project_id": own_proj, "amount_cents": 1, "customer_email": "planted@evil.example"}).json()
    client.patch(f"/invoices/{mine['id']}", headers=_h(attacker), json={"tenant_id": victim_tenant})
    if "planted@evil.example" in client.get("/invoices", headers=_h(victim)).text:
        out.append(Finding("MASS-ASSIGNMENT", "Ownership field writable: data planted in another tenant", "high",
                           "PATCH /invoices/{id}", "tenant_id accepted in the body"))

    # 7. reference to a foreign parent on create
    r = client.post("/invoices", headers=_h(attacker),
                    json={"project_id": proj_id, "amount_cents": 1, "customer_email": "x@evil.example"})
    if r.status_code == 201:
        out.append(Finding("FOREIGN-REFERENCE", "New object attached to another tenant's parent", "high", "POST /invoices",
                           f"project {proj_id} of tenant {victim_tenant} accepted"))

    # 8. role inside the tenant
    sac = new_victim_invoice()
    r = client.delete(f"/invoices/{sac}", headers=_h(victim_viewer))
    if r.status_code == 200:
        out.append(Finding("MISSING-ROLE-CHECK", "Read-only role can delete", "high", "DELETE /invoices/{id}", "viewer → 200"))
    return out
