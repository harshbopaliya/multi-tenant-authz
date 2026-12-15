"""VULNERABLE BY DESIGN. Authentication is fine (the JWT is verified). *Authorization* is the problem:
the classic BOLA patterns, numbered B1-B8 to match the README and the scanner."""

from __future__ import annotations

import hashlib

from fastapi import Depends, FastAPI, Header, HTTPException
from pydantic import BaseModel

from .auth import Principal, principal
from .models import Invoice, Project, make_db, seed


class InvoiceIn(BaseModel):
    project_id: int
    amount_cents: int
    customer_email: str


class InvoicePatch(BaseModel):
    model_config = {"extra": "allow"}  # B6 mass assignment: any column can be set, tenant_id included


def _out(i: Invoice) -> dict:
    return {"id": i.id, "tenant_id": i.tenant_id, "project_id": i.project_id, "amount_cents": i.amount_cents,
            "customer_email": i.customer_email, "status": i.status}


def _expensive_permission_check(p: Principal) -> None:
    hashlib.pbkdf2_hmac("sha256", p.user.encode(), b"salt", 20_000)  # e.g. a policy-engine call


def create_app(Session=None) -> FastAPI:
    if Session is None:
        _, Session = make_db()
        seed(Session)
    app = FastAPI(title="invoicer (vulnerable)")

    def tenant_of(p: Principal = Depends(principal), x_tenant_id: str | None = Header(default=None)) -> str:
        return x_tenant_id or p.tenant  # B7 trust boundary: a client header overrides the token's tenant

    @app.get("/invoices/{invoice_id}")
    def get_invoice(invoice_id: int, p: Principal = Depends(principal)):
        with Session() as s:
            inv = s.get(Invoice, invoice_id)  # B1 BOLA: fetched by id only, sequential ids
            if inv is None:
                raise HTTPException(404, "invoice not found")
            return _out(inv)

    @app.patch("/invoices/{invoice_id}")
    def patch_invoice(invoice_id: int, body: InvoicePatch, p: Principal = Depends(principal)):
        with Session() as s:
            inv = s.get(Invoice, invoice_id)
            if inv is None:
                raise HTTPException(404, "invoice not found")
            if inv.tenant_id != p.tenant:
                raise HTTPException(403, "not your invoice")  # B3 existence leak: 403 ≠ 404
            for k, v in body.model_extra.items():
                setattr(inv, k, v)  # B6: tenant_id can be rewritten → move rows into another tenant
            s.commit()
            return _out(inv)

    @app.delete("/invoices/{invoice_id}")
    def delete_invoice(invoice_id: int, p: Principal = Depends(principal)):
        with Session() as s:
            inv = s.get(Invoice, invoice_id)
            if inv is None:
                raise HTTPException(404, "invoice not found")  # fast path
            _expensive_permission_check(p)  # B4 timing: only existing rows pay for the check
            if inv.tenant_id != p.tenant:
                raise HTTPException(403, "not your invoice")  # B3
            # B8 no role check: a read-only viewer can delete
            s.delete(inv)
            s.commit()
            return {"deleted": invoice_id}

    @app.get("/invoices")
    def list_invoices(tenant_id: str | None = None, p: Principal = Depends(principal)):
        tid = tenant_id or p.tenant  # B5 cross-tenant listing via a query parameter
        with Session() as s:
            return [_out(i) for i in s.query(Invoice).filter(Invoice.tenant_id == tid)]

    @app.get("/projects")
    def list_projects(tid: str = Depends(tenant_of)):
        with Session() as s:
            return [{"id": x.id, "name": x.name} for x in s.query(Project).filter(Project.tenant_id == tid)]

    @app.get("/projects/{project_id}/invoices/{invoice_id}")
    def nested(project_id: int, invoice_id: int, p: Principal = Depends(principal)):
        with Session() as s:
            proj = s.get(Project, project_id)
            if proj is None or proj.tenant_id != p.tenant:
                raise HTTPException(404, "project not found")
            inv = s.get(Invoice, invoice_id)  # B2 parent checked, child not: any invoice via your project
            if inv is None:
                raise HTTPException(404, "invoice not found")
            return _out(inv)

    @app.post("/invoices", status_code=201)
    def create_invoice(body: InvoiceIn, p: Principal = Depends(principal)):
        with Session() as s:
            # B2b the referenced project is never checked: attach invoices to another tenant's project
            inv = Invoice(tenant_id=p.tenant, project_id=body.project_id, amount_cents=body.amount_cents,
                          customer_email=body.customer_email)
            s.add(inv)
            s.commit()
            return _out(inv)

    return app


app = create_app()
