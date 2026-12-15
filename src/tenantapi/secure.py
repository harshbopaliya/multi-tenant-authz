"""The same API with object-level authorization done right.

Layers (each one alone would stop most of B1-B8; together a single missed check can't leak):
  1. Tenant from the verified token only. No header / query / body can change it.        (B5, B7)
  2. Tenant-scoped sessions: a do_orm_execute hook adds `tenant_id = :tenant` to every ORM SELECT
     on tenant-owned tables, and a before_flush guard refuses to write a row of another tenant.
     A handler that forgets a filter still can't see or change foreign rows.                 (B1, B2, B6)
  3. One uniform 404 "not found" for missing *and* foreign objects, produced by the same code
     path with the same queries, so neither the status, the body nor the timing tells them apart. (B3, B4)
  4. Role checks per action inside the tenant (viewer < member < admin).                     (B8)
  5. Input models with extra="forbid" and no tenant/ownership fields (mass assignment).      (B6)
  6. Unguessable public UUIDs instead of sequential ids (defence in depth, not a control).
  7. Postgres row-level security (sql/rls.sql) as the last line, for raw SQL and other services.
"""

from __future__ import annotations

from fastapi import Depends, FastAPI, HTTPException
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import event, select
from sqlalchemy.orm import Session as OrmSession
from sqlalchemy.orm import with_loader_criteria

from .auth import Principal, principal
from .models import Invoice, Project, TenantOwned, make_db, seed

NOT_FOUND = HTTPException(404, "not found")  # one message for every "you can't have this"


class CrossTenantWrite(RuntimeError):
    pass


def install_tenant_guard(session_factory) -> None:
    @event.listens_for(session_factory, "do_orm_execute")
    def _scope(state):
        tenant = state.session.info.get("tenant")
        if tenant is None:
            raise RuntimeError("tenant-owned query outside a tenant scope")  # fail closed
        if state.is_select:
            state.statement = state.statement.options(
                with_loader_criteria(TenantOwned, lambda cls: cls.tenant_id == tenant, include_aliases=True))

    @event.listens_for(session_factory, "before_flush")
    def _guard(session, flush_context, instances):
        tenant = session.info.get("tenant")
        for obj in list(session.new) + list(session.dirty) + list(session.deleted):
            if isinstance(obj, TenantOwned) and obj.tenant_id != tenant:
                raise CrossTenantWrite(f"refusing to write {type(obj).__name__} of another tenant")


class InvoiceIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    project_id: str  # public id; resolved inside the caller's tenant
    amount_cents: int = Field(gt=0, lt=10**10)
    customer_email: str = Field(max_length=200)


class InvoicePatch(BaseModel):
    model_config = ConfigDict(extra="forbid")  # tenant_id, project_id, id … are simply not accepted
    amount_cents: int | None = Field(default=None, gt=0, lt=10**10)
    status: str | None = Field(default=None, pattern="^(draft|sent|paid|void)$")


def _out(i: Invoice, project_public_id: str) -> dict:
    return {"id": i.public_id, "project_id": project_public_id, "amount_cents": i.amount_cents,
            "customer_email": i.customer_email, "status": i.status}


def create_app(Session=None) -> FastAPI:
    if Session is None:
        _, Session = make_db()
        seed(Session)
    install_tenant_guard(Session)
    app = FastAPI(title="invoicer (secure)")

    def db(p: Principal = Depends(principal)):
        s: OrmSession = Session()
        s.info["tenant"] = p.tenant
        try:
            yield s
        finally:
            s.close()

    def need(p: Principal, action: str) -> None:
        if not p.can(action):
            raise HTTPException(403, f"role {p.role!r} cannot {action}")  # inside the tenant: honest 403

    def load_invoice(s: OrmSession, invoice_id: str, project_id: str | None = None) -> tuple[Invoice, str]:
        q = select(Invoice, Project.public_id).join(Project, Project.id == Invoice.project_id).where(
            Invoice.public_id == invoice_id)
        if project_id is not None:
            q = q.where(Project.public_id == project_id)  # the child must belong to that parent
        row = s.execute(q).first()  # scoped: foreign rows are invisible, exactly like missing ones
        if row is None:
            raise NOT_FOUND
        return row[0], row[1]

    @app.get("/invoices/{invoice_id}")
    def get_invoice(invoice_id: str, p: Principal = Depends(principal), s: OrmSession = Depends(db)):
        need(p, "read")
        return _out(*load_invoice(s, invoice_id))

    @app.get("/projects/{project_id}/invoices/{invoice_id}")
    def nested(project_id: str, invoice_id: str, p: Principal = Depends(principal), s: OrmSession = Depends(db)):
        need(p, "read")
        return _out(*load_invoice(s, invoice_id, project_id))

    @app.patch("/invoices/{invoice_id}")
    def patch_invoice(invoice_id: str, body: InvoicePatch, p: Principal = Depends(principal),
                      s: OrmSession = Depends(db)):
        inv, pid = load_invoice(s, invoice_id)  # existence check first: foreign → 404, never 403
        need(p, "write")
        for k, v in body.model_dump(exclude_none=True).items():
            setattr(inv, k, v)
        s.commit()
        return _out(inv, pid)

    @app.delete("/invoices/{invoice_id}")
    def delete_invoice(invoice_id: str, p: Principal = Depends(principal), s: OrmSession = Depends(db)):
        inv, _ = load_invoice(s, invoice_id)
        need(p, "delete")
        s.delete(inv)
        s.commit()
        return {"deleted": invoice_id}

    @app.get("/invoices")
    def list_invoices(p: Principal = Depends(principal), s: OrmSession = Depends(db)):
        need(p, "read")  # no tenant parameter exists; unknown query params are ignored
        rows = s.execute(select(Invoice, Project.public_id).join(Project, Project.id == Invoice.project_id))
        return [_out(i, pid) for i, pid in rows]

    @app.get("/projects")
    def list_projects(p: Principal = Depends(principal), s: OrmSession = Depends(db)):
        need(p, "read")
        return [{"id": x.public_id, "name": x.name} for x in s.scalars(select(Project))]

    @app.post("/invoices", status_code=201)
    def create_invoice(body: InvoiceIn, p: Principal = Depends(principal), s: OrmSession = Depends(db)):
        need(p, "write")
        proj = s.scalars(select(Project).where(Project.public_id == body.project_id)).first()
        if proj is None:
            raise HTTPException(404, "project not found")  # a foreign project is "not found" too
        inv = Invoice(tenant_id=p.tenant, project_id=proj.id, amount_cents=body.amount_cents,
                      customer_email=body.customer_email)
        s.add(inv)
        s.commit()
        return _out(inv, proj.public_id)

    return app


app = create_app()
