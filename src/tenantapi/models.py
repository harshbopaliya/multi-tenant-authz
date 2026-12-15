"""Shared schema for both apps: a small invoicing SaaS. Every business row belongs to a tenant."""

from __future__ import annotations

import uuid

from sqlalchemy import ForeignKey, Integer, String, create_engine, event
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, sessionmaker
from sqlalchemy.pool import StaticPool


class Base(DeclarativeBase):
    pass


class TenantOwned:
    """Marker mixin: rows the secure app scopes to the caller's tenant automatically."""

    tenant_id: Mapped[str] = mapped_column(String(40), index=True)


def _uuid() -> str:
    return str(uuid.uuid4())


class Tenant(Base):
    __tablename__ = "tenants"
    id: Mapped[str] = mapped_column(String(40), primary_key=True)
    name: Mapped[str] = mapped_column(String(100))


class Project(TenantOwned, Base):
    __tablename__ = "projects"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)  # internal, sequential
    public_id: Mapped[str] = mapped_column(String(36), unique=True, default=_uuid)  # what the secure API exposes
    name: Mapped[str] = mapped_column(String(200))


class Invoice(TenantOwned, Base):
    __tablename__ = "invoices"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    public_id: Mapped[str] = mapped_column(String(36), unique=True, default=_uuid)
    project_id: Mapped[int] = mapped_column(ForeignKey("projects.id"))
    amount_cents: Mapped[int] = mapped_column(Integer)
    customer_email: Mapped[str] = mapped_column(String(200))
    status: Mapped[str] = mapped_column(String(20), default="draft")


def make_db(url: str = "sqlite://"):
    """Returns (engine, Session factory). Default: in-memory SQLite shared across threads."""
    kw = {"connect_args": {"check_same_thread": False}, "poolclass": StaticPool} if url.startswith("sqlite") else {}
    engine = create_engine(url, **kw)
    if url.startswith("sqlite"):
        event.listen(engine, "connect", lambda c, _: c.execute("PRAGMA foreign_keys=ON"))
    Base.metadata.create_all(engine)
    return engine, sessionmaker(engine, expire_on_commit=False)


def seed(Session) -> dict:
    """Two tenants, each with a project and an invoice. Returns the created ids."""
    with Session() as s:
        s.add_all([Tenant(id="acme", name="Acme"), Tenant(id="globex", name="Globex")])
        pa, pg = Project(tenant_id="acme", name="Acme site"), Project(tenant_id="globex", name="Globex app")
        s.add_all([pa, pg])
        s.flush()
        ia = Invoice(tenant_id="acme", project_id=pa.id, amount_cents=120_000, customer_email="cfo@acme.example")
        ig = Invoice(tenant_id="globex", project_id=pg.id, amount_cents=990_000, customer_email="ceo@globex.example")
        s.add_all([ia, ig])
        s.commit()
        return {"acme": {"project": pa, "invoice": ia}, "globex": {"project": pg, "invoice": ig}}
