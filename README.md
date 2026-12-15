# Multi-tenant API Authorization: finding and fixing BOLA

BOLA (Broken Object Level Authorization) is OWASP API Security #1. The user is authenticated, but
nothing checks that *this* object belongs to *this* user's tenant. This repo contains:

- **`src/tenantapi/vulnerable.py`:** an invoicing SaaS API with a correctly verified JWT, and eight
  authorization flaws (B1–B8).
- **`src/tenantapi/scanner.py`:** an automated BOLA scanner. It holds tokens for two tenants and
  attacks one from the other.
- **`src/tenantapi/secure.py`:** the same API with a layered fix. A single missed check in a handler
  can't leak data.
- **`sql/rls.sql`:** Postgres row-level security as the last line of defence.

## Scan results

```text
vulnerable: 10 findings                                  secure: 0 findings
  [critical] BOLA-READ          GET /invoices/{id}
  [critical] BOLA-NESTED        GET /projects/{pid}/invoices/{iid}   (own parent, foreign child)
  [medium]   EXISTENCE-LEAK     PATCH/DELETE: foreign → 403 "not your invoice", missing → 404
  [medium]   TIMING-LEAK        DELETE: 53 ms for a foreign id vs 16 ms for a missing one (3.3x)
  [critical] TENANT-PARAM       GET /invoices?tenant_id=acme
  [critical] TENANT-HEADER      GET /projects with X-Tenant-Id: acme
  [high]     MASS-ASSIGNMENT    PATCH {"tenant_id": "acme"} plants data in another tenant
  [high]     FOREIGN-REFERENCE  POST /invoices referencing another tenant's project
  [high]     MISSING-ROLE-CHECK a read-only viewer can DELETE
```

The secure app's zero-findings result isn't vacuous. The tests check that the owner can still
list, read, patch, create and delete; that a viewer can read but gets 403 on writes; and that the
scan runs with server exceptions raised, so a 500 can't pose as "blocked".

## The fix, in layers

| # | Control | Closes | Where |
|---|---|---|---|
| 1 | The tenant comes **only** from the verified JWT (`HS256` pinned, `iss`/`aud`/`exp` required). There is no tenant query parameter, header or body field. | B5, B7 | `auth.py` |
| 2 | **Tenant-scoped ORM sessions.** A `do_orm_execute` hook adds `tenant_id = :tenant` to *every* SELECT on tenant-owned tables, through `with_loader_criteria`. A `before_flush` guard refuses to write any row of another tenant. An unscoped session raises instead of returning everything. | B1, B2, B6 | `install_tenant_guard` |
| 3 | **One uniform `404 not found`** for missing *and* foreign objects. It is produced by the same scoped query, so status, body *and* SQL are identical (tested). The 403 is reserved for roles *inside* your own tenant. | B3, B4 | `load_invoice` |
| 4 | Nested resources are loaded with **both** ids in one query (`invoice.project_id = project.id AND project.public_id = :pid`). | B2 | `load_invoice` |
| 5 | Referenced parents are resolved inside the tenant scope on create, so a foreign project is "not found". | B2b | `create_invoice` |
| 6 | Input models use `extra="forbid"` and have no ownership fields: `tenant_id`, `project_id` and `id` → 422. | B6 | `InvoicePatch` |
| 7 | **RBAC per action:** viewer < member < admin. The object is checked first, then the role, so a foreign object still answers 404, never 403. | B8 | `need()` |
| 8 | Public UUIDs instead of sequential ids. This is defence in depth that stops enumeration; it is not an access control. | – | `models.py` |
| 9 | **Postgres RLS**: `FORCE ROW LEVEL SECURITY`, with policies on `current_setting('app.tenant_id')`. It fails closed when the setting is unset, and adds a composite foreign key so an invoice can't point at another tenant's project. | all, for raw SQL and other services | `sql/rls.sql` |

### Why layer 2 matters

Most real BOLA bugs come from a *new* endpoint whose author forgot a `WHERE` clause. With
scoped sessions, the tests show these hold:

- a bare `select(Invoice)` only returns the caller's rows
- `session.get(Invoice, <foreign pk>)` returns `None`
- setting `tenant_id` to another tenant raises `CrossTenantWrite` on commit

### The timing leak

The vulnerable `DELETE` ran an expensive permission check only for rows that exist. The fixed
handler has a single code path, so the scanner's timing ratio drops to about 1. The test asserts
this structurally rather than by timing: for a foreign id and a missing id, the handler executes
the **same SQL statements** and returns **identical bytes**. Asserting on timing would be flaky.

## Tech stack

- **Python 3.11+** (CI uses 3.12)
- **FastAPI** and **uvicorn**: the two APIs
- **SQLAlchemy 2.0**: ORM, with session events for tenant scoping
- **PyJWT**: token issuing and verification (HS256)
- **SQLite** in memory for the demo; **Postgres** for `sql/rls.sql`
- **pytest**, **httpx** and **ruff** for tests and lint
- **GitHub Actions**: runs `ruff check src tests` and `pytest -q`

## Project structure

```
src/tenantapi/
  auth.py         JWT issuing and verification; the tenant is taken only from the token
  models.py       Tenant, Project and Invoice models, the public-UUID ids, and the demo seed data
  vulnerable.py   the API with flaws B1–B8
  secure.py       the layered fix: tenant-scoped sessions, uniform 404s, RBAC, strict input models
  scanner.py      the BOLA scanner that runs against either app
sql/rls.sql       Postgres row-level security policies and composite foreign key
tests/test_authz.py   9 tests: scanner results, legitimate use, RBAC, mass assignment, identical 404s, token forgery, ORM guard
.github/workflows/ci.yml
```

## Run it

```bash
pip install -e ".[dev]"
pytest              # 9 tests: scanner vs both apps, legitimate use, RBAC, mass assignment, identical 404s,
                    # forged / alg=none tokens, ORM guard against forgotten filters and cross-tenant writes
uvicorn tenantapi.vulnerable:app --port 8050
uvicorn tenantapi.secure:app --port 8051
```

The apps use SQLite in memory so the demo is self-contained. The ORM scoping works the same on
Postgres. `rls.sql` is written for Postgres, but it wasn't run here: no Postgres instance was
available, because Docker wasn't running.

## Testing

The test suite needs no server, Docker or Postgres. It runs the scanner against both apps in
process, and the apps use in-memory SQLite. CI runs `ruff check src tests` and `pytest -q` on
Python 3.12.

## License

MIT, as declared in `pyproject.toml`.
