-- Postgres row-level security: the database itself refuses cross-tenant rows, even for raw SQL,
-- a reporting job, or an application bug that bypasses the ORM scope. The app sets the tenant
-- per transaction:   SET LOCAL app.tenant_id = 'acme';
-- The application role must NOT own the tables (owners bypass RLS) and must not be BYPASSRLS.

ALTER TABLE projects ENABLE ROW LEVEL SECURITY;
ALTER TABLE projects FORCE ROW LEVEL SECURITY;
ALTER TABLE invoices ENABLE ROW LEVEL SECURITY;
ALTER TABLE invoices FORCE ROW LEVEL SECURITY;

-- current_setting(..., true) returns NULL when unset → no rows match: fail closed.
CREATE POLICY tenant_isolation ON projects
  USING (tenant_id = current_setting('app.tenant_id', true))
  WITH CHECK (tenant_id = current_setting('app.tenant_id', true));

CREATE POLICY tenant_isolation ON invoices
  USING (tenant_id = current_setting('app.tenant_id', true))
  WITH CHECK (tenant_id = current_setting('app.tenant_id', true));

-- Composite FK so an invoice can only reference a project of the same tenant.
ALTER TABLE projects ADD CONSTRAINT projects_tenant_id_id_key UNIQUE (tenant_id, id);
ALTER TABLE invoices ADD CONSTRAINT invoices_project_same_tenant
  FOREIGN KEY (tenant_id, project_id) REFERENCES projects (tenant_id, id);
