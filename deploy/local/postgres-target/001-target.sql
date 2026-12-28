-- Disposable local example target. No control/runtime schema lives here.
CREATE ROLE vrx_target_runner LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS;
REVOKE ALL ON DATABASE veraxiv_disposable FROM PUBLIC;
GRANT CONNECT ON DATABASE veraxiv_disposable TO vrx_target_runner;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
CREATE SCHEMA app;
CREATE TABLE app.sessions(id integer PRIMARY KEY, tenant_id text NOT NULL, label text NOT NULL);
INSERT INTO app.sessions VALUES (1,'tenant-local','approved disposable row'),(2,'tenant-other','must remain'),(3,'tenant-local','must also remain');
GRANT USAGE ON SCHEMA app TO vrx_target_runner;
GRANT SELECT, DELETE ON app.sessions TO vrx_target_runner;
ALTER TABLE app.sessions ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.sessions FORCE ROW LEVEL SECURITY;
CREATE POLICY runner_tenant ON app.sessions TO vrx_target_runner USING (tenant_id='tenant-local');

-- Disposable scenario evidence: counts committed DELETE statements, including
-- a repeated DELETE that would match zero rows. The runner cannot edit/read it.
CREATE TABLE app.delete_audit(event_id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY, recorded_at timestamptz NOT NULL DEFAULT clock_timestamp());
CREATE FUNCTION app.record_delete_statement() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
BEGIN
  INSERT INTO app.delete_audit DEFAULT VALUES;
  RETURN NULL;
END;
$$;
REVOKE ALL ON FUNCTION app.record_delete_statement() FROM PUBLIC;
CREATE TRIGGER record_delete_statement AFTER DELETE ON app.sessions FOR EACH STATEMENT EXECUTE FUNCTION app.record_delete_statement();
