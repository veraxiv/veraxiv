-- Tenant-scoped append-only receipt log and signed checkpoints.
BEGIN;
CREATE ROLE vrx_log_owner NOLOGIN NOSUPERUSER NOBYPASSRLS;
CREATE SCHEMA vrx_log AUTHORIZATION vrx_log_owner;
REVOKE ALL ON SCHEMA vrx_log FROM PUBLIC;
GRANT USAGE ON SCHEMA vrx_log TO vrx_identity_runtime;
GRANT USAGE ON SCHEMA vrx_identity TO vrx_log_owner;
GRANT REFERENCES ON vrx_identity.tenants TO vrx_log_owner;

SET ROLE vrx_log_owner;
CREATE TABLE vrx_log.logs (
 tenant_id text NOT NULL REFERENCES vrx_identity.tenants(tenant_id),
 log_id text NOT NULL CHECK(log_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'),
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(tenant_id,log_id)
);
CREATE TABLE vrx_log.entries (
 tenant_id text NOT NULL REFERENCES vrx_identity.tenants(tenant_id),
 log_id text NOT NULL CHECK(log_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'),
 tree_size bigint NOT NULL CHECK(tree_size>0),
 receipt_id text NOT NULL CHECK(receipt_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'),
 receipt_digest text NOT NULL CHECK(receipt_digest ~ '^sha256:[0-9a-f]{64}$'),
 envelope bytea NOT NULL CHECK(octet_length(envelope)>0 AND octet_length(envelope)<=1048576),
 leaf_hash text NOT NULL CHECK(leaf_hash ~ '^sha256:[0-9a-f]{64}$'),
 appended_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(tenant_id,log_id,tree_size),
 FOREIGN KEY(tenant_id,log_id) REFERENCES vrx_log.logs(tenant_id,log_id),
 UNIQUE(tenant_id,log_id,receipt_id)
);
CREATE TABLE vrx_log.checkpoints (
 tenant_id text NOT NULL,
 log_id text NOT NULL,
 tree_size bigint NOT NULL CHECK(tree_size>=0),
 root_hash text NOT NULL CHECK(root_hash ~ '^sha256:[0-9a-f]{64}$'),
 envelope bytea NOT NULL CHECK(octet_length(envelope)>0 AND octet_length(envelope)<=1048576),
 PRIMARY KEY(tenant_id,log_id,tree_size),
 FOREIGN KEY(tenant_id,log_id) REFERENCES vrx_log.logs(tenant_id,log_id)
);
CREATE FUNCTION vrx_log.reject_mutation() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $guard$
BEGIN RAISE EXCEPTION 'transparency log is append-only' USING ERRCODE='23514'; END $guard$;
CREATE TRIGGER entries_append_only BEFORE UPDATE OR DELETE ON vrx_log.entries FOR EACH ROW EXECUTE FUNCTION vrx_log.reject_mutation();
CREATE TRIGGER checkpoints_append_only BEFORE UPDATE OR DELETE ON vrx_log.checkpoints FOR EACH ROW EXECUTE FUNCTION vrx_log.reject_mutation();
CREATE TRIGGER logs_append_only BEFORE UPDATE OR DELETE ON vrx_log.logs FOR EACH ROW EXECUTE FUNCTION vrx_log.reject_mutation();
ALTER TABLE vrx_log.logs ENABLE ROW LEVEL SECURITY;
ALTER TABLE vrx_log.logs FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation_logs ON vrx_log.logs
 USING(tenant_id=current_setting('veraxiv.tenant_id',true))
 WITH CHECK(tenant_id=current_setting('veraxiv.tenant_id',true));
ALTER TABLE vrx_log.entries ENABLE ROW LEVEL SECURITY;
ALTER TABLE vrx_log.entries FORCE ROW LEVEL SECURITY;
ALTER TABLE vrx_log.checkpoints ENABLE ROW LEVEL SECURITY;
ALTER TABLE vrx_log.checkpoints FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation_entries ON vrx_log.entries
 USING(tenant_id=current_setting('veraxiv.tenant_id',true))
 WITH CHECK(tenant_id=current_setting('veraxiv.tenant_id',true));
CREATE POLICY tenant_isolation_checkpoints ON vrx_log.checkpoints
 USING(tenant_id=current_setting('veraxiv.tenant_id',true))
 WITH CHECK(tenant_id=current_setting('veraxiv.tenant_id',true));
GRANT SELECT,INSERT ON vrx_log.logs,vrx_log.entries,vrx_log.checkpoints TO vrx_identity_runtime;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA vrx_log FROM PUBLIC,vrx_identity_runtime;
RESET ROLE;
COMMIT;
