-- Idempotent, actor-attributed receipt imports into the append-only operations projection.
-- Requires 002_operational_console.sql and 005_receipt_artifact_reads.sql.
BEGIN;
SET ROLE vrx_control_owner;
CREATE TABLE vrx_control.receipt_imports (
 tenant_id text NOT NULL REFERENCES vrx_identity.tenants(tenant_id),
 receipt_id text NOT NULL CHECK(receipt_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'),
 receipt_digest text NOT NULL CHECK(receipt_digest ~ '^sha256:[0-9a-f]{64}$'),
 action_id text NOT NULL,
 action_version bigint NOT NULL CHECK(action_version=1),
 importer_principal_id text NOT NULL,
 imported_at timestamptz NOT NULL,
 PRIMARY KEY(tenant_id,receipt_id),
 UNIQUE(tenant_id,action_id,action_version),
 FOREIGN KEY(tenant_id,action_id,action_version) REFERENCES vrx_control.action_snapshots(tenant_id,action_id,version),
 FOREIGN KEY(tenant_id,importer_principal_id) REFERENCES vrx_identity.principals(tenant_id,principal_id)
);
ALTER TABLE vrx_control.receipt_imports ENABLE ROW LEVEL SECURITY;
ALTER TABLE vrx_control.receipt_imports FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON vrx_control.receipt_imports
 USING(tenant_id=current_setting('veraxiv.tenant_id',true))
 WITH CHECK(tenant_id=current_setting('veraxiv.tenant_id',true));
CREATE TRIGGER receipt_imports_immutable BEFORE UPDATE OR DELETE ON vrx_control.receipt_imports
 FOR EACH ROW EXECUTE FUNCTION vrx_control.reject_immutable_write();
GRANT SELECT,INSERT ON vrx_control.receipt_imports TO vrx_control_runtime;
REVOKE UPDATE,DELETE,TRUNCATE ON vrx_control.receipt_imports FROM vrx_control_runtime;
RESET ROLE;
COMMIT;
