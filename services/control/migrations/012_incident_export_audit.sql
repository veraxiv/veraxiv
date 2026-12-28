-- Append-only actor attribution for each tenant-scoped incident export.
-- Apply after 002_operational_console.sql as an offline migrator.
BEGIN;
SET ROLE vrx_control_owner;

CREATE TABLE vrx_control.incident_export_audit (
 tenant_id text NOT NULL REFERENCES vrx_identity.tenants(tenant_id),
 export_id uuid NOT NULL,
 incident_id text NOT NULL,
 incident_version bigint NOT NULL CHECK(incident_version>0),
 actor_principal_id text NOT NULL,
 manifest_digest text NOT NULL CHECK(manifest_digest ~ '^sha256:[0-9a-f]{64}$'),
 exported_at timestamptz NOT NULL,
 PRIMARY KEY(tenant_id,export_id),
 FOREIGN KEY(tenant_id,incident_id) REFERENCES vrx_control.incidents(tenant_id,incident_id),
 FOREIGN KEY(tenant_id,actor_principal_id) REFERENCES vrx_identity.principals(tenant_id,principal_id)
);
ALTER TABLE vrx_control.incident_export_audit ENABLE ROW LEVEL SECURITY;
ALTER TABLE vrx_control.incident_export_audit FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON vrx_control.incident_export_audit
 USING(tenant_id=current_setting('veraxiv.tenant_id',true))
 WITH CHECK(tenant_id=current_setting('veraxiv.tenant_id',true));
CREATE FUNCTION vrx_control.reject_incident_export_audit_mutation() RETURNS trigger
 LANGUAGE plpgsql SET search_path=pg_catalog AS $immutable$
BEGIN RAISE EXCEPTION 'incident export audit is append-only' USING ERRCODE='23514'; END $immutable$;
CREATE TRIGGER incident_export_audit_immutable BEFORE UPDATE OR DELETE ON vrx_control.incident_export_audit
 FOR EACH ROW EXECUTE FUNCTION vrx_control.reject_incident_export_audit_mutation();
REVOKE ALL ON FUNCTION vrx_control.reject_incident_export_audit_mutation() FROM PUBLIC,vrx_control_runtime;
GRANT SELECT,INSERT ON vrx_control.incident_export_audit TO vrx_control_runtime;
RESET ROLE;
COMMIT;
