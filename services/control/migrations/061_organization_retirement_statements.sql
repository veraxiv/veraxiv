-- Human retirement attestation is native-only; directory/evidence are retained.
BEGIN;
SET ROLE vrx_identity_human_auth_owner;
ALTER TABLE vrx_control.identity_admin_token_uses DROP CONSTRAINT identity_admin_token_uses_operation_check;
ALTER TABLE vrx_control.identity_admin_token_uses ADD CONSTRAINT identity_admin_token_uses_operation_check CHECK(operation IN ('enroll','revoke','retire-organization'));
RESET ROLE;
SET ROLE vrx_identity_owner;
CREATE TABLE vrx_identity.organization_retirement_statements (
 tenant_id text NOT NULL,event_id text NOT NULL,organization_id text NOT NULL,
 request_digest text NOT NULL CHECK(request_digest ~ '^sha256:[0-9a-f]{64}$'),
 witness_digest text NOT NULL CHECK(witness_digest ~ '^sha256:[0-9a-f]{64}$'),
 witness jsonb NOT NULL CHECK(jsonb_typeof(witness)='object'),created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(tenant_id,event_id),FOREIGN KEY(tenant_id,event_id) REFERENCES vrx_identity.identity_events(tenant_id,event_id),
 FOREIGN KEY(tenant_id,organization_id) REFERENCES vrx_identity.organizations(tenant_id,organization_id)
);
ALTER TABLE vrx_identity.organization_retirement_statements ENABLE ROW LEVEL SECURITY;
ALTER TABLE vrx_identity.organization_retirement_statements FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON vrx_identity.organization_retirement_statements USING(tenant_id=current_setting('veraxiv.tenant_id',true)) WITH CHECK(tenant_id=current_setting('veraxiv.tenant_id',true));
CREATE FUNCTION vrx_identity.retain_organization_retirement() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $$ BEGIN RAISE EXCEPTION 'organization retirement statement is retained'; END $$;
CREATE TRIGGER immutable_retirement_statement BEFORE UPDATE OR DELETE ON vrx_identity.organization_retirement_statements FOR EACH ROW EXECUTE FUNCTION vrx_identity.retain_organization_retirement();
REVOKE ALL ON FUNCTION vrx_identity.retain_organization_retirement() FROM PUBLIC;
REVOKE ALL ON vrx_identity.organization_retirement_statements FROM PUBLIC,vrx_identity_runtime,vrx_control_runtime;
GRANT SELECT,INSERT ON vrx_identity.organization_retirement_statements TO vrx_identity_admin;
RESET ROLE;
COMMIT;

BEGIN;
GRANT CREATE ON SCHEMA vrx_control TO vrx_control_auth_owner;
SET ROLE vrx_control_auth_owner;
CREATE FUNCTION vrx_control.organization_retirement_target(p_tenant text,p_organization text,p_actor text)
RETURNS jsonb LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $target$
 SELECT jsonb_build_object('tenant_id',o.tenant_id,'organization_id',o.organization_id,'status',o.status,'version',o.version,'identity_generation',t.identity_generation,
  'active_principals',(SELECT count(*) FROM vrx_identity.principals p WHERE p.tenant_id=o.tenant_id AND p.organization_id=o.organization_id AND p.status IN ('active','suspended')),
  'actor_organization',(SELECT p.organization_id FROM vrx_identity.principals p WHERE p.tenant_id=o.tenant_id AND p.principal_id=p_actor AND p.principal_type='human' AND p.status='active'))
 FROM vrx_identity.organizations o JOIN vrx_identity.tenants t USING(tenant_id)
 WHERE o.tenant_id=p_tenant AND p_tenant=current_setting('veraxiv.tenant_id',true) AND o.organization_id=p_organization AND t.status='active'
$target$;
REVOKE ALL ON FUNCTION vrx_control.organization_retirement_target(text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION vrx_control.organization_retirement_target(text,text,text) TO vrx_control_runtime;
RESET ROLE;
REVOKE CREATE ON SCHEMA vrx_control FROM vrx_control_auth_owner;
COMMIT;
