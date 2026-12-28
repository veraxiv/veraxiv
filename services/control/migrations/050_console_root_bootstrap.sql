-- Optional signed first-owner state. Native verification is required by every
-- consuming path; no legacy console role is inserted. Apply offline.
BEGIN;
GRANT USAGE ON SCHEMA vrx_control TO vrx_identity_admin;
CREATE ROLE vrx_console_root_owner NOLOGIN NOSUPERUSER NOBYPASSRLS;
GRANT USAGE,CREATE ON SCHEMA vrx_control TO vrx_console_root_owner;
GRANT USAGE ON SCHEMA vrx_identity TO vrx_console_root_owner;
GRANT SELECT ON vrx_identity.tenants,vrx_identity.organizations,vrx_identity.principals TO vrx_console_root_owner;
GRANT REFERENCES ON vrx_identity.tenants,vrx_identity.principals TO vrx_console_root_owner;
GRANT SELECT,INSERT ON vrx_control.oidc_memberships TO vrx_console_root_owner;
GRANT SELECT ON vrx_control.console_roles,vrx_control.console_role_epochs,vrx_control.console_access_events TO vrx_console_root_owner;
SET ROLE vrx_console_root_owner;
CREATE TABLE vrx_control.console_bootstrap_roots (
 tenant_id text PRIMARY KEY REFERENCES vrx_identity.tenants(tenant_id),
 principal_id text NOT NULL,
 organization_id text NOT NULL,
 identity_issuer text NOT NULL CHECK(identity_issuer ~ '^https://[^[:space:]]+$'),
 identity_subject text NOT NULL CHECK(length(identity_subject) BETWEEN 1 AND 512),
 event_id text NOT NULL CHECK(event_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'),
 issued_at timestamptz NOT NULL,
 previous_generation bigint NOT NULL CHECK(previous_generation BETWEEN 1 AND 9007199254740990),
 identity_generation bigint NOT NULL CHECK(identity_generation=previous_generation+1),
 request_digest text NOT NULL CHECK(request_digest ~ '^sha256:[0-9a-f]{64}$'),
 witness jsonb NOT NULL CHECK(jsonb_typeof(witness)='object'),
 FOREIGN KEY(tenant_id,organization_id,principal_id) REFERENCES vrx_identity.principals(tenant_id,organization_id,principal_id)
);
CREATE TABLE vrx_control.console_root_token_uses (
 token_tag text PRIMARY KEY CHECK(token_tag ~ '^sha256:[0-9a-f]{64}$'),
 tenant_id text NOT NULL REFERENCES vrx_control.console_bootstrap_roots(tenant_id),
 event_id text NOT NULL
);
ALTER TABLE vrx_control.console_bootstrap_roots ENABLE ROW LEVEL SECURITY;
ALTER TABLE vrx_control.console_bootstrap_roots FORCE ROW LEVEL SECURITY;
CREATE POLICY root_tenant ON vrx_control.console_bootstrap_roots USING(tenant_id=current_setting('veraxiv.tenant_id',true)) WITH CHECK(tenant_id=current_setting('veraxiv.tenant_id',true));
ALTER TABLE vrx_control.console_root_token_uses ENABLE ROW LEVEL SECURITY;
ALTER TABLE vrx_control.console_root_token_uses FORCE ROW LEVEL SECURITY;
CREATE POLICY root_token_tenant ON vrx_control.console_root_token_uses USING(tenant_id=current_setting('veraxiv.tenant_id',true)) WITH CHECK(tenant_id=current_setting('veraxiv.tenant_id',true));
CREATE FUNCTION vrx_control.reject_console_root_mutation() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $immutable$
BEGIN RAISE EXCEPTION 'bootstrap root and token evidence is immutable' USING ERRCODE='23514'; END $immutable$;
CREATE TRIGGER console_root_immutable BEFORE UPDATE OR DELETE ON vrx_control.console_bootstrap_roots FOR EACH ROW EXECUTE FUNCTION vrx_control.reject_console_root_mutation();
CREATE TRIGGER console_root_token_immutable BEFORE UPDATE OR DELETE ON vrx_control.console_root_token_uses FOR EACH ROW EXECUTE FUNCTION vrx_control.reject_console_root_mutation();
CREATE FUNCTION vrx_control.commit_console_bootstrap_root(p_tenant text,p_principal text,p_organization text,p_identity_issuer text,p_identity_subject text,p_generation bigint,p_witness text,p_token_tag text)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $commit$
DECLARE v_envelope jsonb:=p_witness::jsonb; v_payload jsonb:=v_envelope->'payload'; v_request jsonb:=v_payload->'request';
BEGIN
 IF current_setting('veraxiv.tenant_id',true) IS DISTINCT FROM p_tenant
  OR p_witness IS NULL OR octet_length(p_witness)>16384 OR jsonb_typeof(v_envelope) IS DISTINCT FROM 'object' OR (SELECT count(*) FROM jsonb_object_keys(v_envelope))<>2
  OR NOT (v_envelope ?& ARRAY['payload','signature']) OR v_envelope->>'signature' IS NULL OR v_envelope->>'signature' !~ '^[A-Za-z0-9_-]{86}$'
  OR jsonb_typeof(v_payload)<>'object' OR (SELECT count(*) FROM jsonb_object_keys(v_payload))<>20
  OR NOT (v_payload ?& ARRAY['schema_version','kind','tenant_id','issuer','key_id','algorithm','issued_at','event_id','principal_id','organization_id','identity_issuer','identity_subject','roles','previous_generation','identity_generation','request_digest','authentication_time','authentication_valid_until','authentication_tag','request'])
  OR EXISTS(SELECT 1 FROM jsonb_each(v_payload) WHERE value='null'::jsonb)
  OR jsonb_typeof(v_request)<>'object' OR (SELECT count(*) FROM jsonb_object_keys(v_request))<>5
  OR NOT (v_request ?& ARRAY['schema_version','tenant_id','principal_id','expected_generation','idempotency_key'])
  OR v_payload->>'schema_version' IS DISTINCT FROM '1.0' OR v_payload->>'kind' IS DISTINCT FROM 'console-root-bootstrap'
  OR v_payload->>'tenant_id' IS DISTINCT FROM p_tenant OR v_payload->>'principal_id' IS DISTINCT FROM p_principal
  OR v_payload->>'organization_id' IS DISTINCT FROM p_organization
  OR v_payload->>'identity_issuer' IS DISTINCT FROM p_identity_issuer OR v_payload->>'identity_subject' IS DISTINCT FROM p_identity_subject
  OR v_payload->'roles' IS DISTINCT FROM '["access_admin","console_reader"]'::jsonb
  OR (v_payload->>'previous_generation')::bigint IS DISTINCT FROM p_generation
  OR (v_payload->>'identity_generation')::bigint IS DISTINCT FROM p_generation+1
  OR v_payload->>'authentication_tag' IS DISTINCT FROM p_token_tag
  OR v_request->>'schema_version' IS DISTINCT FROM '1.0' OR v_request->>'tenant_id' IS DISTINCT FROM p_tenant
  OR v_request->>'principal_id' IS DISTINCT FROM p_principal OR (v_request->>'expected_generation')::bigint IS DISTINCT FROM p_generation
  OR (v_payload->>'authentication_valid_until')::timestamptz<=clock_timestamp()
  OR (v_payload->>'authentication_time')::timestamptz>(v_payload->>'issued_at')::timestamptz
  OR (v_payload->>'authentication_valid_until')::timestamptz>(v_payload->>'authentication_time')::timestamptz+interval '900 seconds'
  OR (v_payload->>'issued_at')::timestamptz>clock_timestamp()
  OR NOT EXISTS(SELECT 1 FROM vrx_identity.tenants WHERE tenant_id=p_tenant AND status='active' AND identity_generation=p_generation)
  OR NOT EXISTS(SELECT 1 FROM vrx_identity.organizations WHERE tenant_id=p_tenant AND organization_id=p_organization AND status='active')
  OR NOT EXISTS(SELECT 1 FROM vrx_identity.principals WHERE tenant_id=p_tenant AND principal_id=p_principal AND organization_id=p_organization AND principal_type='human' AND status='active')
  OR EXISTS(SELECT 1 FROM vrx_control.console_bootstrap_roots WHERE tenant_id=p_tenant)
  OR EXISTS(SELECT 1 FROM vrx_control.console_roles WHERE tenant_id=p_tenant)
  OR EXISTS(SELECT 1 FROM vrx_control.console_role_epochs WHERE tenant_id=p_tenant)
  OR EXISTS(SELECT 1 FROM vrx_control.console_access_events WHERE tenant_id=p_tenant) THEN
  RAISE EXCEPTION 'console root unavailable' USING ERRCODE='42501'; END IF;
 IF EXISTS(SELECT 1 FROM vrx_control.oidc_memberships WHERE tenant_id=p_tenant AND
    (principal_id=p_principal OR (issuer=p_identity_issuer AND subject=p_identity_subject)) AND
    (principal_id<>p_principal OR issuer<>p_identity_issuer OR subject<>p_identity_subject OR status<>'active')) THEN
  RAISE EXCEPTION 'console root identity conflict' USING ERRCODE='23514'; END IF;
 INSERT INTO vrx_control.oidc_memberships(issuer,subject,tenant_id,principal_id)
  VALUES(p_identity_issuer,p_identity_subject,p_tenant,p_principal) ON CONFLICT DO NOTHING;
 INSERT INTO vrx_control.console_bootstrap_roots(tenant_id,principal_id,organization_id,identity_issuer,identity_subject,event_id,issued_at,previous_generation,identity_generation,request_digest,witness)
  VALUES(p_tenant,p_principal,p_organization,p_identity_issuer,p_identity_subject,v_payload->>'event_id',(v_payload->>'issued_at')::timestamptz,p_generation,p_generation+1,v_payload->>'request_digest',v_envelope);
 INSERT INTO vrx_control.console_root_token_uses(token_tag,tenant_id,event_id) VALUES(p_token_tag,p_tenant,v_payload->>'event_id');
END $commit$;
REVOKE ALL ON vrx_control.console_bootstrap_roots,vrx_control.console_root_token_uses FROM PUBLIC,vrx_control_runtime,vrx_identity_admin;
REVOKE ALL ON FUNCTION vrx_control.reject_console_root_mutation(),vrx_control.commit_console_bootstrap_root(text,text,text,text,text,bigint,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION vrx_control.commit_console_bootstrap_root(text,text,text,text,text,bigint,text,text) TO vrx_identity_admin;
RESET ROLE;
REVOKE CREATE ON SCHEMA vrx_control FROM vrx_console_root_owner;
-- Only fixed private authentication functions may expose candidates; no runtime
-- direct read or root-derived role is granted by this storage migration.
GRANT SELECT ON vrx_control.console_bootstrap_roots TO vrx_control_auth_owner;
COMMIT;
