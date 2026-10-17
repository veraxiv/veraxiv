-- Offline migration only. No automatic role grant to existing users.
BEGIN;
SET ROLE vrx_control_owner;
ALTER TABLE vrx_control.console_roles DROP CONSTRAINT console_roles_role_check;
ALTER TABLE vrx_control.console_roles ADD CONSTRAINT console_roles_role_check CHECK(role IN
 ('policy_author','policy_reviewer','policy_publisher','policy_operator','console_reader',
  'incident_responder','operational_ingestor','privacy_admin','identity_admin'));
RESET ROLE;
-- This narrow definer is never granted as a role to a login. UPDATE(status) is
-- necessary for PostgreSQL row locks; runtime callers receive EXECUTE only.
CREATE ROLE vrx_identity_human_auth_owner NOLOGIN NOSUPERUSER BYPASSRLS;
GRANT USAGE,CREATE ON SCHEMA vrx_control TO vrx_identity_human_auth_owner;
GRANT USAGE ON SCHEMA vrx_identity TO vrx_identity_human_auth_owner;
GRANT SELECT ON vrx_identity.tenants,vrx_identity.principals,
 vrx_control.oidc_memberships,vrx_control.console_roles TO vrx_identity_human_auth_owner;
GRANT UPDATE(status) ON vrx_identity.principals,vrx_control.oidc_memberships,
 vrx_control.console_roles TO vrx_identity_human_auth_owner;
SET ROLE vrx_identity_human_auth_owner;
CREATE TABLE vrx_control.identity_admin_token_uses (
 token_tag text PRIMARY KEY CHECK(token_tag ~ '^[0-9a-f]{64}$'),
 tenant_id text NOT NULL,
 principal_id text NOT NULL,
 operation text NOT NULL CHECK(operation IN ('enroll','revoke')),
 request_digest text NOT NULL CHECK(request_digest ~ '^[0-9a-f]{64}$'),
 valid_until bigint NOT NULL CHECK(valid_until>0),
 recorded_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
REVOKE ALL ON vrx_control.identity_admin_token_uses FROM PUBLIC;
CREATE FUNCTION vrx_control.lock_identity_administrator(p_issuer text,p_subject text,p_tenant text)
RETURNS TABLE(principal_id text) LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $authority$
DECLARE v_principal text;
BEGIN
 -- Callers take the existing tenant mutex before business changes. This lookup
 -- also supports preflight; only the in-transaction locks authorize mutation.
 SELECT m.principal_id INTO v_principal FROM vrx_control.oidc_memberships m
 WHERE m.issuer=p_issuer AND m.subject=p_subject AND m.tenant_id=p_tenant;
 IF v_principal IS NULL THEN RETURN; END IF;
 -- Lock in the same principal -> membership order used by SCIM deprovisioning.
 -- The unlocked lookup above only chooses an immutable association to recheck.
 PERFORM 1 FROM vrx_identity.principals p JOIN vrx_identity.tenants t USING(tenant_id)
 WHERE p.tenant_id=p_tenant AND p.principal_id=v_principal AND p.principal_type='human'
   AND p.status='active' AND t.status='active' FOR SHARE OF p;
 IF NOT FOUND THEN RETURN; END IF;
 PERFORM 1 FROM vrx_control.oidc_memberships m WHERE m.issuer=p_issuer AND m.subject=p_subject
   AND m.tenant_id=p_tenant AND m.principal_id=v_principal AND m.status='active' FOR SHARE OF m;
 IF NOT FOUND THEN RETURN; END IF;
 PERFORM 1 FROM vrx_control.console_roles r WHERE r.tenant_id=p_tenant AND r.principal_id=v_principal
   AND r.role='identity_admin' AND r.status='active' FOR SHARE OF r;
 IF NOT FOUND THEN RETURN; END IF;
 RETURN QUERY SELECT v_principal;
END $authority$;
CREATE FUNCTION vrx_control.claim_identity_admin_token(p_tag text,p_tenant text,p_principal text,
 p_operation text,p_digest text,p_valid_until bigint) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $replay$
BEGIN
 IF current_setting('veraxiv.tenant_id',true) IS DISTINCT FROM p_tenant
   OR p_valid_until<=extract(epoch FROM clock_timestamp()) THEN RETURN false; END IF;
 INSERT INTO vrx_control.identity_admin_token_uses(token_tag,tenant_id,principal_id,operation,request_digest,valid_until)
 VALUES(p_tag,p_tenant,p_principal,p_operation,p_digest,p_valid_until) ON CONFLICT DO NOTHING;
 RETURN EXISTS(SELECT 1 FROM vrx_control.identity_admin_token_uses u WHERE u.token_tag=p_tag
  AND u.tenant_id=p_tenant AND u.principal_id=p_principal AND u.operation=p_operation
  AND u.request_digest=p_digest AND u.valid_until=p_valid_until);
END $replay$;
REVOKE ALL ON FUNCTION vrx_control.lock_identity_administrator(text,text,text),
 vrx_control.claim_identity_admin_token(text,text,text,text,text,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION vrx_control.lock_identity_administrator(text,text,text),
 vrx_control.claim_identity_admin_token(text,text,text,text,text,bigint) TO vrx_identity_admin;
RESET ROLE;
REVOKE CREATE ON SCHEMA vrx_control FROM vrx_identity_human_auth_owner;
GRANT USAGE ON SCHEMA vrx_control TO vrx_identity_admin;
COMMIT;
