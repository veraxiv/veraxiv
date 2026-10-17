-- Complete selected ownership lineage candidates; native verification mandatory.
BEGIN;
GRANT CREATE ON SCHEMA vrx_control TO vrx_control_auth_owner;
SET ROLE vrx_control_auth_owner;
CREATE VIEW vrx_control.console_current_root_records AS
 SELECT b.tenant_id,b.principal_id,b.organization_id,b.identity_issuer,b.identity_subject,0::bigint AS ordinal,b.witness
 FROM vrx_control.console_bootstrap_roots b
 WHERE NOT EXISTS(SELECT 1 FROM vrx_control.console_ownership_epochs e WHERE e.tenant_id=b.tenant_id)
 UNION ALL
 SELECT e.tenant_id,e.principal_id,e.organization_id,e.identity_issuer,e.identity_subject,e.ordinal,e.witness
 FROM vrx_control.console_ownership_epochs e
 WHERE e.ordinal=(SELECT max(latest.ordinal) FROM vrx_control.console_ownership_epochs latest WHERE latest.tenant_id=e.tenant_id);
REVOKE ALL ON vrx_control.console_current_root_records FROM PUBLIC,vrx_control_runtime,vrx_identity_admin,vrx_identity_runtime;
GRANT SELECT ON vrx_control.console_current_root_records TO vrx_console_access_owner,vrx_console_root_owner;
CREATE OR REPLACE FUNCTION vrx_control.console_root_candidate(p_tenant text,p_principal text)
RETURNS jsonb LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $root$
 SELECT jsonb_build_object('tenant_id',p_tenant,'principal_id',p_principal,'organization_id',p.organization_id,
  'identity_issuer',b.identity_issuer,'identity_subject',b.identity_subject,'identity_generation',t.identity_generation,'root_ordinal',b.ordinal,'witness',b.witness)
 FROM vrx_control.console_current_root_records b
 JOIN vrx_identity.principals p ON p.tenant_id=b.tenant_id AND p.principal_id=b.principal_id AND p.organization_id=b.organization_id AND p.status='active' AND p.principal_type='human'
 JOIN vrx_identity.organizations o ON o.tenant_id=p.tenant_id AND o.organization_id=p.organization_id AND o.status='active'
 JOIN vrx_identity.tenants t ON t.tenant_id=b.tenant_id AND t.status='active'
 WHERE b.tenant_id=p_tenant AND b.principal_id=p_principal AND p_tenant=current_setting('veraxiv.tenant_id',true)
  AND EXISTS(SELECT 1 FROM vrx_control.oidc_memberships m WHERE m.tenant_id=p_tenant AND m.principal_id=p_principal
    AND m.issuer=b.identity_issuer AND m.subject=b.identity_subject AND m.status='active')
$root$;
CREATE OR REPLACE FUNCTION vrx_control.resolve_console_identity_v3(p_issuer text,p_subject text,p_tenant text DEFAULT NULL)
RETURNS TABLE(tenant_id text,principal_id text,roles text[],epochs jsonb,root jsonb)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $resolve$
 SELECT r.tenant_id,r.principal_id,r.roles,r.epochs,
  CASE WHEN b.tenant_id IS NULL THEN NULL ELSE jsonb_build_object(
   'tenant_id',r.tenant_id,'principal_id',r.principal_id,'organization_id',p.organization_id,
   'identity_issuer',p_issuer,'identity_subject',p_subject,'identity_generation',t.identity_generation,'root_ordinal',b.ordinal,'witness',b.witness) END
 FROM vrx_control.resolve_console_identity_v2(p_issuer,p_subject,p_tenant) r
 JOIN vrx_identity.tenants t ON t.tenant_id=r.tenant_id AND t.status='active'
 JOIN vrx_identity.principals p ON p.tenant_id=r.tenant_id AND p.principal_id=r.principal_id AND p.status='active' AND p.principal_type='human'
 JOIN vrx_identity.organizations o ON o.tenant_id=p.tenant_id AND o.organization_id=p.organization_id AND o.status='active'
 LEFT JOIN vrx_control.console_current_root_records b ON b.tenant_id=r.tenant_id AND b.principal_id=r.principal_id
  AND b.organization_id=p.organization_id AND b.identity_issuer=p_issuer AND b.identity_subject=p_subject
$resolve$;
CREATE OR REPLACE FUNCTION vrx_control.workspace_human_directory_v3(p_tenant text,p_after text DEFAULT NULL)
RETURNS TABLE(principal_id text,organization_id text,status text,assigned_roles text[],directory_eligible boolean,epochs jsonb,root jsonb)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $directory$
 SELECT d.principal_id,d.organization_id,d.status,d.assigned_roles,d.directory_eligible,d.epochs,
  vrx_control.console_root_candidate(p_tenant,d.principal_id)
 FROM vrx_control.workspace_human_directory_v2(p_tenant,p_after) d
$directory$;
RESET ROLE;
REVOKE CREATE ON SCHEMA vrx_control FROM vrx_control_auth_owner;
GRANT CREATE ON SCHEMA vrx_control TO vrx_console_access_owner;
SET ROLE vrx_console_access_owner;
CREATE OR REPLACE FUNCTION vrx_control.lock_console_access_context(p_issuer text,p_subject text,p_tenant text,p_target text,p_role text)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $context$
DECLARE v_actor text; v_legacy boolean; v_epoch record; v_ordinal bigint; v_root jsonb;
BEGIN
 IF current_setting('veraxiv.tenant_id',true) IS DISTINCT FROM p_tenant
  OR p_role NOT IN ('policy_author','policy_reviewer','policy_publisher','policy_operator','console_reader',
    'incident_responder','operational_ingestor','privacy_admin','identity_admin')
  OR NOT EXISTS(SELECT 1 FROM vrx_identity.tenants WHERE tenant_id=p_tenant AND status='active') THEN
  RAISE EXCEPTION 'console access unavailable' USING ERRCODE='42501'; END IF;
 SELECT principal_id INTO v_actor FROM vrx_control.oidc_memberships
  WHERE issuer=p_issuer AND subject=p_subject AND tenant_id=p_tenant;
 IF v_actor IS NULL THEN RAISE EXCEPTION 'console access unavailable' USING ERRCODE='42501'; END IF;
 -- Principal -> membership -> roles, matching deprovisioning lock order.
 PERFORM 1 FROM vrx_identity.principals WHERE tenant_id=p_tenant AND principal_id IN(v_actor,p_target)
  ORDER BY principal_id FOR SHARE;
 IF NOT EXISTS(SELECT 1 FROM vrx_identity.principals WHERE tenant_id=p_tenant AND principal_id=v_actor AND principal_type='human' AND status='active')
  OR NOT EXISTS(SELECT 1 FROM vrx_identity.principals WHERE tenant_id=p_tenant AND principal_id=p_target AND principal_type='human' AND status='active') THEN
  RAISE EXCEPTION 'console access unavailable' USING ERRCODE='42501'; END IF;
 PERFORM 1 FROM vrx_control.oidc_memberships WHERE tenant_id=p_tenant AND principal_id IN(v_actor,p_target)
  ORDER BY principal_id,issuer,subject FOR SHARE;
 IF NOT EXISTS(SELECT 1 FROM vrx_control.oidc_memberships WHERE tenant_id=p_tenant AND principal_id=v_actor AND issuer=p_issuer AND subject=p_subject AND status='active')
  OR NOT EXISTS(SELECT 1 FROM vrx_control.oidc_memberships WHERE tenant_id=p_tenant AND principal_id=p_target AND status='active') THEN
  RAISE EXCEPTION 'console access unavailable' USING ERRCODE='42501'; END IF;
 PERFORM 1 FROM vrx_control.console_roles WHERE tenant_id=p_tenant AND principal_id IN(v_actor,p_target)
  ORDER BY principal_id,role FOR SHARE;
 -- access_admin is exclusively an offline/operator bootstrap grant. It is
 -- deliberately excluded from epoch/request roles and cannot self-propagate.
 SELECT jsonb_build_object('tenant_id',p_tenant,'principal_id',v_actor,'organization_id',p.organization_id,
  'identity_issuer',p_issuer,'identity_subject',p_subject,'identity_generation',t.identity_generation,'root_ordinal',b.ordinal,'witness',b.witness)
 INTO v_root FROM vrx_control.console_current_root_records b
 JOIN vrx_identity.principals p ON p.tenant_id=b.tenant_id AND p.principal_id=b.principal_id
 JOIN vrx_identity.tenants t ON t.tenant_id=b.tenant_id
 JOIN vrx_identity.organizations o ON o.tenant_id=p.tenant_id AND o.organization_id=p.organization_id AND o.status='active'
 WHERE b.tenant_id=p_tenant AND b.principal_id=v_actor;
 IF p_role='console_reader' AND EXISTS(SELECT 1 FROM vrx_control.console_current_root_records WHERE tenant_id=p_tenant AND principal_id=p_target) THEN
  RAISE EXCEPTION 'fixed root roles cannot be changed through ordinary grants' USING ERRCODE='42501'; END IF;
 -- This is only a candidate. The native caller verifies it against private roots
 -- while these directory/membership/tenant locks remain held.
 IF v_root IS NULL AND NOT EXISTS(SELECT 1 FROM vrx_control.console_roles WHERE tenant_id=p_tenant AND principal_id=v_actor AND role='access_admin' AND status='active') THEN
  RAISE EXCEPTION 'console access unavailable' USING ERRCODE='42501'; END IF;
 SELECT EXISTS(SELECT 1 FROM vrx_control.console_roles WHERE tenant_id=p_tenant AND principal_id=p_target AND role=p_role AND status='active') INTO v_legacy;
 SELECT * INTO v_epoch FROM vrx_control.console_role_epochs WHERE tenant_id=p_tenant AND principal_id=p_target AND role=p_role AND status='active' FOR UPDATE;
 IF v_legacy AND v_epoch.grant_id IS NOT NULL THEN RAISE EXCEPTION 'ambiguous current grant' USING ERRCODE='23514'; END IF;
 SELECT coalesce(max(ordinal),0) INTO v_ordinal FROM vrx_control.console_role_epochs WHERE tenant_id=p_tenant AND principal_id=p_target AND role=p_role;
 RETURN jsonb_build_object('root',v_root,'actor',v_actor,'current_grant',CASE WHEN v_legacy THEN 'LEGACY' ELSE coalesce(v_epoch.grant_id::text,'NONE') END,
  'ordinal',CASE WHEN v_legacy THEN 0 ELSE coalesce(v_epoch.ordinal,v_ordinal) END,
  'expires_at',CASE WHEN v_epoch.grant_id IS NULL THEN NULL ELSE to_char(v_epoch.expires_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.MS"Z"') END,
  'issued_at',CASE WHEN v_epoch.grant_id IS NULL THEN NULL ELSE to_char(v_epoch.issued_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.MS"Z"') END,
  'grantor',v_epoch.grantor_principal_id,'request_digest',v_epoch.request_digest,'origin_witness',v_epoch.origin_witness);
END $context$;

RESET ROLE;
REVOKE CREATE ON SCHEMA vrx_control FROM vrx_console_access_owner;
GRANT CREATE ON SCHEMA vrx_control TO vrx_console_root_owner;
SET ROLE vrx_console_root_owner;
CREATE OR REPLACE FUNCTION vrx_control.commit_invited_membership(p_tenant text,p_invitation text,p_issuer text,p_subject text,p_root text)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $accept$
DECLARE invitation record;
BEGIN
 IF current_setting('veraxiv.tenant_id',true) IS DISTINCT FROM p_tenant THEN RAISE EXCEPTION 'invitation tenant mismatch' USING ERRCODE='42501'; END IF;
 SELECT * INTO invitation FROM vrx_identity.membership_invitations WHERE tenant_id=p_tenant AND invitation_id=p_invitation;
 IF NOT FOUND OR invitation.status<>'pending' OR invitation.expires_at<=clock_timestamp()
  OR invitation.recipient_issuer IS DISTINCT FROM p_issuer OR invitation.recipient_subject IS DISTINCT FROM p_subject
  OR NOT EXISTS(SELECT 1 FROM vrx_identity.tenants WHERE tenant_id=p_tenant AND status='active')
  OR NOT EXISTS(SELECT 1 FROM vrx_identity.organizations WHERE tenant_id=p_tenant AND organization_id=invitation.organization_id AND status='active')
  OR NOT EXISTS(SELECT 1 FROM vrx_identity.principals WHERE tenant_id=p_tenant AND organization_id=invitation.organization_id AND principal_id=invitation.principal_id AND status='active' AND principal_type='human')
  OR NOT EXISTS(SELECT 1 FROM vrx_control.console_current_root_records WHERE tenant_id=p_tenant AND principal_id=invitation.owner_principal_id AND witness=p_root::jsonb)
  OR EXISTS(SELECT 1 FROM vrx_control.oidc_memberships WHERE tenant_id=p_tenant AND (principal_id=invitation.principal_id OR (issuer=p_issuer AND subject=p_subject))) THEN
  RAISE EXCEPTION 'invited membership unavailable' USING ERRCODE='42501'; END IF;
 INSERT INTO vrx_control.oidc_memberships(issuer,subject,tenant_id,principal_id) VALUES(p_issuer,p_subject,p_tenant,invitation.principal_id);
END $accept$;
RESET ROLE;
REVOKE CREATE ON SCHEMA vrx_control FROM vrx_console_root_owner;
GRANT UPDATE(status) ON vrx_identity.principals,vrx_identity.organizations,vrx_control.oidc_memberships,vrx_control.console_roles,vrx_control.console_role_epochs TO vrx_console_root_owner;
GRANT CREATE ON SCHEMA vrx_control TO vrx_console_root_owner;
SET ROLE vrx_console_root_owner;
CREATE FUNCTION vrx_control.lock_console_ownership_target(p_tenant text,p_owner text,p_target text,p_issuer text,p_subject text)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $target$
DECLARE v_organization text;
BEGIN
 IF p_tenant IS DISTINCT FROM current_setting('veraxiv.tenant_id',true) OR p_owner=p_target THEN
  RAISE EXCEPTION 'ownership target unavailable' USING ERRCODE='42501'; END IF;
 PERFORM 1 FROM vrx_identity.principals WHERE tenant_id=p_tenant AND principal_id IN(p_owner,p_target) ORDER BY principal_id FOR SHARE;
 SELECT organization_id INTO v_organization FROM vrx_identity.principals WHERE tenant_id=p_tenant AND principal_id=p_target AND status='active' AND principal_type='human';
 IF v_organization IS NULL THEN RAISE EXCEPTION 'ownership target unavailable' USING ERRCODE='42501'; END IF;
 PERFORM 1 FROM vrx_identity.organizations WHERE tenant_id=p_tenant AND organization_id=v_organization AND status='active' FOR SHARE;
 IF NOT FOUND THEN RAISE EXCEPTION 'ownership target unavailable' USING ERRCODE='42501'; END IF;
 PERFORM 1 FROM vrx_control.oidc_memberships WHERE tenant_id=p_tenant AND principal_id IN(p_owner,p_target) ORDER BY principal_id,issuer,subject FOR SHARE;
 IF NOT EXISTS(SELECT 1 FROM vrx_control.oidc_memberships WHERE tenant_id=p_tenant AND principal_id=p_target AND issuer=p_issuer AND subject=p_subject AND status='active') THEN
  RAISE EXCEPTION 'ownership target unavailable' USING ERRCODE='42501'; END IF;
 PERFORM 1 FROM vrx_control.console_roles WHERE tenant_id=p_tenant AND principal_id=p_target AND role='console_reader' FOR SHARE;
 PERFORM 1 FROM vrx_control.console_role_epochs WHERE tenant_id=p_tenant AND principal_id=p_target AND role='console_reader' ORDER BY ordinal FOR SHARE;
 IF EXISTS(SELECT 1 FROM vrx_control.console_roles WHERE tenant_id=p_tenant AND principal_id=p_target AND role='console_reader' AND status='active')
  OR EXISTS(SELECT 1 FROM vrx_control.console_role_epochs WHERE tenant_id=p_tenant AND principal_id=p_target AND role='console_reader' AND status='active') THEN
  RAISE EXCEPTION 'ownership target has an ordinary reader grant; separately revoke it' USING ERRCODE='23514'; END IF;
 RETURN v_organization;
END $target$;
REVOKE ALL ON FUNCTION vrx_control.lock_console_ownership_target(text,text,text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION vrx_control.lock_console_ownership_target(text,text,text,text,text) TO vrx_identity_admin;
RESET ROLE;
REVOKE CREATE ON SCHEMA vrx_control FROM vrx_console_root_owner;
GRANT EXECUTE ON FUNCTION vrx_control.console_root_candidate(text,text) TO vrx_identity_admin;
COMMIT;
