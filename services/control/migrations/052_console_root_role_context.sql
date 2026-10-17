-- Native first-root role-administration candidate; signature checking remains
-- inside the native transaction. Existing legacy operator roots stay compatible.
BEGIN;
SET LOCAL ROLE vrx_identity_owner;
DROP INDEX vrx_identity.identity_change_history;
CREATE INDEX identity_change_history ON vrx_identity.identity_events(tenant_id,occurred_at DESC,event_id DESC)
 WHERE operation IN ('enroll','revoke','retire-organization','bootstrap-organization','bootstrap-console-root');
RESET ROLE;
GRANT SELECT ON vrx_control.console_bootstrap_roots,vrx_identity.organizations TO vrx_console_access_owner;
GRANT UPDATE(status) ON vrx_identity.organizations TO vrx_console_access_owner;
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
  'identity_issuer',p_issuer,'identity_subject',p_subject,'identity_generation',t.identity_generation,'witness',b.witness)
 INTO v_root FROM vrx_control.console_bootstrap_roots b
 JOIN vrx_identity.principals p ON p.tenant_id=b.tenant_id AND p.principal_id=b.principal_id
 JOIN vrx_identity.tenants t ON t.tenant_id=b.tenant_id
 JOIN vrx_identity.organizations o ON o.tenant_id=p.tenant_id AND o.organization_id=p.organization_id AND o.status='active'
 WHERE b.tenant_id=p_tenant AND b.principal_id=v_actor;
 IF p_role='console_reader' AND EXISTS(SELECT 1 FROM vrx_control.console_bootstrap_roots WHERE tenant_id=p_tenant AND principal_id=p_target) THEN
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
COMMIT;
