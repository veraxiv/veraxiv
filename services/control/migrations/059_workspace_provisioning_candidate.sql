-- Fresh staged slots are descriptive allocation candidates, never ownership.
-- The native first-owner installer independently enforces original MFA/current
-- directory/singleton/no-existing-authority before any protected mutation.
BEGIN;
GRANT CREATE ON SCHEMA vrx_control TO vrx_control_auth_owner;
SET ROLE vrx_control_auth_owner;
CREATE FUNCTION vrx_control.workspace_provisioning_candidate(p_tenant text,p_organization text,p_principal text,p_generation bigint)
RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $slot$
 SELECT p_tenant=current_setting('veraxiv.tenant_id',true) AND p_generation>0
  AND EXISTS(SELECT 1 FROM vrx_identity.tenants t
   JOIN vrx_identity.organizations o ON o.tenant_id=t.tenant_id AND o.organization_id=p_organization AND o.status='active'
   JOIN vrx_identity.principals p ON p.tenant_id=t.tenant_id AND p.organization_id=o.organization_id AND p.principal_id=p_principal AND p.status='active' AND p.principal_type='human'
   WHERE t.tenant_id=p_tenant AND t.status='active' AND t.identity_generation=p_generation)
  AND NOT EXISTS(SELECT 1 FROM vrx_control.console_bootstrap_roots WHERE tenant_id=p_tenant)
  AND NOT EXISTS(SELECT 1 FROM vrx_control.oidc_memberships WHERE tenant_id=p_tenant AND principal_id=p_principal)
  AND NOT EXISTS(SELECT 1 FROM vrx_control.console_roles WHERE tenant_id=p_tenant)
  AND NOT EXISTS(SELECT 1 FROM vrx_control.console_role_epochs WHERE tenant_id=p_tenant)
  AND NOT EXISTS(SELECT 1 FROM vrx_control.console_access_events WHERE tenant_id=p_tenant)
$slot$;
REVOKE ALL ON FUNCTION vrx_control.workspace_provisioning_candidate(text,text,text,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION vrx_control.workspace_provisioning_candidate(text,text,text,bigint) TO vrx_control_runtime;
RESET ROLE;
REVOKE CREATE ON SCHEMA vrx_control FROM vrx_control_auth_owner;
COMMIT;
