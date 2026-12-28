-- Read-only scoped enterprise directory projection. Apply offline only.
BEGIN;
GRANT CREATE ON SCHEMA vrx_control TO vrx_control_auth_owner;
SET ROLE vrx_control_auth_owner;
CREATE FUNCTION vrx_control.workspace_human_directory(p_tenant text,p_after text DEFAULT NULL)
RETURNS TABLE(principal_id text,organization_id text,status text,assigned_roles text[],console_eligible boolean)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $directory$
 SELECT p.principal_id,p.organization_id,p.status,
  ARRAY(SELECT r.role FROM vrx_control.console_roles r WHERE r.tenant_id=p.tenant_id
   AND r.principal_id=p.principal_id AND r.status='active' ORDER BY r.role),
  p.status='active' AND t.status='active' AND EXISTS(SELECT 1 FROM vrx_control.oidc_memberships m
   WHERE m.tenant_id=p.tenant_id AND m.principal_id=p.principal_id AND m.status='active')
   AND EXISTS(SELECT 1 FROM vrx_control.console_roles r WHERE r.tenant_id=p.tenant_id
    AND r.principal_id=p.principal_id AND r.status='active')
 FROM vrx_identity.principals p JOIN vrx_identity.tenants t USING(tenant_id)
 WHERE p.tenant_id=p_tenant AND p.principal_type='human'
   AND p_tenant=current_setting('veraxiv.tenant_id',true)
   AND (p_after IS NULL OR p.principal_id>p_after)
 ORDER BY p.principal_id LIMIT 101
$directory$;
REVOKE ALL ON FUNCTION vrx_control.workspace_human_directory(text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION vrx_control.workspace_human_directory(text,text) TO vrx_control_runtime;
RESET ROLE;
REVOKE CREATE ON SCHEMA vrx_control FROM vrx_control_auth_owner;
COMMIT;
