-- First-root roles in the human directory remain native-verified candidates.
BEGIN;
GRANT CREATE ON SCHEMA vrx_control TO vrx_control_auth_owner;
SET ROLE vrx_control_auth_owner;
CREATE FUNCTION vrx_control.console_root_candidate(p_tenant text,p_principal text)
RETURNS jsonb LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $root$
 SELECT jsonb_build_object('tenant_id',p_tenant,'principal_id',p_principal,'organization_id',p.organization_id,
  'identity_issuer',b.identity_issuer,'identity_subject',b.identity_subject,'identity_generation',t.identity_generation,'witness',b.witness)
 FROM vrx_control.console_bootstrap_roots b
 JOIN vrx_identity.principals p ON p.tenant_id=b.tenant_id AND p.principal_id=b.principal_id AND p.status='active' AND p.principal_type='human'
 JOIN vrx_identity.organizations o ON o.tenant_id=p.tenant_id AND o.organization_id=p.organization_id AND o.status='active'
 JOIN vrx_identity.tenants t ON t.tenant_id=b.tenant_id AND t.status='active'
 WHERE b.tenant_id=p_tenant AND b.principal_id=p_principal AND p_tenant=current_setting('veraxiv.tenant_id',true)
  AND EXISTS(SELECT 1 FROM vrx_control.oidc_memberships m WHERE m.tenant_id=p_tenant AND m.principal_id=p_principal
    AND m.issuer=b.identity_issuer AND m.subject=b.identity_subject AND m.status='active')
$root$;
REVOKE ALL ON FUNCTION vrx_control.console_root_candidate(text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION vrx_control.console_root_candidate(text,text) TO vrx_control_runtime;
CREATE FUNCTION vrx_control.workspace_human_directory_v3(p_tenant text,p_after text DEFAULT NULL)
RETURNS TABLE(principal_id text,organization_id text,status text,assigned_roles text[],directory_eligible boolean,epochs jsonb,root jsonb)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $directory$
 SELECT d.principal_id,d.organization_id,d.status,d.assigned_roles,d.directory_eligible,d.epochs,
  CASE WHEN b.tenant_id IS NULL OR d.status<>'active' OR o.status<>'active' OR NOT d.directory_eligible
   OR NOT EXISTS(SELECT 1 FROM vrx_control.oidc_memberships m WHERE m.tenant_id=p_tenant AND m.principal_id=d.principal_id
    AND m.issuer=b.identity_issuer AND m.subject=b.identity_subject AND m.status='active')
   THEN NULL ELSE jsonb_build_object('tenant_id',p_tenant,'principal_id',d.principal_id,'organization_id',d.organization_id,
    'identity_issuer',b.identity_issuer,'identity_subject',b.identity_subject,'identity_generation',t.identity_generation,'witness',b.witness) END
 FROM vrx_control.workspace_human_directory_v2(p_tenant,p_after) d
 JOIN vrx_identity.organizations o ON o.tenant_id=p_tenant AND o.organization_id=d.organization_id
 JOIN vrx_identity.tenants t ON t.tenant_id=p_tenant
 LEFT JOIN vrx_control.console_bootstrap_roots b ON b.tenant_id=p_tenant AND b.principal_id=d.principal_id
$directory$;
REVOKE ALL ON FUNCTION vrx_control.workspace_human_directory_v3(text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION vrx_control.workspace_human_directory_v3(text,text) TO vrx_control_runtime;
RESET ROLE;
REVOKE CREATE ON SCHEMA vrx_control FROM vrx_control_auth_owner;
COMMIT;
