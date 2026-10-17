-- Read-only first-owner candidates. Native signature/current association checking
-- is mandatory before a candidate contributes roles. Requires 040 and 050.
BEGIN;
GRANT CREATE ON SCHEMA vrx_control TO vrx_control_auth_owner;
GRANT SELECT ON vrx_identity.organizations TO vrx_control_auth_owner;
SET ROLE vrx_control_auth_owner;
CREATE FUNCTION vrx_control.resolve_console_identity_v3(p_issuer text,p_subject text,p_tenant text DEFAULT NULL)
RETURNS TABLE(tenant_id text,principal_id text,roles text[],epochs jsonb,root jsonb)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $resolve$
 SELECT r.tenant_id,r.principal_id,r.roles,r.epochs,
  CASE WHEN b.tenant_id IS NULL THEN NULL ELSE jsonb_build_object(
   'tenant_id',r.tenant_id,'principal_id',r.principal_id,'organization_id',p.organization_id,
   'identity_issuer',p_issuer,'identity_subject',p_subject,'identity_generation',t.identity_generation,'witness',b.witness) END
 FROM vrx_control.resolve_console_identity_v2(p_issuer,p_subject,p_tenant) r
 JOIN vrx_identity.tenants t ON t.tenant_id=r.tenant_id AND t.status='active'
 JOIN vrx_identity.principals p ON p.tenant_id=r.tenant_id AND p.principal_id=r.principal_id AND p.status='active' AND p.principal_type='human'
 JOIN vrx_identity.organizations o ON o.tenant_id=p.tenant_id AND o.organization_id=p.organization_id AND o.status='active'
 LEFT JOIN vrx_control.console_bootstrap_roots b ON b.tenant_id=r.tenant_id AND b.principal_id=r.principal_id
$resolve$;
REVOKE ALL ON FUNCTION vrx_control.resolve_console_identity_v3(text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION vrx_control.resolve_console_identity_v3(text,text,text) TO vrx_control_runtime;
RESET ROLE;
REVOKE CREATE ON SCHEMA vrx_control FROM vrx_control_auth_owner;
COMMIT;
