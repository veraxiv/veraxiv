-- Fixed bounded read projections, never invitation acceptance capabilities.
BEGIN;
GRANT CREATE ON SCHEMA vrx_control TO vrx_control_auth_owner;
GRANT SELECT ON vrx_identity.membership_invitations TO vrx_control_auth_owner;
SET ROLE vrx_control_auth_owner;
CREATE FUNCTION vrx_control.invitation_creation_context(p_tenant text,p_organization text)
RETURNS bigint LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $context$
 SELECT t.identity_generation FROM vrx_identity.tenants t JOIN vrx_identity.organizations o USING(tenant_id)
 WHERE t.tenant_id=p_tenant AND p_tenant=current_setting('veraxiv.tenant_id',true) AND t.status='active'
  AND o.organization_id=p_organization AND o.status='active'
$context$;
REVOKE ALL ON FUNCTION vrx_control.invitation_creation_context(text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION vrx_control.invitation_creation_context(text,text) TO vrx_control_runtime;
CREATE FUNCTION vrx_control.workspace_invitation_candidates(p_tenant text,p_after text DEFAULT NULL)
RETURNS TABLE(invitation_id text,organization_id text,principal_id text,owner_principal_id text,recipient_issuer text,recipient_subject text,status text,version bigint,expires_at text,origin_witness jsonb,transition_witness jsonb,owner_root jsonb)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $invites$
 SELECT i.invitation_id,i.organization_id,i.principal_id,i.owner_principal_id,i.recipient_issuer,i.recipient_subject,i.status,i.version,
  to_char(i.expires_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),i.origin_witness,i.transition_witness,
  vrx_control.console_root_candidate(p_tenant,i.owner_principal_id)
 FROM vrx_identity.membership_invitations i
 WHERE i.tenant_id=p_tenant AND p_tenant=current_setting('veraxiv.tenant_id',true)
  AND (p_after IS NULL OR i.invitation_id COLLATE "C">p_after COLLATE "C")
 ORDER BY i.invitation_id COLLATE "C" LIMIT 26
$invites$;
REVOKE ALL ON FUNCTION vrx_control.workspace_invitation_candidates(text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION vrx_control.workspace_invitation_candidates(text,text) TO vrx_control_runtime;
CREATE FUNCTION vrx_control.recipient_invitation_candidate(p_tenant text,p_invitation text)
RETURNS TABLE(invitation_id text,organization_id text,principal_id text,owner_principal_id text,recipient_issuer text,recipient_subject text,status text,version bigint,expires_at text,origin_witness jsonb,transition_witness jsonb,owner_root jsonb,membership_current boolean)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $recipient$
 SELECT i.invitation_id,i.organization_id,i.principal_id,i.owner_principal_id,i.recipient_issuer,i.recipient_subject,i.status,i.version,
  to_char(i.expires_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),i.origin_witness,i.transition_witness,
  vrx_control.console_root_candidate(p_tenant,i.owner_principal_id),
  EXISTS(SELECT 1 FROM vrx_control.oidc_memberships m
   JOIN vrx_identity.principals p ON p.tenant_id=m.tenant_id AND p.principal_id=m.principal_id AND p.status='active' AND p.principal_type='human'
   JOIN vrx_identity.organizations o ON o.tenant_id=p.tenant_id AND o.organization_id=p.organization_id AND o.status='active'
   JOIN vrx_identity.tenants t ON t.tenant_id=m.tenant_id AND t.status='active'
   WHERE m.tenant_id=p_tenant AND m.principal_id=i.principal_id AND m.issuer=i.recipient_issuer AND m.subject=i.recipient_subject AND m.status='active')
 FROM vrx_identity.membership_invitations i
 WHERE i.tenant_id=p_tenant AND i.invitation_id=p_invitation AND p_tenant=current_setting('veraxiv.tenant_id',true)
$recipient$;
REVOKE ALL ON FUNCTION vrx_control.recipient_invitation_candidate(text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION vrx_control.recipient_invitation_candidate(text,text) TO vrx_control_runtime;
RESET ROLE;
REVOKE CREATE ON SCHEMA vrx_control FROM vrx_control_auth_owner;
COMMIT;
