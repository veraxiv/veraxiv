-- Fixed bounded ownership reads. Selectors never provide original identity.
BEGIN;
GRANT CREATE ON SCHEMA vrx_control TO vrx_control_auth_owner;
GRANT SELECT ON vrx_control.console_ownership_transfers TO vrx_control_auth_owner;
SET ROLE vrx_control_auth_owner;
CREATE FUNCTION vrx_control.console_ownership_target_candidate(p_tenant text,p_principal text,p_issuer text)
RETURNS TABLE(organization_id text,identity_subject text,identity_generation bigint,reader_overlap boolean)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $target$
 SELECT p.organization_id,min(m.subject),t.identity_generation,
  EXISTS(SELECT 1 FROM vrx_control.console_roles r WHERE r.tenant_id=p_tenant AND r.principal_id=p_principal AND r.role='console_reader' AND r.status='active')
  OR EXISTS(SELECT 1 FROM vrx_control.console_role_epochs e WHERE e.tenant_id=p_tenant AND e.principal_id=p_principal AND e.role='console_reader' AND e.status='active')
 FROM vrx_identity.principals p
 JOIN vrx_identity.organizations o ON o.tenant_id=p.tenant_id AND o.organization_id=p.organization_id AND o.status='active'
 JOIN vrx_identity.tenants t ON t.tenant_id=p.tenant_id AND t.status='active'
 JOIN vrx_control.oidc_memberships m ON m.tenant_id=p.tenant_id AND m.principal_id=p.principal_id AND m.issuer=p_issuer AND m.status='active'
 WHERE p.tenant_id=p_tenant AND p.principal_id=p_principal AND p.status='active' AND p.principal_type='human'
  AND p_tenant=current_setting('veraxiv.tenant_id',true)
 GROUP BY p.organization_id,t.identity_generation HAVING count(*)=1
$target$;
CREATE FUNCTION vrx_control.console_ownership_transfer_candidates(p_tenant text,p_after text DEFAULT NULL,p_transfer text DEFAULT NULL)
RETURNS TABLE(transfer_id text,owner_principal_id text,target_principal_id text,target_organization_id text,target_identity_issuer text,target_identity_subject text,
 previous_ordinal bigint,previous_root_digest text,previous_generation bigint,approval_valid_until text,status text,version bigint,proposal_witness jsonb,acceptance_witness jsonb,owner_root jsonb,target_root jsonb,target_current boolean,reader_overlap boolean)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $transfers$
 SELECT x.transfer_id,x.owner_principal_id,x.target_principal_id,x.target_organization_id,x.target_identity_issuer,x.target_identity_subject,
  x.previous_ordinal,x.previous_root_digest,x.previous_generation,to_char(x.approval_valid_until AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),
  x.status,x.version,x.proposal_witness,x.acceptance_witness,
  vrx_control.console_root_candidate(p_tenant,x.owner_principal_id),vrx_control.console_root_candidate(p_tenant,x.target_principal_id),
  EXISTS(SELECT 1 FROM vrx_control.console_ownership_target_candidate(p_tenant,x.target_principal_id,x.target_identity_issuer) target
   WHERE target.organization_id=x.target_organization_id AND target.identity_subject=x.target_identity_subject),
  EXISTS(SELECT 1 FROM vrx_control.console_roles r WHERE r.tenant_id=p_tenant AND r.principal_id=x.target_principal_id AND r.role='console_reader' AND r.status='active')
   OR EXISTS(SELECT 1 FROM vrx_control.console_role_epochs e WHERE e.tenant_id=p_tenant AND e.principal_id=x.target_principal_id AND e.role='console_reader' AND e.status='active')
 FROM vrx_control.console_ownership_transfers x
 WHERE x.tenant_id=p_tenant AND p_tenant=current_setting('veraxiv.tenant_id',true)
  AND (p_after IS NULL OR x.transfer_id COLLATE "C">p_after COLLATE "C") AND (p_transfer IS NULL OR x.transfer_id=p_transfer)
 ORDER BY x.transfer_id COLLATE "C" LIMIT 26
$transfers$;
REVOKE ALL ON FUNCTION vrx_control.console_ownership_target_candidate(text,text,text),vrx_control.console_ownership_transfer_candidates(text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION vrx_control.console_ownership_target_candidate(text,text,text),vrx_control.console_ownership_transfer_candidates(text,text,text) TO vrx_control_runtime;
RESET ROLE;
REVOKE CREATE ON SCHEMA vrx_control FROM vrx_control_auth_owner;
COMMIT;
