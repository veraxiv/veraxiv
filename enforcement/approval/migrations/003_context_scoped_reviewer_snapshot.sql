-- Lock only reviewer authority relevant to the immutable approval context being reevaluated.
BEGIN;
SET ROLE vrx_approval_owner;

CREATE FUNCTION vrx_approval_private.lock_context_reviewer_snapshot(
 p_tenant text,p_action text,p_context_digest text
)
RETURNS TABLE(reviewer_principal_id text,reviewer_version bigint,reviewer_status text,
 reviewer_roles text[],reviewer_scope jsonb,principal_type text,principal_status text,tenant_status text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $snapshot$
DECLARE reviewer_row record;
BEGIN
 IF p_tenant IS NULL OR p_action IS NULL OR length(p_tenant)>128 OR length(p_action)>128
   OR (p_context_digest IS NOT NULL AND p_context_digest !~ '^sha256:[0-9a-f]{64}$') THEN
  RAISE EXCEPTION 'invalid approval snapshot scope' USING ERRCODE='22023';
 END IF;
 PERFORM set_config('veraxiv.tenant_id',p_tenant,true);
 -- All approval inserts use this same action fence. A NULL context deliberately
 -- locks no historical reviewers: no approval from an older context is eligible.
 PERFORM pg_advisory_xact_lock(hashtextextended(json_build_array(p_tenant,p_action)::text,662));
 IF p_context_digest IS NULL THEN RETURN; END IF;
 FOR reviewer_row IN
  SELECT DISTINCT a.reviewer_principal_id AS principal_id
   FROM vrx_approval.approvals a
   WHERE a.tenant_id=p_tenant AND a.action_id=p_action
     AND a.decision_context_digest=p_context_digest
   ORDER BY a.reviewer_principal_id
 LOOP
  RETURN QUERY
   SELECT r.principal_id,r.version,r.status,r.roles,r.scope,p.principal_type,p.status,t.status
    FROM vrx_approval.reviewers r
    JOIN vrx_identity.principals p ON p.tenant_id=r.tenant_id AND p.principal_id=r.principal_id
    JOIN vrx_identity.tenants t ON t.tenant_id=r.tenant_id
    WHERE r.tenant_id=p_tenant AND r.principal_id=reviewer_row.principal_id
    FOR SHARE OF r,p,t;
 END LOOP;
END $snapshot$;

REVOKE ALL ON FUNCTION vrx_approval_private.lock_context_reviewer_snapshot(text,text,text) FROM PUBLIC;
RESET ROLE;
COMMIT;
