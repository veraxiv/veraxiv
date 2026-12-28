-- Passwordless local peer identity; no public control/registry/admin privileges.
BEGIN;
CREATE ROLE vrx_slack_delivery LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE INHERIT NOBYPASSRLS CONNECTION LIMIT 4 IN ROLE vrx_approval_delivery_runtime;
SET LOCAL ROLE vrx_control_owner;
-- PUBLIC restrictive policies remain effective if the login SET ROLEs to its
-- delivery group. session_user is fixed by database authentication.
CREATE POLICY local_slack_session_scope ON vrx_control.approval_delivery_installations AS RESTRICTIVE TO PUBLIC
 USING(session_user<>'vrx_slack_delivery' OR tenant_id='tenant-local') WITH CHECK(session_user<>'vrx_slack_delivery' OR tenant_id='tenant-local');
CREATE POLICY local_slack_session_scope ON vrx_control.approval_delivery_jobs AS RESTRICTIVE TO PUBLIC
 USING(session_user<>'vrx_slack_delivery' OR tenant_id='tenant-local') WITH CHECK(session_user<>'vrx_slack_delivery' OR tenant_id='tenant-local');
CREATE POLICY local_slack_session_scope ON vrx_control.approval_delivery_events AS RESTRICTIVE TO PUBLIC
 USING(session_user<>'vrx_slack_delivery' OR tenant_id='tenant-local') WITH CHECK(session_user<>'vrx_slack_delivery' OR tenant_id='tenant-local');
CREATE POLICY local_slack_session_scope ON vrx_control.action_evaluations AS RESTRICTIVE TO PUBLIC
 USING(session_user<>'vrx_slack_delivery' OR tenant_id='tenant-local') WITH CHECK(session_user<>'vrx_slack_delivery' OR tenant_id='tenant-local');
CREATE POLICY local_slack_session_scope ON vrx_control.action_proposal_state AS RESTRICTIVE TO PUBLIC
 USING(session_user<>'vrx_slack_delivery' OR tenant_id='tenant-local') WITH CHECK(session_user<>'vrx_slack_delivery' OR tenant_id='tenant-local');
CREATE OR REPLACE FUNCTION vrx_control.lock_approval_delivery_installation(t text,j uuid,l uuid,iid text,g bigint,c jsonb)
 RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
BEGIN
 IF (session_user='vrx_slack_delivery' AND t IS DISTINCT FROM 'tenant-local') OR t IS DISTINCT FROM current_setting('veraxiv.tenant_id',true) OR jsonb_typeof(c) IS DISTINCT FROM 'object'
  OR c->>'tenant_id' IS DISTINCT FROM t OR c->>'provider' IS DISTINCT FROM 'slack' OR g<1 OR g>9007199254740991
 THEN RETURN false; END IF;
 PERFORM i.installation_id FROM vrx_control.approval_delivery_installations i
 JOIN vrx_control.approval_delivery_jobs job ON job.tenant_id=i.tenant_id AND job.installation_id=i.installation_id
 JOIN vrx_control.approval_delivery_runtime_links link ON link.tenant_id=i.tenant_id AND link.installation_id=i.installation_id
 JOIN vrx_control.runtime_configuration_heads head ON head.tenant_id=link.tenant_id AND head.profile_id=link.runtime_profile_id
 JOIN vrx_control.runtime_configuration_revisions revision ON revision.tenant_id=head.tenant_id AND revision.profile_id=head.profile_id AND revision.revision=head.revision
 WHERE head.revision+1=i.generation AND revision.profile_digest=link.profile_digest
  AND revision.configuration->'enabled'='true'::jsonb AND revision.configuration->>'expected_profile_digest'=link.profile_digest
  AND revision.configuration->'target'=jsonb_build_object('managed_target_reference',link.managed_target_reference)
  AND revision.witness #>> '{payload,profile,category}'='APPROVAL_CHANNEL'
  AND revision.witness #>> '{payload,profile,implementation}'='SLACK_APPROVAL_DELIVERY'
  AND revision.witness #>> '{payload,profile,managed_target_reference}'=link.managed_target_reference
  AND job.tenant_id=t AND job.job_id=j AND job.lease_id=l AND job.installation_id=iid AND job.installation_generation=g AND job.claims=c
  AND job.state='CLAIMED' AND job.lease_until>clock_timestamp() AND job.expires_at>clock_timestamp()
  AND i.generation=job.installation_generation AND i.status='ACTIVE' AND i.provider='slack' AND i.team_id=c->>'installation_id'
 FOR SHARE OF i;
 RETURN FOUND;
END $$;
RESET ROLE;
COMMIT;
