-- Require the protected installed channel/current native head at admission.
-- Unlinked legacy ACTIVE metadata cannot bypass native disconnect projection.
BEGIN;
SET LOCAL ROLE vrx_control_owner;
CREATE OR REPLACE FUNCTION vrx_control.lock_approval_delivery_installation(t text,j uuid,l uuid,iid text,g bigint,c jsonb)
 RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
BEGIN
 IF t IS DISTINCT FROM current_setting('veraxiv.tenant_id',true) OR jsonb_typeof(c) IS DISTINCT FROM 'object'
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
REVOKE ALL ON FUNCTION vrx_control.lock_approval_delivery_installation(text,uuid,uuid,text,bigint,jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION vrx_control.lock_approval_delivery_installation(text,uuid,uuid,text,bigint,jsonb) TO vrx_approval_delivery_runtime;
RESET ROLE;
COMMIT;
