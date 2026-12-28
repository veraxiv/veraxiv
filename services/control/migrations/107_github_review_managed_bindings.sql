-- Derive managed callback bindings only at protected dispatch admission.
BEGIN;
SET LOCAL ROLE vrx_control_owner;
CREATE FUNCTION vrx_control.guard_github_review_delivery_insert() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
 IF NEW.state<>'PENDING' OR NEW.lease_id IS NOT NULL OR NEW.lease_until IS NOT NULL OR NEW.check_run_id IS NOT NULL
 THEN RAISE EXCEPTION 'GitHub review job must start pending' USING ERRCODE='23514'; END IF;
 NEW.created_at:=clock_timestamp();NEW.updated_at:=NEW.created_at;
 RETURN NEW;
END $$;
CREATE TRIGGER github_review_initial_state BEFORE INSERT ON vrx_control.github_review_delivery_jobs
 FOR EACH ROW EXECUTE FUNCTION vrx_control.guard_github_review_delivery_insert();
REVOKE ALL ON FUNCTION vrx_control.guard_github_review_delivery_insert() FROM PUBLIC;

CREATE TABLE vrx_control.managed_github_review_bindings (
 tenant_id text NOT NULL,job_id uuid NOT NULL,target_reference text NOT NULL,
 pull_number bigint NOT NULL,head_sha text NOT NULL,claims jsonb NOT NULL,
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(tenant_id,job_id),FOREIGN KEY(tenant_id,job_id) REFERENCES vrx_control.github_review_delivery_jobs,
 CHECK(vrx_control.check_github_review_delivery_claims(claims,tenant_id)),
 CHECK(target_reference=claims->>'installation_id' AND pull_number=(claims->>'pull_number')::bigint AND head_sha=claims->>'expected_head_sha')
);
ALTER TABLE vrx_control.managed_github_review_bindings ENABLE ROW LEVEL SECURITY;
ALTER TABLE vrx_control.managed_github_review_bindings FORCE ROW LEVEL SECURITY;
CREATE POLICY managed_github_binding_tenant ON vrx_control.managed_github_review_bindings
 USING(tenant_id=current_setting('veraxiv.tenant_id',true)) WITH CHECK(tenant_id=current_setting('veraxiv.tenant_id',true));
CREATE POLICY managed_github_binding_private_scope ON vrx_control.managed_github_review_bindings AS RESTRICTIVE TO PUBLIC
 USING(session_user<>'vrx_github_review_delivery' OR tenant_id='tenant-local')
 WITH CHECK(session_user<>'vrx_github_review_delivery' OR tenant_id='tenant-local');
CREATE TRIGGER managed_github_binding_immutable BEFORE UPDATE OR DELETE ON vrx_control.managed_github_review_bindings
 FOR EACH ROW EXECUTE FUNCTION vrx_control.reject_delivery_event_mutation();
CREATE INDEX managed_github_binding_lookup ON vrx_control.managed_github_review_bindings(tenant_id,target_reference,pull_number,head_sha);
REVOKE ALL ON vrx_control.managed_github_review_bindings FROM PUBLIC,vrx_control_runtime,vrx_github_review_delivery_runtime,vrx_github_review_installation_provisioner;

CREATE FUNCTION vrx_control.bind_dispatched_github_review() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
BEGIN
 IF NEW.state<>'DISPATCHING' OR OLD.state='DISPATCHING' THEN RETURN NEW; END IF;
 -- The mandatory BEFORE UPDATE trigger has checked/locked current native
 -- desired head, installation and human mapping. Serialize the PR/head pointer
 -- too: a PR review has no Veraxiv action token and must remain unambiguous.
 PERFORM pg_advisory_xact_lock(hashtextextended(jsonb_build_array('github-review-binding',NEW.tenant_id,NEW.claims->>'installation_id',NEW.claims->>'pull_number',NEW.claims->>'expected_head_sha')::text,0));
 IF EXISTS(SELECT 1 FROM vrx_control.managed_github_review_bindings b
  JOIN vrx_control.github_review_delivery_jobs j USING(tenant_id,job_id)
  WHERE b.tenant_id=NEW.tenant_id AND b.target_reference=NEW.claims->>'installation_id'
   AND b.pull_number=(NEW.claims->>'pull_number')::bigint AND b.head_sha=NEW.claims->>'expected_head_sha'
   AND b.job_id<>NEW.job_id AND j.expires_at>clock_timestamp() AND j.state IN ('DISPATCHING','SENT','OUTCOME_UNKNOWN'))
 THEN RAISE EXCEPTION 'GitHub review binding already live' USING ERRCODE='23514'; END IF;
 INSERT INTO vrx_control.managed_github_review_bindings(tenant_id,job_id,target_reference,pull_number,head_sha,claims)
 VALUES(NEW.tenant_id,NEW.job_id,NEW.claims->>'installation_id',(NEW.claims->>'pull_number')::bigint,NEW.claims->>'expected_head_sha',NEW.claims);
 RETURN NEW;
END $$;
CREATE TRIGGER github_review_bind_dispatch AFTER UPDATE ON vrx_control.github_review_delivery_jobs
 FOR EACH ROW EXECUTE FUNCTION vrx_control.bind_dispatched_github_review();
REVOKE ALL ON FUNCTION vrx_control.bind_dispatched_github_review() FROM PUBLIC;

CREATE FUNCTION vrx_control.resolve_managed_github_review_binding(t text,target text,pr bigint,head text) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER STRICT SET search_path=pg_catalog AS $$
DECLARE result jsonb;matches bigint;
BEGIN
 IF current_setting('veraxiv.tenant_id',true) IS DISTINCT FROM t THEN RAISE EXCEPTION 'tenant context required' USING ERRCODE='42501'; END IF;
 IF target !~ '^github-review-[0-9a-f]{64}$' OR pr NOT BETWEEN 1 AND 9007199254740991 OR head !~ '^[0-9a-f]{40}$' THEN RETURN NULL; END IF;
 SELECT count(*),(jsonb_agg(b.claims))->0 INTO matches,result
 FROM vrx_control.managed_github_review_bindings b
 JOIN vrx_control.github_review_delivery_jobs j USING(tenant_id,job_id)
 JOIN vrx_control.github_review_installations i ON i.tenant_id=j.tenant_id AND i.installation_id=j.installation_id
 JOIN vrx_control.runtime_configuration_heads h ON h.tenant_id=i.tenant_id AND h.profile_id=i.runtime_profile_id
 WHERE b.tenant_id=t AND b.target_reference=target AND b.pull_number=pr AND b.head_sha=head
  AND j.state IN ('DISPATCHING','SENT','OUTCOME_UNKNOWN') AND j.expires_at>clock_timestamp()
  AND i.status='ACTIVE' AND i.generation=j.installation_generation AND h.revision+1=i.generation;
 -- No owner-written legacy table or latest-row fallback is consulted.
 IF matches<>1 THEN RETURN NULL; END IF;
 RETURN result;
END $$;
REVOKE ALL ON FUNCTION vrx_control.resolve_managed_github_review_binding(text,text,bigint,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION vrx_control.resolve_managed_github_review_binding(text,text,bigint,text) TO vrx_control_runtime;
RESET ROLE;
COMMIT;
