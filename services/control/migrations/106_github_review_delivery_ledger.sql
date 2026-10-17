-- Private GitHub review ledger. No approval, installation or action mutation authority.
BEGIN;
CREATE ROLE vrx_github_review_delivery_runtime NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS;
CREATE ROLE vrx_github_review_delivery LOGIN PASSWORD NULL NOSUPERUSER NOCREATEDB NOCREATEROLE INHERIT NOBYPASSRLS
 CONNECTION LIMIT 4 IN ROLE vrx_github_review_delivery_runtime;
GRANT USAGE ON SCHEMA vrx_control TO vrx_github_review_delivery_runtime;
SET LOCAL ROLE vrx_control_owner;
CREATE FUNCTION vrx_control.check_github_review_delivery_claims(c jsonb,t text) RETURNS boolean
LANGUAGE plpgsql IMMUTABLE STRICT SET search_path=pg_catalog AS $$
DECLARE keys text[];issued timestamptz;
BEGIN
 IF jsonb_typeof(c)<>'object' OR octet_length(c::text)>8192 THEN RETURN false; END IF;
 SELECT array_agg(k ORDER BY k) INTO keys FROM jsonb_object_keys(c) k;
 IF keys IS DISTINCT FROM ARRAY['action_digest','action_id','app_id','binding_generation','decision_context_digest','expected_head_sha','expires_at','github_installation_id','installation_id','issued_at','nonce','pull_number','repository','repository_id','reviewer_principal_id','schema_version','tenant_id']::text[] THEN RETURN false; END IF;
 IF EXISTS(SELECT 1 FROM jsonb_each(c) e WHERE jsonb_typeof(e.value) IS DISTINCT FROM CASE WHEN e.key IN ('binding_generation','expires_at','pull_number') THEN 'number' ELSE 'string' END) THEN RETURN false; END IF;
 IF c->>'issued_at' !~ '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}([.][0-9]{3})?Z$' THEN RETURN false; END IF;
 issued:=(c->>'issued_at')::timestamptz;
 RETURN coalesce(c->>'schema_version'='1.4' AND c->>'tenant_id'=t
  AND t ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$' AND c->>'action_id' ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
  AND c->>'reviewer_principal_id' ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
  AND c->>'action_digest' ~ '^sha256:[0-9a-f]{64}$' AND c->>'decision_context_digest' ~ '^sha256:[0-9a-f]{64}$'
  AND c->>'installation_id' ~ '^github-review-[0-9a-f]{64}$' AND c->>'expected_head_sha' ~ '^[0-9a-f]{40}$'
  AND c->>'nonce' ~ '^[A-Za-z0-9_-]{32,128}$'
  AND c->>'binding_generation' ~ '^[1-9][0-9]{0,15}$' AND (c->>'binding_generation')::numeric<=9007199254740991
  AND c->>'expires_at' ~ '^[1-9][0-9]{0,15}$' AND (c->>'expires_at')::numeric<=9007199254740991
  AND c->>'pull_number' ~ '^[1-9][0-9]{0,15}$' AND (c->>'pull_number')::numeric<=9007199254740991
  AND c->>'app_id' ~ '^[1-9][0-9]{0,15}$' AND (c->>'app_id')::numeric<=9007199254740991
  AND c->>'github_installation_id' ~ '^[1-9][0-9]{0,15}$' AND (c->>'github_installation_id')::numeric<=9007199254740991
  AND c->>'repository_id' ~ '^[1-9][0-9]{0,15}$' AND (c->>'repository_id')::numeric<=9007199254740991
  AND c->>'repository' ~ '^[a-z0-9][a-z0-9-]{0,38}/[a-z0-9_.-]{1,100}$'
  AND split_part(c->>'repository','/',2) NOT IN ('.','..')
  AND to_timestamp((c->>'expires_at')::numeric)>issued AND to_timestamp((c->>'expires_at')::numeric)<=issued+interval '24 hours',false);
EXCEPTION WHEN invalid_datetime_format OR datetime_field_overflow OR numeric_value_out_of_range OR invalid_text_representation THEN RETURN false;
END $$;
REVOKE ALL ON FUNCTION vrx_control.check_github_review_delivery_claims(jsonb,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION vrx_control.check_github_review_delivery_claims(jsonb,text) TO vrx_github_review_delivery_runtime;
CREATE TABLE vrx_control.github_review_delivery_jobs (
 tenant_id text NOT NULL,job_id uuid NOT NULL,installation_id text NOT NULL,installation_generation bigint NOT NULL CHECK(installation_generation BETWEEN 1 AND 9007199254740991),
 action_id text NOT NULL,action_digest text NOT NULL CHECK(action_digest ~ '^sha256:[0-9a-f]{64}$'),
 decision_context_digest text NOT NULL CHECK(decision_context_digest ~ '^sha256:[0-9a-f]{64}$'),
 claims jsonb NOT NULL,expires_at timestamptz NOT NULL,
 state text NOT NULL DEFAULT 'PENDING' CHECK(state IN ('PENDING','CLAIMED','DISPATCHING','SENT','REJECTED','OUTCOME_UNKNOWN','EXPIRED')),
 lease_id uuid,lease_until timestamptz,check_run_id text,
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(tenant_id,job_id),UNIQUE(tenant_id,installation_id,installation_generation,action_id,action_digest,decision_context_digest),
 FOREIGN KEY(tenant_id,installation_id) REFERENCES vrx_control.github_review_installations,
 FOREIGN KEY(tenant_id,action_id) REFERENCES vrx_control.action_proposals,
 CHECK(vrx_control.check_github_review_delivery_claims(claims,tenant_id)),
 CHECK(claims->>'action_id'=action_id AND claims->>'action_digest'=action_digest AND claims->>'decision_context_digest'=decision_context_digest),
 CHECK(expires_at=to_timestamp((claims->>'expires_at')::bigint)),
 CHECK((lease_id IS NULL)=(lease_until IS NULL)),CHECK((state IN ('CLAIMED','DISPATCHING'))=(lease_id IS NOT NULL)),
 CHECK((state='SENT')=(check_run_id IS NOT NULL)),
 CHECK(check_run_id IS NULL OR (check_run_id ~ '^[1-9][0-9]{0,15}$' AND check_run_id::numeric<=9007199254740991))
);
CREATE TABLE vrx_control.github_review_delivery_events (
 tenant_id text NOT NULL,job_id uuid NOT NULL,event_id uuid NOT NULL,state text NOT NULL CHECK(state IN ('PENDING','CLAIMED','DISPATCHING','SENT','REJECTED','OUTCOME_UNKNOWN','EXPIRED')),
 recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),PRIMARY KEY(tenant_id,event_id),
 FOREIGN KEY(tenant_id,job_id) REFERENCES vrx_control.github_review_delivery_jobs
);
ALTER TABLE vrx_control.github_review_delivery_jobs ENABLE ROW LEVEL SECURITY;
ALTER TABLE vrx_control.github_review_delivery_jobs FORCE ROW LEVEL SECURITY;
ALTER TABLE vrx_control.github_review_delivery_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE vrx_control.github_review_delivery_events FORCE ROW LEVEL SECURITY;
CREATE POLICY github_review_job_tenant ON vrx_control.github_review_delivery_jobs USING(tenant_id=current_setting('veraxiv.tenant_id',true)) WITH CHECK(tenant_id=current_setting('veraxiv.tenant_id',true));
CREATE POLICY github_review_event_tenant ON vrx_control.github_review_delivery_events USING(tenant_id=current_setting('veraxiv.tenant_id',true)) WITH CHECK(tenant_id=current_setting('veraxiv.tenant_id',true));
DO $$ DECLARE tab text;BEGIN
 FOREACH tab IN ARRAY ARRAY['github_review_installations','github_review_delivery_jobs','github_review_delivery_events','action_evaluations','action_proposal_state'] LOOP
  EXECUTE format('CREATE POLICY local_github_review_session_scope ON vrx_control.%I AS RESTRICTIVE TO PUBLIC USING(session_user<>''vrx_github_review_delivery'' OR tenant_id=''tenant-local'') WITH CHECK(session_user<>''vrx_github_review_delivery'' OR tenant_id=''tenant-local'')',tab);
 END LOOP;
END $$;
CREATE TRIGGER github_review_delivery_guard BEFORE UPDATE ON vrx_control.github_review_delivery_jobs FOR EACH ROW EXECUTE FUNCTION vrx_control.guard_approval_delivery();
CREATE TRIGGER github_review_delivery_event_immutable BEFORE UPDATE OR DELETE ON vrx_control.github_review_delivery_events FOR EACH ROW EXECUTE FUNCTION vrx_control.reject_delivery_event_mutation();
CREATE INDEX github_review_delivery_action_history ON vrx_control.github_review_delivery_jobs(tenant_id,action_id,created_at DESC,job_id DESC);
CREATE INDEX github_review_delivery_recovery ON vrx_control.github_review_delivery_jobs(tenant_id,installation_id,updated_at,job_id) WHERE state IN ('PENDING','CLAIMED','DISPATCHING');
REVOKE ALL ON vrx_control.github_review_delivery_jobs,vrx_control.github_review_delivery_events FROM PUBLIC,vrx_control_runtime,vrx_approval_delivery_runtime,vrx_github_review_installation_provisioner;
GRANT SELECT ON vrx_control.github_review_installations,vrx_control.github_review_delivery_jobs,vrx_control.github_review_delivery_events,vrx_control.action_evaluations,vrx_control.action_proposal_state TO vrx_github_review_delivery_runtime;
GRANT INSERT ON vrx_control.github_review_delivery_jobs,vrx_control.github_review_delivery_events TO vrx_github_review_delivery_runtime;
GRANT UPDATE ON vrx_control.github_review_delivery_jobs TO vrx_github_review_delivery_runtime;
GRANT SELECT(tenant_id,job_id,installation_id,installation_generation,action_id,action_digest,decision_context_digest,expires_at,state,created_at,updated_at)
 ON vrx_control.github_review_delivery_jobs TO vrx_control_runtime;
RESET ROLE;

GRANT CREATE ON SCHEMA vrx_control TO vrx_channel_binding_owner;
SET LOCAL ROLE vrx_channel_binding_owner;
CREATE FUNCTION vrx_control.read_github_review_reviewer_generation(t text,i text,reviewer text) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER STRICT SET search_path=pg_catalog AS $$
BEGIN
 IF (session_user='vrx_github_review_delivery' AND t IS DISTINCT FROM 'tenant-local') OR current_setting('veraxiv.tenant_id',true) IS DISTINCT FROM t THEN RAISE EXCEPTION 'tenant context required' USING ERRCODE='42501'; END IF;
 RETURN vrx_control.read_channel_reviewer_generation(t,'github',i,reviewer);
END $$;
CREATE FUNCTION vrx_control.lock_github_review_reviewer_generation(t text,i text,reviewer text,g bigint) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER STRICT SET search_path=pg_catalog AS $$
DECLARE generation bigint;
BEGIN
 IF (session_user='vrx_github_review_delivery' AND t IS DISTINCT FROM 'tenant-local') OR current_setting('veraxiv.tenant_id',true) IS DISTINCT FROM t OR g NOT BETWEEN 1 AND 9007199254740991 THEN RETURN false; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(jsonb_build_array('channel-reviewer',t,'github',i)::text,0));
 SELECT revision INTO generation FROM vrx_control.channel_reviewer_heads WHERE tenant_id=t AND provider='github' AND installation_id=i FOR SHARE;
 IF NOT FOUND OR generation IS DISTINCT FROM g THEN RETURN false; END IF;
 PERFORM 1 FROM vrx_control.channel_reviewer_mappings m WHERE m.tenant_id=t AND m.provider='github' AND m.installation_id=i AND m.principal_id=reviewer AND m.status='active'
  AND NOT EXISTS(SELECT 1 FROM vrx_control.approval_channel_reviewer_bindings b WHERE b.tenant_id=t AND b.provider='github' AND b.installation_id=i AND b.external_user_id=m.external_user_id AND b.status='revoked') LIMIT 1 FOR SHARE OF m;
 IF NOT FOUND THEN RETURN false; END IF;
 RETURN vrx_control.lock_channel_reviewer_target(t,reviewer);
END $$;
REVOKE ALL ON FUNCTION vrx_control.read_github_review_reviewer_generation(text,text,text),vrx_control.lock_github_review_reviewer_generation(text,text,text,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION vrx_control.read_github_review_reviewer_generation(text,text,text) TO vrx_github_review_delivery_runtime;
GRANT EXECUTE ON FUNCTION vrx_control.lock_github_review_reviewer_generation(text,text,text,bigint) TO vrx_control_owner;
RESET ROLE;
REVOKE CREATE ON SCHEMA vrx_control FROM vrx_channel_binding_owner;
SET LOCAL ROLE vrx_control_owner;
CREATE FUNCTION vrx_control.lock_github_review_delivery_installation(t text,j uuid,l uuid,iid text,g bigint,c jsonb) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE candidate record;
BEGIN
 IF (session_user='vrx_github_review_delivery' AND t IS DISTINCT FROM 'tenant-local') OR current_setting('veraxiv.tenant_id',true) IS DISTINCT FROM t
  OR NOT vrx_control.check_github_review_delivery_claims(c,t) OR g NOT BETWEEN 1 AND 9007199254740991 THEN RETURN false; END IF;
 SELECT * INTO candidate FROM vrx_control.github_review_installations i WHERE i.tenant_id=t AND i.installation_id=iid;
 IF NOT FOUND THEN RETURN false; END IF;
 PERFORM vrx_control.lock_approval_delivery_profile(t,candidate.runtime_profile_id);
 IF NOT vrx_control.lock_github_review_reviewer_generation(t,candidate.managed_target_reference,c->>'reviewer_principal_id',(c->>'binding_generation')::bigint) THEN RETURN false; END IF;
 PERFORM 1 FROM vrx_control.github_review_installations i
 JOIN vrx_control.github_review_delivery_jobs job ON job.tenant_id=i.tenant_id AND job.installation_id=i.installation_id
 JOIN vrx_control.runtime_configuration_heads head ON head.tenant_id=i.tenant_id AND head.profile_id=i.runtime_profile_id
 JOIN vrx_control.runtime_configuration_revisions revision ON revision.tenant_id=head.tenant_id AND revision.profile_id=head.profile_id AND revision.revision=head.revision
 JOIN vrx_control.action_evaluations evaluation ON evaluation.tenant_id=job.tenant_id AND evaluation.action_id=job.action_id
 JOIN vrx_control.action_proposal_state state ON state.tenant_id=job.tenant_id AND state.action_id=job.action_id
 WHERE i.tenant_id=t AND i.installation_id=iid AND i.generation=g AND i.status='ACTIVE'
  AND head.revision+1=i.generation AND revision.profile_digest=i.profile_digest
  AND revision.configuration->'enabled'='true'::jsonb AND revision.configuration->>'expected_profile_digest'=i.profile_digest
  AND revision.configuration->'target'=jsonb_build_object('managed_target_reference',i.managed_target_reference)
  AND revision.witness #>> '{payload,profile,category}'='APPROVAL_CHANNEL'
  AND revision.witness #>> '{payload,profile,implementation}'='GITHUB_APPROVAL_DELIVERY'
  AND revision.witness #>> '{payload,profile,managed_target_reference}'=i.managed_target_reference
  AND job.job_id=j AND job.lease_id=l AND job.installation_generation=g AND job.claims=c AND job.state='CLAIMED'
  AND job.lease_until>clock_timestamp() AND job.expires_at>clock_timestamp()
  AND job.action_digest=evaluation.action_digest AND evaluation.outcome='REQUIRE_APPROVAL'
  AND state.authorization_outcome='REQUIRE_APPROVAL' AND state.approval_status='WAITING_APPROVAL' AND state.execution='NOT_STARTED'
  AND c->>'installation_id'=i.managed_target_reference AND c->>'app_id'=i.metadata->>'app_id'
  AND c->>'github_installation_id'=i.metadata->>'installation_id' AND c->>'repository_id'=i.metadata->>'repository_id'
  AND c->>'repository'=(i.metadata->>'owner')||'/'||(i.metadata->>'repository')
  AND (c->>'issued_at')::timestamptz BETWEEN clock_timestamp()-interval '30 seconds' AND clock_timestamp()
 FOR SHARE OF i,job,state;
 RETURN FOUND;
END $$;
CREATE FUNCTION vrx_control.guard_github_review_delivery_dispatch() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
BEGIN
 IF NEW.state='DISPATCHING' AND OLD.state<>'DISPATCHING'
  AND NOT vrx_control.lock_github_review_delivery_installation(NEW.tenant_id,NEW.job_id,NEW.lease_id,NEW.installation_id,NEW.installation_generation,NEW.claims)
 THEN RAISE EXCEPTION 'GitHub review dispatch admission refused' USING ERRCODE='23514'; END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER github_review_dispatch_admission BEFORE UPDATE ON vrx_control.github_review_delivery_jobs FOR EACH ROW EXECUTE FUNCTION vrx_control.guard_github_review_delivery_dispatch();
REVOKE ALL ON FUNCTION vrx_control.lock_github_review_delivery_installation(text,uuid,uuid,text,bigint,jsonb),vrx_control.guard_github_review_delivery_dispatch() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION vrx_control.lock_github_review_delivery_installation(text,uuid,uuid,text,bigint,jsonb) TO vrx_github_review_delivery_runtime;
RESET ROLE;
COMMIT;
