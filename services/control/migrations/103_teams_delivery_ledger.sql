-- Private Teams ledger. No approval, installation or action mutation authority.
BEGIN;
CREATE ROLE vrx_teams_delivery_runtime NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS;
CREATE ROLE vrx_teams_delivery LOGIN PASSWORD NULL NOSUPERUSER NOCREATEDB NOCREATEROLE INHERIT NOBYPASSRLS
 CONNECTION LIMIT 4 IN ROLE vrx_teams_delivery_runtime;
GRANT USAGE ON SCHEMA vrx_control TO vrx_teams_delivery_runtime;
SET LOCAL ROLE vrx_control_owner;
CREATE FUNCTION vrx_control.check_teams_delivery_claims(c jsonb,t text) RETURNS boolean
LANGUAGE plpgsql IMMUTABLE STRICT SET search_path=pg_catalog AS $$
DECLARE keys text[];
BEGIN
 IF jsonb_typeof(c)<>'object' OR octet_length(c::text)>8192 THEN RETURN false; END IF;
 SELECT array_agg(k ORDER BY k) INTO keys FROM jsonb_object_keys(c) k;
 IF keys IS DISTINCT FROM ARRAY['action_digest','action_id','binding_generation','conversation_id','decision_context_digest','disposition','expires_at','installation_id','nonce','provider','reviewer_principal_id','schema_version','service_url','teams_app_id','teams_tenant_id','tenant_id']::text[] THEN RETURN false; END IF;
 IF EXISTS(SELECT 1 FROM jsonb_each(c) e WHERE jsonb_typeof(e.value) IS DISTINCT FROM CASE WHEN e.key IN ('binding_generation','expires_at') THEN 'number' ELSE 'string' END) THEN RETURN false; END IF;
 RETURN coalesce(c->>'schema_version'='1.3' AND c->>'provider'='teams' AND c->>'tenant_id'=t
  AND t ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$' AND c->>'action_id' ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
  AND c->>'reviewer_principal_id' ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
  AND c->>'action_digest' ~ '^sha256:[0-9a-f]{64}$' AND c->>'decision_context_digest' ~ '^sha256:[0-9a-f]{64}$'
  AND c->>'installation_id' ~ '^teams-review-[0-9a-f]{64}$' AND c->>'disposition'='APPROVED'
  AND c->>'nonce' ~ '^[A-Za-z0-9_-]{32,128}$'
  AND c->>'binding_generation' ~ '^[1-9][0-9]{0,15}$' AND (c->>'binding_generation')::numeric<=9007199254740991
  AND c->>'expires_at' ~ '^[1-9][0-9]{0,15}$' AND (c->>'expires_at')::numeric<=9007199254740991
  AND c->>'teams_app_id' ~ '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$'
  AND c->>'teams_tenant_id' ~ '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$'
  AND length(c->>'conversation_id') BETWEEN 1 AND 1024 AND c->>'conversation_id' ~ '^[A-Za-z0-9][A-Za-z0-9._:@;=+,-]*$'
  AND c->>'service_url'='https://smba.trafficmanager.net/teams/',false);
END $$;
REVOKE ALL ON FUNCTION vrx_control.check_teams_delivery_claims(jsonb,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION vrx_control.check_teams_delivery_claims(jsonb,text) TO vrx_teams_delivery_runtime;
CREATE TABLE vrx_control.teams_delivery_jobs (
 tenant_id text NOT NULL,job_id uuid NOT NULL,installation_id text NOT NULL,installation_generation bigint NOT NULL CHECK(installation_generation BETWEEN 1 AND 9007199254740991),
 action_id text NOT NULL,action_digest text NOT NULL CHECK(action_digest ~ '^sha256:[0-9a-f]{64}$'),
 decision_context_digest text NOT NULL CHECK(decision_context_digest ~ '^sha256:[0-9a-f]{64}$'),
 claims jsonb NOT NULL,expires_at timestamptz NOT NULL,
 state text NOT NULL DEFAULT 'PENDING' CHECK(state IN ('PENDING','CLAIMED','DISPATCHING','SENT','REJECTED','OUTCOME_UNKNOWN','EXPIRED')),
 lease_id uuid,lease_until timestamptz,conversation_id text,message_id text,
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(tenant_id,job_id),UNIQUE(tenant_id,installation_id,installation_generation,action_id,action_digest,decision_context_digest),
 FOREIGN KEY(tenant_id,installation_id) REFERENCES vrx_control.teams_delivery_installations,
 FOREIGN KEY(tenant_id,action_id) REFERENCES vrx_control.action_proposals,
 CHECK(vrx_control.check_teams_delivery_claims(claims,tenant_id)),
 CHECK(claims->>'action_id'=action_id AND claims->>'action_digest'=action_digest AND claims->>'decision_context_digest'=decision_context_digest),
 CHECK(expires_at=to_timestamp((claims->>'expires_at')::bigint)),
 CHECK((lease_id IS NULL)=(lease_until IS NULL)),CHECK((state IN ('CLAIMED','DISPATCHING'))=(lease_id IS NOT NULL)),
 CHECK((state='SENT')=(conversation_id IS NOT NULL AND message_id IS NOT NULL)),
 CHECK(message_id IS NULL OR (length(message_id) BETWEEN 1 AND 256 AND message_id !~ '[[:cntrl:]]'))
);
CREATE TABLE vrx_control.teams_delivery_events (
 tenant_id text NOT NULL,job_id uuid NOT NULL,event_id uuid NOT NULL,state text NOT NULL CHECK(state IN ('PENDING','CLAIMED','DISPATCHING','SENT','REJECTED','OUTCOME_UNKNOWN','EXPIRED')),
 recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),PRIMARY KEY(tenant_id,event_id),
 FOREIGN KEY(tenant_id,job_id) REFERENCES vrx_control.teams_delivery_jobs
);
ALTER TABLE vrx_control.teams_delivery_jobs ENABLE ROW LEVEL SECURITY;
ALTER TABLE vrx_control.teams_delivery_jobs FORCE ROW LEVEL SECURITY;
ALTER TABLE vrx_control.teams_delivery_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE vrx_control.teams_delivery_events FORCE ROW LEVEL SECURITY;
CREATE POLICY teams_job_tenant ON vrx_control.teams_delivery_jobs USING(tenant_id=current_setting('veraxiv.tenant_id',true)) WITH CHECK(tenant_id=current_setting('veraxiv.tenant_id',true));
CREATE POLICY teams_event_tenant ON vrx_control.teams_delivery_events USING(tenant_id=current_setting('veraxiv.tenant_id',true)) WITH CHECK(tenant_id=current_setting('veraxiv.tenant_id',true));
DO $$ DECLARE tab text;BEGIN
 FOREACH tab IN ARRAY ARRAY['teams_delivery_installations','teams_delivery_jobs','teams_delivery_events','action_evaluations','action_proposal_state'] LOOP
  EXECUTE format('CREATE POLICY local_teams_session_scope ON vrx_control.%I AS RESTRICTIVE TO PUBLIC USING(session_user<>''vrx_teams_delivery'' OR tenant_id=''tenant-local'') WITH CHECK(session_user<>''vrx_teams_delivery'' OR tenant_id=''tenant-local'')',tab);
 END LOOP;
END $$;
CREATE TRIGGER teams_delivery_guard BEFORE UPDATE ON vrx_control.teams_delivery_jobs FOR EACH ROW EXECUTE FUNCTION vrx_control.guard_approval_delivery();
CREATE TRIGGER teams_delivery_event_immutable BEFORE UPDATE OR DELETE ON vrx_control.teams_delivery_events FOR EACH ROW EXECUTE FUNCTION vrx_control.reject_delivery_event_mutation();
CREATE INDEX teams_delivery_action_history ON vrx_control.teams_delivery_jobs(tenant_id,action_id,created_at DESC,job_id DESC);
CREATE INDEX teams_delivery_recovery ON vrx_control.teams_delivery_jobs(tenant_id,installation_id,updated_at,job_id) WHERE state IN ('PENDING','CLAIMED','DISPATCHING');
REVOKE ALL ON vrx_control.teams_delivery_jobs,vrx_control.teams_delivery_events FROM PUBLIC,vrx_control_runtime,vrx_approval_delivery_runtime,vrx_teams_installation_provisioner;
GRANT SELECT ON vrx_control.teams_delivery_installations,vrx_control.teams_delivery_jobs,vrx_control.teams_delivery_events,vrx_control.action_evaluations,vrx_control.action_proposal_state TO vrx_teams_delivery_runtime;
GRANT INSERT ON vrx_control.teams_delivery_jobs,vrx_control.teams_delivery_events TO vrx_teams_delivery_runtime;
GRANT UPDATE ON vrx_control.teams_delivery_jobs TO vrx_teams_delivery_runtime;
GRANT SELECT(tenant_id,job_id,installation_id,installation_generation,action_id,action_digest,decision_context_digest,expires_at,state,created_at,updated_at)
 ON vrx_control.teams_delivery_jobs TO vrx_control_runtime;
RESET ROLE;

GRANT CREATE ON SCHEMA vrx_control TO vrx_channel_binding_owner;
SET LOCAL ROLE vrx_channel_binding_owner;
CREATE FUNCTION vrx_control.read_teams_reviewer_generation(t text,i text,reviewer text) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER STRICT SET search_path=pg_catalog AS $$
BEGIN
 IF (session_user='vrx_teams_delivery' AND t IS DISTINCT FROM 'tenant-local') OR current_setting('veraxiv.tenant_id',true) IS DISTINCT FROM t THEN RAISE EXCEPTION 'tenant context required' USING ERRCODE='42501'; END IF;
 RETURN vrx_control.read_channel_reviewer_generation(t,'teams',i,reviewer);
END $$;
CREATE FUNCTION vrx_control.lock_teams_reviewer_generation(t text,i text,reviewer text,g bigint) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER STRICT SET search_path=pg_catalog AS $$
DECLARE generation bigint;
BEGIN
 IF (session_user='vrx_teams_delivery' AND t IS DISTINCT FROM 'tenant-local') OR current_setting('veraxiv.tenant_id',true) IS DISTINCT FROM t OR g NOT BETWEEN 1 AND 9007199254740991 THEN RETURN false; END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(jsonb_build_array('channel-reviewer',t,'teams',i)::text,0));
 SELECT revision INTO generation FROM vrx_control.channel_reviewer_heads WHERE tenant_id=t AND provider='teams' AND installation_id=i FOR SHARE;
 IF NOT FOUND OR generation IS DISTINCT FROM g THEN RETURN false; END IF;
 PERFORM 1 FROM vrx_control.channel_reviewer_mappings m WHERE m.tenant_id=t AND m.provider='teams' AND m.installation_id=i AND m.principal_id=reviewer AND m.status='active'
  AND NOT EXISTS(SELECT 1 FROM vrx_control.approval_channel_reviewer_bindings b WHERE b.tenant_id=t AND b.provider='teams' AND b.installation_id=i AND b.external_user_id=m.external_user_id AND b.status='revoked') LIMIT 1 FOR SHARE OF m;
 IF NOT FOUND THEN RETURN false; END IF;
 RETURN vrx_control.lock_channel_reviewer_target(t,reviewer);
END $$;
REVOKE ALL ON FUNCTION vrx_control.read_teams_reviewer_generation(text,text,text),vrx_control.lock_teams_reviewer_generation(text,text,text,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION vrx_control.read_teams_reviewer_generation(text,text,text) TO vrx_teams_delivery_runtime;
GRANT EXECUTE ON FUNCTION vrx_control.lock_teams_reviewer_generation(text,text,text,bigint) TO vrx_control_owner;
RESET ROLE;
REVOKE CREATE ON SCHEMA vrx_control FROM vrx_channel_binding_owner;
SET LOCAL ROLE vrx_control_owner;
CREATE FUNCTION vrx_control.lock_teams_delivery_installation(t text,j uuid,l uuid,iid text,g bigint,c jsonb) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE candidate record;
BEGIN
 IF (session_user='vrx_teams_delivery' AND t IS DISTINCT FROM 'tenant-local') OR current_setting('veraxiv.tenant_id',true) IS DISTINCT FROM t
  OR NOT vrx_control.check_teams_delivery_claims(c,t) OR g NOT BETWEEN 1 AND 9007199254740991 THEN RETURN false; END IF;
 SELECT * INTO candidate FROM vrx_control.teams_delivery_installations i WHERE i.tenant_id=t AND i.installation_id=iid;
 IF NOT FOUND THEN RETURN false; END IF;
 PERFORM vrx_control.lock_approval_delivery_profile(t,candidate.runtime_profile_id);
 IF NOT vrx_control.lock_teams_reviewer_generation(t,candidate.managed_target_reference,c->>'reviewer_principal_id',(c->>'binding_generation')::bigint) THEN RETURN false; END IF;
 PERFORM 1 FROM vrx_control.teams_delivery_installations i
 JOIN vrx_control.teams_delivery_jobs job ON job.tenant_id=i.tenant_id AND job.installation_id=i.installation_id
 JOIN vrx_control.runtime_configuration_heads head ON head.tenant_id=i.tenant_id AND head.profile_id=i.runtime_profile_id
 JOIN vrx_control.runtime_configuration_revisions revision ON revision.tenant_id=head.tenant_id AND revision.profile_id=head.profile_id AND revision.revision=head.revision
 JOIN vrx_control.action_evaluations evaluation ON evaluation.tenant_id=job.tenant_id AND evaluation.action_id=job.action_id
 JOIN vrx_control.action_proposal_state state ON state.tenant_id=job.tenant_id AND state.action_id=job.action_id
 WHERE i.tenant_id=t AND i.installation_id=iid AND i.generation=g AND i.status='ACTIVE'
  AND head.revision+1=i.generation AND revision.profile_digest=i.profile_digest
  AND revision.configuration->'enabled'='true'::jsonb AND revision.configuration->>'expected_profile_digest'=i.profile_digest
  AND revision.configuration->'target'=jsonb_build_object('managed_target_reference',i.managed_target_reference)
  AND revision.witness #>> '{payload,profile,category}'='APPROVAL_CHANNEL'
  AND revision.witness #>> '{payload,profile,implementation}'='TEAMS_APPROVAL_DELIVERY'
  AND revision.witness #>> '{payload,profile,managed_target_reference}'=i.managed_target_reference
  AND job.job_id=j AND job.lease_id=l AND job.installation_generation=g AND job.claims=c AND job.state='CLAIMED'
  AND job.lease_until>clock_timestamp() AND job.expires_at>clock_timestamp()
  AND job.action_digest=evaluation.action_digest AND evaluation.outcome='REQUIRE_APPROVAL'
  AND state.authorization_outcome='REQUIRE_APPROVAL' AND state.approval_status='WAITING_APPROVAL' AND state.execution='NOT_STARTED'
  AND c->>'installation_id'=i.managed_target_reference AND c->>'teams_tenant_id'=i.metadata->>'teams_tenant_id'
  AND c->>'teams_app_id'=i.metadata->>'app_id' AND c->>'conversation_id'=i.metadata->>'conversation_id' AND c->>'service_url'=i.metadata->>'service_url'
 FOR SHARE OF i,job,state;
 RETURN FOUND;
END $$;
CREATE FUNCTION vrx_control.guard_teams_delivery_dispatch() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
BEGIN
 IF NEW.state='DISPATCHING' AND OLD.state<>'DISPATCHING'
  AND NOT vrx_control.lock_teams_delivery_installation(NEW.tenant_id,NEW.job_id,NEW.lease_id,NEW.installation_id,NEW.installation_generation,NEW.claims)
 THEN RAISE EXCEPTION 'Teams dispatch admission refused' USING ERRCODE='23514'; END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER teams_dispatch_admission BEFORE UPDATE ON vrx_control.teams_delivery_jobs FOR EACH ROW EXECUTE FUNCTION vrx_control.guard_teams_delivery_dispatch();
REVOKE ALL ON FUNCTION vrx_control.lock_teams_delivery_installation(text,uuid,uuid,text,bigint,jsonb),vrx_control.guard_teams_delivery_dispatch() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION vrx_control.lock_teams_delivery_installation(text,uuid,uuid,text,bigint,jsonb) TO vrx_teams_delivery_runtime;
RESET ROLE;
COMMIT;
