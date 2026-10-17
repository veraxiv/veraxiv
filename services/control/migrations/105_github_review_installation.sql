-- Distinct inactive GitHub review metadata and original-native-MFA head projection.
BEGIN;
CREATE ROLE vrx_github_review_installation_provisioner LOGIN PASSWORD NULL CONNECTION LIMIT 2
 NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS;
GRANT USAGE ON SCHEMA vrx_control TO vrx_github_review_installation_provisioner;
SET LOCAL ROLE vrx_control_owner;
CREATE TABLE vrx_control.github_review_installations (
 tenant_id text NOT NULL REFERENCES vrx_identity.tenants(tenant_id),
 installation_id text NOT NULL CHECK(installation_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'),
 runtime_profile_id text NOT NULL CHECK(runtime_profile_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'),
 profile_digest text NOT NULL CHECK(profile_digest ~ '^sha256:[0-9a-f]{64}$'),
 managed_target_reference text NOT NULL CHECK(managed_target_reference ~ '^github-review-[0-9a-f]{64}$'),
 metadata jsonb NOT NULL CHECK(jsonb_typeof(metadata)='object' AND octet_length(metadata::text)<=8192),
 generation bigint NOT NULL CHECK(generation BETWEEN 1 AND 9007199254740991),
 status text NOT NULL CHECK(status IN ('ACTIVE','DISCONNECTED')),
 PRIMARY KEY(tenant_id,installation_id),UNIQUE(tenant_id,runtime_profile_id),UNIQUE(tenant_id,managed_target_reference)
);
CREATE TABLE vrx_control.github_review_installation_events (
 tenant_id text NOT NULL,installation_id text NOT NULL,
 actor_login text NOT NULL CHECK(actor_login='vrx_github_review_installation_provisioner'),
 metadata jsonb NOT NULL,profile_digest text NOT NULL,managed_target_reference text NOT NULL,
 installed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(tenant_id,installation_id),
 FOREIGN KEY(tenant_id,installation_id) REFERENCES vrx_control.github_review_installations
);
ALTER TABLE vrx_control.github_review_installations ENABLE ROW LEVEL SECURITY;
ALTER TABLE vrx_control.github_review_installations FORCE ROW LEVEL SECURITY;
ALTER TABLE vrx_control.github_review_installation_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE vrx_control.github_review_installation_events FORCE ROW LEVEL SECURITY;
CREATE POLICY github_review_installation_tenant ON vrx_control.github_review_installations
 USING(tenant_id=current_setting('veraxiv.tenant_id',true)) WITH CHECK(tenant_id=current_setting('veraxiv.tenant_id',true));
CREATE POLICY github_review_installation_event_tenant ON vrx_control.github_review_installation_events
 USING(tenant_id=current_setting('veraxiv.tenant_id',true)) WITH CHECK(tenant_id=current_setting('veraxiv.tenant_id',true));
CREATE TRIGGER github_review_installation_event_immutable BEFORE UPDATE OR DELETE ON vrx_control.github_review_installation_events
 FOR EACH ROW EXECUTE FUNCTION vrx_control.reject_delivery_event_mutation();
CREATE FUNCTION vrx_control.guard_github_review_installation() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
 IF TG_OP='DELETE' THEN RAISE EXCEPTION 'GitHub review installation is retained' USING ERRCODE='23514'; END IF;
 IF ROW(NEW.tenant_id,NEW.installation_id,NEW.runtime_profile_id,NEW.profile_digest,NEW.managed_target_reference,NEW.metadata)
  IS DISTINCT FROM ROW(OLD.tenant_id,OLD.installation_id,OLD.runtime_profile_id,OLD.profile_digest,OLD.managed_target_reference,OLD.metadata)
 THEN RAISE EXCEPTION 'GitHub review installation metadata is immutable' USING ERRCODE='23514'; END IF;
 IF ROW(NEW.status,NEW.generation) IS DISTINCT FROM ROW(OLD.status,OLD.generation)
  AND (current_user<>'vrx_runtime_configuration_owner' OR NEW.generation<>OLD.generation+1)
 THEN RAISE EXCEPTION 'GitHub review activation requires native configuration' USING ERRCODE='42501'; END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER github_review_installation_guard BEFORE UPDATE OR DELETE ON vrx_control.github_review_installations
 FOR EACH ROW EXECUTE FUNCTION vrx_control.guard_github_review_installation();
CREATE FUNCTION vrx_control.install_local_github_review_metadata(installation text,m jsonb,d text,target text)
RETURNS text LANGUAGE plpgsql SECURITY DEFINER STRICT SET search_path=pg_catalog AS $$
DECLARE prior record;keys text[];expected text;
BEGIN
 IF session_user<>'vrx_github_review_installation_provisioner' THEN RAISE EXCEPTION 'local GitHub review installation peer required' USING ERRCODE='42501'; END IF;
 IF jsonb_typeof(m)<>'object' OR octet_length(m::text)>8192 THEN RAISE EXCEPTION 'invalid GitHub review metadata' USING ERRCODE='23514'; END IF;
 SELECT array_agg(k ORDER BY k) INTO keys FROM jsonb_object_keys(m) k;
 IF keys IS DISTINCT FROM ARRAY['app_id','console_url','installation_id','owner','provider','repository','repository_id','schema_version','tenant_id']::text[]
  OR EXISTS(SELECT 1 FROM jsonb_each(m) x WHERE jsonb_typeof(x.value)<>'string')
  OR m->>'schema_version'<>'1.0' OR m->>'provider'<>'github' OR m->>'tenant_id'<>'tenant-local'
  OR installation !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
  OR m->>'app_id' !~ '^[1-9][0-9]{0,15}$' OR m->>'installation_id' !~ '^[1-9][0-9]{0,15}$' OR m->>'repository_id' !~ '^[1-9][0-9]{0,15}$'
  OR m->>'owner' !~ '^[a-z0-9][a-z0-9-]{0,38}$' OR m->>'repository' !~ '^[a-z0-9_.-]{1,100}$' OR m->>'repository' IN ('.','..')
  OR length(m->>'console_url')>2048 OR m->>'console_url' !~ '^https://[A-Za-z0-9][A-Za-z0-9.-]*(:[0-9]{1,5})?(/[-A-Za-z0-9._~:@%/]*)?$'
  OR d !~ '^sha256:[0-9a-f]{64}$' OR target !~ '^github-review-[0-9a-f]{64}$'
 THEN RAISE EXCEPTION 'invalid GitHub review metadata' USING ERRCODE='23514'; END IF;
 IF (m->>'app_id')::numeric>9007199254740991 OR (m->>'installation_id')::numeric>9007199254740991 OR (m->>'repository_id')::numeric>9007199254740991
 THEN RAISE EXCEPTION 'unsafe GitHub review provider identifier' USING ERRCODE='23514'; END IF;
 expected:='github-review-'||encode(sha256(convert_to('{"app_id":'||to_jsonb(m->>'app_id')::text||',"console_url":'||to_jsonb(m->>'console_url')::text||',"installation_id":'||to_jsonb(m->>'installation_id')::text||',"owner":'||to_jsonb(m->>'owner')::text||',"provider":"github","repository":'||to_jsonb(m->>'repository')::text||',"repository_id":'||to_jsonb(m->>'repository_id')::text||',"schema_version":"1.0","tenant_id":"tenant-local"}','UTF8')),'hex');
 IF target IS DISTINCT FROM expected THEN RAISE EXCEPTION 'GitHub review destination reference mismatch' USING ERRCODE='23514'; END IF;
 PERFORM set_config('veraxiv.tenant_id','tenant-local',true);
 PERFORM vrx_control.lock_approval_delivery_profile('tenant-local','local-github-review');
 SELECT * INTO prior FROM vrx_control.github_review_installations i WHERE i.tenant_id='tenant-local' AND i.installation_id=installation FOR SHARE;
 IF FOUND THEN
  IF ROW(prior.runtime_profile_id,prior.profile_digest,prior.managed_target_reference,prior.metadata)
   IS DISTINCT FROM ROW('local-github-review',d,target,m)
   OR NOT EXISTS(SELECT 1 FROM vrx_control.github_review_installation_events e WHERE e.tenant_id='tenant-local' AND e.installation_id=installation AND e.metadata=m AND e.profile_digest=d AND e.managed_target_reference=target)
  THEN RAISE EXCEPTION 'GitHub review installation conflict' USING ERRCODE='23514'; END IF;
  RETURN prior.status||':'||prior.generation;
 END IF;
 IF EXISTS(SELECT 1 FROM vrx_control.runtime_configuration_heads WHERE tenant_id='tenant-local' AND profile_id='local-github-review')
 THEN RAISE EXCEPTION 'GitHub review installation requires no prior desired head' USING ERRCODE='23514'; END IF;
 INSERT INTO vrx_control.github_review_installations VALUES('tenant-local',installation,'local-github-review',d,target,m,1,'DISCONNECTED');
 INSERT INTO vrx_control.github_review_installation_events(tenant_id,installation_id,actor_login,metadata,profile_digest,managed_target_reference)
 VALUES('tenant-local',installation,session_user,m,d,target);
 RETURN 'DISCONNECTED:1';
END $$;
REVOKE ALL ON vrx_control.github_review_installations,vrx_control.github_review_installation_events FROM PUBLIC,vrx_control_runtime,vrx_approval_delivery_runtime,vrx_github_review_installation_provisioner;
REVOKE ALL ON FUNCTION vrx_control.guard_github_review_installation(),vrx_control.install_local_github_review_metadata(text,jsonb,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION vrx_control.install_local_github_review_metadata(text,jsonb,text,text) TO vrx_github_review_installation_provisioner;
GRANT SELECT ON vrx_control.github_review_installations TO vrx_runtime_configuration_owner;
GRANT UPDATE(status,generation) ON vrx_control.github_review_installations TO vrx_runtime_configuration_owner;
RESET ROLE;
GRANT CREATE ON SCHEMA vrx_control TO vrx_runtime_configuration_owner;
SET LOCAL ROLE vrx_runtime_configuration_owner;
-- Preserve all non-GitHub review privacy/model qualification and locking behavior.
ALTER FUNCTION vrx_control.check_runtime_configuration_model(text,text,text) RENAME TO check_runtime_configuration_model_before_github_reviews;
CREATE FUNCTION vrx_control.check_runtime_configuration_model(t text,p text,c text) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE profile jsonb;configuration jsonb;credentials jsonb;
BEGIN
 IF current_setting('veraxiv.tenant_id',true) IS DISTINCT FROM t OR octet_length(p)>16384 OR octet_length(c)>8192 THEN RETURN false; END IF;
 profile:=p::jsonb;configuration:=c::jsonb;
 IF profile->>'implementation' IS DISTINCT FROM 'GITHUB_APPROVAL_DELIVERY' THEN
  RETURN vrx_control.check_runtime_configuration_model_before_github_reviews(t,p,c);
 END IF;
 credentials:=profile->'allowed_credential_references';
 IF jsonb_typeof(credentials) IS DISTINCT FROM 'array' THEN RETURN false; END IF;
 IF EXISTS(SELECT 1 FROM jsonb_array_elements(credentials) x WHERE jsonb_typeof(x.value)<>'string' OR (x.value #>> '{}') !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$')
  OR (SELECT count(DISTINCT x.value) FROM jsonb_array_elements(credentials) x)<>jsonb_array_length(credentials) THEN RETURN false; END IF;
 RETURN coalesce(profile->>'category'='APPROVAL_CHANNEL' AND profile->>'tenant_id'=t AND configuration->>'tenant_id'=t
  AND profile->'allow_no_credential'='false'::jsonb AND jsonb_array_length(credentials) BETWEEN 1 AND 32
  AND profile->>'managed_target_reference' ~ '^github-review-[0-9a-f]{64}$'
  AND configuration->'model'='null'::jsonb AND jsonb_typeof(configuration->'enabled')='boolean'
  AND jsonb_typeof(configuration->'credential_reference')='string' AND credentials ? (configuration->>'credential_reference')
  AND configuration->'target'=jsonb_build_object('managed_target_reference',profile->>'managed_target_reference'),false);
END $$;
CREATE FUNCTION vrx_control.project_github_review_runtime_head() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE installation record;revision record;payload jsonb;enabled boolean;
BEGIN
 SELECT * INTO installation FROM vrx_control.github_review_installations i WHERE i.tenant_id=NEW.tenant_id AND i.runtime_profile_id=NEW.profile_id FOR SHARE;
 IF NOT FOUND THEN RETURN NEW; END IF;
 IF NEW.tenant_id IS DISTINCT FROM current_setting('veraxiv.tenant_id',true) OR NEW.revision>=9007199254740991 THEN RAISE EXCEPTION 'GitHub review configuration scope unavailable' USING ERRCODE='42501'; END IF;
 SELECT * INTO revision FROM vrx_control.runtime_configuration_revisions r WHERE r.tenant_id=NEW.tenant_id AND r.profile_id=NEW.profile_id AND r.revision=NEW.revision;
 IF NOT FOUND THEN RAISE EXCEPTION 'GitHub review configuration revision missing' USING ERRCODE='23514'; END IF;
 payload:=revision.witness->'payload';
 IF revision.profile_digest IS DISTINCT FROM installation.profile_digest OR payload->>'profile_digest' IS DISTINCT FROM installation.profile_digest
  OR payload->>'kind' IS DISTINCT FROM 'runtime-configuration-change' OR payload->>'tenant_id' IS DISTINCT FROM NEW.tenant_id
  OR payload #>> '{profile,tenant_id}' IS DISTINCT FROM NEW.tenant_id OR payload #>> '{profile,profile_id}' IS DISTINCT FROM NEW.profile_id
  OR payload #>> '{profile,implementation}' IS DISTINCT FROM 'GITHUB_APPROVAL_DELIVERY'
  OR payload #>> '{profile,managed_target_reference}' IS DISTINCT FROM installation.managed_target_reference
  OR payload->'revision' IS DISTINCT FROM to_jsonb(NEW.revision) OR payload->'configuration' IS DISTINCT FROM revision.configuration
  OR revision.configuration->>'profile_id' IS DISTINCT FROM NEW.profile_id
  OR revision.configuration->'expected_revision' IS DISTINCT FROM to_jsonb(NEW.revision-1)
  OR revision.configuration->>'expected_profile_digest' IS DISTINCT FROM installation.profile_digest
  OR NOT vrx_control.check_runtime_configuration_model(NEW.tenant_id,(payload->'profile')::text,revision.configuration::text)
 THEN RAISE EXCEPTION 'GitHub review configuration does not match installed destination' USING ERRCODE='23514'; END IF;
 enabled:=(revision.configuration->>'enabled')::boolean;
 UPDATE vrx_control.github_review_installations i SET status=CASE WHEN enabled THEN 'ACTIVE' ELSE 'DISCONNECTED' END,generation=NEW.revision+1
 WHERE i.tenant_id=installation.tenant_id AND i.installation_id=installation.installation_id AND i.generation=NEW.revision;
 IF NOT FOUND THEN RAISE EXCEPTION 'GitHub review installation generation changed' USING ERRCODE='23514'; END IF;
 RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION vrx_control.check_runtime_configuration_model(text,text,text),vrx_control.project_github_review_runtime_head() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION vrx_control.check_runtime_configuration_model(text,text,text) TO vrx_identity_admin,vrx_identity_runtime,vrx_evaluation_runtime;
GRANT EXECUTE ON FUNCTION vrx_control.project_github_review_runtime_head() TO vrx_control_owner;
RESET ROLE;
SET LOCAL ROLE vrx_control_owner;
CREATE TRIGGER github_review_runtime_head AFTER INSERT OR UPDATE ON vrx_control.runtime_configuration_heads
 FOR EACH ROW EXECUTE FUNCTION vrx_control.project_github_review_runtime_head();
RESET ROLE;
REVOKE CREATE ON SCHEMA vrx_control FROM vrx_runtime_configuration_owner;
COMMIT;
