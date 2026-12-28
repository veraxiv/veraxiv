-- Offline migration role only. Runtime roles never own authority tables.
BEGIN;
CREATE ROLE vrx_identity_owner NOLOGIN NOSUPERUSER NOBYPASSRLS;
CREATE ROLE vrx_identity_index_owner NOLOGIN NOSUPERUSER NOBYPASSRLS;
CREATE ROLE vrx_identity_runtime LOGIN NOSUPERUSER NOBYPASSRLS;
CREATE ROLE vrx_identity_admin LOGIN NOSUPERUSER NOBYPASSRLS;
CREATE SCHEMA vrx_identity AUTHORIZATION vrx_identity_owner;
CREATE SCHEMA vrx_identity_private AUTHORIZATION vrx_identity_index_owner;
REVOKE ALL ON SCHEMA public FROM PUBLIC;
REVOKE ALL ON SCHEMA vrx_identity, vrx_identity_private FROM PUBLIC;
GRANT USAGE ON SCHEMA vrx_identity TO vrx_identity_runtime, vrx_identity_admin;
GRANT USAGE ON SCHEMA vrx_identity_private TO vrx_identity_runtime, vrx_identity_admin;
SET ROLE vrx_identity_owner;
CREATE TABLE vrx_identity.profiles (
 profile_id text PRIMARY KEY, revision bigint NOT NULL CHECK(revision > 0),
 status text NOT NULL CHECK(status IN ('active','disabled')),
 fresh_until bigint NOT NULL CHECK(fresh_until > 0),
 configuration text NOT NULL, jwks text NOT NULL,
 replay_key_fingerprint text NOT NULL,
 issuer text NOT NULL UNIQUE
);
CREATE TABLE vrx_identity.profile_events (
 event_id text PRIMARY KEY, profile_id text NOT NULL REFERENCES vrx_identity.profiles,
 revision bigint NOT NULL, operator_id text NOT NULL, request_id text NOT NULL,
 occurred_at bigint NOT NULL, UNIQUE(profile_id,revision)
);
CREATE FUNCTION vrx_identity.guard_profile_revision() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $guard$
BEGIN
 IF NEW.profile_id <> OLD.profile_id OR NEW.issuer <> OLD.issuer OR NEW.revision <> OLD.revision+1 OR NEW.replay_key_fingerprint <> OLD.replay_key_fingerprint THEN
  RAISE EXCEPTION 'invalid trust revision' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $guard$;
CREATE TRIGGER trust_revision BEFORE UPDATE ON vrx_identity.profiles FOR EACH ROW EXECUTE FUNCTION vrx_identity.guard_profile_revision();
CREATE TABLE vrx_identity.tenants (
 tenant_id text PRIMARY KEY, status text NOT NULL DEFAULT 'active' CHECK(status IN ('active','suspended','revoked')),
 identity_generation bigint NOT NULL DEFAULT 1 CHECK(identity_generation > 0),
 version bigint NOT NULL DEFAULT 1 CHECK(version > 0)
);
CREATE TABLE vrx_identity.organizations (
 tenant_id text NOT NULL REFERENCES vrx_identity.tenants, organization_id text NOT NULL,
 status text NOT NULL DEFAULT 'active' CHECK(status IN ('active','suspended','revoked')),
 version bigint NOT NULL DEFAULT 1 CHECK(version > 0), PRIMARY KEY(tenant_id,organization_id)
);
CREATE TABLE vrx_identity.principals (
 tenant_id text NOT NULL, principal_id text NOT NULL, organization_id text NOT NULL,
 principal_type text NOT NULL CHECK(principal_type IN ('human','service','agent')),
 status text NOT NULL DEFAULT 'active' CHECK(status IN ('active','suspended','revoked')),
 version bigint NOT NULL DEFAULT 1 CHECK(version > 0), PRIMARY KEY(tenant_id,principal_id),
 UNIQUE(tenant_id,organization_id,principal_id),
 FOREIGN KEY(tenant_id,organization_id) REFERENCES vrx_identity.organizations
);
CREATE TABLE vrx_identity.agents (
 tenant_id text NOT NULL, agent_id text NOT NULL, organization_id text NOT NULL,
 owner_principal_id text NOT NULL, runtime_type text NOT NULL, trust_domain text NOT NULL,
 status text NOT NULL DEFAULT 'active' CHECK(status IN ('active','suspended','revoked')),
 version bigint NOT NULL DEFAULT 1 CHECK(version > 0), PRIMARY KEY(tenant_id,agent_id),
 UNIQUE(tenant_id,organization_id,agent_id),
 FOREIGN KEY(tenant_id,organization_id,owner_principal_id) REFERENCES vrx_identity.principals(tenant_id,organization_id,principal_id)
);
CREATE TABLE vrx_identity.agent_principal_links (
 tenant_id text NOT NULL, organization_id text NOT NULL, agent_id text NOT NULL, principal_id text NOT NULL,
 PRIMARY KEY(tenant_id,agent_id), UNIQUE(tenant_id,principal_id),
 UNIQUE(tenant_id,organization_id,agent_id,principal_id),
 FOREIGN KEY(tenant_id,organization_id,agent_id) REFERENCES vrx_identity.agents(tenant_id,organization_id,agent_id),
 FOREIGN KEY(tenant_id,organization_id,principal_id) REFERENCES vrx_identity.principals(tenant_id,organization_id,principal_id)
);
CREATE TABLE vrx_identity.agent_instances (
 tenant_id text NOT NULL, instance_id text NOT NULL, organization_id text NOT NULL,
 agent_id text NOT NULL, principal_id text NOT NULL, created_at bigint NOT NULL, expires_at bigint NOT NULL,
 status text NOT NULL DEFAULT 'active' CHECK(status IN ('active','suspended','revoked','expired')),
 version bigint NOT NULL DEFAULT 1 CHECK(version > 0), CHECK(created_at < expires_at),
 PRIMARY KEY(tenant_id,instance_id), UNIQUE(tenant_id,organization_id,agent_id,principal_id,instance_id),
 FOREIGN KEY(tenant_id,organization_id,agent_id,principal_id) REFERENCES vrx_identity.agent_principal_links(tenant_id,organization_id,agent_id,principal_id)
);
CREATE TABLE vrx_identity.workload_bindings (
 tenant_id text NOT NULL, binding_id text NOT NULL, organization_id text NOT NULL,
 agent_id text NOT NULL, principal_id text NOT NULL, instance_id text NOT NULL,
 issuer text NOT NULL, subject text NOT NULL, external_run_id text NOT NULL,
 audience text NOT NULL, purpose text NOT NULL CHECK(purpose='workload'),
 not_before bigint NOT NULL, expires_at bigint NOT NULL CHECK(expires_at > not_before),
 status text NOT NULL DEFAULT 'active' CHECK(status IN ('active','suspended','revoked')),
 version bigint NOT NULL DEFAULT 1 CHECK(version > 0), PRIMARY KEY(tenant_id,binding_id),
 FOREIGN KEY(tenant_id,organization_id,agent_id,principal_id,instance_id) REFERENCES vrx_identity.agent_instances(tenant_id,organization_id,agent_id,principal_id,instance_id)
);
CREATE TABLE vrx_identity.identity_credentials (
 tenant_id text NOT NULL, credential_id text NOT NULL, binding_id text NOT NULL,
 expires_at bigint NOT NULL, status text NOT NULL CHECK(status IN ('active','revoked')),
 version bigint NOT NULL DEFAULT 1 CHECK(version > 0), PRIMARY KEY(tenant_id,credential_id),
 FOREIGN KEY(tenant_id,binding_id) REFERENCES vrx_identity.workload_bindings
);
CREATE TABLE vrx_identity.identity_events (
 tenant_id text NOT NULL REFERENCES vrx_identity.tenants, event_id text NOT NULL,
 actor_id text NOT NULL, object_id text NOT NULL, version bigint NOT NULL,
 identity_generation bigint NOT NULL, operation text NOT NULL,
 occurred_at bigint NOT NULL, request_id text NOT NULL, PRIMARY KEY(tenant_id,event_id)
);
CREATE TABLE vrx_identity.identity_outbox (
 tenant_id text NOT NULL, event_id text NOT NULL, PRIMARY KEY(tenant_id,event_id),
 FOREIGN KEY(tenant_id,event_id) REFERENCES vrx_identity.identity_events
);
CREATE TABLE vrx_identity.idempotency (
 tenant_id text NOT NULL REFERENCES vrx_identity.tenants, operator_id text NOT NULL,
 operation text NOT NULL, idempotency_key text NOT NULL, request_digest text NOT NULL,
 result text NOT NULL, PRIMARY KEY(tenant_id,operator_id,operation,idempotency_key)
);
DO $rls$
DECLARE t text;
BEGIN
 FOREACH t IN ARRAY ARRAY['tenants','organizations','principals','agents','agent_principal_links','agent_instances','workload_bindings','identity_credentials','identity_events','identity_outbox','idempotency'] LOOP
  EXECUTE format('ALTER TABLE vrx_identity.%I ENABLE ROW LEVEL SECURITY',t);
  EXECUTE format('ALTER TABLE vrx_identity.%I FORCE ROW LEVEL SECURITY',t);
  EXECUTE format('CREATE POLICY tenant_isolation ON vrx_identity.%I USING (tenant_id = current_setting(''veraxiv.tenant_id'',true)) WITH CHECK (tenant_id = current_setting(''veraxiv.tenant_id'',true))',t);
 END LOOP;
END $rls$;
-- Association immutability is enforced even if a service mistakenly issues SQL.
CREATE FUNCTION vrx_identity.guard_lifecycle() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $guard$
BEGIN
 IF OLD.status IN ('revoked','expired') OR NEW.version <> OLD.version + 1 THEN
  RAISE EXCEPTION 'terminal or stale identity' USING ERRCODE='23514';
 END IF;
 IF (to_jsonb(NEW) - ARRAY['status','version','identity_generation']) <> (to_jsonb(OLD) - ARRAY['status','version','identity_generation']) THEN
  RAISE EXCEPTION 'immutable association' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $guard$;
DO $triggers$
DECLARE t text;
BEGIN
 FOREACH t IN ARRAY ARRAY['tenants','organizations','principals','agents','agent_instances','workload_bindings','identity_credentials'] LOOP
  EXECUTE format('CREATE TRIGGER lifecycle BEFORE UPDATE ON vrx_identity.%I FOR EACH ROW EXECUTE FUNCTION vrx_identity.guard_lifecycle()',t);
 END LOOP;
END $triggers$;
GRANT SELECT ON ALL TABLES IN SCHEMA vrx_identity TO vrx_identity_runtime,vrx_identity_admin;
GRANT INSERT ON vrx_identity.identity_credentials,vrx_identity.identity_events,vrx_identity.identity_outbox TO vrx_identity_runtime;
GRANT INSERT ON ALL TABLES IN SCHEMA vrx_identity TO vrx_identity_admin;
GRANT UPDATE ON vrx_identity.profiles,vrx_identity.tenants,vrx_identity.organizations,vrx_identity.principals,vrx_identity.agents,vrx_identity.agent_instances,vrx_identity.workload_bindings,vrx_identity.identity_credentials TO vrx_identity_admin;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA vrx_identity FROM PUBLIC;
CREATE FUNCTION vrx_identity.lock_profile(p text) RETURNS SETOF vrx_identity.profiles
 LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $lock$
 SELECT * FROM vrx_identity.profiles WHERE profile_id=p FOR UPDATE
 $lock$;
CREATE FUNCTION vrx_identity.lock_tenant(t text) RETURNS SETOF vrx_identity.tenants
 LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $lock$
 SELECT * FROM vrx_identity.tenants WHERE tenant_id=t FOR UPDATE
 $lock$;
REVOKE ALL ON FUNCTION vrx_identity.lock_profile(text),vrx_identity.lock_tenant(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION vrx_identity.lock_profile(text),vrx_identity.lock_tenant(text) TO vrx_identity_runtime,vrx_identity_admin;
RESET ROLE;
SET ROLE vrx_identity_index_owner;
CREATE TABLE vrx_identity_private.binding_index (
 issuer text NOT NULL, subject text NOT NULL, external_run_id text NOT NULL,
 audience text NOT NULL, purpose text NOT NULL, tenant_id text NOT NULL, binding_id text NOT NULL,
 PRIMARY KEY(issuer,subject,external_run_id,audience,purpose), UNIQUE(tenant_id,binding_id)
);
CREATE TABLE vrx_identity_private.replay_index (
 digest text PRIMARY KEY, tenant_id text NOT NULL, binding_id text NOT NULL,
 expires_at bigint NOT NULL, disposition text NOT NULL CHECK(disposition IN ('accepted','revoked')),
 request_id text NOT NULL
);
CREATE FUNCTION vrx_identity_private.resolve_binding(i text,s text,r text,a text,p text)
 RETURNS TABLE(tenant_id text,binding_id text) LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $resolve$
 SELECT tenant_id,binding_id FROM vrx_identity_private.binding_index WHERE issuer=i AND subject=s AND external_run_id=r AND audience=a AND purpose=p
 $resolve$;
CREATE FUNCTION vrx_identity_private.enroll_index(i text,s text,r text,a text,p text,t text,b text)
 RETURNS void LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $enroll$
 INSERT INTO vrx_identity_private.binding_index VALUES(i,s,r,a,p,t,b)
 $enroll$;
CREATE FUNCTION vrx_identity_private.consume(d text,t text,b text,e bigint,r text)
 RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $consume$
DECLARE n integer;
BEGIN
 INSERT INTO vrx_identity_private.replay_index VALUES(d,t,b,e,'accepted',r) ON CONFLICT DO NOTHING;
 GET DIAGNOSTICS n = ROW_COUNT;
 RETURN n=1;
END $consume$;
CREATE FUNCTION vrx_identity_private.revoke_token(d text,t text,b text,e bigint,r text)
 RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $revoke$
BEGIN
 IF EXISTS(SELECT 1 FROM vrx_identity_private.replay_index WHERE digest=d AND (tenant_id<>t OR binding_id<>b)) THEN
  RAISE EXCEPTION 'inaccessible credential' USING ERRCODE='23514';
 END IF;
 INSERT INTO vrx_identity_private.replay_index VALUES(d,t,b,e,'revoked',r)
 ON CONFLICT(digest) DO UPDATE SET disposition='revoked',expires_at=greatest(vrx_identity_private.replay_index.expires_at,e);
END $revoke$;
REVOKE ALL ON ALL TABLES IN SCHEMA vrx_identity_private FROM PUBLIC,vrx_identity_runtime,vrx_identity_admin;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA vrx_identity_private FROM PUBLIC;
GRANT EXECUTE ON FUNCTION vrx_identity_private.resolve_binding(text,text,text,text,text),vrx_identity_private.consume(text,text,text,bigint,text) TO vrx_identity_runtime;
GRANT EXECUTE ON FUNCTION vrx_identity_private.enroll_index(text,text,text,text,text,text,text),vrx_identity_private.revoke_token(text,text,text,bigint,text) TO vrx_identity_admin;
GRANT EXECUTE ON FUNCTION vrx_identity_private.resolve_binding(text,text,text,text,text) TO vrx_identity_admin;
RESET ROLE;
COMMIT;
