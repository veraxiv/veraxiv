-- Additive to T02; offline migrator only. Never reset identity authority.
BEGIN;
CREATE ROLE vrx_delegation_owner NOLOGIN NOSUPERUSER NOBYPASSRLS;
CREATE SCHEMA vrx_delegation AUTHORIZATION vrx_delegation_owner;
REVOKE ALL ON SCHEMA vrx_delegation FROM PUBLIC;
GRANT USAGE ON SCHEMA vrx_delegation TO vrx_identity_runtime,vrx_identity_admin;
GRANT USAGE ON SCHEMA vrx_identity TO vrx_delegation_owner;
GRANT REFERENCES ON vrx_identity.tenants,vrx_identity.organizations,vrx_identity.principals,vrx_identity.agents,vrx_identity.workload_bindings TO vrx_delegation_owner;
SET ROLE vrx_delegation_owner;
CREATE TABLE vrx_delegation.authority (
 tenant_id text PRIMARY KEY REFERENCES vrx_identity.tenants,
 generation bigint NOT NULL DEFAULT 1 CHECK(generation>0)
);
CREATE TABLE vrx_delegation.trust (
 tenant_id text PRIMARY KEY REFERENCES vrx_identity.tenants,
 profile_id text NOT NULL UNIQUE, revision bigint NOT NULL CHECK(revision>0),
 history text NOT NULL, key_digest text NOT NULL, fresh_until bigint NOT NULL CHECK(fresh_until>0)
);
CREATE TABLE vrx_delegation.roots (
 tenant_id text NOT NULL, id text NOT NULL, organization_id text NOT NULL, issuer_id text NOT NULL,
 payload text NOT NULL, digest text NOT NULL, cap bigint NOT NULL CHECK(cap>0),
 charged bigint NOT NULL DEFAULT 0 CHECK(charged>=0), reserved bigint NOT NULL DEFAULT 0 CHECK(reserved>=0),
 status text NOT NULL DEFAULT 'active' CHECK(status IN ('active','revoked')), version bigint NOT NULL DEFAULT 1 CHECK(version>0),
 CHECK(charged+reserved<=cap), PRIMARY KEY(tenant_id,id), UNIQUE(tenant_id,id,digest),
 FOREIGN KEY(tenant_id,organization_id,issuer_id) REFERENCES vrx_identity.principals(tenant_id,organization_id,principal_id)
);
CREATE FUNCTION vrx_delegation.guard_trust() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $guard$
BEGIN
 IF NEW.tenant_id<>OLD.tenant_id OR NEW.profile_id<>OLD.profile_id OR NEW.revision<>OLD.revision+1 THEN
  RAISE EXCEPTION 'invalid trust revision' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $guard$;
CREATE TRIGGER trust_revision BEFORE UPDATE ON vrx_delegation.trust FOR EACH ROW EXECUTE FUNCTION vrx_delegation.guard_trust();
CREATE TABLE vrx_delegation.ceilings (
 tenant_id text NOT NULL, id text NOT NULL, organization_id text NOT NULL, agent_id text NOT NULL,
 payload text NOT NULL, digest text NOT NULL,
 status text NOT NULL DEFAULT 'active' CHECK(status IN ('active','revoked')), version bigint NOT NULL DEFAULT 1 CHECK(version>0),
 PRIMARY KEY(tenant_id,id), UNIQUE(tenant_id,id,digest),
 FOREIGN KEY(tenant_id,organization_id,agent_id) REFERENCES vrx_identity.agents(tenant_id,organization_id,agent_id)
);
CREATE UNIQUE INDEX one_active_ceiling ON vrx_delegation.ceilings(tenant_id,agent_id) WHERE status='active';
CREATE TABLE vrx_delegation.grants (
 tenant_id text NOT NULL, id text NOT NULL, organization_id text NOT NULL, issuer_id text NOT NULL, subject_id text NOT NULL,
 nonce text NOT NULL, payload text NOT NULL, envelope text NOT NULL, digest text NOT NULL,
 issuing_binding text,
 parent_id text, parent_digest text, root_id text, root_digest text,
 cap bigint NOT NULL CHECK(cap>0), charged bigint NOT NULL DEFAULT 0 CHECK(charged>=0), reserved bigint NOT NULL DEFAULT 0 CHECK(reserved>=0),
 status text NOT NULL DEFAULT 'active' CHECK(status IN ('active','revoked')), version bigint NOT NULL DEFAULT 1 CHECK(version>0),
 CHECK(charged+reserved<=cap), CHECK(parent_id IS NULL OR parent_id<>id),
 CHECK((parent_id IS NOT NULL AND parent_digest IS NOT NULL AND root_id IS NULL AND root_digest IS NULL) OR
       (root_id IS NOT NULL AND root_digest IS NOT NULL AND parent_id IS NULL AND parent_digest IS NULL)),
 PRIMARY KEY(tenant_id,id), UNIQUE(tenant_id,id,digest), UNIQUE(tenant_id,issuer_id,nonce),
 FOREIGN KEY(tenant_id,organization_id,issuer_id) REFERENCES vrx_identity.principals(tenant_id,organization_id,principal_id),
 FOREIGN KEY(tenant_id,organization_id,subject_id) REFERENCES vrx_identity.principals(tenant_id,organization_id,principal_id),
 FOREIGN KEY(tenant_id,issuing_binding) REFERENCES vrx_identity.workload_bindings(tenant_id,binding_id),
 FOREIGN KEY(tenant_id,parent_id,parent_digest) REFERENCES vrx_delegation.grants(tenant_id,id,digest),
 FOREIGN KEY(tenant_id,root_id,root_digest) REFERENCES vrx_delegation.roots(tenant_id,id,digest)
);
CREATE TABLE vrx_delegation.ledger (
 tenant_id text NOT NULL, action_id text NOT NULL, action_digest text NOT NULL,
 leaf_id text NOT NULL, chain_digest text NOT NULL, principal_id text NOT NULL,
 fence bigint NOT NULL CHECK(fence>0), status text NOT NULL CHECK(status IN ('RESERVED','CONSUMED','RELEASED')),
 version bigint NOT NULL DEFAULT 1 CHECK(version>0),
 PRIMARY KEY(tenant_id,action_id), FOREIGN KEY(tenant_id,leaf_id) REFERENCES vrx_delegation.grants,
 FOREIGN KEY(tenant_id,principal_id) REFERENCES vrx_identity.principals
);
CREATE TABLE vrx_delegation.members (
 tenant_id text NOT NULL, action_id text NOT NULL, grant_id text, root_id text,
 CHECK((grant_id IS NULL)<>(root_id IS NULL)),
 FOREIGN KEY(tenant_id,action_id) REFERENCES vrx_delegation.ledger,
 FOREIGN KEY(tenant_id,grant_id) REFERENCES vrx_delegation.grants,
 FOREIGN KEY(tenant_id,root_id) REFERENCES vrx_delegation.roots
);
CREATE UNIQUE INDEX unique_grant_member ON vrx_delegation.members(tenant_id,action_id,grant_id) WHERE grant_id IS NOT NULL;
CREATE UNIQUE INDEX unique_root_member ON vrx_delegation.members(tenant_id,action_id,root_id) WHERE root_id IS NOT NULL;
CREATE TABLE vrx_delegation.events (
 tenant_id text NOT NULL REFERENCES vrx_identity.tenants, event_id text NOT NULL,
 payload text NOT NULL, PRIMARY KEY(tenant_id,event_id)
);
CREATE TABLE vrx_delegation.outbox (
 tenant_id text NOT NULL, event_id text NOT NULL, PRIMARY KEY(tenant_id,event_id),
 FOREIGN KEY(tenant_id,event_id) REFERENCES vrx_delegation.events
);
CREATE TABLE vrx_delegation.idempotency (
 tenant_id text NOT NULL REFERENCES vrx_identity.tenants, principal_id text NOT NULL, operation text NOT NULL,
 key text NOT NULL, digest text NOT NULL, result text NOT NULL, PRIMARY KEY(tenant_id,principal_id,operation,key)
);
CREATE TABLE vrx_delegation.revocations (
 tenant_id text NOT NULL REFERENCES vrx_identity.tenants, kind text NOT NULL CHECK(kind IN ('root','grant','ceiling')),
 id text NOT NULL, result text NOT NULL, event_id text NOT NULL,
 PRIMARY KEY(tenant_id,kind,id), FOREIGN KEY(tenant_id,event_id) REFERENCES vrx_delegation.events
);
DO $rls$
DECLARE t text;
BEGIN
 FOREACH t IN ARRAY ARRAY['authority','trust','roots','ceilings','grants','ledger','members','events','outbox','idempotency','revocations'] LOOP
  EXECUTE format('ALTER TABLE vrx_delegation.%I ENABLE ROW LEVEL SECURITY',t);
  EXECUTE format('ALTER TABLE vrx_delegation.%I FORCE ROW LEVEL SECURITY',t);
  EXECUTE format('CREATE POLICY tenant_isolation ON vrx_delegation.%I USING (tenant_id=current_setting(''veraxiv.tenant_id'',true)) WITH CHECK (tenant_id=current_setting(''veraxiv.tenant_id'',true))',t);
 END LOOP;
END $rls$;
CREATE FUNCTION vrx_delegation.guard_node() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $guard$
BEGIN
 IF (NEW.version<>OLD.version+1 AND NOT (NEW.version=OLD.version AND NEW.status=OLD.status AND
    (to_jsonb(NEW)-ARRAY['charged','reserved'])=(to_jsonb(OLD)-ARRAY['charged','reserved']))) OR (NEW.status<>OLD.status AND (OLD.status<>'active' OR NEW.status<>'revoked')) OR
    (to_jsonb(NEW)-ARRAY['status','version','charged','reserved'])<>(to_jsonb(OLD)-ARRAY['status','version','charged','reserved']) THEN
  RAISE EXCEPTION 'immutable delegation or terminal lifecycle' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $guard$;
CREATE TRIGGER immutable_root BEFORE UPDATE ON vrx_delegation.roots FOR EACH ROW EXECUTE FUNCTION vrx_delegation.guard_node();
CREATE TRIGGER immutable_grant BEFORE UPDATE ON vrx_delegation.grants FOR EACH ROW EXECUTE FUNCTION vrx_delegation.guard_node();
CREATE TRIGGER immutable_ceiling BEFORE UPDATE ON vrx_delegation.ceilings FOR EACH ROW EXECUTE FUNCTION vrx_delegation.guard_node();
CREATE FUNCTION vrx_delegation.guard_ledger() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $guard$
BEGIN
 IF NEW.version<>OLD.version+1 OR
    (to_jsonb(NEW)-ARRAY['status','version','fence'])<>(to_jsonb(OLD)-ARRAY['status','version','fence']) OR
    NOT ((OLD.status='RESERVED' AND NEW.status IN ('CONSUMED','RELEASED') AND NEW.fence=OLD.fence) OR
         (OLD.status='RELEASED' AND NEW.status='RESERVED' AND NEW.fence>OLD.fence)) THEN
  RAISE EXCEPTION 'terminal or invalid ledger transition' USING ERRCODE='23514';
 END IF;
 RETURN NEW;
END $guard$;
CREATE TRIGGER ledger_lifecycle BEFORE UPDATE ON vrx_delegation.ledger FOR EACH ROW EXECUTE FUNCTION vrx_delegation.guard_ledger();
CREATE FUNCTION vrx_delegation.lock_trust(t text,p text) RETURNS SETOF vrx_delegation.trust
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $lock$
BEGIN
 -- Stable profile lock also serializes first install without an absent-row race.
 PERFORM pg_advisory_xact_lock(hashtextextended('veraxiv:delegation:'||p,0));
 RETURN QUERY SELECT * FROM vrx_delegation.trust WHERE tenant_id=t AND profile_id=p FOR UPDATE;
END $lock$;
CREATE FUNCTION vrx_delegation.bump(t text) RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $bump$
DECLARE g bigint;
BEGIN
 INSERT INTO vrx_delegation.authority(tenant_id) VALUES(t) ON CONFLICT DO NOTHING;
 UPDATE vrx_delegation.authority SET generation=generation+1 WHERE tenant_id=t RETURNING generation INTO g;
 RETURN g;
END $bump$;
-- Only constrained runtime routines change terminal status and counters.
CREATE FUNCTION vrx_delegation.revoke_node(t text,k text,i text,v bigint) RETURNS bigint
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $revoke$
DECLARE n bigint;
BEGIN
 IF k NOT IN ('roots','grants','ceilings') THEN RAISE EXCEPTION 'invalid kind'; END IF;
 EXECUTE format('UPDATE vrx_delegation.%I SET status=''revoked'',version=version+1 WHERE tenant_id=$1 AND id=$2 AND version=$3 AND status=''active'' RETURNING version',k) INTO n USING t,i,v;
 RETURN n;
END $revoke$;
CREATE FUNCTION vrx_delegation.account(t text,k text,i text,r bigint,c bigint) RETURNS void
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $account$
DECLARE n integer;
BEGIN
 IF k NOT IN ('roots','grants') OR (r,c) NOT IN ((1,0),(-1,1),(-1,0)) THEN RAISE EXCEPTION 'invalid account'; END IF;
 EXECUTE format('UPDATE vrx_delegation.%I SET reserved=reserved+$3,charged=charged+$4 WHERE tenant_id=$1 AND id=$2 AND ($3<>1 OR status=''active'')',k) USING t,i,r,c;
 GET DIAGNOSTICS n=ROW_COUNT;
 IF n<>1 THEN RAISE EXCEPTION 'missing account' USING ERRCODE='23514'; END IF;
END $account$;
GRANT SELECT ON ALL TABLES IN SCHEMA vrx_delegation TO vrx_identity_runtime,vrx_identity_admin;
GRANT INSERT ON vrx_delegation.grants,vrx_delegation.ledger,vrx_delegation.members,vrx_delegation.events,vrx_delegation.outbox,vrx_delegation.idempotency,vrx_delegation.revocations TO vrx_identity_runtime;
GRANT INSERT ON ALL TABLES IN SCHEMA vrx_delegation TO vrx_identity_admin;
GRANT UPDATE ON vrx_delegation.trust TO vrx_identity_admin;
GRANT UPDATE(status,version,fence) ON vrx_delegation.ledger TO vrx_identity_runtime,vrx_identity_admin;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA vrx_delegation FROM PUBLIC;
GRANT EXECUTE ON FUNCTION vrx_delegation.lock_trust(text,text),vrx_delegation.bump(text),vrx_delegation.revoke_node(text,text,text,bigint),vrx_delegation.account(text,text,text,bigint,bigint) TO vrx_identity_runtime,vrx_identity_admin;
RESET ROLE;
COMMIT;
