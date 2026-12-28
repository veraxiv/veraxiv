-- Purpose-bound private application-data read fences and metadata only.
-- No plaintext, private packet salt, key reference or generic evidence row.
BEGIN;
CREATE ROLE vrx_secret_runtime LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
GRANT USAGE ON SCHEMA vrx_execution,vrx_execution_private TO vrx_secret_runtime;
-- Receipt observation needs the immutable release deadline, not private
-- authorization envelopes or nonce/dispatch authority.
GRANT SELECT(expires_at) ON vrx_execution.dispatch_admissions TO vrx_receipt_runtime;
SET LOCAL ROLE vrx_identity_owner;
CREATE FUNCTION vrx_identity.lock_secret_release_credential(t text, credential text, binding text)
 RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
BEGIN
 IF t IS DISTINCT FROM current_setting('veraxiv.tenant_id',true) THEN
  RAISE EXCEPTION 'tenant scope mismatch' USING ERRCODE='42501';
 END IF;
 PERFORM 1 FROM vrx_identity.identity_credentials c
 WHERE c.tenant_id=t AND c.credential_id=credential AND c.binding_id=binding
   AND c.status='active' AND c.expires_at>floor(extract(epoch FROM clock_timestamp()))::bigint
 FOR SHARE;
 RETURN FOUND;
END $$;
REVOKE ALL ON FUNCTION vrx_identity.lock_secret_release_credential(text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION vrx_identity.lock_secret_release_credential(text,text,text) TO vrx_execution_owner;
RESET ROLE;
SET LOCAL ROLE vrx_execution_owner;
CREATE TABLE vrx_execution.application_secret_claims (
 tenant_id text NOT NULL, authorization_id text NOT NULL,
 secret_id text NOT NULL CHECK(secret_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'),
 version_id text NOT NULL CHECK(version_id ~ '^sv-[0-9a-f]{32}$'),
 object_digest text NOT NULL CHECK(object_digest ~ '^sha256:[0-9a-f]{64}$'),
 purpose text NOT NULL CHECK(purpose ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'),
 recipient_principal_id text NOT NULL,
 claimed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(tenant_id,authorization_id),
 FOREIGN KEY(tenant_id,authorization_id) REFERENCES vrx_execution.dispatch_admissions
);
CREATE TABLE vrx_execution.application_secret_accesses (
 tenant_id text NOT NULL, authorization_id text NOT NULL,
 accessed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(tenant_id,authorization_id),
 FOREIGN KEY(tenant_id,authorization_id) REFERENCES vrx_execution.application_secret_claims
);
CREATE TABLE vrx_execution.application_secret_releases (
 tenant_id text NOT NULL, authorization_id text NOT NULL,
 credential_id text NOT NULL, principal_id text NOT NULL,
 agent_id text NOT NULL, instance_id text NOT NULL,
 claimed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(tenant_id,authorization_id),
 FOREIGN KEY(tenant_id,authorization_id) REFERENCES vrx_execution.application_secret_accesses
);
CREATE FUNCTION vrx_execution_private.lock_application_secret_admission(t text, auth text, completed boolean)
 RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE d vrx_execution.dispatch_admissions%ROWTYPE; a vrx_execution.actions%ROWTYPE;
BEGIN
 IF t IS DISTINCT FROM current_setting('veraxiv.tenant_id',true) THEN
  RAISE EXCEPTION 'tenant scope mismatch' USING ERRCODE='42501';
 END IF;
 SELECT * INTO d FROM vrx_execution.dispatch_admissions
 WHERE tenant_id=t AND authorization_id=auth AND expires_at>clock_timestamp()
   AND status=CASE WHEN completed THEN 'COMPLETED' ELSE 'CONSUMED' END FOR SHARE;
 IF NOT FOUND THEN RAISE EXCEPTION 'current secret admission required' USING ERRCODE='23514'; END IF;
 SELECT * INTO STRICT a FROM vrx_execution.actions WHERE tenant_id=t AND action_id=d.action_id FOR SHARE;
 IF (a.intent->>'action_type'='secret.read'
   AND a.intent->>'normalizer_id'='native-application-secret-read' AND a.intent->>'normalizer_version'='1.0'
   AND d.adapter_id='native-application-secret-read' AND d.adapter_version='1.0'
   AND d.audience='veraxiv-application-secret-adapter'
   AND a.intent->>'tenant_id'=t AND a.intent->>'principal_id'=d.principal_id
   AND a.intent->>'agent_id'=d.agent_id AND a.intent->>'agent_instance_id'=d.instance_id
   AND a.intent #>> '{parameters,recipient_principal_id}'=d.principal_id
   AND a.intent #>> '{parameters,data_class}'='APPLICATION_DATA'
   AND a.intent #>> '{parameters,delivery_mode}'='ORIGINAL_WORKLOAD_ONCE'
   AND a.intent #>> '{resource,provider}'='veraxiv_private'
   AND a.intent #>> '{resource,type}'='application_secret'
   AND a.decision_envelope #>> '{payload,outcome}'='ALLOW'
   AND a.decision_envelope #>> '{payload,risk_tier}'='R4') IS DISTINCT FROM true
 THEN RAISE EXCEPTION 'exact secret admission required' USING ERRCODE='23514'; END IF;
 IF NOT vrx_identity.lock_execution_identity(t,d.identity_generation,a.intent->>'organization_id',d.binding_id,d.principal_id,d.agent_id,d.instance_id)
   OR vrx_delegation.lock_generation(t,d.action_id,d.action_digest,d.fence) IS DISTINCT FROM d.delegation_generation
   OR NOT vrx_execution_private.lock_current_action_policy(t,d.action_id)
 THEN RAISE EXCEPTION 'current secret authority required' USING ERRCODE='23514'; END IF;
 RETURN to_jsonb(d)||jsonb_build_object('intent',a.intent,'decision_envelope',a.decision_envelope,
   'policy_bundle_digest',a.policy_bundle_digest,'activation_generation',a.activation_generation);
END $$;
CREATE FUNCTION vrx_execution_private.guard_application_secret_insert() RETURNS trigger
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE d jsonb; claim vrx_execution.application_secret_claims%ROWTYPE;
BEGIN
 d:=vrx_execution_private.lock_application_secret_admission(NEW.tenant_id,NEW.authorization_id,TG_TABLE_NAME='application_secret_releases');
 IF TG_TABLE_NAME='application_secret_claims' THEN
  IF ROW(NEW.secret_id,NEW.version_id,NEW.object_digest,NEW.purpose,NEW.recipient_principal_id)
   IS DISTINCT FROM ROW(d #>> '{intent,resource,secret_id}',d #>> '{intent,parameters,version_id}',
     d #>> '{intent,parameters,object_digest}',d #>> '{intent,parameters,purpose}',d->>'principal_id')
   OR NEW.claimed_at>clock_timestamp() OR NEW.claimed_at<(d->>'consumed_at')::timestamptz
  THEN RAISE EXCEPTION 'exact secret source claim required' USING ERRCODE='23514'; END IF;
 ELSE
  SELECT * INTO STRICT claim FROM vrx_execution.application_secret_claims
    WHERE tenant_id=NEW.tenant_id AND authorization_id=NEW.authorization_id FOR SHARE;
  IF TG_TABLE_NAME='application_secret_accesses' THEN
   IF NEW.accessed_at<claim.claimed_at OR NEW.accessed_at>clock_timestamp()
   THEN RAISE EXCEPTION 'valid secret access time required' USING ERRCODE='23514'; END IF;
  ELSE
   IF ROW(NEW.principal_id,NEW.agent_id,NEW.instance_id)
     IS DISTINCT FROM ROW(d->>'principal_id',d->>'agent_id',d->>'instance_id')
     OR NOT vrx_identity.lock_secret_release_credential(NEW.tenant_id,NEW.credential_id,d->>'binding_id')
     OR NEW.claimed_at<(SELECT accessed_at FROM vrx_execution.application_secret_accesses WHERE tenant_id=NEW.tenant_id AND authorization_id=NEW.authorization_id)
     OR NEW.claimed_at>clock_timestamp()
     OR (d #>> '{result,secret_access,status}') IS DISTINCT FROM 'SOURCE_ACCESSED'
     OR (d #>> '{result,secret_access,object_digest}') IS DISTINCT FROM claim.object_digest
     OR (d #>> '{result,secret_access,version_id}') IS DISTINCT FROM claim.version_id
   THEN RAISE EXCEPTION 'original workload secret release claim required' USING ERRCODE='23514'; END IF;
  END IF;
 END IF;
 RETURN NEW;
END $$;
CREATE FUNCTION vrx_execution_private.reject_application_secret_mutation() RETURNS trigger
 LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN RAISE EXCEPTION 'application secret audit is immutable' USING ERRCODE='23514'; END $$;
DO $$ DECLARE name text; BEGIN
 FOREACH name IN ARRAY ARRAY['application_secret_claims','application_secret_accesses','application_secret_releases'] LOOP
  EXECUTE format('ALTER TABLE vrx_execution.%I ENABLE ROW LEVEL SECURITY',name);
  EXECUTE format('ALTER TABLE vrx_execution.%I FORCE ROW LEVEL SECURITY',name);
  EXECUTE format('CREATE POLICY tenant_isolation ON vrx_execution.%I USING(tenant_id=current_setting(''veraxiv.tenant_id'',true)) WITH CHECK(tenant_id=current_setting(''veraxiv.tenant_id'',true))',name);
  EXECUTE format('CREATE TRIGGER secret_binding BEFORE INSERT ON vrx_execution.%I FOR EACH ROW EXECUTE FUNCTION vrx_execution_private.guard_application_secret_insert()',name);
  EXECUTE format('CREATE TRIGGER secret_immutable BEFORE UPDATE OR DELETE ON vrx_execution.%I FOR EACH ROW EXECUTE FUNCTION vrx_execution_private.reject_application_secret_mutation()',name);
  EXECUTE format('REVOKE ALL ON vrx_execution.%I FROM PUBLIC',name);
  EXECUTE format('GRANT SELECT ON vrx_execution.%I TO vrx_identity_runtime',name);
  IF name='application_secret_releases' THEN
   EXECUTE format('GRANT INSERT ON vrx_execution.%I TO vrx_identity_runtime',name);
  ELSE
   EXECUTE format('GRANT INSERT ON vrx_execution.%I TO vrx_secret_runtime',name);
  END IF;
  EXECUTE format('GRANT SELECT ON vrx_execution.%I TO vrx_receipt_runtime',name);
 END LOOP;
END $$;
REVOKE ALL ON FUNCTION vrx_execution_private.lock_application_secret_admission(text,text,boolean),
 vrx_execution_private.guard_application_secret_insert(),vrx_execution_private.reject_application_secret_mutation() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION vrx_execution_private.lock_application_secret_admission(text,text,boolean) TO vrx_identity_runtime,vrx_secret_runtime;
COMMIT;
