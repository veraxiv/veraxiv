-- Source activation reuses original-MFA runtime settings. Prototype source
-- audit rows cannot be backfilled with invented configuration authority.
BEGIN;
GRANT USAGE ON SCHEMA vrx_control TO vrx_secret_runtime,vrx_execution_owner,vrx_receipt_runtime;
GRANT CREATE ON SCHEMA vrx_control TO vrx_runtime_configuration_owner;
SET LOCAL ROLE vrx_control_owner;
GRANT EXECUTE ON FUNCTION vrx_control.runtime_configuration_worker_snapshot(text,text) TO vrx_secret_runtime;
RESET ROLE;
SET LOCAL ROLE vrx_runtime_configuration_owner;
CREATE FUNCTION vrx_control.lock_application_secret_configuration(t text,pid text,rev bigint,pdigest text,target text)
 RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
BEGIN
 IF t IS DISTINCT FROM current_setting('veraxiv.tenant_id',true) THEN
  RAISE EXCEPTION 'tenant scope mismatch' USING ERRCODE='42501';
 END IF;
 PERFORM 1 FROM vrx_control.runtime_configuration_heads h
 JOIN vrx_control.runtime_configuration_revisions r USING(tenant_id,profile_id,revision)
 WHERE h.tenant_id=t AND h.profile_id=pid AND h.revision=rev AND r.profile_digest=pdigest
  AND r.configuration->'enabled'='true'::jsonb
  AND coalesce(r.configuration->'credential_reference','null'::jsonb)='null'::jsonb
  AND coalesce(r.configuration->'model','null'::jsonb)='null'::jsonb
  AND r.configuration #>> '{target,managed_target_reference}'=target
  AND r.witness #>> '{payload,tenant_id}'=t
  AND r.witness #>> '{payload,profile,profile_id}'=pid
  AND r.witness #>> '{payload,profile,category}'='TARGET_ADAPTER'
  AND r.witness #>> '{payload,profile,implementation}'='APPLICATION_SECRET_NATIVE'
  AND r.witness #>> '{payload,profile,managed_target_reference}'=target
  AND r.witness #>> '{payload,profile_digest}'=pdigest
  AND (r.witness #>> '{payload,revision}')::bigint=rev
  AND r.witness #> '{payload,configuration}'=r.configuration
 FOR SHARE OF h;
 RETURN FOUND;
END $$;
REVOKE ALL ON FUNCTION vrx_control.lock_application_secret_configuration(text,text,bigint,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION vrx_control.lock_application_secret_configuration(text,text,bigint,text,text) TO vrx_secret_runtime,vrx_execution_owner;
-- Historical evidence lookup only. A receipt may be issued after a later
-- disable; this lookup never grants a new source access or release.
CREATE FUNCTION vrx_control.application_secret_configuration_record(t text,pid text,rev bigint,pdigest text,target text)
 RETURNS jsonb LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $$
 SELECT r.witness FROM vrx_control.runtime_configuration_revisions r
 WHERE t=current_setting('veraxiv.tenant_id',true) AND r.tenant_id=t AND r.profile_id=pid
  AND r.revision=rev AND r.profile_digest=pdigest
  AND r.configuration->'enabled'='true'::jsonb
  AND coalesce(r.configuration->'credential_reference','null'::jsonb)='null'::jsonb
  AND coalesce(r.configuration->'model','null'::jsonb)='null'::jsonb
  AND r.configuration #>> '{target,managed_target_reference}'=target
  AND r.witness #>> '{payload,tenant_id}'=t
  AND r.witness #>> '{payload,profile,profile_id}'=pid
  AND r.witness #>> '{payload,profile,category}'='TARGET_ADAPTER'
  AND r.witness #>> '{payload,profile,implementation}'='APPLICATION_SECRET_NATIVE'
  AND r.witness #>> '{payload,profile,managed_target_reference}'=target
  AND r.witness #>> '{payload,profile_digest}'=pdigest
  AND (r.witness #>> '{payload,revision}')::bigint=rev
  AND r.witness #> '{payload,configuration}'=r.configuration;
$$;
REVOKE ALL ON FUNCTION vrx_control.application_secret_configuration_record(text,text,bigint,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION vrx_control.application_secret_configuration_record(text,text,bigint,text,text) TO vrx_receipt_runtime;
RESET ROLE;
REVOKE CREATE ON SCHEMA vrx_control FROM vrx_runtime_configuration_owner;
SET LOCAL ROLE vrx_execution_owner;
ALTER TABLE vrx_execution.application_secret_claims
 ADD COLUMN configuration_profile_id text NOT NULL CHECK(configuration_profile_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'),
 ADD COLUMN configuration_revision bigint NOT NULL CHECK(configuration_revision BETWEEN 1 AND 9007199254740991),
 ADD COLUMN configuration_profile_digest text NOT NULL CHECK(configuration_profile_digest ~ '^sha256:[0-9a-f]{64}$'),
 ADD COLUMN configuration_target_reference text NOT NULL CHECK(configuration_target_reference ~ '^application-secret-[0-9a-f]{64}$'),
 ADD COLUMN configuration_witness_digest text NOT NULL CHECK(configuration_witness_digest ~ '^sha256:[0-9a-f]{64}$');
CREATE FUNCTION vrx_execution_private.guard_secret_configuration() RETURNS trigger
 LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE pid text;rev bigint;pdigest text;target text;
BEGIN
 IF TG_TABLE_NAME='application_secret_claims' THEN
  pid:=NEW.configuration_profile_id;rev:=NEW.configuration_revision;
  pdigest:=NEW.configuration_profile_digest;target:=NEW.configuration_target_reference;
 ELSE
  SELECT configuration_profile_id,configuration_revision,configuration_profile_digest,configuration_target_reference
   INTO STRICT pid,rev,pdigest,target FROM vrx_execution.application_secret_claims
   WHERE tenant_id=NEW.tenant_id AND authorization_id=NEW.authorization_id;
 END IF;
 IF NOT vrx_control.lock_application_secret_configuration(NEW.tenant_id,pid,rev,pdigest,target)
 THEN RAISE EXCEPTION 'current protected secret source configuration required' USING ERRCODE='23514'; END IF;
 IF NOT EXISTS (
   SELECT 1 FROM vrx_execution.dispatch_admissions d JOIN vrx_execution.actions a USING(tenant_id,action_id)
   WHERE d.tenant_id=NEW.tenant_id AND d.authorization_id=NEW.authorization_id
    AND a.intent #>> '{parameters,source_configuration_reference}'=target
 ) THEN RAISE EXCEPTION 'current protected secret source configuration must match approved action' USING ERRCODE='23514'; END IF;
 RETURN NEW;
END $$;
DO $$ DECLARE name text;BEGIN
 FOREACH name IN ARRAY ARRAY['application_secret_claims','application_secret_accesses','application_secret_releases'] LOOP
  EXECUTE format('CREATE TRIGGER secret_configuration_binding BEFORE INSERT ON vrx_execution.%I FOR EACH ROW EXECUTE FUNCTION vrx_execution_private.guard_secret_configuration()',name);
 END LOOP;
END $$;
REVOKE ALL ON FUNCTION vrx_execution_private.guard_secret_configuration() FROM PUBLIC;
COMMIT;
