-- Preserve historical observations without inventing their original probe scope.
BEGIN;
SET ROLE vrx_control_owner;
ALTER TABLE vrx_control.runtime_health_observations ADD COLUMN probe_scope text NOT NULL DEFAULT 'LEGACY_UNSPECIFIED'
 CHECK(probe_scope IN ('LEGACY_UNSPECIFIED','TARGET_READ','LOCAL_MODEL_INVENTORY','HOSTED_MODEL_METADATA'));
ALTER TABLE vrx_control.runtime_health_observations DROP CONSTRAINT runtime_health_observations_reason_code_check;
ALTER TABLE vrx_control.runtime_health_observations ADD CONSTRAINT runtime_health_observations_reason_code_check
 CHECK(reason_code IN ('NONE','CREDENTIAL_UNAVAILABLE','TARGET_UNAVAILABLE','RATE_LIMITED','TIMEOUT','CONFIGURATION_REJECTED','MODEL_VISIBILITY_UNKNOWN'));
CREATE OR REPLACE FUNCTION vrx_control.record_runtime_health(p_tenant text,p_profile text,p_principal text,p_binding text,p_instance text,p_generation bigint,
 p_revision bigint,p_digest text,p_status text,p_reason text,p_expiry bigint,p_credential text,p_duration bigint)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $health$
DECLARE v_record vrx_control.runtime_health_observations;v_payload jsonb;v_scope text;
BEGIN
 IF p_expiry>extract(epoch FROM clock_timestamp())+300 OR vrx_control.runtime_observation_identity_current(p_tenant,p_principal,p_binding,p_instance,p_generation,p_credential,to_timestamp(p_expiry)) IS NOT TRUE THEN
  RAISE EXCEPTION 'runtime health producer unavailable' USING ERRCODE='42501'; END IF;
 SELECT r.witness->'payload' INTO v_payload FROM vrx_control.runtime_configuration_heads h JOIN vrx_control.runtime_configuration_revisions r USING(tenant_id,profile_id,revision)
 WHERE h.tenant_id=p_tenant AND h.profile_id=p_profile AND h.revision=p_revision;
 IF NOT FOUND OR v_payload->'profile'->>'runtime_identity' IS DISTINCT FROM p_principal
  OR v_payload->'configuration'->>'enabled' IS DISTINCT FROM 'true' THEN
  RAISE EXCEPTION 'runtime configuration changed' USING ERRCODE='23514'; END IF;
 -- Scope is derived from the current independently verified native profile;
 -- it is never selected by a browser or a producer's observation body.
 v_scope:=CASE
  WHEN v_payload->'profile'->>'category'='TARGET_ADAPTER' THEN 'TARGET_READ'
  WHEN v_payload->'profile'->>'category'='ADVISORY_SUMMARY'
   AND v_payload->'profile'->>'implementation'='GENERAL_LLM_SUMMARY'
   AND v_payload->'configuration'->'model'->>'privacy_mode'='LOCAL_ONLY' THEN 'LOCAL_MODEL_INVENTORY'
  WHEN v_payload->'profile'->>'category' IN ('DECISION_MODEL','ADVISORY_SUMMARY')
   AND v_payload->'configuration'->'model'->>'privacy_mode' IN ('REDACTED_CLOUD','FULL_CLOUD')
   AND v_payload->'profile'->>'implementation' IN ('TYPESAFE_JEV','CLOUDFLARE_CLEF','CLOUDFLARE_CLEF_FLASH','OPENAI_DECISIONS','GENERAL_LLM_SUMMARY') THEN 'HOSTED_MODEL_METADATA'
  ELSE NULL END;
 IF v_scope IS NULL OR (p_reason='MODEL_VISIBILITY_UNKNOWN' AND (v_scope<>'HOSTED_MODEL_METADATA' OR p_status<>'DEGRADED')) THEN
  RAISE EXCEPTION 'runtime probe scope rejected' USING ERRCODE='23514'; END IF;
 INSERT INTO vrx_control.runtime_health_observations(tenant_id,profile_id,revision,principal_id,binding_id,instance_id,identity_generation,credential_id,witness_digest,status,reason_code,duration_ms,valid_until,probe_scope)
 VALUES(p_tenant,p_profile,p_revision,p_principal,p_binding,p_instance,p_generation,p_credential,p_digest,p_status,p_reason,p_duration::integer,to_timestamp(p_expiry),v_scope) RETURNING * INTO v_record;
 RETURN jsonb_build_object('schema_version','1.0','tenant_id',p_tenant,'profile_id',p_profile,'revision',p_revision,
  'principal_id',p_principal,'instance_id',p_instance,'witness_digest',p_digest,'probe_scope',v_scope,
  'status',p_status,'reason_code',p_reason,'duration_ms',p_duration,
  'observed_at',to_char(v_record.observed_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),
  'valid_until',to_char(v_record.valid_until AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'));
END $health$;
CREATE OR REPLACE FUNCTION vrx_control.runtime_health_inventory(p_tenant text)
RETURNS jsonb LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $inventory$
 SELECT coalesce(jsonb_agg(jsonb_build_object('profile_id',profile.profile_id,'observations',coalesce((
 SELECT jsonb_agg(observation.value ORDER BY observation.observation_id DESC) FROM (
  SELECT h.observation_id,jsonb_build_object('principal_id',h.principal_id,'instance_id',h.instance_id,'revision',h.revision,
   'witness_digest',h.witness_digest,'probe_scope',h.probe_scope,'status',h.status,'reason_code',h.reason_code,'duration_ms',h.duration_ms,
   'observed_at',to_char(h.observed_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),
   'valid_until',to_char(h.valid_until AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),
   'current',h.probe_scope<>'LEGACY_UNSPECIFIED' AND h.revision=profile.revision AND vrx_control.runtime_observation_identity_current(h.tenant_id,h.principal_id,h.binding_id,h.instance_id,h.identity_generation,h.credential_id,h.valid_until)
    AND NOT EXISTS(SELECT 1 FROM vrx_control.runtime_health_observations newer WHERE newer.tenant_id=h.tenant_id AND newer.profile_id=h.profile_id AND newer.instance_id=h.instance_id AND newer.observation_id>h.observation_id)) AS value
  FROM vrx_control.runtime_health_observations h WHERE h.tenant_id=p_tenant AND h.profile_id=profile.profile_id ORDER BY h.observation_id DESC LIMIT 32
 ) observation),'[]'::jsonb)) ORDER BY profile.profile_id),'[]'::jsonb)
 FROM (SELECT profile_id,revision FROM vrx_control.runtime_configuration_heads WHERE tenant_id=p_tenant AND p_tenant=current_setting('veraxiv.tenant_id',true) ORDER BY profile_id LIMIT 101) profile;
$inventory$;
-- Acknowledgements return the admitted witness digest required by the helper.
CREATE OR REPLACE FUNCTION vrx_control.record_runtime_configuration_ack(p_tenant text,p_profile text,p_principal text,p_binding text,p_instance text,p_generation bigint,
 p_revision bigint,p_digest text,p_status text,p_reason text,p_expiry bigint,p_credential text)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $ack$
DECLARE v_record vrx_control.runtime_configuration_acknowledgements;v_payload jsonb;
BEGIN
 IF p_expiry>extract(epoch FROM clock_timestamp())+300 OR vrx_control.runtime_observation_identity_current(p_tenant,p_principal,p_binding,p_instance,p_generation,p_credential,to_timestamp(p_expiry)) IS NOT TRUE THEN
  RAISE EXCEPTION 'runtime acknowledgement unavailable' USING ERRCODE='42501'; END IF;
 SELECT r.witness->'payload' INTO v_payload FROM vrx_control.runtime_configuration_heads h JOIN vrx_control.runtime_configuration_revisions r USING(tenant_id,profile_id,revision)
 WHERE h.tenant_id=p_tenant AND h.profile_id=p_profile AND h.revision=p_revision;
 IF NOT FOUND OR v_payload->'profile'->>'runtime_identity' IS DISTINCT FROM p_principal THEN
  RAISE EXCEPTION 'runtime configuration changed' USING ERRCODE='23514'; END IF;
 INSERT INTO vrx_control.runtime_configuration_acknowledgements(tenant_id,profile_id,revision,principal_id,binding_id,instance_id,identity_generation,witness_digest,status,reason_code,valid_until,credential_id)
 VALUES(p_tenant,p_profile,p_revision,p_principal,p_binding,p_instance,p_generation,p_digest,p_status,p_reason,to_timestamp(p_expiry),p_credential) RETURNING * INTO v_record;
 RETURN jsonb_build_object('schema_version','1.0','tenant_id',p_tenant,'profile_id',p_profile,'revision',p_revision,
  'principal_id',p_principal,'instance_id',p_instance,'witness_digest',p_digest,'status',p_status,'reason_code',p_reason,
  'observed_at',to_char(v_record.observed_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),
  'valid_until',to_char(v_record.valid_until AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'));
END $ack$;
RESET ROLE;
COMMIT;
