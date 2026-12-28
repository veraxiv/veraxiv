-- Authenticated producer observations, never execution authority or source facts.
BEGIN;
SET ROLE vrx_control_owner;
CREATE TABLE vrx_control.runtime_health_observations (
 observation_id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
 tenant_id text NOT NULL,profile_id text NOT NULL,revision bigint NOT NULL,
 principal_id text NOT NULL,binding_id text NOT NULL,instance_id text NOT NULL,identity_generation bigint NOT NULL,credential_id text NOT NULL,
 witness_digest text NOT NULL CHECK(witness_digest ~ '^sha256:[0-9a-f]{64}$'),
 status text NOT NULL CHECK(status IN ('AVAILABLE','UNAVAILABLE','DEGRADED')),
 reason_code text NOT NULL CHECK(reason_code IN ('NONE','CREDENTIAL_UNAVAILABLE','TARGET_UNAVAILABLE','RATE_LIMITED','TIMEOUT','CONFIGURATION_REJECTED')),
 duration_ms integer NOT NULL CHECK(duration_ms BETWEEN 0 AND 30000),
 observed_at timestamptz NOT NULL DEFAULT clock_timestamp(),valid_until timestamptz NOT NULL,
 FOREIGN KEY(tenant_id,profile_id,revision) REFERENCES vrx_control.runtime_configuration_revisions(tenant_id,profile_id,revision),
 CHECK((status='AVAILABLE' AND reason_code='NONE') OR (status<>'AVAILABLE' AND reason_code<>'NONE')),
 CHECK(valid_until>observed_at AND valid_until<=observed_at+interval '300 seconds')
);
ALTER TABLE vrx_control.runtime_health_observations ENABLE ROW LEVEL SECURITY;
ALTER TABLE vrx_control.runtime_health_observations FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON vrx_control.runtime_health_observations
 USING(tenant_id=current_setting('veraxiv.tenant_id',true)) WITH CHECK(tenant_id=current_setting('veraxiv.tenant_id',true));
CREATE TRIGGER runtime_health_immutable BEFORE UPDATE OR DELETE ON vrx_control.runtime_health_observations
 FOR EACH ROW EXECUTE FUNCTION vrx_control.reject_runtime_configuration_mutation();
REVOKE ALL ON vrx_control.runtime_health_observations FROM PUBLIC,vrx_control_runtime,vrx_identity_runtime,vrx_identity_admin;
CREATE FUNCTION vrx_control.runtime_observation_identity_current(p_tenant text,p_principal text,p_binding text,p_instance text,p_generation bigint,p_credential text,p_deadline timestamptz)
RETURNS boolean LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $current$
 SELECT p_tenant=current_setting('veraxiv.tenant_id',true) AND p_deadline>clock_timestamp() AND EXISTS(
  SELECT 1 FROM vrx_identity.tenants t JOIN vrx_identity.workload_bindings b USING(tenant_id)
  JOIN vrx_identity.agent_instances i USING(tenant_id,instance_id)
  JOIN vrx_identity.identity_credentials c ON c.tenant_id=b.tenant_id AND c.binding_id=b.binding_id
  JOIN vrx_identity.principals p ON p.tenant_id=b.tenant_id AND p.principal_id=b.principal_id
  JOIN vrx_identity.agents a ON a.tenant_id=b.tenant_id AND a.agent_id=b.agent_id
  JOIN vrx_identity.organizations o ON o.tenant_id=b.tenant_id AND o.organization_id=b.organization_id
  WHERE t.tenant_id=p_tenant AND t.status='active' AND t.identity_generation=p_generation
   AND b.binding_id=p_binding AND b.principal_id=p_principal AND b.instance_id=p_instance
   AND b.status='active' AND i.status='active' AND p.status='active' AND a.status='active' AND o.status='active'
   AND c.credential_id=p_credential AND c.status='active' AND c.expires_at>=extract(epoch FROM p_deadline)
   AND b.not_before<=extract(epoch FROM clock_timestamp()) AND b.expires_at>=extract(epoch FROM p_deadline) AND i.expires_at>=extract(epoch FROM p_deadline));
$current$;
CREATE FUNCTION vrx_control.record_runtime_health(p_tenant text,p_profile text,p_principal text,p_binding text,p_instance text,p_generation bigint,
 p_revision bigint,p_digest text,p_status text,p_reason text,p_expiry bigint,p_credential text,p_duration bigint)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $health$
DECLARE v_record vrx_control.runtime_health_observations;v_payload jsonb;
BEGIN
 IF p_expiry>extract(epoch FROM clock_timestamp())+300 OR vrx_control.runtime_observation_identity_current(p_tenant,p_principal,p_binding,p_instance,p_generation,p_credential,to_timestamp(p_expiry)) IS NOT TRUE THEN
  RAISE EXCEPTION 'runtime health producer unavailable' USING ERRCODE='42501'; END IF;
 SELECT r.witness->'payload' INTO v_payload FROM vrx_control.runtime_configuration_heads h JOIN vrx_control.runtime_configuration_revisions r USING(tenant_id,profile_id,revision)
 WHERE h.tenant_id=p_tenant AND h.profile_id=p_profile AND h.revision=p_revision;
 IF NOT FOUND OR v_payload->'profile'->>'runtime_identity' IS DISTINCT FROM p_principal THEN RAISE EXCEPTION 'runtime configuration changed' USING ERRCODE='23514'; END IF;
 INSERT INTO vrx_control.runtime_health_observations(tenant_id,profile_id,revision,principal_id,binding_id,instance_id,identity_generation,credential_id,witness_digest,status,reason_code,duration_ms,valid_until)
 VALUES(p_tenant,p_profile,p_revision,p_principal,p_binding,p_instance,p_generation,p_credential,p_digest,p_status,p_reason,p_duration::integer,to_timestamp(p_expiry)) RETURNING * INTO v_record;
 RETURN jsonb_build_object('schema_version','1.0','tenant_id',p_tenant,'profile_id',p_profile,'revision',p_revision,
  'principal_id',p_principal,'instance_id',p_instance,'status',p_status,'reason_code',p_reason,'duration_ms',p_duration,
  'observed_at',to_char(v_record.observed_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),
  'valid_until',to_char(v_record.valid_until AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'));
END $health$;
CREATE FUNCTION vrx_control.runtime_health_inventory(p_tenant text)
RETURNS jsonb LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $inventory$
 SELECT coalesce(jsonb_agg(jsonb_build_object('profile_id',profile.profile_id,'observations',coalesce((
 SELECT jsonb_agg(observation.value ORDER BY observation.observation_id DESC) FROM (
  SELECT h.observation_id,jsonb_build_object('principal_id',h.principal_id,'instance_id',h.instance_id,'revision',h.revision,
   'witness_digest',h.witness_digest,'status',h.status,'reason_code',h.reason_code,'duration_ms',h.duration_ms,
   'observed_at',to_char(h.observed_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),
   'valid_until',to_char(h.valid_until AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),
   'current',h.revision=profile.revision AND vrx_control.runtime_observation_identity_current(h.tenant_id,h.principal_id,h.binding_id,h.instance_id,h.identity_generation,h.credential_id,h.valid_until)
    AND NOT EXISTS(SELECT 1 FROM vrx_control.runtime_health_observations newer WHERE newer.tenant_id=h.tenant_id AND newer.profile_id=h.profile_id AND newer.instance_id=h.instance_id AND newer.observation_id>h.observation_id)) AS value
  FROM vrx_control.runtime_health_observations h WHERE h.tenant_id=p_tenant AND h.profile_id=profile.profile_id ORDER BY h.observation_id DESC LIMIT 32
 ) observation),'[]'::jsonb)) ORDER BY profile.profile_id),'[]'::jsonb)
 FROM (SELECT profile_id,revision FROM vrx_control.runtime_configuration_heads WHERE tenant_id=p_tenant AND p_tenant=current_setting('veraxiv.tenant_id',true) ORDER BY profile_id LIMIT 101) profile;
$inventory$;
REVOKE ALL ON FUNCTION vrx_control.runtime_observation_identity_current(text,text,text,text,bigint,text,timestamptz),
 vrx_control.record_runtime_health(text,text,text,text,text,bigint,bigint,text,text,text,bigint,text,bigint),vrx_control.runtime_health_inventory(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION vrx_control.record_runtime_health(text,text,text,text,text,bigint,bigint,text,text,text,bigint,text,bigint) TO vrx_identity_runtime;
GRANT EXECUTE ON FUNCTION vrx_control.runtime_health_inventory(text) TO vrx_control_runtime;
RESET ROLE;
COMMIT;
