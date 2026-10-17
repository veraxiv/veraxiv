-- Signed short-lived producer observations. No activation or action permission.
BEGIN;
GRANT USAGE ON SCHEMA vrx_execution TO vrx_control_auth_owner;
GRANT SELECT ON vrx_execution.policy_activation,vrx_control.policy_records TO vrx_control_auth_owner;
GRANT SELECT ON vrx_identity.workload_bindings,vrx_identity.identity_credentials,vrx_identity.agent_instances,vrx_identity.agents,vrx_identity.organizations,vrx_identity.principals,vrx_identity.tenants TO vrx_control_auth_owner;
GRANT USAGE ON SCHEMA vrx_control TO vrx_identity_runtime;
GRANT SELECT(identity_generation) ON vrx_identity.tenants TO vrx_control_runtime;
GRANT CREATE ON SCHEMA vrx_control TO vrx_control_auth_owner;
SET ROLE vrx_control_auth_owner;
CREATE TABLE vrx_control.fleet_policy_installations (
 tenant_id text NOT NULL,event_id text NOT NULL,organization_id text NOT NULL,principal_id text NOT NULL,
 agent_id text NOT NULL,instance_id text NOT NULL,credential_id text NOT NULL,authenticated_credential_id text NOT NULL,identity_generation bigint NOT NULL CHECK(identity_generation>0),
 policy_digest text NOT NULL CHECK(policy_digest ~ '^sha256:[0-9a-f]{64}$'),policy_generation bigint NOT NULL CHECK(policy_generation>0),
 activation_digest text NOT NULL CHECK(activation_digest ~ '^sha256:[0-9a-f]{64}$'),
 status text NOT NULL CHECK(status IN ('INSTALLED','REJECTED')),reason_code text NOT NULL,
 issued_at timestamptz NOT NULL,valid_until timestamptz NOT NULL,received_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 witness_digest text NOT NULL CHECK(witness_digest ~ '^sha256:[0-9a-f]{64}$'),witness jsonb NOT NULL,
 PRIMARY KEY(tenant_id,event_id),CHECK(valid_until>issued_at AND valid_until<=issued_at+interval '5 minutes'),
 CHECK((status='INSTALLED')=(reason_code='NONE'))
);
ALTER TABLE vrx_control.fleet_policy_installations ENABLE ROW LEVEL SECURITY;
ALTER TABLE vrx_control.fleet_policy_installations FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_scope ON vrx_control.fleet_policy_installations USING(tenant_id=current_setting('veraxiv.tenant_id',true)) WITH CHECK(tenant_id=current_setting('veraxiv.tenant_id',true));
CREATE INDEX fleet_installation_instance ON vrx_control.fleet_policy_installations(tenant_id,instance_id,received_at DESC,event_id);
CREATE FUNCTION vrx_control.retain_fleet_installation() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'fleet installation observation is retained'; END $$;
CREATE TRIGGER immutable_observation BEFORE UPDATE OR DELETE ON vrx_control.fleet_policy_installations FOR EACH ROW EXECUTE FUNCTION vrx_control.retain_fleet_installation();
CREATE FUNCTION vrx_control.commit_fleet_installation(p_tenant text,p_org text,p_principal text,p_agent text,p_instance text,p_binding text,p_credential text,p_identity_generation bigint,p_deadline bigint,p_witness text,p_digest text)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $commit$
DECLARE envelope jsonb:=p_witness::jsonb; payload jsonb; previous vrx_control.fleet_policy_installations%ROWTYPE; activation text;
BEGIN
 payload:=envelope->'payload';
 IF p_tenant IS DISTINCT FROM current_setting('veraxiv.tenant_id',true) OR jsonb_typeof(envelope)<>'object' OR jsonb_typeof(payload)<>'object'
  OR (SELECT count(*) FROM jsonb_object_keys(envelope))<>2 OR (SELECT count(*) FROM jsonb_object_keys(payload))<>20
  OR payload->>'kind'<>'fleet-policy-installation' OR payload->>'schema_version'<>'1.0' OR payload->>'tenant_id' IS DISTINCT FROM p_tenant
  OR payload->>'organization_id' IS DISTINCT FROM p_org OR payload->>'principal_id' IS DISTINCT FROM p_principal OR payload->>'agent_id' IS DISTINCT FROM p_agent
  OR payload->>'instance_id' IS DISTINCT FROM p_instance OR (payload->>'identity_generation')::bigint IS DISTINCT FROM p_identity_generation
  OR p_deadline<=extract(epoch FROM clock_timestamp()) OR (payload->>'issued_at')::timestamptz>clock_timestamp()
  OR (payload->>'valid_until')::timestamptz<=clock_timestamp() OR (payload->>'valid_until')::timestamptz>to_timestamp(p_deadline)
  OR NOT EXISTS(SELECT 1 FROM vrx_identity.workload_bindings b JOIN vrx_identity.identity_credentials c ON c.tenant_id=b.tenant_id AND c.binding_id=b.binding_id
    WHERE b.tenant_id=p_tenant AND b.binding_id=p_binding AND b.organization_id=p_org AND b.principal_id=p_principal AND b.agent_id=p_agent AND b.instance_id=p_instance
     AND b.status='active' AND c.credential_id=p_credential AND c.status='active' AND c.expires_at>extract(epoch FROM clock_timestamp()))
  OR NOT EXISTS(SELECT 1 FROM vrx_identity.identity_credentials c WHERE c.tenant_id=p_tenant AND c.binding_id=p_binding AND c.credential_id=payload->>'credential_id'
    AND c.status='active' AND c.expires_at>=extract(epoch FROM (payload->>'valid_until')::timestamptz)) THEN RAISE EXCEPTION 'fleet installation unavailable'; END IF;
 SELECT r.activation_digest INTO activation FROM vrx_control.policy_records r JOIN vrx_execution.policy_activation a USING(tenant_id)
  WHERE r.tenant_id=p_tenant AND r.stage='ACTIVE' AND a.status='active' AND r.bundle_digest=a.bundle_digest AND r.activation_generation=a.generation
   AND r.bundle_digest=payload->>'policy_digest' AND r.activation_generation=(payload->>'policy_generation')::bigint
   AND r.activation_digest=payload->>'activation_digest';
 IF activation IS NULL THEN RAISE EXCEPTION 'fleet policy selection changed'; END IF;
 SELECT * INTO previous FROM vrx_control.fleet_policy_installations WHERE tenant_id=p_tenant AND event_id=payload->>'event_id';
 IF FOUND THEN
  IF previous.witness_digest<>p_digest OR previous.witness<>envelope THEN RAISE EXCEPTION 'fleet observation rebound'; END IF;
  RETURN jsonb_build_object('schema_version','1.0','tenant_id',p_tenant,'event_id',previous.event_id,'witness_digest',p_digest,'status','OBSERVATION_RECORDED','authority','NONE');
 END IF;
 INSERT INTO vrx_control.fleet_policy_installations(tenant_id,event_id,organization_id,principal_id,agent_id,instance_id,credential_id,authenticated_credential_id,identity_generation,policy_digest,policy_generation,activation_digest,status,reason_code,issued_at,valid_until,witness_digest,witness)
  VALUES(p_tenant,payload->>'event_id',p_org,p_principal,p_agent,p_instance,payload->>'credential_id',p_credential,p_identity_generation,payload->>'policy_digest',(payload->>'policy_generation')::bigint,activation,payload->>'status',payload->>'reason_code',(payload->>'issued_at')::timestamptz,(payload->>'valid_until')::timestamptz,p_digest,envelope);
 RETURN jsonb_build_object('schema_version','1.0','tenant_id',p_tenant,'event_id',payload->>'event_id','witness_digest',p_digest,'status','OBSERVATION_RECORDED','authority','NONE');
END $commit$;
REVOKE ALL ON FUNCTION vrx_control.commit_fleet_installation(text,text,text,text,text,text,text,bigint,bigint,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION vrx_control.commit_fleet_installation(text,text,text,text,text,text,text,bigint,bigint,text,text) TO vrx_identity_runtime;
REVOKE ALL ON vrx_control.fleet_policy_installations FROM PUBLIC;
REVOKE ALL ON vrx_control.fleet_policy_installations FROM vrx_control_runtime;
CREATE FUNCTION vrx_control.fleet_installation_candidates(p_tenant text,p_after text)
RETURNS TABLE(instance_id text,event_id text,witness jsonb,witness_digest text,received_at timestamptz,metadata jsonb,directory_current boolean,policy_current boolean)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $read$
SELECT f.instance_id,f.event_id,f.witness,f.witness_digest,f.received_at,
 jsonb_build_object('organization_id',f.organization_id,'principal_id',f.principal_id,'agent_id',f.agent_id,'credential_id',f.credential_id,'identity_generation',f.identity_generation,'policy_digest',f.policy_digest,'policy_generation',f.policy_generation,'activation_digest',f.activation_digest),
    EXISTS(SELECT 1 FROM vrx_identity.agent_instances i JOIN vrx_identity.agents a USING(tenant_id,organization_id,agent_id)
     JOIN vrx_identity.principals p USING(tenant_id,organization_id,principal_id) JOIN vrx_identity.organizations o USING(tenant_id,organization_id)
     JOIN vrx_identity.tenants t USING(tenant_id) JOIN vrx_identity.identity_credentials c ON c.tenant_id=i.tenant_id AND c.credential_id=f.credential_id
     JOIN vrx_identity.workload_bindings b ON b.tenant_id=c.tenant_id AND b.binding_id=c.binding_id
     JOIN vrx_identity.identity_credentials submitted ON submitted.tenant_id=b.tenant_id AND submitted.binding_id=b.binding_id AND submitted.credential_id=f.authenticated_credential_id
     WHERE i.tenant_id=f.tenant_id AND i.instance_id=f.instance_id AND i.principal_id=f.principal_id AND i.agent_id=f.agent_id AND i.organization_id=f.organization_id
      AND b.instance_id=i.instance_id AND b.principal_id=i.principal_id AND b.agent_id=i.agent_id AND b.organization_id=i.organization_id
      AND i.status='active' AND a.status='active' AND p.status='active' AND o.status='active' AND t.status='active' AND b.status='active'
      AND c.status='active' AND submitted.status='active' AND t.identity_generation=f.identity_generation
      AND i.expires_at>extract(epoch FROM clock_timestamp()) AND b.not_before<=extract(epoch FROM clock_timestamp()) AND b.expires_at>extract(epoch FROM clock_timestamp())
      AND c.expires_at>extract(epoch FROM clock_timestamp()) AND submitted.expires_at>extract(epoch FROM clock_timestamp())) AS directory_current,
    EXISTS(SELECT 1 FROM vrx_execution.policy_activation a JOIN vrx_control.policy_records r USING(tenant_id)
      WHERE a.tenant_id=f.tenant_id AND a.status='active' AND r.stage='ACTIVE' AND a.bundle_digest=f.policy_digest AND a.generation=f.policy_generation
       AND r.bundle_digest=f.policy_digest AND r.activation_generation=f.policy_generation AND r.activation_digest=f.activation_digest) AS policy_current
    FROM (SELECT DISTINCT ON(instance_id) * FROM vrx_control.fleet_policy_installations WHERE tenant_id=p_tenant AND p_tenant=current_setting('veraxiv.tenant_id',true) ORDER BY instance_id,received_at DESC,event_id DESC) f
    WHERE (p_after::text IS NULL OR f.instance_id COLLATE "C">p_after::text COLLATE "C") ORDER BY f.instance_id COLLATE "C" LIMIT 26
$read$;
REVOKE ALL ON FUNCTION vrx_control.fleet_installation_candidates(text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION vrx_control.fleet_installation_candidates(text,text) TO vrx_control_runtime;

RESET ROLE;
REVOKE CREATE ON SCHEMA vrx_control FROM vrx_control_auth_owner;
COMMIT;
