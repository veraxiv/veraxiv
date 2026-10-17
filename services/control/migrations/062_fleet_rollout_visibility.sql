-- Read-only current directory population. Missing observations stay unknown.
BEGIN;
GRANT CREATE ON SCHEMA vrx_control TO vrx_control_auth_owner;
SET ROLE vrx_control_auth_owner;
CREATE FUNCTION vrx_control.fleet_rollout_candidates(p_tenant text,p_after text)
RETURNS TABLE(instance_id text,organization_id text,principal_id text,agent_id text,status text,expires_at bigint,identity_generation bigint,instance_current boolean,event_id text,witness jsonb,witness_digest text,received_at timestamptz,metadata jsonb,directory_current boolean,policy_current boolean)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $read$
SELECT i.instance_id,i.organization_id,i.principal_id,i.agent_id,i.status,i.expires_at,t.identity_generation,
 (i.status='active' AND a.status='active' AND p.status='active' AND o.status='active' AND t.status='active' AND i.expires_at>extract(epoch FROM clock_timestamp())) AS instance_current,
 f.event_id,f.witness,f.witness_digest,f.received_at,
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
    FROM vrx_identity.agent_instances i JOIN vrx_identity.agents a USING(tenant_id,organization_id,agent_id)
    JOIN vrx_identity.principals p USING(tenant_id,organization_id,principal_id)
    JOIN vrx_identity.organizations o USING(tenant_id,organization_id) JOIN vrx_identity.tenants t USING(tenant_id)
    LEFT JOIN LATERAL (SELECT * FROM vrx_control.fleet_policy_installations f WHERE f.tenant_id=i.tenant_id AND f.instance_id=i.instance_id ORDER BY received_at DESC,event_id COLLATE "C" DESC LIMIT 1) f ON true
    WHERE i.tenant_id=p_tenant AND p_tenant=current_setting('veraxiv.tenant_id',true)
      AND (p_after::text IS NULL OR i.instance_id COLLATE "C">p_after::text COLLATE "C") ORDER BY i.instance_id COLLATE "C" LIMIT 26
$read$;
REVOKE ALL ON FUNCTION vrx_control.fleet_rollout_candidates(text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION vrx_control.fleet_rollout_candidates(text,text) TO vrx_control_runtime;
RESET ROLE;
REVOKE CREATE ON SCHEMA vrx_control FROM vrx_control_auth_owner;
COMMIT;
