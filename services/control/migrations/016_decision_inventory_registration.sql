-- Requires 003_oidc_console_identity.sql and 004_decision_inventory.sql.
-- Runtime gets function-only registration; qualification remains a separate workflow.
BEGIN;
GRANT USAGE,CREATE ON SCHEMA vrx_control TO vrx_control_auth_owner;
GRANT INSERT ON vrx_control.decision_contract_inventory,vrx_control.decision_provider_inventory,vrx_control.decision_provider_contracts TO vrx_control_auth_owner;

SET ROLE vrx_control_auth_owner;
CREATE FUNCTION vrx_control.register_decision_contract(p_tenant text,p_principal text,p_contract_id text,p_version bigint,p_digest text,p_data jsonb)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $register_contract$
BEGIN
 IF p_tenant IS DISTINCT FROM current_setting('veraxiv.tenant_id',true) OR p_tenant !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
    OR p_principal !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$' OR p_contract_id !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
    OR p_version<=0 OR p_digest !~ '^sha256:[0-9a-f]{64}$' OR jsonb_typeof(p_data)<>'object'
    OR octet_length(p_data::text)>1048576 OR p_data->'contract'->>'tenant_id' IS DISTINCT FROM p_tenant
    OR p_data->'contract'->>'contract_id' IS DISTINCT FROM p_contract_id
    OR (p_data->'contract'->>'contract_version')::bigint IS DISTINCT FROM p_version THEN
  RAISE EXCEPTION 'DECISION_INVENTORY_INVALID' USING ERRCODE='22023';
 END IF;
 IF NOT EXISTS (SELECT 1 FROM vrx_identity.tenants t JOIN vrx_identity.principals p ON p.tenant_id=t.tenant_id
   JOIN vrx_control.console_roles r ON r.tenant_id=p.tenant_id AND r.principal_id=p.principal_id
   WHERE t.tenant_id=p_tenant AND t.status='active' AND p.principal_id=p_principal AND p.principal_type='human' AND p.status='active'
     AND r.role='policy_operator' AND r.status='active') THEN
  RAISE EXCEPTION 'FORBIDDEN' USING ERRCODE='42501';
 END IF;
 INSERT INTO vrx_control.decision_contract_inventory(tenant_id,contract_id,contract_version,content_digest,contract_payload,input_schema,output_schema,registered_by)
 VALUES(p_tenant,p_contract_id,p_version,p_digest,p_data->'contract',p_data->'input_schema',p_data->'output_schema',p_principal);
END $register_contract$;

CREATE FUNCTION vrx_control.register_decision_provider(p_tenant text,p_principal text,p_provider jsonb,p_refs jsonb)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $register_provider$
DECLARE ref jsonb;
BEGIN
 IF p_tenant IS DISTINCT FROM current_setting('veraxiv.tenant_id',true) OR p_tenant !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
    OR p_principal !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$' OR jsonb_typeof(p_provider)<>'object'
    OR jsonb_typeof(p_refs)<>'array' OR jsonb_array_length(p_refs)>64 OR octet_length(p_provider::text)>65536
    OR p_provider->>'lifecycle'<>'UNQUALIFIED' OR p_provider ? 'evaluation_report' OR p_provider ? 'evaluation_digest' THEN
  RAISE EXCEPTION 'DECISION_INVENTORY_INVALID' USING ERRCODE='22023';
 END IF;
 IF NOT EXISTS (SELECT 1 FROM vrx_identity.tenants t JOIN vrx_identity.principals p ON p.tenant_id=t.tenant_id
   JOIN vrx_control.console_roles r ON r.tenant_id=p.tenant_id AND r.principal_id=p.principal_id
   WHERE t.tenant_id=p_tenant AND t.status='active' AND p.principal_id=p_principal AND p.principal_type='human' AND p.status='active'
     AND r.role='policy_operator' AND r.status='active') THEN
  RAISE EXCEPTION 'FORBIDDEN' USING ERRCODE='42501';
 END IF;
 INSERT INTO vrx_control.decision_provider_inventory(tenant_id,provider_id,model,version,lifecycle,supported_output_types,
   local_deployment,hosted_deployment,max_context_bytes,redaction_profile,registered_by)
 VALUES(p_tenant,p_provider->>'provider_id',p_provider->>'model',p_provider->>'version','UNQUALIFIED',
   ARRAY(SELECT jsonb_array_elements_text(p_provider->'supported_output_types')),
   (p_provider->>'local_deployment')::boolean,(p_provider->>'hosted_deployment')::boolean,
   (p_provider->>'max_context_bytes')::integer,NULLIF(p_provider->>'redaction_profile',''),p_principal);
 FOR ref IN SELECT value FROM jsonb_array_elements(p_refs) LOOP
  INSERT INTO vrx_control.decision_provider_contracts(tenant_id,provider_id,model,version,contract_id,contract_version)
  VALUES(p_tenant,p_provider->>'provider_id',p_provider->>'model',p_provider->>'version',ref->>'contractId',(ref->>'version')::bigint);
 END LOOP;
END $register_provider$;

REVOKE ALL ON FUNCTION vrx_control.register_decision_contract(text,text,text,bigint,text,jsonb) FROM PUBLIC;
REVOKE ALL ON FUNCTION vrx_control.register_decision_provider(text,text,jsonb,jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION vrx_control.register_decision_contract(text,text,text,bigint,text,jsonb) TO vrx_control_runtime;
GRANT EXECUTE ON FUNCTION vrx_control.register_decision_provider(text,text,jsonb,jsonb) TO vrx_control_runtime;
RESET ROLE;
REVOKE CREATE ON SCHEMA vrx_control FROM vrx_control_auth_owner;
COMMIT;
