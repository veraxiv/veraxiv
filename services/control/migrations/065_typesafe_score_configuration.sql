-- Managed descriptive Score compatibility; no provider/contract lifecycle promotion.
BEGIN;
GRANT CREATE ON SCHEMA vrx_control TO vrx_runtime_configuration_owner;
SET ROLE vrx_runtime_configuration_owner;
CREATE OR REPLACE FUNCTION vrx_control.check_runtime_configuration_model(p_tenant text,p_profile text,p_configuration text)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $model$
DECLARE v_profile jsonb;v_configuration jsonb;v_model jsonb;v_privacy text;v_consent text;v_contract jsonb;v_provider record;v_requested_rank integer;v_tenant_rank integer;v_contract_rank integer;
BEGIN
 IF current_setting('veraxiv.tenant_id',true) IS DISTINCT FROM p_tenant OR octet_length(p_profile)>16384 OR octet_length(p_configuration)>8192 THEN RETURN false; END IF;
 v_profile:=p_profile::jsonb;v_configuration:=p_configuration::jsonb;v_model:=v_configuration->'model';
 IF v_profile->>'category'='TARGET_ADAPTER' THEN RETURN true; END IF;
 SELECT maximum_mode,full_cloud_consent_id INTO v_privacy,v_consent FROM vrx_control.tenant_privacy_settings WHERE tenant_id=p_tenant FOR SHARE;
 v_privacy:=coalesce(v_privacy,'LOCAL_ONLY');
 v_tenant_rank:=CASE v_privacy WHEN 'LOCAL_ONLY' THEN 0 WHEN 'REDACTED_CLOUD' THEN 1 WHEN 'FULL_CLOUD' THEN 2 ELSE -1 END;
 v_requested_rank:=CASE v_model->>'privacy_mode' WHEN 'LOCAL_ONLY' THEN 0 WHEN 'REDACTED_CLOUD' THEN 1 WHEN 'FULL_CLOUD' THEN 2 ELSE -1 END;
 IF v_tenant_rank<0 OR v_requested_rank<0 OR v_requested_rank>v_tenant_rank THEN RETURN false; END IF;
 IF v_requested_rank=2 AND (v_consent IS NULL OR v_consent !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$') THEN RETURN false; END IF;
 IF v_profile->>'category'='ADVISORY_SUMMARY' THEN RETURN true; END IF;
 SELECT c.contract_payload INTO v_contract FROM vrx_control.decision_contract_inventory c
  WHERE c.tenant_id=p_tenant AND c.contract_id=v_model->>'contract_id' AND c.contract_version=(v_model->>'contract_version')::bigint;
 IF NOT FOUND THEN RETURN false; END IF;
 v_contract_rank:=CASE v_contract->>'privacy_mode' WHEN 'LOCAL_ONLY' THEN 0 WHEN 'REDACTED_CLOUD' THEN 1 WHEN 'FULL_CLOUD' THEN 2 ELSE -1 END;
 IF v_contract_rank<0 OR v_requested_rank>v_contract_rank THEN RETURN false; END IF;
 -- Binary remains supported by its existing adapters. Closed Choice and Score
 -- is TypesafeJev-only; native projection validates exact schema/rubric/digest.
 IF v_contract->'answer_space' IS DISTINCT FROM '["binary"]'::jsonb
  AND NOT(v_contract->'answer_space' IN ('["choice"]'::jsonb,'["score"]'::jsonb) AND v_profile->>'implementation'='TYPESAFE_JEV') THEN RETURN false; END IF;
 SELECT p.* INTO v_provider FROM vrx_control.decision_provider_inventory p
  WHERE p.tenant_id=p_tenant AND p.provider_id=v_profile->>'provider_id' AND p.model=v_profile->>'provider_model' AND p.version=v_profile->>'provider_version'
   AND EXISTS(SELECT 1 FROM vrx_control.decision_provider_contracts r WHERE r.tenant_id=p.tenant_id AND r.provider_id=p.provider_id AND r.model=p.model AND r.version=p.version
    AND r.contract_id=v_model->>'contract_id' AND r.contract_version=(v_model->>'contract_version')::bigint);
 IF NOT FOUND OR (v_model->>'maximum_context_bytes')::integer>v_provider.max_context_bytes
  OR NOT ((v_contract->'answer_space'->>0)=ANY(v_provider.supported_output_types)) THEN RETURN false; END IF;
 IF v_profile->>'implementation'='LOCAL_DECISION_MODEL' THEN RETURN v_provider.local_deployment; END IF;
 IF v_requested_rank=1 AND v_provider.redaction_profile IS DISTINCT FROM 'veraxiv-schema-redaction-v1' THEN RETURN false; END IF;
 RETURN v_provider.hosted_deployment;
 -- Lifecycle inventory is never promoted or accepted as enforcement authority
 -- here. Native signal evaluation still requires independently signed lifecycle
 -- evidence/current contracts before any policy can consume a model signal.
END $model$;
RESET ROLE;
REVOKE CREATE ON SCHEMA vrx_control FROM vrx_runtime_configuration_owner;
COMMIT;
