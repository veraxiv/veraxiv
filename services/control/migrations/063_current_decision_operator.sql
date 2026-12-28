-- Current human policy-operator eligibility, never provider/action activation.
BEGIN;
GRANT EXECUTE ON FUNCTION vrx_identity.lock_tenant(text) TO vrx_console_access_owner;
GRANT CREATE ON SCHEMA vrx_control TO vrx_console_access_owner;
SET ROLE vrx_console_access_owner;
CREATE FUNCTION vrx_control.current_decision_operator(p_tenant text,p_principal text)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $operator$
DECLARE v_status text; v_epoch record;
BEGIN
 IF p_tenant IS DISTINCT FROM current_setting('veraxiv.tenant_id',true) OR p_tenant !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$' OR p_principal !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$' THEN RETURN false; END IF;
 SELECT status INTO v_status FROM vrx_identity.lock_tenant(p_tenant);
 IF v_status IS DISTINCT FROM 'active' THEN RETURN false; END IF;
 PERFORM 1 FROM vrx_identity.principals p JOIN vrx_identity.organizations o USING(tenant_id,organization_id)
  WHERE p.tenant_id=p_tenant AND p.principal_id=p_principal AND p.principal_type='human' AND p.status='active' AND o.status='active' FOR SHARE OF p,o;
 IF NOT FOUND THEN RETURN false; END IF;
 PERFORM 1 FROM vrx_control.oidc_memberships m WHERE m.tenant_id=p_tenant AND m.principal_id=p_principal AND m.status='active' ORDER BY issuer,subject FOR SHARE OF m;
 IF NOT FOUND THEN RETURN false; END IF;
 SELECT status,issued_at,expires_at INTO v_epoch FROM vrx_control.console_role_epochs
  WHERE tenant_id=p_tenant AND principal_id=p_principal AND role='policy_operator' ORDER BY ordinal DESC LIMIT 1 FOR SHARE;
 IF FOUND THEN RETURN v_epoch.status='active' AND v_epoch.issued_at<=clock_timestamp() AND v_epoch.expires_at>clock_timestamp(); END IF;
 PERFORM 1 FROM vrx_control.console_roles WHERE tenant_id=p_tenant AND principal_id=p_principal AND role='policy_operator' AND status='active' FOR SHARE;
 RETURN FOUND;
END $operator$;
REVOKE ALL ON FUNCTION vrx_control.current_decision_operator(text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION vrx_control.current_decision_operator(text,text) TO vrx_control_auth_owner;
RESET ROLE;
REVOKE CREATE ON SCHEMA vrx_control FROM vrx_console_access_owner;
GRANT CREATE ON SCHEMA vrx_control TO vrx_control_auth_owner;
SET ROLE vrx_control_auth_owner;
CREATE OR REPLACE FUNCTION vrx_control.register_decision_contract(p_tenant text,p_principal text,p_contract_id text,p_version bigint,p_digest text,p_data jsonb)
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
 IF NOT vrx_control.current_decision_operator(p_tenant,p_principal) THEN
  RAISE EXCEPTION 'FORBIDDEN' USING ERRCODE='42501';
 END IF;
 INSERT INTO vrx_control.decision_contract_inventory(tenant_id,contract_id,contract_version,content_digest,contract_payload,input_schema,output_schema,registered_by)
 VALUES(p_tenant,p_contract_id,p_version,p_digest,p_data->'contract',p_data->'input_schema',p_data->'output_schema',p_principal);
END $register_contract$;
CREATE OR REPLACE FUNCTION vrx_control.register_decision_provider(p_tenant text,p_principal text,p_provider jsonb,p_refs jsonb)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $register_provider$
DECLARE ref jsonb;
BEGIN
 IF p_tenant IS DISTINCT FROM current_setting('veraxiv.tenant_id',true) OR p_tenant !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
    OR p_principal !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$' OR jsonb_typeof(p_provider)<>'object'
    OR jsonb_typeof(p_refs)<>'array' OR jsonb_array_length(p_refs)>64 OR octet_length(p_provider::text)>65536
    OR p_provider->>'lifecycle'<>'UNQUALIFIED' OR p_provider ? 'evaluation_report' OR p_provider ? 'evaluation_digest' THEN
  RAISE EXCEPTION 'DECISION_INVENTORY_INVALID' USING ERRCODE='22023';
 END IF;
 IF NOT vrx_control.current_decision_operator(p_tenant,p_principal) THEN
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
CREATE OR REPLACE FUNCTION vrx_control.record_decision_provider_evaluation(
 p_tenant text,p_principal text,p_provider_id text,p_model text,p_version text,
 p_from text,p_to text,p_kind text,p_envelope jsonb,p_report jsonb,p_report_digest text
) RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $record_evaluation$
DECLARE current_lifecycle text; inserted_id bigint; latest_id bigint; latest_from text; latest_to text; latest_digest text;
BEGIN
 IF p_tenant IS DISTINCT FROM current_setting('veraxiv.tenant_id',true)
    OR p_tenant !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
    OR p_principal !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
    OR p_provider_id !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
    OR length(p_model) NOT BETWEEN 1 AND 256 OR length(p_version) NOT BETWEEN 1 AND 256
    OR p_from NOT IN ('UNQUALIFIED','OFFLINE_EVALUATION','ADVISORY_ONLY','SHADOW','CANARY','ACTIVE','DEPRECATED')
    OR p_to NOT IN ('UNQUALIFIED','OFFLINE_EVALUATION','ADVISORY_ONLY','SHADOW','CANARY','ACTIVE','DEPRECATED')
    OR p_kind NOT IN ('OFFLINE_EVALUATION','SHADOW','CANARY')
    OR jsonb_typeof(p_envelope)<>'object' OR jsonb_typeof(p_report)<>'object'
    OR octet_length(p_envelope::text)>1048576 OR octet_length(p_report::text)>1048576
    OR p_envelope->'payload'->>'report_digest' IS DISTINCT FROM p_report_digest
    OR p_report_digest !~ '^sha256:[0-9a-f]{64}$' THEN
  RAISE EXCEPTION 'DECISION_EVALUATION_INVALID' USING ERRCODE='22023';
 END IF;
 IF NOT vrx_control.current_decision_operator(p_tenant,p_principal) THEN
  RAISE EXCEPTION 'FORBIDDEN' USING ERRCODE='42501';
 END IF;
 PERFORM pg_advisory_xact_lock(hashtextextended(p_tenant||':'||p_provider_id||':'||p_model||':'||p_version,0));
 SELECT e.event_id,e.from_lifecycle,e.to_lifecycle,e.report_digest
 INTO latest_id,latest_from,latest_to,latest_digest
 FROM vrx_control.decision_provider_evaluation_events e
 WHERE e.tenant_id=p_tenant AND e.provider_id=p_provider_id AND e.model=p_model AND e.version=p_version
 ORDER BY e.event_id DESC LIMIT 1;
 IF latest_id IS NOT NULL AND latest_from=p_from AND latest_to=p_to AND latest_digest=p_report_digest THEN
  RETURN latest_id;
 END IF;
 SELECT COALESCE(latest_to,p.lifecycle) INTO current_lifecycle
 FROM vrx_control.decision_provider_inventory p
 WHERE p.tenant_id=p_tenant AND p.provider_id=p_provider_id AND p.model=p_model AND p.version=p_version;
 IF current_lifecycle IS NULL THEN RAISE EXCEPTION 'NOT_FOUND' USING ERRCODE='P0002'; END IF;
 IF current_lifecycle IS DISTINCT FROM p_from THEN RAISE EXCEPTION 'LIFECYCLE_CONFLICT' USING ERRCODE='23505'; END IF;
 IF NOT ((p_from='UNQUALIFIED' AND p_to='OFFLINE_EVALUATION' AND p_kind='OFFLINE_EVALUATION')
   OR (p_from='OFFLINE_EVALUATION' AND p_to='ADVISORY_ONLY' AND p_kind='OFFLINE_EVALUATION')
   OR (p_from='ADVISORY_ONLY' AND p_to='SHADOW' AND p_kind='SHADOW')
   OR (p_from='SHADOW' AND p_to='CANARY' AND p_kind='SHADOW')
   OR (p_from='CANARY' AND p_to='ACTIVE' AND p_kind='CANARY')
   OR (p_from='ACTIVE' AND p_to='DEPRECATED' AND p_kind IN ('OFFLINE_EVALUATION','SHADOW','CANARY'))) THEN
  RAISE EXCEPTION 'LIFECYCLE_TRANSITION_INVALID' USING ERRCODE='22023';
 END IF;
 INSERT INTO vrx_control.decision_provider_evaluation_events(tenant_id,provider_id,model,version,from_lifecycle,to_lifecycle,
   evaluation_kind,envelope,report,report_digest,recorded_by)
 VALUES(p_tenant,p_provider_id,p_model,p_version,p_from,p_to,p_kind,p_envelope,p_report,p_report_digest,p_principal)
 RETURNING event_id INTO inserted_id;
 RETURN inserted_id;
END $record_evaluation$;
RESET ROLE;
REVOKE CREATE ON SCHEMA vrx_control FROM vrx_control_auth_owner;
GRANT CREATE ON SCHEMA vrx_control TO vrx_control_auth_owner;
SET ROLE vrx_control_auth_owner;
CREATE OR REPLACE FUNCTION vrx_control.resolve_console_identity(p_issuer text,p_subject text,p_tenant text DEFAULT NULL)
RETURNS TABLE(tenant_id text,principal_id text,roles text[])
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $resolve$
 SELECT m.tenant_id,m.principal_id,COALESCE(array_agg(r.role ORDER BY r.role) FILTER(WHERE r.role IS NOT NULL),ARRAY[]::text[])
 FROM vrx_control.oidc_memberships m
 JOIN vrx_identity.tenants t ON t.tenant_id=m.tenant_id AND t.status='active'
 JOIN vrx_identity.principals p ON p.tenant_id=m.tenant_id AND p.principal_id=m.principal_id
      AND p.principal_type='human' AND p.status='active'
 LEFT JOIN vrx_control.console_roles r ON r.tenant_id=m.tenant_id AND r.principal_id=m.principal_id AND r.status='active' AND NOT EXISTS(SELECT 1 FROM vrx_control.console_role_epochs superseding WHERE superseding.tenant_id=r.tenant_id AND superseding.principal_id=r.principal_id AND superseding.role=r.role)
 WHERE m.issuer=p_issuer AND m.subject=p_subject AND m.status='active'
   AND (p_tenant IS NULL OR m.tenant_id=p_tenant)
 GROUP BY m.tenant_id,m.principal_id
$resolve$;
RESET ROLE;
REVOKE CREATE ON SCHEMA vrx_control FROM vrx_control_auth_owner;
GRANT CREATE ON SCHEMA vrx_control TO vrx_control_auth_owner;
SET ROLE vrx_control_auth_owner;
CREATE OR REPLACE FUNCTION vrx_control.workspace_human_directory_v2(p_tenant text,p_after text DEFAULT NULL)
RETURNS TABLE(principal_id text,organization_id text,status text,assigned_roles text[],directory_eligible boolean,epochs jsonb)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $directory$
 SELECT p.principal_id,p.organization_id,p.status,
  ARRAY(SELECT r.role FROM vrx_control.console_roles r WHERE r.tenant_id=p.tenant_id AND r.principal_id=p.principal_id AND r.status='active' AND NOT EXISTS(SELECT 1 FROM vrx_control.console_role_epochs superseding WHERE superseding.tenant_id=r.tenant_id AND superseding.principal_id=r.principal_id AND superseding.role=r.role) ORDER BY r.role),
  p.status='active' AND t.status='active' AND EXISTS(SELECT 1 FROM vrx_control.oidc_memberships m WHERE m.tenant_id=p.tenant_id AND m.principal_id=p.principal_id AND m.status='active'),
  vrx_control.console_role_epoch_candidates(p.tenant_id,p.principal_id)
 FROM vrx_identity.principals p JOIN vrx_identity.tenants t USING(tenant_id)
 WHERE p.tenant_id=p_tenant AND p.principal_type='human' AND p_tenant=current_setting('veraxiv.tenant_id',true)
  AND (p_after IS NULL OR p.principal_id>p_after) ORDER BY p.principal_id LIMIT 101
$directory$;
CREATE OR REPLACE FUNCTION vrx_control.console_access_role_inventory(p_tenant text,p_principal text)
RETURNS jsonb LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $inventory$
 SELECT jsonb_build_object('tenant_id',p.tenant_id,'principal_id',p.principal_id,
  'eligible',p.status='active' AND t.status='active' AND EXISTS(SELECT 1 FROM vrx_control.oidc_memberships m WHERE m.tenant_id=p.tenant_id AND m.principal_id=p.principal_id AND m.status='active'),
  'grants',(SELECT jsonb_agg(jsonb_build_object('role',roles.role,
   'expected_ordinal',CASE WHEN r.role IS NOT NULL THEN 0 ELSE coalesce(e.ordinal,
    (SELECT max(prior.ordinal) FROM vrx_control.console_role_epochs prior WHERE prior.tenant_id=p.tenant_id AND prior.principal_id=p.principal_id AND prior.role=roles.role),0) END,
   'expected_grant',CASE WHEN r.role IS NOT NULL THEN 'LEGACY' ELSE coalesce(e.grant_id::text,'NONE') END,
   'epoch',CASE WHEN e.grant_id IS NULL THEN NULL ELSE jsonb_build_object('tenant_id',e.tenant_id,'grant_id',e.grant_id,'principal_id',e.principal_id,
    'role',e.role,'ordinal',e.ordinal,'status',e.status,'grantor_principal_id',e.grantor_principal_id,
    'issued_at',to_char(e.issued_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),
    'expires_at',to_char(e.expires_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),
    'request_digest',e.request_digest,'origin_witness',e.origin_witness) END) ORDER BY roles.role)
   FROM (VALUES('policy_author'),('policy_reviewer'),('policy_publisher'),('policy_operator'),('console_reader'),
    ('incident_responder'),('operational_ingestor'),('privacy_admin'),('identity_admin')) roles(role)
   LEFT JOIN vrx_control.console_roles r ON r.tenant_id=p.tenant_id AND r.principal_id=p.principal_id AND r.role=roles.role AND r.status='active' AND NOT EXISTS(SELECT 1 FROM vrx_control.console_role_epochs superseding WHERE superseding.tenant_id=r.tenant_id AND superseding.principal_id=r.principal_id AND superseding.role=r.role)
   LEFT JOIN vrx_control.console_role_epochs e ON e.tenant_id=p.tenant_id AND e.principal_id=p.principal_id AND e.role=roles.role AND e.status='active'),
  'history',coalesce((SELECT jsonb_agg(history.witness ORDER BY history.occurred_at DESC,history.event_id DESC)
   FROM (SELECT witness,occurred_at,event_id FROM vrx_control.console_access_events WHERE tenant_id=p_tenant AND target_principal_id=p_principal ORDER BY occurred_at DESC,event_id DESC LIMIT 32) history),'[]'::jsonb))
 FROM vrx_identity.principals p JOIN vrx_identity.tenants t USING(tenant_id)
 WHERE p.tenant_id=p_tenant AND p.principal_id=p_principal AND p.principal_type='human'
  AND p_tenant=current_setting('veraxiv.tenant_id',true)
$inventory$;
RESET ROLE;
REVOKE CREATE ON SCHEMA vrx_control FROM vrx_control_auth_owner;
GRANT CREATE ON SCHEMA vrx_control TO vrx_console_access_owner;
SET ROLE vrx_console_access_owner;
CREATE OR REPLACE FUNCTION vrx_control.lock_console_access_context(p_issuer text,p_subject text,p_tenant text,p_target text,p_role text)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $context$
DECLARE v_actor text; v_legacy boolean; v_epoch record; v_ordinal bigint; v_root jsonb;
BEGIN
 IF current_setting('veraxiv.tenant_id',true) IS DISTINCT FROM p_tenant
  OR p_role NOT IN ('policy_author','policy_reviewer','policy_publisher','policy_operator','console_reader',
    'incident_responder','operational_ingestor','privacy_admin','identity_admin')
  OR NOT EXISTS(SELECT 1 FROM vrx_identity.tenants WHERE tenant_id=p_tenant AND status='active') THEN
  RAISE EXCEPTION 'console access unavailable' USING ERRCODE='42501'; END IF;
 SELECT principal_id INTO v_actor FROM vrx_control.oidc_memberships
  WHERE issuer=p_issuer AND subject=p_subject AND tenant_id=p_tenant;
 IF v_actor IS NULL THEN RAISE EXCEPTION 'console access unavailable' USING ERRCODE='42501'; END IF;
 -- Principal -> membership -> roles, matching deprovisioning lock order.
 PERFORM 1 FROM vrx_identity.principals WHERE tenant_id=p_tenant AND principal_id IN(v_actor,p_target)
  ORDER BY principal_id FOR SHARE;
 IF NOT EXISTS(SELECT 1 FROM vrx_identity.principals WHERE tenant_id=p_tenant AND principal_id=v_actor AND principal_type='human' AND status='active')
  OR NOT EXISTS(SELECT 1 FROM vrx_identity.principals WHERE tenant_id=p_tenant AND principal_id=p_target AND principal_type='human' AND status='active') THEN
  RAISE EXCEPTION 'console access unavailable' USING ERRCODE='42501'; END IF;
 PERFORM 1 FROM vrx_control.oidc_memberships WHERE tenant_id=p_tenant AND principal_id IN(v_actor,p_target)
  ORDER BY principal_id,issuer,subject FOR SHARE;
 IF NOT EXISTS(SELECT 1 FROM vrx_control.oidc_memberships WHERE tenant_id=p_tenant AND principal_id=v_actor AND issuer=p_issuer AND subject=p_subject AND status='active')
  OR NOT EXISTS(SELECT 1 FROM vrx_control.oidc_memberships WHERE tenant_id=p_tenant AND principal_id=p_target AND status='active') THEN
  RAISE EXCEPTION 'console access unavailable' USING ERRCODE='42501'; END IF;
 PERFORM 1 FROM vrx_control.console_roles WHERE tenant_id=p_tenant AND principal_id IN(v_actor,p_target)
  ORDER BY principal_id,role FOR SHARE;
 -- access_admin is exclusively an offline/operator bootstrap grant. It is
 -- deliberately excluded from epoch/request roles and cannot self-propagate.
 SELECT jsonb_build_object('tenant_id',p_tenant,'principal_id',v_actor,'organization_id',p.organization_id,
  'identity_issuer',p_issuer,'identity_subject',p_subject,'identity_generation',t.identity_generation,'root_ordinal',b.ordinal,'witness',b.witness)
 INTO v_root FROM vrx_control.console_current_root_records b
 JOIN vrx_identity.principals p ON p.tenant_id=b.tenant_id AND p.principal_id=b.principal_id
 JOIN vrx_identity.tenants t ON t.tenant_id=b.tenant_id
 JOIN vrx_identity.organizations o ON o.tenant_id=p.tenant_id AND o.organization_id=p.organization_id AND o.status='active'
 WHERE b.tenant_id=p_tenant AND b.principal_id=v_actor;
 IF p_role='console_reader' AND EXISTS(SELECT 1 FROM vrx_control.console_current_root_records WHERE tenant_id=p_tenant AND principal_id=p_target) THEN
  RAISE EXCEPTION 'fixed root roles cannot be changed through ordinary grants' USING ERRCODE='42501'; END IF;
 -- This is only a candidate. The native caller verifies it against private roots
 -- while these directory/membership/tenant locks remain held.
 IF v_root IS NULL AND NOT EXISTS(SELECT 1 FROM vrx_control.console_roles WHERE tenant_id=p_tenant AND principal_id=v_actor AND role='access_admin' AND status='active') THEN
  RAISE EXCEPTION 'console access unavailable' USING ERRCODE='42501'; END IF;
 SELECT EXISTS(SELECT 1 FROM vrx_control.console_roles WHERE tenant_id=p_tenant AND principal_id=p_target AND role=p_role AND status='active' AND NOT EXISTS(SELECT 1 FROM vrx_control.console_role_epochs superseding WHERE superseding.tenant_id=p_tenant AND superseding.principal_id=p_target AND superseding.role=p_role)) INTO v_legacy;
 SELECT * INTO v_epoch FROM vrx_control.console_role_epochs WHERE tenant_id=p_tenant AND principal_id=p_target AND role=p_role AND status='active' FOR UPDATE;
 IF v_legacy AND v_epoch.grant_id IS NOT NULL THEN RAISE EXCEPTION 'ambiguous current grant' USING ERRCODE='23514'; END IF;
 SELECT coalesce(max(ordinal),0) INTO v_ordinal FROM vrx_control.console_role_epochs WHERE tenant_id=p_tenant AND principal_id=p_target AND role=p_role;
 RETURN jsonb_build_object('root',v_root,'actor',v_actor,'current_grant',CASE WHEN v_legacy THEN 'LEGACY' ELSE coalesce(v_epoch.grant_id::text,'NONE') END,
  'ordinal',CASE WHEN v_legacy THEN 0 ELSE coalesce(v_epoch.ordinal,v_ordinal) END,
  'expires_at',CASE WHEN v_epoch.grant_id IS NULL THEN NULL ELSE to_char(v_epoch.expires_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.MS"Z"') END,
  'issued_at',CASE WHEN v_epoch.grant_id IS NULL THEN NULL ELSE to_char(v_epoch.issued_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.MS"Z"') END,
  'grantor',v_epoch.grantor_principal_id,'request_digest',v_epoch.request_digest,'origin_witness',v_epoch.origin_witness);
END $context$;
RESET ROLE;
REVOKE CREATE ON SCHEMA vrx_control FROM vrx_console_access_owner;
GRANT CREATE ON SCHEMA vrx_control TO vrx_identity_human_auth_owner;
SET ROLE vrx_identity_human_auth_owner;
CREATE OR REPLACE FUNCTION vrx_control.lock_identity_administrator(p_issuer text,p_subject text,p_tenant text)
RETURNS TABLE(principal_id text) LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $authority$
DECLARE v_principal text;
BEGIN
 -- Callers take the existing tenant mutex before business changes. This lookup
 -- also supports preflight; only the in-transaction locks authorize mutation.
 SELECT m.principal_id INTO v_principal FROM vrx_control.oidc_memberships m
 WHERE m.issuer=p_issuer AND m.subject=p_subject AND m.tenant_id=p_tenant;
 IF v_principal IS NULL THEN RETURN; END IF;
 -- Lock in the same principal -> membership order used by SCIM deprovisioning.
 -- The unlocked lookup above only chooses an immutable association to recheck.
 PERFORM 1 FROM vrx_identity.principals p JOIN vrx_identity.tenants t USING(tenant_id)
 WHERE p.tenant_id=p_tenant AND p.principal_id=v_principal AND p.principal_type='human'
   AND p.status='active' AND t.status='active' FOR SHARE OF p;
 IF NOT FOUND THEN RETURN; END IF;
 PERFORM 1 FROM vrx_control.oidc_memberships m WHERE m.issuer=p_issuer AND m.subject=p_subject
   AND m.tenant_id=p_tenant AND m.principal_id=v_principal AND m.status='active' FOR SHARE OF m;
 IF NOT FOUND THEN RETURN; END IF;
 PERFORM 1 FROM vrx_control.console_roles r WHERE r.tenant_id=p_tenant AND r.principal_id=v_principal
   AND r.role='identity_admin' AND r.status='active' AND NOT EXISTS(SELECT 1 FROM vrx_control.console_role_epochs superseding WHERE superseding.tenant_id=r.tenant_id AND superseding.principal_id=r.principal_id AND superseding.role=r.role) FOR SHARE OF r;
 IF NOT FOUND THEN RETURN; END IF;
 RETURN QUERY SELECT v_principal;
END $authority$;
RESET ROLE;
REVOKE CREATE ON SCHEMA vrx_control FROM vrx_identity_human_auth_owner;
GRANT CREATE ON SCHEMA vrx_control TO vrx_identity_human_auth_owner;
SET ROLE vrx_identity_human_auth_owner;
CREATE OR REPLACE FUNCTION vrx_control.lock_identity_administrator_v2(p_issuer text,p_subject text,p_tenant text)
RETURNS TABLE(principal_id text,legacy boolean,epoch jsonb)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $identity$
DECLARE v_principal text; v_legacy boolean; v_epoch jsonb;
BEGIN
 SELECT m.principal_id INTO v_principal FROM vrx_control.oidc_memberships m
  WHERE m.issuer=p_issuer AND m.subject=p_subject AND m.tenant_id=p_tenant;
 IF v_principal IS NULL THEN RETURN; END IF;
 PERFORM 1 FROM vrx_identity.principals p JOIN vrx_identity.tenants t USING(tenant_id)
  WHERE p.tenant_id=p_tenant AND p.principal_id=v_principal AND p.principal_type='human'
   AND p.status='active' AND t.status='active' FOR SHARE OF p;
 IF NOT FOUND THEN RETURN; END IF;
 PERFORM 1 FROM vrx_control.oidc_memberships m WHERE m.issuer=p_issuer AND m.subject=p_subject
  AND m.tenant_id=p_tenant AND m.principal_id=v_principal AND m.status='active' FOR SHARE OF m;
 IF NOT FOUND THEN RETURN; END IF;
 PERFORM 1 FROM vrx_control.console_roles r WHERE r.tenant_id=p_tenant AND r.principal_id=v_principal
  AND r.role='identity_admin' AND r.status='active' AND NOT EXISTS(SELECT 1 FROM vrx_control.console_role_epochs superseding WHERE superseding.tenant_id=r.tenant_id AND superseding.principal_id=r.principal_id AND superseding.role=r.role) FOR SHARE OF r;
 v_legacy:=FOUND;
 PERFORM 1 FROM vrx_control.console_role_epochs e WHERE e.tenant_id=p_tenant AND e.principal_id=v_principal
  AND e.role='identity_admin' AND e.status='active' AND e.issued_at<=clock_timestamp() AND e.expires_at>clock_timestamp() FOR SHARE OF e;
 IF FOUND THEN
  SELECT value INTO v_epoch FROM jsonb_array_elements(vrx_control.console_role_epoch_candidates(p_tenant,v_principal)) WHERE value->>'role'='identity_admin';
 END IF;
 IF NOT v_legacy AND v_epoch IS NULL THEN RETURN; END IF;
 -- Epoch remains candidate evidence. The native caller must independently
 -- verify the origin and exact row binding before constructing any Operator.
 RETURN QUERY SELECT v_principal,v_legacy,v_epoch;
END $identity$;
CREATE OR REPLACE FUNCTION vrx_control.lock_privacy_role_context(p_tenant text,p_principal text)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $privacy_context$
DECLARE v_legacy boolean; v_epoch jsonb;
BEGIN
 IF current_setting('veraxiv.tenant_id',true) IS DISTINCT FROM p_tenant THEN
  RAISE EXCEPTION 'privacy tenant context mismatch' USING ERRCODE='42501'; END IF;
 PERFORM 1 FROM vrx_identity.principals p JOIN vrx_identity.tenants t USING(tenant_id)
  WHERE p.tenant_id=p_tenant AND p.principal_id=p_principal AND p.principal_type='human'
   AND p.status='active' AND t.status='active' FOR SHARE OF p;
 IF NOT FOUND THEN RAISE EXCEPTION 'privacy administrator unavailable' USING ERRCODE='42501'; END IF;
 PERFORM 1 FROM vrx_control.oidc_memberships m WHERE m.tenant_id=p_tenant AND m.principal_id=p_principal AND m.status='active'
  ORDER BY m.issuer,m.subject FOR SHARE OF m;
 IF NOT FOUND THEN RAISE EXCEPTION 'privacy administrator unavailable' USING ERRCODE='42501'; END IF;
 PERFORM 1 FROM vrx_control.console_roles r WHERE r.tenant_id=p_tenant AND r.principal_id=p_principal AND r.role='privacy_admin' AND r.status='active' AND NOT EXISTS(SELECT 1 FROM vrx_control.console_role_epochs superseding WHERE superseding.tenant_id=r.tenant_id AND superseding.principal_id=r.principal_id AND superseding.role=r.role) FOR SHARE OF r;
 v_legacy:=FOUND;
 PERFORM 1 FROM vrx_control.console_role_epochs e WHERE e.tenant_id=p_tenant AND e.principal_id=p_principal
  AND e.role='privacy_admin' AND e.status='active' AND e.issued_at<=clock_timestamp() AND e.expires_at>clock_timestamp() FOR SHARE OF e;
 IF FOUND THEN
  SELECT value INTO v_epoch FROM jsonb_array_elements(vrx_control.console_role_epoch_candidates(p_tenant,p_principal)) WHERE value->>'role'='privacy_admin';
 END IF;
 IF (NOT v_legacy AND v_epoch IS NULL) OR (v_legacy AND v_epoch IS NOT NULL) THEN
  RAISE EXCEPTION 'privacy administrator unavailable' USING ERRCODE='42501'; END IF;
 RETURN jsonb_build_object('legacy',v_legacy,'epoch',v_epoch);
END $privacy_context$;
RESET ROLE;
REVOKE CREATE ON SCHEMA vrx_control FROM vrx_identity_human_auth_owner;
GRANT CREATE ON SCHEMA vrx_control TO vrx_runtime_configuration_owner;
SET ROLE vrx_runtime_configuration_owner;
CREATE OR REPLACE FUNCTION vrx_control.lock_runtime_configuration_operator(p_issuer text,p_subject text,p_tenant text)
RETURNS TABLE(principal_id text,legacy boolean,epoch jsonb)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $operator$
DECLARE v_principal text;v_legacy boolean;v_epoch jsonb;
BEGIN
 IF current_setting('veraxiv.tenant_id',true) IS DISTINCT FROM p_tenant THEN RETURN; END IF;
 SELECT m.principal_id INTO v_principal FROM vrx_control.oidc_memberships m WHERE m.tenant_id=p_tenant AND m.issuer=p_issuer AND m.subject=p_subject;
 IF v_principal IS NULL THEN RETURN; END IF;
 PERFORM 1 FROM vrx_identity.principals p JOIN vrx_identity.tenants t USING(tenant_id)
  WHERE p.tenant_id=p_tenant AND p.principal_id=v_principal AND p.principal_type='human' AND p.status='active' AND t.status='active' FOR SHARE OF p;
 IF NOT FOUND THEN RETURN; END IF;
 PERFORM 1 FROM vrx_control.oidc_memberships m WHERE m.tenant_id=p_tenant AND m.issuer=p_issuer AND m.subject=p_subject AND m.principal_id=v_principal AND m.status='active' FOR SHARE OF m;
 IF NOT FOUND THEN RETURN; END IF;
 PERFORM 1 FROM vrx_control.console_roles r WHERE r.tenant_id=p_tenant AND r.principal_id=v_principal AND r.role='policy_operator' AND r.status='active' AND NOT EXISTS(SELECT 1 FROM vrx_control.console_role_epochs superseding WHERE superseding.tenant_id=r.tenant_id AND superseding.principal_id=r.principal_id AND superseding.role=r.role) FOR SHARE OF r;
 v_legacy:=FOUND;
 PERFORM 1 FROM vrx_control.console_role_epochs e WHERE e.tenant_id=p_tenant AND e.principal_id=v_principal AND e.role='policy_operator'
  AND e.status='active' AND e.issued_at<=clock_timestamp() AND e.expires_at>clock_timestamp() FOR SHARE OF e;
 IF FOUND THEN SELECT value INTO v_epoch FROM jsonb_array_elements(vrx_control.console_role_epoch_candidates(p_tenant,v_principal)) WHERE value->>'role'='policy_operator'; END IF;
 IF (NOT v_legacy AND v_epoch IS NULL) OR (v_legacy AND v_epoch IS NOT NULL) THEN RETURN; END IF;
 RETURN QUERY SELECT v_principal,v_legacy,v_epoch;
END $operator$;
RESET ROLE;
REVOKE CREATE ON SCHEMA vrx_control FROM vrx_runtime_configuration_owner;
COMMIT;
