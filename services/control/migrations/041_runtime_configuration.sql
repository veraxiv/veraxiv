-- S25-43 desired configuration and bounded runtime acknowledgements.
-- Source only: migrations are operator work on existing databases.
BEGIN;
SET ROLE vrx_control_owner;
CREATE TABLE vrx_control.runtime_configuration_revisions (
 tenant_id text NOT NULL,profile_id text NOT NULL,revision bigint NOT NULL CHECK(revision BETWEEN 1 AND 9007199254740991),
 profile_digest text NOT NULL CHECK(profile_digest ~ '^sha256:[0-9a-f]{64}$'),
 request_digest text NOT NULL CHECK(request_digest ~ '^sha256:[0-9a-f]{64}$'),
 actor_principal_id text NOT NULL,event_id uuid NOT NULL,issued_at timestamptz NOT NULL,
 configuration jsonb NOT NULL CHECK(jsonb_typeof(configuration)='object'),
 witness jsonb NOT NULL CHECK(jsonb_typeof(witness)='object'),
 PRIMARY KEY(tenant_id,profile_id,revision),UNIQUE(tenant_id,event_id),
 FOREIGN KEY(tenant_id,actor_principal_id) REFERENCES vrx_identity.principals(tenant_id,principal_id)
);
CREATE TABLE vrx_control.runtime_configuration_heads (
 tenant_id text NOT NULL,profile_id text NOT NULL,revision bigint NOT NULL,PRIMARY KEY(tenant_id,profile_id),
 FOREIGN KEY(tenant_id,profile_id,revision) REFERENCES vrx_control.runtime_configuration_revisions(tenant_id,profile_id,revision)
);
ALTER TABLE vrx_control.runtime_configuration_revisions ENABLE ROW LEVEL SECURITY;
ALTER TABLE vrx_control.runtime_configuration_revisions FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON vrx_control.runtime_configuration_revisions
 USING(tenant_id=current_setting('veraxiv.tenant_id',true)) WITH CHECK(tenant_id=current_setting('veraxiv.tenant_id',true));
ALTER TABLE vrx_control.runtime_configuration_heads ENABLE ROW LEVEL SECURITY;
ALTER TABLE vrx_control.runtime_configuration_heads FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON vrx_control.runtime_configuration_heads
 USING(tenant_id=current_setting('veraxiv.tenant_id',true)) WITH CHECK(tenant_id=current_setting('veraxiv.tenant_id',true));
CREATE FUNCTION vrx_control.reject_runtime_configuration_mutation() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $immutable$
BEGIN RAISE EXCEPTION 'runtime configuration revisions are append-only' USING ERRCODE='23514'; END $immutable$;
CREATE TRIGGER runtime_configuration_revision_immutable BEFORE UPDATE OR DELETE ON vrx_control.runtime_configuration_revisions
 FOR EACH ROW EXECUTE FUNCTION vrx_control.reject_runtime_configuration_mutation();
CREATE FUNCTION vrx_control.guard_runtime_configuration_head() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $head$
BEGIN
 IF TG_OP='DELETE' THEN RAISE EXCEPTION 'runtime configuration heads are retained' USING ERRCODE='23514'; END IF;
 IF NEW.tenant_id<>OLD.tenant_id OR NEW.profile_id<>OLD.profile_id OR NEW.revision<>OLD.revision+1 THEN
  RAISE EXCEPTION 'runtime configuration head must advance exactly once' USING ERRCODE='23514'; END IF;
 RETURN NEW;
END $head$;
CREATE TRIGGER runtime_configuration_head_guard BEFORE UPDATE OR DELETE ON vrx_control.runtime_configuration_heads
 FOR EACH ROW EXECUTE FUNCTION vrx_control.guard_runtime_configuration_head();
REVOKE ALL ON vrx_control.runtime_configuration_revisions,vrx_control.runtime_configuration_heads FROM PUBLIC,vrx_control_runtime,vrx_identity_admin;
REVOKE ALL ON FUNCTION vrx_control.reject_runtime_configuration_mutation(),vrx_control.guard_runtime_configuration_head() FROM PUBLIC;
RESET ROLE;
CREATE ROLE vrx_runtime_configuration_owner NOLOGIN NOSUPERUSER BYPASSRLS;
GRANT USAGE,CREATE ON SCHEMA vrx_control TO vrx_runtime_configuration_owner;
GRANT USAGE ON SCHEMA vrx_identity TO vrx_runtime_configuration_owner;
GRANT SELECT ON vrx_identity.tenants,vrx_identity.principals,vrx_control.oidc_memberships,vrx_control.console_roles,
 vrx_control.console_role_epochs,vrx_control.runtime_configuration_revisions,vrx_control.runtime_configuration_heads TO vrx_runtime_configuration_owner;
GRANT UPDATE(status) ON vrx_identity.principals,vrx_control.oidc_memberships,vrx_control.console_roles,vrx_control.console_role_epochs TO vrx_runtime_configuration_owner;
GRANT INSERT ON vrx_control.runtime_configuration_revisions,vrx_control.runtime_configuration_heads TO vrx_runtime_configuration_owner;
GRANT UPDATE(revision) ON vrx_control.runtime_configuration_heads TO vrx_runtime_configuration_owner;
GRANT EXECUTE ON FUNCTION vrx_control.console_role_epoch_candidates(text,text) TO vrx_runtime_configuration_owner;
GRANT SELECT ON vrx_control.decision_contract_inventory,vrx_control.decision_provider_inventory,
 vrx_control.decision_provider_contracts,vrx_control.tenant_privacy_settings TO vrx_runtime_configuration_owner;
GRANT UPDATE(maximum_mode) ON vrx_control.tenant_privacy_settings TO vrx_runtime_configuration_owner;
SET ROLE vrx_runtime_configuration_owner;
CREATE TABLE vrx_control.runtime_configuration_requests (
 tenant_id text NOT NULL,idempotency_key text NOT NULL,actor_principal_id text NOT NULL,
 request_digest text NOT NULL,profile_id text NOT NULL,result jsonb NOT NULL,PRIMARY KEY(tenant_id,idempotency_key)
);
CREATE TABLE vrx_control.runtime_configuration_token_uses (
 token_tag text PRIMARY KEY CHECK(token_tag ~ '^[0-9a-f]{64}$'),tenant_id text NOT NULL,
 actor_principal_id text NOT NULL,request_digest text NOT NULL,idempotency_key text NOT NULL,
 recorded_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
REVOKE ALL ON vrx_control.runtime_configuration_requests,vrx_control.runtime_configuration_token_uses FROM PUBLIC,vrx_control_runtime,vrx_identity_admin;
CREATE FUNCTION vrx_control.lock_runtime_configuration_operator(p_issuer text,p_subject text,p_tenant text)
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
 PERFORM 1 FROM vrx_control.console_roles r WHERE r.tenant_id=p_tenant AND r.principal_id=v_principal AND r.role='policy_operator' AND r.status='active' FOR SHARE OF r;
 v_legacy:=FOUND;
 PERFORM 1 FROM vrx_control.console_role_epochs e WHERE e.tenant_id=p_tenant AND e.principal_id=v_principal AND e.role='policy_operator'
  AND e.status='active' AND e.issued_at<=clock_timestamp() AND e.expires_at>clock_timestamp() FOR SHARE OF e;
 IF FOUND THEN SELECT value INTO v_epoch FROM jsonb_array_elements(vrx_control.console_role_epoch_candidates(p_tenant,v_principal)) WHERE value->>'role'='policy_operator'; END IF;
 IF (NOT v_legacy AND v_epoch IS NULL) OR (v_legacy AND v_epoch IS NOT NULL) THEN RETURN; END IF;
 RETURN QUERY SELECT v_principal,v_legacy,v_epoch;
END $operator$;
CREATE FUNCTION vrx_control.check_runtime_configuration_model(p_tenant text,p_profile text,p_configuration text)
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
 -- Existing first-release vendor/local adapters implement bounded binary
 -- predicates. Other semantics remain unavailable rather than being inferred.
 IF v_contract->'answer_space' IS DISTINCT FROM '["binary"]'::jsonb THEN RETURN false; END IF;
 SELECT p.* INTO v_provider FROM vrx_control.decision_provider_inventory p
  WHERE p.tenant_id=p_tenant AND p.provider_id=v_profile->>'provider_id' AND p.model=v_profile->>'provider_model' AND p.version=v_profile->>'provider_version'
   AND EXISTS(SELECT 1 FROM vrx_control.decision_provider_contracts r WHERE r.tenant_id=p.tenant_id AND r.provider_id=p.provider_id AND r.model=p.model AND r.version=p.version
    AND r.contract_id=v_model->>'contract_id' AND r.contract_version=(v_model->>'contract_version')::bigint);
 IF NOT FOUND OR (v_model->>'maximum_context_bytes')::integer>v_provider.max_context_bytes
  OR NOT ('binary'=ANY(v_provider.supported_output_types)) THEN RETURN false; END IF;
 IF v_profile->>'implementation'='LOCAL_DECISION_MODEL' THEN RETURN v_provider.local_deployment; END IF;
 IF v_requested_rank=1 AND v_provider.redaction_profile IS DISTINCT FROM 'veraxiv-schema-redaction-v1' THEN RETURN false; END IF;
 RETURN v_provider.hosted_deployment;
 -- Lifecycle inventory is never promoted or accepted as enforcement authority
 -- here. Native signal evaluation still requires independently signed lifecycle
 -- evidence/current contracts before any policy can consume a model signal.
END $model$;
CREATE FUNCTION vrx_control.runtime_configuration_prior_result(p_tenant text,p_actor text,p_key text,p_digest text,p_tag text)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $prior$
DECLARE v_prior record;
BEGIN
 IF current_setting('veraxiv.tenant_id',true) IS DISTINCT FROM p_tenant THEN RAISE EXCEPTION 'runtime configuration unavailable' USING ERRCODE='42501'; END IF;
 SELECT * INTO v_prior FROM vrx_control.runtime_configuration_requests WHERE tenant_id=p_tenant AND idempotency_key=p_key;
 IF NOT FOUND THEN RETURN NULL; END IF;
 IF v_prior.actor_principal_id IS DISTINCT FROM p_actor OR v_prior.request_digest IS DISTINCT FROM p_digest THEN RAISE EXCEPTION 'runtime configuration idempotency conflict' USING ERRCODE='23514'; END IF;
 INSERT INTO vrx_control.runtime_configuration_token_uses(token_tag,tenant_id,actor_principal_id,request_digest,idempotency_key)
  VALUES(p_tag,p_tenant,p_actor,p_digest,p_key) ON CONFLICT DO NOTHING;
 IF NOT EXISTS(SELECT 1 FROM vrx_control.runtime_configuration_token_uses WHERE token_tag=p_tag AND tenant_id=p_tenant AND actor_principal_id=p_actor AND request_digest=p_digest AND idempotency_key=p_key) THEN
  RAISE EXCEPTION 'runtime configuration token replay' USING ERRCODE='23514'; END IF;
 RETURN v_prior.result;
END $prior$;
CREATE FUNCTION vrx_control.runtime_configuration_snapshot(p_tenant text,p_profile text)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $snapshot$
DECLARE v_revision bigint;v_witness jsonb;
BEGIN
 IF current_setting('veraxiv.tenant_id',true) IS DISTINCT FROM p_tenant THEN RAISE EXCEPTION 'runtime configuration unavailable' USING ERRCODE='42501'; END IF;
 SELECT h.revision,r.witness INTO v_revision,v_witness FROM vrx_control.runtime_configuration_heads h
  JOIN vrx_control.runtime_configuration_revisions r USING(tenant_id,profile_id,revision)
  WHERE h.tenant_id=p_tenant AND h.profile_id=p_profile FOR UPDATE OF h;
 RETURN jsonb_build_object('revision',coalesce(v_revision,0),'witness',v_witness);
END $snapshot$;
CREATE FUNCTION vrx_control.commit_runtime_configuration(p_issuer text,p_subject text,p_tenant text,p_profile text,p_key text,p_digest text,p_tag text,p_envelope text)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $commit$
DECLARE v_actor text;v_payload jsonb;v_envelope jsonb;v_snapshot jsonb;v_revision bigint;v_result jsonb;
BEGIN
 SELECT principal_id INTO v_actor FROM vrx_control.lock_runtime_configuration_operator(p_issuer,p_subject,p_tenant);
 IF v_actor IS NULL THEN RAISE EXCEPTION 'runtime configuration administrator unavailable' USING ERRCODE='42501'; END IF;
 IF octet_length(p_envelope)>32768 OR p_key !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$' OR p_tag !~ '^[0-9a-f]{64}$' THEN
  RAISE EXCEPTION 'invalid runtime configuration' USING ERRCODE='23514'; END IF;
 v_envelope:=p_envelope::jsonb;v_payload:=v_envelope->'payload';v_snapshot:=vrx_control.runtime_configuration_snapshot(p_tenant,p_profile);
 IF jsonb_typeof(v_envelope)<>'object' OR (SELECT count(*) FROM jsonb_object_keys(v_envelope))<>2
  OR jsonb_typeof(v_payload)<>'object' OR (SELECT count(*) FROM jsonb_object_keys(v_payload))<>19
  OR v_envelope->>'signature' !~ '^[A-Za-z0-9_-]{86}$' OR v_payload->>'kind'<>'runtime-configuration-change'
  OR v_payload->>'tenant_id' IS DISTINCT FROM p_tenant OR v_payload->>'actor_principal_id' IS DISTINCT FROM v_actor
  OR v_payload->'profile'->>'profile_id' IS DISTINCT FROM p_profile OR v_payload->>'request_digest' IS DISTINCT FROM p_digest
  OR v_payload->'configuration'->>'idempotency_key' IS DISTINCT FROM p_key OR v_payload->>'authentication_issuer' IS DISTINCT FROM p_issuer
  OR v_payload->>'authentication_tag' IS DISTINCT FROM 'sha256:'||p_tag
  OR (v_payload->>'authentication_valid_until')::timestamptz<=clock_timestamp()
  OR (v_payload->>'issued_at')::timestamptz>clock_timestamp() OR (v_payload->>'issued_at')::timestamptz<clock_timestamp()-interval '10 seconds'
  OR (v_payload->>'previous_revision')::bigint IS DISTINCT FROM (v_snapshot->>'revision')::bigint
  OR (v_payload->>'revision')::bigint<>(v_snapshot->>'revision')::bigint+1 THEN
  RAISE EXCEPTION 'runtime configuration changed or invalid witness' USING ERRCODE='23514'; END IF;
 v_revision:=(v_payload->>'revision')::bigint;
 INSERT INTO vrx_control.runtime_configuration_revisions(tenant_id,profile_id,revision,profile_digest,request_digest,actor_principal_id,event_id,issued_at,configuration,witness)
  VALUES(p_tenant,p_profile,v_revision,v_payload->>'profile_digest',p_digest,v_actor,(v_payload->>'event_id')::uuid,(v_payload->>'issued_at')::timestamptz,v_payload->'configuration',v_envelope);
 INSERT INTO vrx_control.runtime_configuration_heads(tenant_id,profile_id,revision) VALUES(p_tenant,p_profile,v_revision)
  ON CONFLICT(tenant_id,profile_id) DO UPDATE SET revision=EXCLUDED.revision;
 v_result:=jsonb_build_object('schema_version','1.0','tenant_id',p_tenant,'profile_id',p_profile,'revision',v_revision,
  'event_id',v_payload->>'event_id','desired_witness',v_envelope,'applied_status','NOT_CONFIRMED');
 INSERT INTO vrx_control.runtime_configuration_token_uses(token_tag,tenant_id,actor_principal_id,request_digest,idempotency_key) VALUES(p_tag,p_tenant,v_actor,p_digest,p_key);
 INSERT INTO vrx_control.runtime_configuration_requests(tenant_id,idempotency_key,actor_principal_id,request_digest,profile_id,result) VALUES(p_tenant,p_key,v_actor,p_digest,p_profile,v_result);
 RETURN v_result;
END $commit$;
REVOKE ALL ON FUNCTION vrx_control.lock_runtime_configuration_operator(text,text,text),vrx_control.runtime_configuration_prior_result(text,text,text,text,text),
 vrx_control.check_runtime_configuration_model(text,text,text),
 vrx_control.runtime_configuration_snapshot(text,text),vrx_control.commit_runtime_configuration(text,text,text,text,text,text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION vrx_control.lock_runtime_configuration_operator(text,text,text),vrx_control.runtime_configuration_prior_result(text,text,text,text,text),
 vrx_control.check_runtime_configuration_model(text,text,text),
 vrx_control.runtime_configuration_snapshot(text,text),vrx_control.commit_runtime_configuration(text,text,text,text,text,text,text,text) TO vrx_identity_admin;
RESET ROLE;
REVOKE CREATE ON SCHEMA vrx_control FROM vrx_runtime_configuration_owner;
-- Read projection contains candidates only. The control service verifies every
-- original envelope against independent roots before displaying its facts.
SET ROLE vrx_control_owner;
CREATE TABLE vrx_control.runtime_configuration_acknowledgements (
 acknowledgement_id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
 tenant_id text NOT NULL,profile_id text NOT NULL,revision bigint NOT NULL,
 principal_id text NOT NULL,binding_id text NOT NULL,instance_id text NOT NULL,identity_generation bigint NOT NULL,credential_id text NOT NULL,
 witness_digest text NOT NULL CHECK(witness_digest ~ '^sha256:[0-9a-f]{64}$'),
 status text NOT NULL CHECK(status IN ('APPLIED','REJECTED')),
 reason_code text NOT NULL CHECK(reason_code IN ('NONE','PROFILE_MISMATCH','CREDENTIAL_UNAVAILABLE','IMPLEMENTATION_UNAVAILABLE','CONFIGURATION_REJECTED')),
 observed_at timestamptz NOT NULL DEFAULT clock_timestamp(),valid_until timestamptz NOT NULL,
 FOREIGN KEY(tenant_id,profile_id,revision) REFERENCES vrx_control.runtime_configuration_revisions(tenant_id,profile_id,revision),
 CHECK((status='APPLIED' AND reason_code='NONE') OR (status='REJECTED' AND reason_code<>'NONE')),
 CHECK(valid_until>observed_at AND valid_until<=observed_at+interval '300 seconds')
);
ALTER TABLE vrx_control.runtime_configuration_acknowledgements ENABLE ROW LEVEL SECURITY;
ALTER TABLE vrx_control.runtime_configuration_acknowledgements FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON vrx_control.runtime_configuration_acknowledgements
 USING(tenant_id=current_setting('veraxiv.tenant_id',true)) WITH CHECK(tenant_id=current_setting('veraxiv.tenant_id',true));
CREATE TRIGGER runtime_configuration_ack_immutable BEFORE UPDATE OR DELETE ON vrx_control.runtime_configuration_acknowledgements
 FOR EACH ROW EXECUTE FUNCTION vrx_control.reject_runtime_configuration_mutation();
REVOKE ALL ON vrx_control.runtime_configuration_acknowledgements FROM PUBLIC,vrx_control_runtime,vrx_identity_runtime,vrx_identity_admin;
CREATE FUNCTION vrx_control.runtime_configuration_worker_snapshot(p_tenant text,p_profile text)
RETURNS jsonb LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $worker$
 SELECT r.witness FROM vrx_control.runtime_configuration_heads h JOIN vrx_control.runtime_configuration_revisions r USING(tenant_id,profile_id,revision)
 WHERE h.tenant_id=p_tenant AND h.profile_id=p_profile AND p_tenant=current_setting('veraxiv.tenant_id',true);
$worker$;
RESET ROLE;
GRANT USAGE ON SCHEMA vrx_control TO vrx_identity_runtime;
GRANT SELECT ON vrx_identity.workload_bindings,vrx_identity.agent_instances,vrx_identity.agents,vrx_identity.organizations,vrx_identity.identity_credentials TO vrx_control_owner;
SET ROLE vrx_control_owner;
CREATE FUNCTION vrx_control.record_runtime_configuration_ack(p_tenant text,p_profile text,p_principal text,p_binding text,p_instance text,p_generation bigint,
 p_revision bigint,p_digest text,p_status text,p_reason text,p_expiry bigint,p_credential text)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $ack$
DECLARE v_record vrx_control.runtime_configuration_acknowledgements;v_payload jsonb;
BEGIN
 IF p_tenant IS DISTINCT FROM current_setting('veraxiv.tenant_id',true) OR p_expiry<=extract(epoch FROM clock_timestamp())
  OR p_expiry>extract(epoch FROM clock_timestamp())+300 THEN RAISE EXCEPTION 'runtime acknowledgement unavailable' USING ERRCODE='42501'; END IF;
 SELECT r.witness->'payload' INTO v_payload FROM vrx_control.runtime_configuration_heads h
 JOIN vrx_control.runtime_configuration_revisions r USING(tenant_id,profile_id,revision)
 WHERE h.tenant_id=p_tenant AND h.profile_id=p_profile AND h.revision=p_revision;
 IF NOT FOUND OR v_payload->'profile'->>'runtime_identity' IS DISTINCT FROM p_principal THEN
  RAISE EXCEPTION 'runtime configuration changed' USING ERRCODE='23514'; END IF;
 IF NOT EXISTS(SELECT 1 FROM vrx_identity.tenants t JOIN vrx_identity.workload_bindings b USING(tenant_id)
  JOIN vrx_identity.agent_instances i USING(tenant_id,instance_id)
  JOIN vrx_identity.identity_credentials c ON c.tenant_id=b.tenant_id AND c.binding_id=b.binding_id
  JOIN vrx_identity.principals p ON p.tenant_id=b.tenant_id AND p.principal_id=b.principal_id
  JOIN vrx_identity.agents a ON a.tenant_id=b.tenant_id AND a.agent_id=b.agent_id
  JOIN vrx_identity.organizations o ON o.tenant_id=b.tenant_id AND o.organization_id=b.organization_id
  WHERE t.tenant_id=p_tenant AND t.status='active' AND t.identity_generation=p_generation AND b.binding_id=p_binding
   AND b.principal_id=p_principal AND b.instance_id=p_instance AND b.status='active' AND i.status='active' AND p.status='active' AND a.status='active' AND o.status='active'
   AND c.credential_id=p_credential AND c.status='active' AND c.expires_at>=p_expiry
   AND b.not_before<=extract(epoch FROM clock_timestamp()) AND b.expires_at>=p_expiry AND i.expires_at>=p_expiry) THEN
  RAISE EXCEPTION 'runtime identity changed' USING ERRCODE='42501'; END IF;
 INSERT INTO vrx_control.runtime_configuration_acknowledgements(tenant_id,profile_id,revision,principal_id,binding_id,instance_id,identity_generation,witness_digest,status,reason_code,valid_until,credential_id)
 VALUES(p_tenant,p_profile,p_revision,p_principal,p_binding,p_instance,p_generation,p_digest,p_status,p_reason,to_timestamp(p_expiry),p_credential) RETURNING * INTO v_record;
 RETURN jsonb_build_object('schema_version','1.0','tenant_id',p_tenant,'profile_id',p_profile,'revision',p_revision,
  'principal_id',p_principal,'instance_id',p_instance,'status',p_status,'reason_code',p_reason,
  'observed_at',to_char(v_record.observed_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),
  'valid_until',to_char(v_record.valid_until AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'));
END $ack$;
REVOKE ALL ON FUNCTION vrx_control.runtime_configuration_worker_snapshot(text,text),
 vrx_control.record_runtime_configuration_ack(text,text,text,text,text,bigint,bigint,text,text,text,bigint,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION vrx_control.runtime_configuration_worker_snapshot(text,text),
 vrx_control.record_runtime_configuration_ack(text,text,text,text,text,bigint,bigint,text,text,text,bigint,text) TO vrx_identity_runtime;
GRANT USAGE ON SCHEMA vrx_control TO vrx_evaluation_runtime;
GRANT EXECUTE ON FUNCTION vrx_control.runtime_configuration_worker_snapshot(text,text) TO vrx_evaluation_runtime;
-- Current privacy/registered contract checks are also required on native reads.
RESET ROLE;
SET ROLE vrx_runtime_configuration_owner;
GRANT EXECUTE ON FUNCTION vrx_control.check_runtime_configuration_model(text,text,text) TO vrx_identity_runtime,vrx_evaluation_runtime;
RESET ROLE;
SET ROLE vrx_control_owner;
CREATE FUNCTION vrx_control.runtime_configuration_inventory(p_tenant text)
RETURNS jsonb LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $inventory$
 SELECT coalesce(jsonb_agg(jsonb_build_object('profile_id',s.profile_id,'revision',s.revision,'witness',s.witness,
  'acknowledgements',coalesce((SELECT jsonb_agg(observation.value ORDER BY observation.acknowledgement_id DESC) FROM
   (SELECT ack.acknowledgement_id,jsonb_build_object('principal_id',ack.principal_id,'instance_id',ack.instance_id,'revision',ack.revision,
    'witness_digest',ack.witness_digest,'status',ack.status,'reason_code',ack.reason_code,
    'observed_at',to_char(ack.observed_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),
    'valid_until',to_char(ack.valid_until AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'),
    'current',ack.revision=s.revision AND ack.valid_until>clock_timestamp() AND EXISTS(
     SELECT 1 FROM vrx_identity.tenants t JOIN vrx_identity.workload_bindings b USING(tenant_id)
     JOIN vrx_identity.agent_instances i USING(tenant_id,instance_id)
     JOIN vrx_identity.identity_credentials c ON c.tenant_id=b.tenant_id AND c.binding_id=b.binding_id
     JOIN vrx_identity.principals p ON p.tenant_id=b.tenant_id AND p.principal_id=b.principal_id
     JOIN vrx_identity.agents a ON a.tenant_id=b.tenant_id AND a.agent_id=b.agent_id
     JOIN vrx_identity.organizations o ON o.tenant_id=b.tenant_id AND o.organization_id=b.organization_id
     WHERE t.tenant_id=ack.tenant_id AND t.status='active' AND t.identity_generation=ack.identity_generation
      AND b.binding_id=ack.binding_id AND b.principal_id=ack.principal_id AND b.instance_id=ack.instance_id
      AND b.status='active' AND i.status='active' AND p.status='active' AND a.status='active' AND o.status='active'
      AND c.credential_id=ack.credential_id AND c.status='active' AND c.expires_at>extract(epoch FROM clock_timestamp())
      AND b.not_before<=extract(epoch FROM clock_timestamp()) AND b.expires_at>extract(epoch FROM clock_timestamp()) AND i.expires_at>extract(epoch FROM clock_timestamp())
    ) AND NOT EXISTS(SELECT 1 FROM vrx_control.runtime_configuration_acknowledgements newer
     WHERE newer.tenant_id=ack.tenant_id AND newer.profile_id=ack.profile_id AND newer.instance_id=ack.instance_id AND newer.acknowledgement_id>ack.acknowledgement_id)) AS value
    FROM vrx_control.runtime_configuration_acknowledgements ack WHERE ack.tenant_id=p_tenant AND ack.profile_id=s.profile_id
    ORDER BY ack.acknowledgement_id DESC LIMIT 32) observation),'[]'::jsonb)) ORDER BY s.profile_id),'[]'::jsonb)
 FROM (SELECT h.profile_id,h.revision,r.witness FROM vrx_control.runtime_configuration_heads h
 JOIN vrx_control.runtime_configuration_revisions r USING(tenant_id,profile_id,revision)
 WHERE h.tenant_id=p_tenant AND p_tenant=current_setting('veraxiv.tenant_id',true) ORDER BY h.profile_id LIMIT 101) s;
$inventory$;
REVOKE ALL ON FUNCTION vrx_control.runtime_configuration_inventory(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION vrx_control.runtime_configuration_inventory(text) TO vrx_control_runtime;
RESET ROLE;
COMMIT;
