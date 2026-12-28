-- Original-MFA channel activation. Metadata installation starts disconnected;
-- only native signed runtime head changes project enabled state/generation.
BEGIN;
SET LOCAL ROLE vrx_control_owner;
CREATE TABLE vrx_control.approval_delivery_profile_mutex (
 tenant_id text NOT NULL,profile_id text NOT NULL,PRIMARY KEY(tenant_id,profile_id)
);
ALTER TABLE vrx_control.approval_delivery_profile_mutex ENABLE ROW LEVEL SECURITY;
ALTER TABLE vrx_control.approval_delivery_profile_mutex FORCE ROW LEVEL SECURITY;
CREATE POLICY delivery_mutex_tenant ON vrx_control.approval_delivery_profile_mutex
 USING(tenant_id=current_setting('veraxiv.tenant_id',true)) WITH CHECK(tenant_id=current_setting('veraxiv.tenant_id',true));
CREATE FUNCTION vrx_control.lock_approval_delivery_profile(t text,p text) RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
BEGIN
 IF t IS DISTINCT FROM current_setting('veraxiv.tenant_id',true) OR t !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$' OR p !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
 THEN RAISE EXCEPTION 'invalid approval installation scope' USING ERRCODE='42501'; END IF;
 INSERT INTO vrx_control.approval_delivery_profile_mutex(tenant_id,profile_id) VALUES(t,p) ON CONFLICT DO NOTHING;
 PERFORM 1 FROM vrx_control.approval_delivery_profile_mutex WHERE tenant_id=t AND profile_id=p FOR UPDATE;
END $$;
REVOKE ALL ON vrx_control.approval_delivery_profile_mutex FROM PUBLIC,vrx_control_runtime,vrx_approval_delivery_runtime;
REVOKE ALL ON FUNCTION vrx_control.lock_approval_delivery_profile(text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION vrx_control.lock_approval_delivery_profile(text,text) TO vrx_runtime_configuration_owner;
CREATE TABLE vrx_control.approval_delivery_runtime_links (
 tenant_id text NOT NULL,installation_id text NOT NULL,runtime_profile_id text NOT NULL,
 profile_digest text NOT NULL CHECK(profile_digest ~ '^sha256:[0-9a-f]{64}$'),
 managed_target_reference text NOT NULL CHECK(managed_target_reference ~ '^slack-review-[0-9a-f]{64}$'),
 console_url text NOT NULL CHECK(length(console_url)<=2048 AND console_url ~ '^https://[A-Za-z0-9][A-Za-z0-9.-]*(:[0-9]{1,5})?(/[-A-Za-z0-9._~:@%/]*)?$'),
 CHECK(runtime_profile_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'),
 PRIMARY KEY(tenant_id,installation_id),UNIQUE(tenant_id,runtime_profile_id),
 FOREIGN KEY(tenant_id,installation_id) REFERENCES vrx_control.approval_delivery_installations(tenant_id,installation_id)
);
ALTER TABLE vrx_control.approval_delivery_runtime_links ENABLE ROW LEVEL SECURITY;
ALTER TABLE vrx_control.approval_delivery_runtime_links FORCE ROW LEVEL SECURITY;
CREATE POLICY delivery_link_tenant ON vrx_control.approval_delivery_runtime_links
 USING(tenant_id=current_setting('veraxiv.tenant_id',true)) WITH CHECK(tenant_id=current_setting('veraxiv.tenant_id',true));
CREATE FUNCTION vrx_control.guard_approval_delivery_runtime_link() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $$
DECLARE candidate record;expected text;
BEGIN
 IF TG_OP<>'INSERT' THEN RAISE EXCEPTION 'approval delivery runtime link is immutable' USING ERRCODE='23514'; END IF;
 IF NEW.tenant_id IS DISTINCT FROM current_setting('veraxiv.tenant_id',true) THEN RAISE EXCEPTION 'tenant scope mismatch' USING ERRCODE='42501'; END IF;
 PERFORM vrx_control.lock_approval_delivery_profile(NEW.tenant_id,NEW.runtime_profile_id);
 SELECT i.* INTO candidate FROM vrx_control.approval_delivery_installations i WHERE i.tenant_id=NEW.tenant_id AND i.installation_id=NEW.installation_id
  AND i.provider='slack' AND i.status='DISCONNECTED' AND i.generation=1 FOR SHARE;
 IF NOT FOUND OR EXISTS(SELECT 1 FROM vrx_control.runtime_configuration_heads h WHERE h.tenant_id=NEW.tenant_id AND h.profile_id=NEW.runtime_profile_id)
 THEN RAISE EXCEPTION 'approval delivery link requires a fresh disconnected candidate' USING ERRCODE='23514'; END IF;
 IF candidate.team_id !~ '^T[A-Z0-9]{2,127}$' OR candidate.channel_id !~ '^C[A-Z0-9]{2,127}$' OR candidate.bot_id !~ '^B[A-Z0-9]{2,127}$'
  OR NEW.tenant_id !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$' THEN RAISE EXCEPTION 'invalid approval destination metadata' USING ERRCODE='23514'; END IF;
 -- All values are bounded ASCII. Match the metadata helper's canonical key order.
 expected:='slack-review-'||encode(sha256(convert_to('{"bot_id":'||to_jsonb(candidate.bot_id)::text||',"channel_id":'||to_jsonb(candidate.channel_id)::text||',"console_url":'||to_jsonb(NEW.console_url)::text||',"provider":"slack","schema_version":"1.0","team_id":'||to_jsonb(candidate.team_id)::text||',"tenant_id":'||to_jsonb(NEW.tenant_id)::text||'}','UTF8')),'hex');
 IF NEW.managed_target_reference IS DISTINCT FROM expected THEN RAISE EXCEPTION 'approval destination reference mismatch' USING ERRCODE='23514'; END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER delivery_runtime_link_guard BEFORE INSERT OR UPDATE OR DELETE ON vrx_control.approval_delivery_runtime_links
 FOR EACH ROW EXECUTE FUNCTION vrx_control.guard_approval_delivery_runtime_link();
CREATE FUNCTION vrx_control.guard_linked_approval_delivery_installation() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN
 IF NOT EXISTS(SELECT 1 FROM vrx_control.approval_delivery_runtime_links l WHERE l.tenant_id=OLD.tenant_id AND l.installation_id=OLD.installation_id) THEN
  IF TG_OP='DELETE' THEN RETURN OLD; ELSE RETURN NEW; END IF;
 END IF;
 IF TG_OP='DELETE' THEN RAISE EXCEPTION 'linked approval delivery installation is retained' USING ERRCODE='23514'; END IF;
 IF ROW(NEW.tenant_id,NEW.installation_id,NEW.provider,NEW.team_id,NEW.channel_id,NEW.bot_id)
   IS DISTINCT FROM ROW(OLD.tenant_id,OLD.installation_id,OLD.provider,OLD.team_id,OLD.channel_id,OLD.bot_id)
 THEN RAISE EXCEPTION 'linked approval destination is immutable' USING ERRCODE='23514'; END IF;
 IF ROW(NEW.status,NEW.generation) IS DISTINCT FROM ROW(OLD.status,OLD.generation)
  AND (current_user<>'vrx_runtime_configuration_owner' OR NEW.generation<>OLD.generation+1)
 THEN RAISE EXCEPTION 'approval activation requires a native configuration revision' USING ERRCODE='42501'; END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER linked_delivery_installation_guard BEFORE UPDATE OR DELETE ON vrx_control.approval_delivery_installations
 FOR EACH ROW EXECUTE FUNCTION vrx_control.guard_linked_approval_delivery_installation();
REVOKE ALL ON vrx_control.approval_delivery_runtime_links FROM PUBLIC,vrx_control_runtime,vrx_approval_delivery_runtime;
REVOKE ALL ON FUNCTION vrx_control.guard_approval_delivery_runtime_link(),vrx_control.guard_linked_approval_delivery_installation() FROM PUBLIC;
GRANT SELECT ON vrx_control.approval_delivery_runtime_links,vrx_control.approval_delivery_installations TO vrx_runtime_configuration_owner;
GRANT UPDATE(status,generation) ON vrx_control.approval_delivery_installations TO vrx_runtime_configuration_owner;
RESET ROLE;
GRANT CREATE ON SCHEMA vrx_control TO vrx_runtime_configuration_owner;
SET LOCAL ROLE vrx_runtime_configuration_owner;
CREATE OR REPLACE FUNCTION vrx_control.check_runtime_configuration_model(p_tenant text,p_profile text,p_configuration text)
RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $model$
DECLARE v_profile jsonb;v_configuration jsonb;v_model jsonb;v_privacy text;v_consent text;v_contract jsonb;v_provider record;v_requested_rank integer;v_tenant_rank integer;v_contract_rank integer;
BEGIN
 IF current_setting('veraxiv.tenant_id',true) IS DISTINCT FROM p_tenant OR octet_length(p_profile)>16384 OR octet_length(p_configuration)>8192 THEN RETURN false; END IF;
 v_profile:=p_profile::jsonb;v_configuration:=p_configuration::jsonb;v_model:=v_configuration->'model';
 IF v_profile->>'category'='TARGET_ADAPTER' THEN RETURN true; END IF;
 IF v_profile->>'category'='APPROVAL_CHANNEL' THEN
  IF jsonb_typeof(v_profile->'allowed_credential_references') IS DISTINCT FROM 'array' THEN RETURN false; END IF;
  IF EXISTS(SELECT 1 FROM jsonb_array_elements(v_profile->'allowed_credential_references') x WHERE jsonb_typeof(x.value)<>'string' OR (x.value #>> '{}') !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$')
   OR (SELECT count(DISTINCT x.value) FROM jsonb_array_elements(v_profile->'allowed_credential_references') x)<>jsonb_array_length(v_profile->'allowed_credential_references') THEN RETURN false; END IF;
  RETURN coalesce(v_profile->>'implementation'='SLACK_APPROVAL_DELIVERY'
   AND v_profile->'allow_no_credential'='false'::jsonb
   AND jsonb_array_length(v_profile->'allowed_credential_references') BETWEEN 1 AND 32
   AND v_profile->>'managed_target_reference' ~ '^slack-review-[0-9a-f]{64}$'
   AND coalesce(v_configuration->'model','null'::jsonb)='null'::jsonb
   AND jsonb_typeof(v_configuration->'credential_reference')='string'
   AND (v_profile->'allowed_credential_references') ? (v_configuration->>'credential_reference')
   AND v_configuration->'target'=jsonb_build_object('managed_target_reference',v_profile->>'managed_target_reference'),false);
 END IF;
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
CREATE FUNCTION vrx_control.project_approval_delivery_runtime_head() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE link record;revision record;payload jsonb;enabled boolean;credential text;
BEGIN
 PERFORM vrx_control.lock_approval_delivery_profile(NEW.tenant_id,NEW.profile_id);
 SELECT * INTO link FROM vrx_control.approval_delivery_runtime_links l WHERE l.tenant_id=NEW.tenant_id AND l.runtime_profile_id=NEW.profile_id;
 IF NOT FOUND THEN RETURN NEW; END IF;
 IF NEW.tenant_id IS DISTINCT FROM current_setting('veraxiv.tenant_id',true) THEN RAISE EXCEPTION 'tenant scope mismatch' USING ERRCODE='42501'; END IF;
 IF NEW.revision>=9007199254740991 THEN RAISE EXCEPTION 'channel installation generation exhausted' USING ERRCODE='23514'; END IF;
 SELECT * INTO revision FROM vrx_control.runtime_configuration_revisions r WHERE r.tenant_id=NEW.tenant_id AND r.profile_id=NEW.profile_id AND r.revision=NEW.revision;
 IF NOT FOUND THEN RAISE EXCEPTION 'channel configuration revision missing' USING ERRCODE='23514'; END IF;
 payload:=revision.witness->'payload';credential:=revision.configuration->>'credential_reference';
 IF revision.profile_digest IS DISTINCT FROM link.profile_digest
  OR payload->>'profile_digest' IS DISTINCT FROM link.profile_digest
  OR payload->>'tenant_id' IS DISTINCT FROM NEW.tenant_id
  OR payload->>'kind' IS DISTINCT FROM 'runtime-configuration-change'
  OR payload #>> '{profile,tenant_id}' IS DISTINCT FROM NEW.tenant_id
  OR payload #>> '{profile,profile_id}' IS DISTINCT FROM NEW.profile_id
  OR payload #>> '{profile,category}' IS DISTINCT FROM 'APPROVAL_CHANNEL'
  OR payload #>> '{profile,implementation}' IS DISTINCT FROM 'SLACK_APPROVAL_DELIVERY'
  OR payload #>> '{profile,managed_target_reference}' IS DISTINCT FROM link.managed_target_reference
  OR payload->'revision' IS DISTINCT FROM to_jsonb(NEW.revision)
  OR payload->'configuration' IS DISTINCT FROM revision.configuration
  OR revision.configuration->>'tenant_id' IS DISTINCT FROM NEW.tenant_id
  OR revision.configuration->>'profile_id' IS DISTINCT FROM NEW.profile_id
  OR revision.configuration->>'expected_profile_digest' IS DISTINCT FROM link.profile_digest
  OR jsonb_typeof(revision.configuration->'enabled') IS DISTINCT FROM 'boolean'
  OR jsonb_typeof(revision.configuration->'credential_reference') IS DISTINCT FROM 'string'
  OR credential IS NULL OR credential !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
  OR coalesce(revision.configuration->'model','null'::jsonb)<>'null'::jsonb
  OR revision.configuration->'target' IS DISTINCT FROM jsonb_build_object('managed_target_reference',link.managed_target_reference)
  OR NOT vrx_control.check_runtime_configuration_model(NEW.tenant_id,(payload->'profile')::text,revision.configuration::text)
 THEN RAISE EXCEPTION 'channel configuration does not match installed destination' USING ERRCODE='23514'; END IF;
 enabled:=(revision.configuration->>'enabled')::boolean;
 UPDATE vrx_control.approval_delivery_installations i SET status=CASE WHEN enabled THEN 'ACTIVE' ELSE 'DISCONNECTED' END,generation=NEW.revision+1
 WHERE i.tenant_id=link.tenant_id AND i.installation_id=link.installation_id AND i.provider='slack' AND i.generation=NEW.revision;
 IF NOT FOUND THEN RAISE EXCEPTION 'channel installation generation changed' USING ERRCODE='23514'; END IF;
 RETURN NEW;
END $$;
REVOKE ALL ON FUNCTION vrx_control.project_approval_delivery_runtime_head() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION vrx_control.project_approval_delivery_runtime_head() TO vrx_control_owner;
RESET ROLE;
SET LOCAL ROLE vrx_control_owner;
CREATE TRIGGER approval_delivery_runtime_head AFTER INSERT OR UPDATE ON vrx_control.runtime_configuration_heads
 FOR EACH ROW EXECUTE FUNCTION vrx_control.project_approval_delivery_runtime_head();
RESET ROLE;
REVOKE CREATE ON SCHEMA vrx_control FROM vrx_runtime_configuration_owner;
COMMIT;
