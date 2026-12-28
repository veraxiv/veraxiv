-- Requires migrations 001–003 and the S14 decision-contract schemas.
-- This is a display/provenance inventory only. Lifecycle labels do not grant authority.
BEGIN;
SET ROLE vrx_control_owner;

CREATE TABLE vrx_control.decision_contract_inventory (
 tenant_id text NOT NULL REFERENCES vrx_identity.tenants(tenant_id),
 contract_id text NOT NULL CHECK(contract_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'),
 contract_version bigint NOT NULL CHECK(contract_version>0),
 content_digest text NOT NULL CHECK(content_digest ~ '^sha256:[0-9a-f]{64}$'),
 contract_payload jsonb NOT NULL CHECK(jsonb_typeof(contract_payload)='object' AND octet_length(contract_payload::text)<=65536),
 input_schema jsonb NOT NULL CHECK(jsonb_typeof(input_schema)='object' AND octet_length(input_schema::text)<=262144),
 output_schema jsonb NOT NULL CHECK(jsonb_typeof(output_schema)='object' AND octet_length(output_schema::text)<=262144),
 registered_by text NOT NULL,
 registered_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(tenant_id,contract_id,contract_version),
 UNIQUE(tenant_id,content_digest),
 FOREIGN KEY(tenant_id,registered_by) REFERENCES vrx_identity.principals(tenant_id,principal_id),
 CHECK(contract_payload->>'tenant_id'=tenant_id AND contract_payload->>'contract_id'=contract_id
   AND (contract_payload->>'contract_version')::bigint=contract_version)
);

CREATE TABLE vrx_control.decision_provider_inventory (
 tenant_id text NOT NULL REFERENCES vrx_identity.tenants(tenant_id),
 provider_id text NOT NULL CHECK(provider_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'),
 model text NOT NULL CHECK(length(model) BETWEEN 1 AND 256),
 version text NOT NULL CHECK(length(version) BETWEEN 1 AND 256),
 lifecycle text NOT NULL CHECK(lifecycle IN ('UNQUALIFIED','OFFLINE_EVALUATION','ADVISORY_ONLY','SHADOW','CANARY','ACTIVE','DEPRECATED')),
 supported_output_types text[] NOT NULL CHECK(cardinality(supported_output_types) BETWEEN 1 AND 4),
 local_deployment boolean NOT NULL,
 hosted_deployment boolean NOT NULL,
 max_context_bytes integer NOT NULL CHECK(max_context_bytes BETWEEN 1 AND 1048576),
 redaction_profile text CHECK(redaction_profile IS NULL OR redaction_profile ~ '^[a-z0-9][a-z0-9._:-]{0,63}$'),
 evaluation_digest text CHECK(evaluation_digest IS NULL OR evaluation_digest ~ '^sha256:[0-9a-f]{64}$'),
 evaluation_report jsonb CHECK(evaluation_report IS NULL OR (jsonb_typeof(evaluation_report)='object' AND octet_length(evaluation_report::text)<=1048576)),
 registered_by text NOT NULL,
 registered_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(tenant_id,provider_id,model,version),
 FOREIGN KEY(tenant_id,registered_by) REFERENCES vrx_identity.principals(tenant_id,principal_id),
 CHECK(local_deployment OR hosted_deployment),
 CHECK(lifecycle NOT IN ('ADVISORY_ONLY','SHADOW','CANARY','ACTIVE') OR
   (evaluation_digest IS NOT NULL AND evaluation_report->>'qualification_pass'='true'))
);

CREATE TABLE vrx_control.decision_provider_contracts (
 tenant_id text NOT NULL,
 provider_id text NOT NULL,
 model text NOT NULL,
 version text NOT NULL,
 contract_id text NOT NULL,
 contract_version bigint NOT NULL,
 PRIMARY KEY(tenant_id,provider_id,model,version,contract_id,contract_version),
 FOREIGN KEY(tenant_id,provider_id,model,version) REFERENCES vrx_control.decision_provider_inventory(tenant_id,provider_id,model,version),
 FOREIGN KEY(tenant_id,contract_id,contract_version) REFERENCES vrx_control.decision_contract_inventory(tenant_id,contract_id,contract_version)
);

CREATE FUNCTION vrx_control.reject_decision_inventory_mutation() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $immutable$
BEGIN RAISE EXCEPTION 'decision inventory revisions are append-only' USING ERRCODE='23514'; END $immutable$;
CREATE TRIGGER decision_contract_inventory_immutable BEFORE UPDATE OR DELETE ON vrx_control.decision_contract_inventory FOR EACH ROW EXECUTE FUNCTION vrx_control.reject_decision_inventory_mutation();
CREATE TRIGGER decision_provider_inventory_immutable BEFORE UPDATE OR DELETE ON vrx_control.decision_provider_inventory FOR EACH ROW EXECUTE FUNCTION vrx_control.reject_decision_inventory_mutation();
CREATE TRIGGER decision_provider_contracts_immutable BEFORE UPDATE OR DELETE ON vrx_control.decision_provider_contracts FOR EACH ROW EXECUTE FUNCTION vrx_control.reject_decision_inventory_mutation();

DO $rls$
DECLARE t text;
BEGIN
 FOREACH t IN ARRAY ARRAY['decision_contract_inventory','decision_provider_inventory','decision_provider_contracts'] LOOP
  EXECUTE format('ALTER TABLE vrx_control.%I ENABLE ROW LEVEL SECURITY',t);
  EXECUTE format('ALTER TABLE vrx_control.%I FORCE ROW LEVEL SECURITY',t);
  EXECUTE format('CREATE POLICY tenant_isolation ON vrx_control.%I USING (tenant_id=current_setting(''veraxiv.tenant_id'',true)) WITH CHECK (tenant_id=current_setting(''veraxiv.tenant_id'',true))',t);
 END LOOP;
END $rls$;
GRANT SELECT ON vrx_control.decision_contract_inventory,vrx_control.decision_provider_inventory,vrx_control.decision_provider_contracts TO vrx_control_runtime;
GRANT INSERT ON vrx_control.decision_contract_inventory,vrx_control.decision_provider_inventory,vrx_control.decision_provider_contracts TO vrx_control_identity_admin;
REVOKE ALL ON FUNCTION vrx_control.reject_decision_inventory_mutation() FROM PUBLIC,vrx_control_runtime;
RESET ROLE;
COMMIT;
