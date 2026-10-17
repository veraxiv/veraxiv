-- Native transport audit metadata only; no inputs, responses or permission.
BEGIN;
SET ROLE vrx_control_owner;
CREATE TABLE vrx_control.model_attempt_journal (
 tenant_id text NOT NULL,attempt_id text NOT NULL,stage text NOT NULL CHECK(stage IN ('PREPARED','BINDING_VERIFIED','UNCONFIRMED')),
 action_id text NOT NULL,action_digest text NOT NULL CHECK(action_digest ~ '^sha256:[0-9a-f]{64}$'),principal_id text NOT NULL,
 profile_id text NOT NULL,revision bigint NOT NULL CHECK(revision>0),witness_digest text NOT NULL CHECK(witness_digest ~ '^sha256:[0-9a-f]{64}$'),
 contract_id text NOT NULL,contract_version bigint NOT NULL CHECK(contract_version>0),provider_id text NOT NULL,provider_model text NOT NULL,provider_version text NOT NULL,
 privacy_mode text NOT NULL CHECK(privacy_mode IN ('REDACTED_CLOUD','FULL_CLOUD')),
 original_input_digest text NOT NULL CHECK(original_input_digest ~ '^sha256:[0-9a-f]{64}$'),egress_input_digest text NOT NULL CHECK(egress_input_digest ~ '^sha256:[0-9a-f]{64}$'),
 request_digest text NOT NULL CHECK(request_digest ~ '^sha256:[0-9a-f]{64}$'),redaction_profile text,
 recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(tenant_id,attempt_id,stage),
 FOREIGN KEY(tenant_id,action_id) REFERENCES vrx_control.action_proposals(tenant_id,action_id),
 FOREIGN KEY(tenant_id,profile_id,revision) REFERENCES vrx_control.runtime_configuration_revisions(tenant_id,profile_id,revision),
 CHECK((privacy_mode='FULL_CLOUD' AND redaction_profile IS NULL AND original_input_digest=egress_input_digest)
   OR(privacy_mode='REDACTED_CLOUD' AND redaction_profile='veraxiv-schema-redaction-v1')),
 CHECK(length(attempt_id) BETWEEN 1 AND 128 AND length(provider_model) BETWEEN 1 AND 256 AND length(provider_version) BETWEEN 1 AND 128)
);
ALTER TABLE vrx_control.model_attempt_journal ENABLE ROW LEVEL SECURITY;
ALTER TABLE vrx_control.model_attempt_journal FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON vrx_control.model_attempt_journal
 USING(tenant_id=current_setting('veraxiv.tenant_id',true)) WITH CHECK(tenant_id=current_setting('veraxiv.tenant_id',true));
CREATE TRIGGER model_attempt_immutable BEFORE UPDATE OR DELETE ON vrx_control.model_attempt_journal
 FOR EACH ROW EXECUTE FUNCTION vrx_control.reject_runtime_configuration_mutation();
REVOKE ALL ON vrx_control.model_attempt_journal FROM PUBLIC,vrx_control_runtime,vrx_identity_runtime,vrx_identity_admin,vrx_evaluation_runtime;
GRANT INSERT ON vrx_control.model_attempt_journal TO vrx_evaluation_runtime;
GRANT SELECT ON vrx_control.model_attempt_journal TO vrx_control_runtime;
CREATE INDEX model_attempt_recent ON vrx_control.model_attempt_journal(tenant_id,recorded_at DESC,attempt_id,stage);
RESET ROLE;
COMMIT;
