-- Native operational comparison metadata; never model-created permissions.
BEGIN;
SET ROLE vrx_control_owner;
CREATE TABLE vrx_control.model_orchestration_journal (
 tenant_id text NOT NULL,run_id text NOT NULL CHECK(length(run_id) BETWEEN 1 AND 128),
 stage text NOT NULL CHECK(stage IN ('PREPARED','COMPLETED','DECISION_BOUND')),
 action_id text NOT NULL,action_digest text NOT NULL CHECK(action_digest ~ '^sha256:[0-9a-f]{64}$'),
 metadata jsonb NOT NULL CHECK(jsonb_typeof(metadata)='object' AND octet_length(metadata::text)<=65536),
 metadata_digest text NOT NULL CHECK(metadata_digest ~ '^sha256:[0-9a-f]{64}$'),
 recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(tenant_id,run_id,stage),
 FOREIGN KEY(tenant_id,action_id) REFERENCES vrx_control.action_proposals(tenant_id,action_id)
);
ALTER TABLE vrx_control.model_orchestration_journal ENABLE ROW LEVEL SECURITY;
ALTER TABLE vrx_control.model_orchestration_journal FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON vrx_control.model_orchestration_journal
 USING(tenant_id=current_setting('veraxiv.tenant_id',true)) WITH CHECK(tenant_id=current_setting('veraxiv.tenant_id',true));
CREATE TRIGGER model_orchestration_immutable BEFORE UPDATE OR DELETE ON vrx_control.model_orchestration_journal
 FOR EACH ROW EXECUTE FUNCTION vrx_control.reject_runtime_configuration_mutation();
REVOKE ALL ON vrx_control.model_orchestration_journal FROM PUBLIC,vrx_control_runtime,vrx_identity_runtime,vrx_identity_admin,vrx_evaluation_runtime;
GRANT INSERT ON vrx_control.model_orchestration_journal TO vrx_evaluation_runtime;
GRANT SELECT ON vrx_control.model_orchestration_journal TO vrx_control_runtime;
CREATE INDEX model_orchestration_recent ON vrx_control.model_orchestration_journal(tenant_id,recorded_at DESC,run_id,stage);
RESET ROLE;
COMMIT;
