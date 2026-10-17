-- Immutable action-bound signal evidence published with the signed decision.
BEGIN;
SET ROLE vrx_control_owner;
CREATE TABLE vrx_control.decision_signal_evidence (
 tenant_id text NOT NULL,
 action_id text NOT NULL,
 action_digest text NOT NULL CHECK(action_digest ~ '^sha256:[0-9a-f]{64}$'),
 signal_id text NOT NULL CHECK(signal_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'),
 signal_digest text NOT NULL CHECK(signal_digest ~ '^sha256:[0-9a-f]{64}$'),
 contract_id text NOT NULL CHECK(contract_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'),
 contract_digest text NOT NULL CHECK(contract_digest ~ '^sha256:[0-9a-f]{64}$'),
 provider_id text NOT NULL CHECK(provider_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'),
 provider_model text NOT NULL CHECK(length(provider_model) BETWEEN 1 AND 256),
 provider_version text NOT NULL CHECK(length(provider_version) BETWEEN 1 AND 128),
 input_digest text NOT NULL CHECK(input_digest ~ '^sha256:[0-9a-f]{64}$'),
 lifecycle_evidence_digest text NOT NULL CHECK(lifecycle_evidence_digest ~ '^sha256:[0-9a-f]{64}$'),
 signal_payload jsonb NOT NULL CHECK(jsonb_typeof(signal_payload)='object'),
 expires_at timestamptz NOT NULL,
 published_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(tenant_id,action_id,signal_id),
 UNIQUE(tenant_id,action_id,signal_digest),
 FOREIGN KEY(tenant_id,action_id) REFERENCES vrx_control.action_evaluations(tenant_id,action_id)
);
ALTER TABLE vrx_control.decision_signal_evidence ENABLE ROW LEVEL SECURITY;
ALTER TABLE vrx_control.decision_signal_evidence FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON vrx_control.decision_signal_evidence
 USING(tenant_id=current_setting('veraxiv.tenant_id',true))
 WITH CHECK(tenant_id=current_setting('veraxiv.tenant_id',true));
CREATE FUNCTION vrx_control.reject_decision_signal_mutation() RETURNS trigger
 LANGUAGE plpgsql SET search_path=pg_catalog AS $immutable$
BEGIN RAISE EXCEPTION 'decision signal evidence is immutable' USING ERRCODE='23514'; END $immutable$;
CREATE TRIGGER decision_signal_evidence_immutable BEFORE UPDATE OR DELETE ON vrx_control.decision_signal_evidence
 FOR EACH ROW EXECUTE FUNCTION vrx_control.reject_decision_signal_mutation();
REVOKE ALL ON FUNCTION vrx_control.reject_decision_signal_mutation() FROM PUBLIC,vrx_evaluation_runtime;
RESET ROLE;
GRANT SELECT,INSERT ON vrx_control.decision_signal_evidence TO vrx_evaluation_runtime;
COMMIT;
