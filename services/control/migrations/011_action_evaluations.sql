-- Rust-only publication boundary for normalized actions and signed decisions.
-- Apply after 009_action_proposals.sql and 010_execution_policy_activation.sql.
BEGIN;
CREATE ROLE vrx_evaluation_runtime LOGIN NOSUPERUSER NOBYPASSRLS;
CREATE SCHEMA vrx_control_private AUTHORIZATION vrx_control_owner;
REVOKE ALL ON SCHEMA vrx_control_private FROM PUBLIC;
GRANT USAGE ON SCHEMA vrx_control,vrx_execution,vrx_execution_private TO vrx_evaluation_runtime;

SET ROLE vrx_control_owner;
CREATE TABLE vrx_control.action_evaluations (
 tenant_id text NOT NULL,
 action_id text NOT NULL,
 action_digest text NOT NULL CHECK(action_digest ~ '^sha256:[0-9a-f]{64}$'),
 normalized_intent jsonb NOT NULL CHECK(jsonb_typeof(normalized_intent)='object'),
 decision_envelope bytea NOT NULL CHECK(octet_length(decision_envelope) BETWEEN 1 AND 262144),
 decision_digest text NOT NULL CHECK(decision_digest ~ '^sha256:[0-9a-f]{64}$'),
 outcome text NOT NULL CHECK(outcome IN ('ALLOW','DENY','REQUIRE_APPROVAL','REQUIRE_VERIFICATION','DEFER','ERROR_FAIL_CLOSED')),
 policy_bundle_digest text NOT NULL CHECK(policy_bundle_digest ~ '^sha256:[0-9a-f]{64}$'),
 activation_generation bigint NOT NULL CHECK(activation_generation>0),
 principal_id text NOT NULL,
 published_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(tenant_id,action_id),
 FOREIGN KEY(tenant_id,action_id) REFERENCES vrx_control.action_proposals(tenant_id,action_id),
 FOREIGN KEY(tenant_id,principal_id) REFERENCES vrx_identity.principals(tenant_id,principal_id)
);
ALTER TABLE vrx_control.action_evaluations ENABLE ROW LEVEL SECURITY;
ALTER TABLE vrx_control.action_evaluations FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON vrx_control.action_evaluations
 USING(tenant_id=current_setting('veraxiv.tenant_id',true))
 WITH CHECK(tenant_id=current_setting('veraxiv.tenant_id',true));
CREATE FUNCTION vrx_control.reject_action_evaluation_mutation() RETURNS trigger
 LANGUAGE plpgsql SET search_path=pg_catalog AS $immutable$
BEGIN RAISE EXCEPTION 'action evaluations are immutable' USING ERRCODE='23514'; END $immutable$;
CREATE TRIGGER action_evaluation_immutable BEFORE UPDATE OR DELETE ON vrx_control.action_evaluations
 FOR EACH ROW EXECUTE FUNCTION vrx_control.reject_action_evaluation_mutation();
REVOKE ALL ON FUNCTION vrx_control.reject_action_evaluation_mutation() FROM PUBLIC,vrx_evaluation_runtime;
RESET ROLE;

SET ROLE vrx_control_owner;
CREATE FUNCTION vrx_control_private.lock_active_evaluation_policy(t text)
 RETURNS TABLE(bundle_digest text,activation_generation bigint)
 LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $lock$
 SELECT p.bundle_digest,p.activation_generation
 FROM vrx_control.policy_records p
 WHERE p.tenant_id=t AND t=current_setting('veraxiv.tenant_id',true) AND p.stage='ACTIVE'
 ORDER BY p.activation_generation DESC,p.policy_id LIMIT 1 FOR SHARE
 $lock$;
REVOKE ALL ON FUNCTION vrx_control_private.lock_active_evaluation_policy(text) FROM PUBLIC;
RESET ROLE;

SET ROLE vrx_execution_owner;
CREATE FUNCTION vrx_execution_private.lock_evaluation_activation(t text)
 RETURNS TABLE(bundle_digest text,generation bigint,status text)
 LANGUAGE sql SECURITY DEFINER SET search_path=pg_catalog AS $lock$
 SELECT a.bundle_digest,a.generation,a.status
 FROM vrx_execution.policy_activation a
 WHERE a.tenant_id=t AND t=current_setting('veraxiv.tenant_id',true)
 FOR SHARE
 $lock$;
REVOKE ALL ON FUNCTION vrx_execution_private.lock_evaluation_activation(text) FROM PUBLIC;
RESET ROLE;

GRANT SELECT ON vrx_control.action_proposals,vrx_control.action_proposal_state,
 vrx_control.action_proposal_outbox,vrx_control.policy_records TO vrx_evaluation_runtime;
GRANT SELECT,INSERT ON vrx_control.action_evaluations TO vrx_evaluation_runtime;
GRANT INSERT ON vrx_control.action_proposal_events TO vrx_evaluation_runtime;
GRANT UPDATE ON vrx_control.action_proposal_state,vrx_control.action_proposal_outbox TO vrx_evaluation_runtime;
GRANT SELECT ON vrx_execution.policy_activation TO vrx_evaluation_runtime;
GRANT USAGE ON SCHEMA vrx_control_private TO vrx_evaluation_runtime;
GRANT EXECUTE ON FUNCTION vrx_control_private.lock_active_evaluation_policy(text) TO vrx_evaluation_runtime;
GRANT EXECUTE ON FUNCTION vrx_execution_private.lock_evaluation_activation(text) TO vrx_evaluation_runtime;
COMMIT;
