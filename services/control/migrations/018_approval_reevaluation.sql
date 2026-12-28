-- Append-only reevaluation history and explicit approval lifecycle projection.
-- Apply after migrations 001-017 and enforcement/approval/migrations/001_approval.sql.
BEGIN;

ALTER TABLE vrx_control.action_proposal_state
 ADD COLUMN approval_status text NOT NULL DEFAULT 'NOT_REQUIRED'
 CHECK(approval_status IN ('NOT_REQUIRED','WAITING_APPROVAL','APPROVED','APPROVAL_DENIED'));
UPDATE vrx_control.action_proposal_state
 SET approval_status='WAITING_APPROVAL'
 WHERE authorization_outcome='REQUIRE_APPROVAL';

ALTER TABLE vrx_control.action_proposal_events DROP CONSTRAINT action_proposal_events_event_type_check;
ALTER TABLE vrx_control.action_proposal_events ADD CONSTRAINT action_proposal_events_event_type_check
 CHECK(event_type IN ('action.proposed','action.normalizing','action.evaluating','action.rejected',
 'action.decided','action.reevaluated'));

SET ROLE vrx_control_owner;
CREATE TABLE vrx_control.action_reevaluation_runs (
 tenant_id text NOT NULL,
 action_id text NOT NULL,
 run_number bigint NOT NULL CHECK(run_number>0),
 action_digest text NOT NULL CHECK(action_digest ~ '^sha256:[0-9a-f]{64}$'),
 decision_envelope bytea NOT NULL CHECK(octet_length(decision_envelope) BETWEEN 1 AND 262144),
 decision_digest text NOT NULL CHECK(decision_digest ~ '^sha256:[0-9a-f]{64}$'),
 outcome text NOT NULL CHECK(outcome IN ('ALLOW','DENY','REQUIRE_APPROVAL','REQUIRE_VERIFICATION','DEFER','ERROR_FAIL_CLOSED')),
 policy_bundle_digest text NOT NULL CHECK(policy_bundle_digest ~ '^sha256:[0-9a-f]{64}$'),
 activation_generation bigint NOT NULL CHECK(activation_generation>0),
 predecessor_digest text NOT NULL CHECK(predecessor_digest ~ '^sha256:[0-9a-f]{64}$'),
 approval_evidence_digest text NOT NULL CHECK(approval_evidence_digest ~ '^sha256:[0-9a-f]{64}$'),
 approval_status text NOT NULL CHECK(approval_status IN ('WAITING_APPROVAL','APPROVED','APPROVAL_DENIED')),
 published_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(tenant_id,action_id,run_number),
 UNIQUE(tenant_id,action_id,decision_digest),
 FOREIGN KEY(tenant_id,action_id) REFERENCES vrx_control.action_proposals(tenant_id,action_id)
);
ALTER TABLE vrx_control.action_reevaluation_runs ENABLE ROW LEVEL SECURITY;
ALTER TABLE vrx_control.action_reevaluation_runs FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON vrx_control.action_reevaluation_runs
 USING(tenant_id=current_setting('veraxiv.tenant_id',true))
 WITH CHECK(tenant_id=current_setting('veraxiv.tenant_id',true));
CREATE FUNCTION vrx_control.reject_action_reevaluation_mutation() RETURNS trigger
 LANGUAGE plpgsql SET search_path=pg_catalog AS $immutable$
BEGIN RAISE EXCEPTION 'action reevaluation runs are immutable' USING ERRCODE='23514'; END $immutable$;
CREATE TRIGGER action_reevaluation_immutable BEFORE UPDATE OR DELETE ON vrx_control.action_reevaluation_runs
 FOR EACH ROW EXECUTE FUNCTION vrx_control.reject_action_reevaluation_mutation();
REVOKE ALL ON FUNCTION vrx_control.reject_action_reevaluation_mutation() FROM PUBLIC;
RESET ROLE;

GRANT SELECT,INSERT ON vrx_control.action_reevaluation_runs TO vrx_evaluation_runtime;
GRANT USAGE ON SCHEMA vrx_approval TO vrx_evaluation_runtime;
GRANT USAGE ON SCHEMA vrx_approval_private TO vrx_evaluation_runtime;
GRANT USAGE ON SCHEMA vrx_identity TO vrx_evaluation_runtime;
GRANT SELECT ON vrx_approval.approvals,vrx_approval.reviewers TO vrx_evaluation_runtime;
GRANT SELECT ON vrx_identity.principals,vrx_identity.tenants TO vrx_evaluation_runtime;
GRANT EXECUTE ON FUNCTION vrx_approval_private.lock_action_reviewer_snapshot(text,text) TO vrx_evaluation_runtime;
COMMIT;
