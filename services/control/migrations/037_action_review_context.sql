-- Current human review of immutable normalized intent and signed evaluation.
BEGIN;
GRANT SELECT(normalized_intent,action_digest,decision_digest,policy_bundle_digest,activation_generation)
 ON vrx_control.action_evaluations TO vrx_control_runtime;
GRANT SELECT(decision_digest,policy_bundle_digest,activation_generation)
 ON vrx_control.action_reevaluation_runs TO vrx_control_runtime;
-- Existing forced tenant RLS and immutable publication records remain.
COMMIT;
