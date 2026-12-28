-- Bounded private recovery/discovery, no permission or authority change.
BEGIN;
SET LOCAL ROLE vrx_control_owner;
CREATE INDEX approval_delivery_recovery_candidates ON vrx_control.approval_delivery_jobs(tenant_id,installation_id,updated_at,job_id)
 WHERE state IN ('PENDING','CLAIMED','DISPATCHING');
CREATE INDEX approval_pending_review_candidates ON vrx_control.action_proposal_state(tenant_id,updated_at,action_id)
 WHERE authorization_outcome='REQUIRE_APPROVAL' AND approval_status='WAITING_APPROVAL' AND execution='NOT_STARTED';
RESET ROLE;
COMMIT;
