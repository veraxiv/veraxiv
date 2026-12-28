-- Read-only console projection; private claims/nonce/leases remain inaccessible.
BEGIN;
SET LOCAL ROLE vrx_control_owner;
CREATE INDEX approval_delivery_action_history ON vrx_control.approval_delivery_jobs
 (tenant_id,action_id,created_at DESC,job_id DESC);
GRANT SELECT(tenant_id,job_id,installation_id,installation_generation,action_id,
 action_digest,decision_context_digest,expires_at,state,created_at,updated_at)
 ON vrx_control.approval_delivery_jobs TO vrx_control_runtime;
RESET ROLE;
COMMIT;
