-- Read-only linkage from an action to its exact latest receipt attempt.
-- Apply after execution 003 and control 045. No receipt contents or mutation
-- privileges are granted; protected payload disclosure uses existing RLS.
BEGIN;
SET ROLE vrx_execution_owner;
GRANT SELECT(tenant_id,action_id,authorization_id,status,receipt_id,created_at)
 ON vrx_execution.execution_receipt_outbox TO vrx_control_runtime;
RESET ROLE;
COMMIT;
