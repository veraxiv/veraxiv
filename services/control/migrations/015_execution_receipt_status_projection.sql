-- Read-only projection of the execution-owned receipt lifecycle into action state.
-- Apply after execution migrations 001–003 and control migrations 001–014.
BEGIN;
GRANT USAGE ON SCHEMA vrx_execution TO vrx_control_runtime;
GRANT SELECT(tenant_id,action_id,status,created_at,authorization_id)
 ON vrx_execution.execution_receipt_outbox TO vrx_control_runtime;

SET ROLE vrx_execution_owner;
CREATE INDEX execution_receipt_outbox_action_latest
 ON vrx_execution.execution_receipt_outbox(tenant_id,action_id,created_at DESC);
RESET ROLE;
COMMIT;
