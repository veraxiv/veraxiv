-- Read-only operational timing columns; no model input, credentials or writes.
BEGIN;
GRANT SELECT(tenant_id,action_id,published_at) ON vrx_control.action_evaluations TO vrx_control_runtime;
GRANT SELECT(tenant_id,consumed_at,completed_at) ON vrx_execution.dispatch_admissions TO vrx_control_runtime;
GRANT SELECT(tenant_id,created_at,signed_at,committed_at) ON vrx_execution.execution_receipt_outbox TO vrx_control_runtime;
COMMIT;
