-- Read-only projection of Rust-owned claim and dispatch state into action reads.
-- Apply after execution migrations 001–003 and control migration 015.
BEGIN;
GRANT SELECT(tenant_id,action_id,claim_id,status,created_at)
 ON vrx_execution.claims TO vrx_control_runtime;
GRANT SELECT(tenant_id,action_id,claim_id,authorization_id,status,issued_at)
 ON vrx_execution.dispatch_admissions TO vrx_control_runtime;
COMMIT;
