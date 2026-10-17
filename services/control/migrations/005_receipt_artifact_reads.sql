-- Read-only S16 receipt disclosure across immutable source stores.
-- Requires identity, delegation, evidence, execution, transparency, and control migrations.
BEGIN;
GRANT USAGE ON SCHEMA vrx_evidence,vrx_execution TO vrx_control_runtime;
GRANT SELECT ON vrx_evidence.records,vrx_execution.actions TO vrx_control_runtime;
COMMIT;
