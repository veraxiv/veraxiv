-- The control role is created after execution migrations during fresh setup.
BEGIN;
GRANT SELECT ON vrx_execution.artifact_reads TO vrx_control_runtime;
COMMIT;
