-- Make control-plane ACTIVE transitions visible to the Rust execution authority atomically.
BEGIN;
GRANT USAGE ON SCHEMA vrx_execution TO vrx_control_runtime;
GRANT SELECT,INSERT,UPDATE ON vrx_execution.policy_activation TO vrx_control_runtime;
COMMIT;
