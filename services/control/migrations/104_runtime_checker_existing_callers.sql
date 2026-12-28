-- Function replacement in 102 created a new ACL. Preserve the original 041
-- native read/evaluation callers, without granting delivery/control peers access.
BEGIN;
SET LOCAL ROLE vrx_runtime_configuration_owner;
GRANT EXECUTE ON FUNCTION vrx_control.check_runtime_configuration_model(text,text,text)
 TO vrx_identity_runtime,vrx_evaluation_runtime;
COMMIT;
