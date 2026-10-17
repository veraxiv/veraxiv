-- Replace the action-wide reviewer snapshot grant with its exact-context form.
BEGIN;
REVOKE EXECUTE ON FUNCTION vrx_approval_private.lock_action_reviewer_snapshot(text,text)
 FROM vrx_evaluation_runtime;
GRANT EXECUTE ON FUNCTION vrx_approval_private.lock_context_reviewer_snapshot(text,text,text)
 TO vrx_evaluation_runtime;
COMMIT;
