-- Add a distinct purpose for a protected SP-initiated logout transaction.
BEGIN;
SET LOCAL ROLE vrx_control_session_owner;
ALTER TABLE vrx_sessions.saml_state DROP CONSTRAINT saml_state_purpose_check;
ALTER TABLE vrx_sessions.saml_state ADD CONSTRAINT saml_state_purpose_check CHECK(purpose IN ('relay','request','logout'));
COMMIT;
