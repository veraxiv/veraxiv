-- Separate purpose-bound short-lived SAML protocol state. Requires 026.
BEGIN;
SET LOCAL ROLE vrx_control_session_owner;
CREATE TABLE vrx_sessions.saml_state (
 scope_id text NOT NULL CHECK(scope_id ~ '^[a-f0-9]{64}$'),
 purpose text NOT NULL CHECK(purpose IN ('relay','request')),
 key_hash text NOT NULL CHECK(key_hash ~ '^[a-f0-9]{64}$'),
 ciphertext bytea NOT NULL CHECK(octet_length(ciphertext) BETWEEN 30 AND 4096),
 expires_at timestamptz NOT NULL,
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(scope_id,purpose,key_hash),
 CHECK(expires_at>created_at AND expires_at<=created_at+interval '5 minutes')
);
CREATE INDEX saml_state_expiry ON vrx_sessions.saml_state(scope_id,purpose,expires_at);
REVOKE ALL ON vrx_sessions.saml_state FROM PUBLIC;
GRANT SELECT,INSERT,DELETE ON vrx_sessions.saml_state TO vrx_control_session_runtime;
COMMIT;
