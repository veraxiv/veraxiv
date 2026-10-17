-- Private keyed-hash lookup for IdP-initiated session revocation. Requires 026.
BEGIN;
SET LOCAL ROLE vrx_control_session_owner;
CREATE TABLE vrx_sessions.saml_session_index (
 scope_id text NOT NULL CHECK(scope_id ~ '^[a-f0-9]{64}$'),
 kind text NOT NULL DEFAULT 'session' CHECK(kind='session'),
 session_key text NOT NULL CHECK(session_key ~ '^[a-f0-9]{64}$'),
 provider_digest text NOT NULL CHECK(provider_digest ~ '^sha256:[a-f0-9]{64}$'),
 identity_hash text NOT NULL CHECK(identity_hash ~ '^[a-f0-9]{64}$'),
 session_index_hash text CHECK(session_index_hash IS NULL OR session_index_hash ~ '^[a-f0-9]{64}$'),
 PRIMARY KEY(scope_id,session_key),
 FOREIGN KEY(scope_id,kind,session_key) REFERENCES vrx_sessions.browser_state(scope_id,kind,key_hash) ON DELETE CASCADE
);
CREATE INDEX saml_session_identity ON vrx_sessions.saml_session_index(scope_id,provider_digest,identity_hash,session_index_hash);
REVOKE ALL ON vrx_sessions.saml_session_index FROM PUBLIC;
GRANT SELECT,INSERT,DELETE ON vrx_sessions.saml_session_index TO vrx_control_session_runtime;
COMMIT;
