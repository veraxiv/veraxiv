-- Replay admission independent of browser encryption-key versions.
-- Preserve original immutable encrypted evidence; this index contains no subject/session index.
BEGIN;
SET LOCAL ROLE vrx_control_session_owner;
CREATE TABLE vrx_sessions.saml_logout_replay (
 scope_id text NOT NULL CHECK(scope_id ~ '^[a-f0-9]{64}$'),
 provider_digest text NOT NULL CHECK(provider_digest ~ '^sha256:[a-f0-9]{64}$'),
 nonce_digest text NOT NULL CHECK(nonce_digest ~ '^[a-f0-9]{64}$'),
 evidence_request_hash text NOT NULL CHECK(evidence_request_hash ~ '^[a-f0-9]{64}$'),
 PRIMARY KEY(scope_id,provider_digest,nonce_digest),
 UNIQUE(scope_id,provider_digest,evidence_request_hash),
 FOREIGN KEY(scope_id,provider_digest,evidence_request_hash) REFERENCES vrx_sessions.saml_logout_evidence(scope_id,provider_digest,request_id_hash)
);
CREATE TRIGGER immutable_logout_replay BEFORE UPDATE OR DELETE ON vrx_sessions.saml_logout_replay FOR EACH ROW EXECUTE FUNCTION vrx_sessions.retain_saml_logout_evidence();
REVOKE ALL ON vrx_sessions.saml_logout_replay FROM PUBLIC;
GRANT SELECT,INSERT ON vrx_sessions.saml_logout_replay TO vrx_control_session_runtime;
COMMIT;
