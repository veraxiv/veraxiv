-- Immutable encrypted signed-request evidence and persistent replay admission.
BEGIN;
SET LOCAL ROLE vrx_control_session_owner;
CREATE TABLE vrx_sessions.saml_logout_evidence (
 scope_id text NOT NULL CHECK(scope_id ~ '^[a-f0-9]{64}$'),
 provider_digest text NOT NULL CHECK(provider_digest ~ '^sha256:[a-f0-9]{64}$'),
 request_id_hash text NOT NULL CHECK(request_id_hash ~ '^[a-f0-9]{64}$'),
 request_digest text NOT NULL CHECK(request_digest ~ '^sha256:[a-f0-9]{64}$'),
 ciphertext bytea NOT NULL CHECK(octet_length(ciphertext) BETWEEN 30 AND 65536),
 revoked_count integer NOT NULL CHECK(revoked_count BETWEEN 0 AND 10000),
 recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(scope_id,provider_digest,request_id_hash)
);
CREATE FUNCTION vrx_sessions.retain_saml_logout_evidence() RETURNS trigger LANGUAGE plpgsql SET search_path=pg_catalog AS $$
BEGIN RAISE EXCEPTION 'SAML logout evidence is immutable' USING ERRCODE='23514'; END $$;
CREATE TRIGGER immutable_logout_evidence BEFORE UPDATE OR DELETE ON vrx_sessions.saml_logout_evidence FOR EACH ROW EXECUTE FUNCTION vrx_sessions.retain_saml_logout_evidence();
REVOKE ALL ON vrx_sessions.saml_logout_evidence FROM PUBLIC;
GRANT SELECT,INSERT ON vrx_sessions.saml_logout_evidence TO vrx_control_session_runtime;
COMMIT;
