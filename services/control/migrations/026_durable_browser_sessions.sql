BEGIN;
DO $$ BEGIN
  IF NOT EXISTS(SELECT 1 FROM pg_roles WHERE rolname='vrx_control_session_owner') THEN
    CREATE ROLE vrx_control_session_owner NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
  END IF;
  IF NOT EXISTS(SELECT 1 FROM pg_roles WHERE rolname='vrx_control_session_runtime') THEN
    CREATE ROLE vrx_control_session_runtime LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
  END IF;
END $$;
CREATE SCHEMA IF NOT EXISTS vrx_sessions AUTHORIZATION vrx_control_session_owner;
REVOKE ALL ON SCHEMA vrx_sessions FROM PUBLIC;
SET LOCAL ROLE vrx_control_session_owner;
CREATE TABLE IF NOT EXISTS vrx_sessions.browser_state (
  scope_id text NOT NULL CHECK(scope_id ~ '^[a-f0-9]{64}$'),
  kind text NOT NULL CHECK(kind IN ('transaction','session')),
  key_hash text NOT NULL CHECK(key_hash ~ '^[a-f0-9]{64}$'),
  ciphertext bytea NOT NULL CHECK(octet_length(ciphertext) BETWEEN 30 AND 16384),
  expires_at timestamptz NOT NULL,
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY(scope_id,kind,key_hash),
  CHECK(expires_at>created_at AND expires_at<=created_at+interval '1 hour')
);
CREATE INDEX IF NOT EXISTS browser_state_expiry ON vrx_sessions.browser_state(scope_id,kind,expires_at);
REVOKE ALL ON vrx_sessions.browser_state FROM PUBLIC;
GRANT USAGE ON SCHEMA vrx_sessions TO vrx_control_session_runtime;
GRANT SELECT,INSERT,DELETE ON vrx_sessions.browser_state TO vrx_control_session_runtime;
COMMIT;
