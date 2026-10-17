-- Dedicated read-only audit of an explicitly restored database; no live authority.
BEGIN;
CREATE ROLE vrx_log_recovery_reader LOGIN NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOREPLICATION;
GRANT USAGE ON SCHEMA vrx_log TO vrx_log_recovery_reader;
GRANT SELECT ON vrx_log.logs,vrx_log.entries,vrx_log.checkpoints TO vrx_log_recovery_reader;
COMMIT;
