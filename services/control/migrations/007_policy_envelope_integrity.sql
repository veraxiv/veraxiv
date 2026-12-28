-- Keep the domain-separated policy identity distinct from the exact signed-envelope byte hash.
BEGIN;
SET ROLE vrx_control_owner;
ALTER TABLE vrx_control.policy_records
  ADD COLUMN bundle_envelope_digest text
  CHECK(bundle_envelope_digest IS NULL OR bundle_envelope_digest ~ '^sha256:[0-9a-f]{64}$');
RESET ROLE;
COMMIT;
