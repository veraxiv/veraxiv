-- Public current context only; drafting cannot enroll or grant authority.
BEGIN;
GRANT SELECT(identity_generation) ON vrx_identity.tenants TO vrx_control_runtime;
GRANT SELECT(version) ON vrx_identity.organizations TO vrx_control_runtime;
GRANT SELECT(principal_type) ON vrx_identity.principals TO vrx_control_runtime;
-- Existing forced tenant RLS remains; no registry writes/admin capability.
COMMIT;
