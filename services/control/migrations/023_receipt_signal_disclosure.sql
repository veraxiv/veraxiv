-- Permit the authenticated, tenant-RLS control projection to package signal
-- evidence with a receipt. No write privilege or cross-tenant policy is added.
BEGIN;
GRANT SELECT ON vrx_control.decision_signal_evidence TO vrx_control_runtime;
COMMIT;
