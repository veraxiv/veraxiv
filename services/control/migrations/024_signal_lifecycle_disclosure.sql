-- Preserve the exact provider qualification event/report referenced by each
-- signal so portable receipts can independently revalidate lifecycle trust.
BEGIN;
ALTER TABLE vrx_control.decision_signal_evidence
 ADD COLUMN lifecycle_envelope jsonb,
 ADD COLUMN lifecycle_report jsonb,
 ADD COLUMN provider_report_digest text;
ALTER TABLE vrx_control.decision_signal_evidence
 ADD CONSTRAINT decision_signal_lifecycle_envelope_object
 CHECK(lifecycle_envelope IS NULL OR jsonb_typeof(lifecycle_envelope)='object'),
 ADD CONSTRAINT decision_signal_lifecycle_report_object
 CHECK(lifecycle_report IS NULL OR jsonb_typeof(lifecycle_report)='object'),
 ADD CONSTRAINT decision_signal_provider_report_digest
 CHECK(provider_report_digest IS NULL OR provider_report_digest ~ '^sha256:[0-9a-f]{64}$');
COMMIT;
