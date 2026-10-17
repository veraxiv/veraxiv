-- Public signed evaluation bytes used only for tenant-scoped risk aggregates.
BEGIN;
GRANT SELECT(tenant_id,action_id,decision_envelope) ON vrx_control.action_evaluations TO vrx_control_runtime;
GRANT SELECT(tenant_id,action_id,run_number,decision_envelope) ON vrx_control.action_reevaluation_runs TO vrx_control_runtime;
COMMIT;
