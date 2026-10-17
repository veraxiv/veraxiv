-- Let the Rust evaluator resolve immutable, tenant-scoped decision contracts
-- and provider lifecycle evidence. No provider inventory mutation is granted.
BEGIN;
GRANT SELECT ON vrx_control.decision_contract_inventory,
                vrx_control.decision_provider_inventory,
                vrx_control.decision_provider_contracts,
                vrx_control.decision_provider_evaluation_events
TO vrx_evaluation_runtime;
COMMIT;
