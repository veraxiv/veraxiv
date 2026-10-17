# Normalize a PostgreSQL proposal with an SDK

All four SDKs can submit exact SQL through the configured native PostgreSQL normalizer. The returned value is a proposal, not permission or an executed database change. The server derives the tenant, principal, and target from authenticated identity and private local configuration.

## Prepare the closed request

Use the exact SQL you intend to run, a fresh idempotency key, and the current grant/task/artifact/context references required by the installed policy.

```json
{
  "idempotency_key": "normalize-sql-001",
  "native_request": {
    "sql": "DELETE FROM app.sessions WHERE tenant_id = 'tenant-local' AND id = 1"
  },
  "delegation_chain": [
    { "id": "CURRENT_GRANT_ID", "digest": "CURRENT_GRANT_DIGEST" }
  ],
  "task_refs": [
    { "id": "local-product-task", "digest": "CURRENT_TASK_DIGEST" }
  ],
  "artifact_refs": [],
  "context_refs": []
}
```

The row and reference names above are illustrative. Replace the IDs and digests with current values returned by the local workload and task-reference operations. Empty reference arrays do not satisfy requirements imposed by the active grant or policy. Do not add a database password, connection string, claimed tenant, target override, or approval.

## Call the SDK

| SDK | Normalize | Submit the returned proposal |
|---|---|---|
| TypeScript | `await client.actions.normalizePostgres(input)` | `await client.actions.propose(proposal)` |
| Go | `client.NormalizePostgres(ctx, json.RawMessage(raw))` | `client.Propose(ctx, proposal)` |
| Rust | `client.normalize_postgres(input)` | `client.propose(proposal)` |
| Python | `client.actions.normalize_postgres(input)` | `client.actions.propose(proposal)` |

Configure the local API endpoint and an original workload credential callback first. Each SDK captures a bounded input before credential callbacks, validates the returned proposal against the exact SQL digest, idempotency key, and ordered immutable references, and refuses unexpected response fields or changed bindings. The SDK does not automatically resend a lost normalization response.

## Complete the action lifecycle

1. Submit the normalized proposal and retain the returned `action_id`.
2. Register the exact task document if the policy requires it; its canonical digest must match the reference in the proposal. See [SDK task references](sdk-task-references.md).
3. Request evaluation and inspect the returned state. Normalization and proposal creation do not imply ALLOW.
4. Stop if review or additional verification is required. An authorized human must use the local identity flow and review the exact action.
5. Reevaluate the unchanged action. Confirm the current decision is `ALLOW` before requesting managed execution.
6. Read the action again after dispatch. Reconciliation and a verified receipt establish the observed result; an SDK response or agent message does not.

The local normalizer enforces its supported SQL grammar, tenant predicate, target identity, and encrypted staging boundary. Execution still requires current identity and delegation, deterministic policy, any required original human approval, exact one-use admission, and observed-state reconciliation. The SDK is not an authorization boundary for a target the agent can reach directly.

For a complete sample with expected rows and refusal cases, use the [local managed database walkthrough](local-managed-database.md). The SDK HTTP tests use synthetic protocol responses and do not themselves qualify native database execution or model providers.
