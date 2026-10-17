# A deterministic managed database action

This local example uses no Jev or other model. Veraxiv checks current workload identity, narrowing delegation, deterministic policy and fresh human approval, then binds the exact SQL payload and target state through managed execution and a verified receipt.

## Setup

Use the configured local private env/certificate from [local setup](../../deploy/local/README.md), and a separate Compose project. Do not apply this overlay to existing conformance authority: the bootstrap refuses scope replacement.

```sh
docker compose -p veraxiv-database-example --env-file deploy/local/.env \
  -f deploy/local/compose.yaml -f deploy/local/postgres-target.compose.yaml \
  up -d --wait
```

The disposable database has no network/TCP access or published port. Only the managed runner can log in as its restricted execution role over the private socket. That role can select/delete the fixed table's tenant-local rows; it cannot own/drop the table, create tables, modify other tenant rows or access the platform database.

## Action

Through `local-agent-cli target` obtain the current grant reference. Through `task-digest` obtain the exact task reference. Send these references to `local-agent-cli normalize-postgres` with:

```json
{
  "idempotency_key": "database-example-1",
  "native_request": {
    "sql": "DELETE FROM app.sessions WHERE tenant_id = 'tenant-local' AND id = 1"
  },
  "delegation_chain": [{"id": "CURRENT_GRANT_ID", "digest": "CURRENT_GRANT_DIGEST"}],
  "task_refs": [{"id": "local-product-task", "digest": "EXACT_TASK_DOCUMENT_DIGEST"}],
  "artifact_refs": [],
  "context_refs": []
}
```

Normalization only observes and stages the encrypted payload. Its returned proposal excludes raw SQL and credentials. Submit that proposal using `propose`, register the exact task document with `register-task`, then `evaluate`. The decision must require approval; `execute` before approval must be refused.

Use the existing Actions dashboard's exact review and fresh MFA approval flow. Reevaluation can then return ALLOW. `execute` checks and consumes the one-use admission, re-derives the exact encrypted request, locks/rechecks the target and executes. `state` and the exact Evidence view show reconciliation and native receipt verification. Row 1 disappears; rows 2 (another tenant) and 3 (same tenant, outside the approved predicate) remain.

## Scoped reproducible journey

With the base local ports free, run:

```sh
node tests/product/local-postgres-workflow.mjs
```

This starts its own project, uses original local MFA, exercises the database scenario and selected refusals, then stops owned services on success/failure or ordinary SIGINT/SIGTERM. It retains product volumes for investigation and calls no model/provider. This is a task test, not the Markdown harness or a full regression runner.

Actual implementation/results. This constrained local example does not qualify arbitrary SQL or production database access.

## Read the exact SQL before approval

The dashboard's action review includes **Readable database operation**. Paste the initiating workflow's original SQL and choose **Check original SQL**. Rust checks its exact bytes, operation, table and predicate against the current verified action. Changed SQL is refused. This view sends SQL only to the workspace API for transient inspection; it neither saves it nor sends it to Jev. It grants no approval/execution authority. Obtain the original text from the initiating workflow; the dashboard does not decrypt the runner's payload store.

For the scoped native SDK/MCP journey, build `packages/sdk-typescript` and `integrations/mcp`, build the affected control/web images, and run `node tests/product/local-sdk-mcp-workflow.mjs`. This uses actual local authority and a disposable target, with real original human MFA. It is one task journey, not a full regression gate.
