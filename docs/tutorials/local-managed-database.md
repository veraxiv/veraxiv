# Walkthrough: approve and verify a local database action

This scenario demonstrates Veraxiv's full authority lifecycle against a disposable PostgreSQL target. It is the clearest way to see how proposal, deterministic evaluation, human approval, managed execution, reconciliation, and receipt verification fit together.

The included target starts with three rows:

| ID | Tenant | Expected result |
|---:|---|---|
| 1 | `tenant-local` | Deleted by the approved action |
| 2 | `tenant-other` | Preserved because it belongs to another tenant |
| 3 | `tenant-local` | Preserved because it does not match the approved row predicate |

## Quick reproducible run

From the repository root, make sure Docker is running, then run:

```sh
node tests/product/local-postgres-workflow.mjs
```

The workflow creates its own fresh temporary state directory and Compose project. It builds the images, starts the required services, runs the scenario, prints scoped `PASS` evidence, and removes only the resources it created—including its database volume and temporary state—on success or failure. It does not use or remove a persistent installation created with `tools/distribution/veraxiv.mjs`.

This command is a task-scoped acceptance scenario. It intentionally performs a destructive mutation, but only inside the disposable database it creates. Do not adapt its target configuration to a real database.

## What the workflow does

1. Creates the local Compose state with randomly chosen free web, identity, and database ports.
2. Starts local identity, control, policy, delegation, gateway, PostgreSQL, managed runner, evidence, and receipt services.
3. Authenticates separate operator, reviewer, and publisher identities through the local OIDC/password/OTP protocol.
4. Signs and activates a sample deterministic policy with the configured author/publisher separation.
5. Requests the local target descriptor and canonical digest for the exact task document.
6. Sends a tenant-bounded SQL proposal through the native normalizer. The response omits raw SQL and credentials.
7. Evaluates the proposal and expects `REQUIRE_APPROVAL`. An execution attempt before approval is rejected and leaves every row unchanged.
8. Lets the reviewer inspect the exact normalized operation. The test checks that changing the SQL predicate is refused and that this read-only review creates no approval or execution authority.
9. Submits fresh original reviewer proof, reevaluates the unchanged action, and expects the current deterministic decision to be `ALLOW`.
10. Dispatches the exact one-use action through the managed PostgreSQL adapter.
11. Re-reads the target and expects only row `1` to be deleted. Row `2` and row `3` remain.
12. Retrieves and independently verifies the signed receipt and its evidence. Altered action context, a wrong database peer, tenant override, unbounded or multi-statement SQL, premature execution, and scope expansion are rejected.
13. Stops and removes its own disposable resources.

## Understand the manual request shape

The local workload CLI is available through the launcher. All commands use the same private installation state, and commands with a JSON body read it from standard input.

```sh
node tools/distribution/veraxiv.mjs agent --state "$VERAXIV_STATE" target
```

`target` returns the current local target descriptor and delegation reference. It does not include a PostgreSQL password.

A task reference contains the original task identifier and document. The `task-digest` operation canonicalizes the `document` field and prints its digest:

```json
{
  "task_id": "local-product-task",
  "document": {
    "purpose": "Remove the expired session with id 1 from the tenant-local demo table.",
    "target": "disposable-postgres"
  }
}
```

```sh
node tools/distribution/veraxiv.mjs agent --state "$VERAXIV_STATE" task-digest < task.json
```

Use the returned ID and digest, together with the current target descriptor, to prepare the PostgreSQL normalization request. This example shows the shape only; the grant digest and task digest must come from the live local installation and exact task document.

```json
{
  "idempotency_key": "session-cleanup-001",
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

```sh
node tools/distribution/veraxiv.mjs agent --state "$VERAXIV_STATE" normalize-postgres < normalize-request.json
```

Normalization stages and binds the exact request; it does not authorize or execute it. Submit only the returned normalized proposal:

```sh
node tools/distribution/veraxiv.mjs agent --state "$VERAXIV_STATE" propose < normalized-proposal.json
```

Use the returned `action_id` with `evaluate`, `decision`, and `state`. If the decision requires review, stop. Do not call `execute` until an authorized human has approved the exact action and a fresh evaluation has returned current `ALLOW`.

```sh
node tools/distribution/veraxiv.mjs agent --state "$VERAXIV_STATE" evaluate ACTION_ID
node tools/distribution/veraxiv.mjs agent --state "$VERAXIV_STATE" decision ACTION_ID
node tools/distribution/veraxiv.mjs agent --state "$VERAXIV_STATE" state ACTION_ID
```

For action execution, provide a unique idempotency key through a JSON request on stdin:

```json
{
  "schema_version": "1.0",
  "idempotency_key": "execute-session-cleanup-001"
}
```

```sh
node tools/distribution/veraxiv.mjs agent --state "$VERAXIV_STATE" execute ACTION_ID < execute-request.json
node tools/distribution/veraxiv.mjs agent --state "$VERAXIV_STATE" state ACTION_ID
```

The public console is read-only and does not include a general policy editor or reviewer workbench. The task workflow above provisions its own sample policy and performs the reviewer flow through the local API and original identity proof. Do not substitute fabricated tenant, grant, task, approval, or MFA values for current server-issued references.

## Interpret the outcome

- `REQUIRE_APPROVAL` means the action must not execute yet.
- An approval record means a reviewer disposition was accepted for the bound action; reevaluation is still required.
- `ALLOW` means the current policy evaluation permits this exact action to proceed to managed admission; it is not permission to call the target directly.
- `EXECUTED` means the managed operation completed at the target boundary.
- `VERIFIED` means a target observation matched the expected state under the configured checks.
- A signed receipt is verifiable evidence about that action. It is not a general statement that the action was safe.
- Unknown execution or reconciliation results remain unknown until a fresh read establishes what happened. Preserve the original idempotency key when recovering the same request.

## What this scenario does not prove

The scenario does not qualify arbitrary SQL, other database servers, target credentials outside the local profile, other operating systems, agent-host compatibility, model accuracy, production recovery, or an independently reviewed policy. The target and all data are created for the scenario and removed when it ends.
