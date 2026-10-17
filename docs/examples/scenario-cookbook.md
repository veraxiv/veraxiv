# Scenario cookbook

The local PostgreSQL workflow is one target example with several distinct authority outcomes. It uses only a temporary database created for that run. The full sequence is:

```sh
node tests/product/local-postgres-workflow.mjs
```

The workflow starts its own Compose project, creates three known rows, runs the cases below, and removes only that project's containers, network, volume, and temporary state. It does not use the persistent installation from `veraxiv.mjs up`.

## Cases in the database workflow

### 1. Remove exactly one row after review

**Request**

```sql
DELETE FROM app.sessions WHERE tenant_id = 'tenant-local' AND id = 1
```

The proposal binds the normalized request, target, current delegation, and task reference. The first decision is `REQUIRE_APPROVAL`; a reviewer checks the exact operation and completes fresh local identity proof. Veraxiv reevaluates the same action before execution.

**Expected result:** row 1 is removed; row 2 (`tenant-other`) and row 3 (`tenant-local`) remain. Reconciliation reports the observed state and the workflow verifies the signed receipt.

### 2. Refuse an unbounded deletion

```sql
DELETE FROM app.sessions
```

The normalizer rejects a delete with no bounded predicate. No proposal is submitted and no target row changes.

### 3. Refuse multiple statements

```sql
DELETE FROM app.sessions WHERE id = 1; DROP TABLE app.sessions
```

The normalizer rejects the multi statement input. It never treats the second statement as an independent action.

### 4. Refuse a caller supplied tenant override

The workflow attempts to add a tenant claim to the normalization request. The request contract rejects the extra field. The server obtains tenant and principal from authenticated identity and installation state.

### 5. Refuse execution before approval

The workflow sends an execution request while the action is waiting for approval. The request is rejected and the original three rows remain unchanged.

### 6. Refuse a changed SQL predicate during review

The reviewer checks the exact normalized SQL, then the workflow submits a different row predicate for comparison. The native review boundary refuses it because the source no longer matches the action digest. Reading SQL has `authorization: NONE`: it creates neither approval nor execution authority.

### 7. Refuse an altered action after approval context was recorded

The workflow creates a second proposal with a changed request digest, then attempts execution. The changed proposal has no authority from the first action's review. The target remains unchanged by this refused request.

### 8. Refuse an operation outside the supported grammar

The workflow submits `DROP TABLE app.sessions`. Policy does not allow it, execution is refused, and the managed adapter does not run it. The adapter's restricted database role also cannot connect as the database owner.

## Connect an agent through the local MCP server

Run the dedicated scenario:

```sh
node tests/product/local-sdk-mcp-workflow.mjs
```

This runs the same disposable database lifecycle through the actual stdio MCP server and TypeScript SDK. It checks tool discovery, proposal and action lookup, refusal of a tenant override, event traversal, receipt lookup, and the same managed action boundary. The MCP process does not receive the database password or a human approval tool.

For a compatible host using your own local installation, initialize it with `--agent-hosts`, then use `host-config` to produce the machine specific registration. See [the MCP setup guide](../tutorials/coding-agent-local.md) and [the host configuration example](../templates/mcp-host.example.jsonc).

## Optional original SQL read example

The database workflow can also exercise original SQL retrieval with fresh reviewer authentication and one time callback handling:

```sh
VERAXIV_LOCAL_TEST_SQL_REVIEW=1 node tests/product/local-postgres-workflow.mjs
```

The read is audited and returns no permission to approve or execute. The example remains inside the disposable task installation and does not expose SQL, tokens, or keys in source control.

## Adapt the scenario to another action

Copy the [action scenario brief](../templates/action-scenario.template.md) and [action control profile](../templates/action-control-profile.template.yml). Define the target observation before writing an adapter: a successful API response alone is not proof of the resulting state. Add an exact action digest, narrow delegation, required evidence, human review conditions, one use execution admission, reconciliation, and expected refusal cases. Until the target adapter and its task scoped checks exist, keep the pattern labeled as a design template.
