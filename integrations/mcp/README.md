# Veraxiv MCP server

The local MCP server exposes Veraxiv's PostgreSQL proposal workflow to a compatible agent host over stdio. The process does not hold a PostgreSQL credential or execute SQL. The local API and managed database service own identity, policy, approval, execution, reconciliation, and evidence.

## Tools

- `veraxiv_propose_database` validates bounded SQL and immutable references, asks the native normalizer to stage the request, and persists the resulting proposal.
- `veraxiv_attach_task_reference` attaches the original task document for digest and collector checks. The result is agent-asserted task evidence and does not approve an action.
- `veraxiv_get_action` reads the bounded action-state projection.
- `veraxiv_evaluate_database` requests a fresh policy evaluation. A request acknowledgment is not an ALLOW decision.
- `veraxiv_execute_database` requests execution for the exact persisted action with an idempotency key.
- `veraxiv_get_receipt` reads receipt status and a bounded receipt projection. Use the independent verifier and trust roots for full offline verification.

Tool descriptions and MCP effect hints are not authority. Every mutation is validated by the Veraxiv API and native gateway. Human review uses the original local identity flow. Missing evidence, expired or revoked grants, provider outages required by policy, and evaluation errors fail closed.

## Local configuration

The supported MCP profile is `postgres`; it is the default. `VERAXIV_ENDPOINT` must be a loopback HTTP endpoint or a valid HTTPS endpoint. Do not include credentials, query parameters, or fragments in the URL.

Configure exactly one workload proof source:

- `VERAXIV_TOKEN` is suitable only for limited local protocol work. A static token cannot satisfy APIs that require a fresh original proof on each request.
- `VERAXIV_TOKEN_FILE` reads a rotating private assertion file. It must be an absolute regular file owned by the non-root MCP process, mode `0600`, inside an owner-only directory. The server rereads it for each call and refuses immediate reuse.
- The local launcher profile starts an isolated assertion broker that issues a separate proof per request. Use [the local MCP setup guide](../../docs/tutorials/coding-agent-local.md) and `veraxiv.mjs init --agent-hosts`.

Optional `VERAXIV_MCP_TOOL_MAPPING_FILE` defines private aliases for the single registered operation `postgres-sql-proposal`. It cannot add a raw execution operation, target selector, endpoint, identity, credential, or permission selector.

## Build the standalone MCP package

The MCP image is built as part of an installation created with `--agent-hosts`. The source package can also be built directly:

```sh
npm ci --prefix packages/sdk-typescript --ignore-scripts --no-audit --no-fund
npm run build --prefix packages/sdk-typescript
npm ci --prefix integrations/mcp --ignore-scripts --no-audit --no-fund
npm run build --prefix integrations/mcp
npm test --prefix integrations/mcp
```

MCP protocol messages use stdout; diagnostics use stderr. Do not run the stdio process detached from its agent host. The task tests use the official MCP client SDK with a loopback API fixture; they check the local protocol contract, not all third-party agent hosts or OS configurations.

## Use it safely

Start with [the local coding-agent guide](../../docs/tutorials/coding-agent-local.md) and [the managed PostgreSQL scenario](../../docs/tutorials/local-managed-database.md). The host must preserve original workload identity and protect its local transport permissions. Tool instructions do not replace server authorization. On a timeout, inspect the existing action using a fresh proof and preserve the same idempotency key for the same mutation; the response may have been lost after processing.
