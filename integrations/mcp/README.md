# Veraxiv MCP server

The self-hosted package exposes a local PostgreSQL workflow to MCP-compatible coding agents over stdio. It has no Azure, Cloud Run, GitHub, or Kubernetes action-target adapter. The MCP process does not hold PostgreSQL credentials or execute SQL; Veraxiv's local API and managed PostgreSQL service remain responsible for identity, policy, human approval, execution, reconciliation, and evidence.

## Tools

- `veraxiv_propose_database` validates bounded SQL and immutable evidence references, asks the native PostgreSQL normalizer to stage the request, then persists the normalized action.
- `veraxiv_attach_task_reference` attaches the original task document for native digest and collector checks. This is agent-asserted evidence and does not approve an action.
- `veraxiv_get_action` reads the bounded action status projection.
- `veraxiv_evaluate_database` requests a fresh native policy evaluation. Its response is an operation status, never an ALLOW decision.
- `veraxiv_execute_database` requests execution of the exact persisted action using an idempotency key.
- `veraxiv_get_receipt` reads receipt status and a bounded receipt projection. Use the independent verifier and original trust roots for full offline assurance.

Tool metadata and MCP effect hints do not grant authority. Every mutation is validated by the Veraxiv API and Rust gateway. Human review and MFA occur in the local console. Missing evidence, expired/revoked grants, unavailable required providers, and policy failures remain fail-closed.

## Local configuration

Set `VERAXIV_ENDPOINT` to the local API URL. HTTP is accepted only for loopback addresses; other endpoints require HTTPS. `VERAXIV_MCP_PROFILE` is optional and defaults to `postgres`; other profiles and external action-target settings are refused.

Configure exactly one workload credential source:

- `VERAXIV_TOKEN` for short local development only. A static token cannot satisfy endpoints that require a fresh original assertion for every API request.
- `VERAXIV_TOKEN_FILE` for an externally refreshed assertion file. The absolute path must be owned by the non-root MCP process, use mode `0600`, and reside in an owner-only directory. The server rereads it for each request and rejects immediate reuse.
- The local original-assertion broker values described in the [coding-agent local guide](../../docs/tutorials/coding-agent-local.md). The broker must admit the actual MCP process and mint a separate proof per API request.

Optional `VERAXIV_MCP_TOOL_MAPPING_FILE` supports private aliases for the single registered operation `postgres-sql-proposal`. It accepts no raw execution operation, provider target, endpoint, identity, or permission selectors. Follow the local guide for private-file ownership and host setup.

## Build and run

From the repository root, install and build the TypeScript SDK first, then the MCP server:

```sh
npm ci --prefix packages/sdk-typescript --ignore-scripts --no-audit --no-fund
npm run build --prefix packages/sdk-typescript
npm ci --prefix integrations/mcp --ignore-scripts --no-audit --no-fund
npm run build --prefix integrations/mcp
npm test --prefix integrations/mcp
```

The server is an MCP stdio child; protocol messages use stdout and diagnostics use stderr. For local Codex or Claude Code setup, including Docker Compose isolation and an original-assertion source, follow the [coding-agent local guide](../../docs/tutorials/coding-agent-local.md).

The acceptance tests drive a built stdio server with the official MCP client SDK and a loopback HTTP contract fixture. They validate the local MCP boundary, not a third-party agent host or production service.
