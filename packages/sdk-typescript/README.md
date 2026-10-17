# Veraxiv TypeScript SDK

This unpublished development package is the TypeScript client for the self-hosted local Veraxiv edition. It supports the shared action lifecycle, local PostgreSQL normalization, and purpose-bound application-secret reads when a local source is explicitly enabled. It does not install target adapters or grant authority.

## Build and check

```sh
npm ci --ignore-scripts
npm run build
npm test
```

The unit tests use synthetic contracts and loopback HTTP services. The repository's [local Docker workflow](../../tests/product/local-postgres-workflow.mjs) exercises the native authority and managed PostgreSQL path.

## Authority rules

Configure an authenticated local Veraxiv endpoint and a credential callback. The server resolves identity and tenant, applies delegation and deterministic policy, checks required human approval, and rechecks authority at execution. A client response or model signal is never permission. Mutation failures are not automatically replayed.

Use `client.actions.normalizePostgres(input)` to stage bounded SQL for the included local PostgreSQL target, then follow the normal proposal, evaluation, review, execution, and receipt flow. Normalization grants no execution authority. See [SDK and agent integration](../../docs/02-sdk-and-agent-integration.md) and the [local database walkthrough](../../docs/tutorials/local-managed-database.md).

For purpose-bound application data, `normalizeApplicationSecret` creates a proposal and `readSecret` performs a one-time read after native authorization. The source is disabled by default. Clear returned bytes after use; never log or serialize them. See [application secret read](../../docs/runbooks/application-secret-read.md).
