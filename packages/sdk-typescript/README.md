# Veraxiv TypeScript SDK

This is an unpublished development package for the Veraxiv API. It validates request and response shapes, carries a credential supplied by the caller, and provides typed action lifecycle methods. It does not issue identity, approve actions, select a tenant, or grant execution authority.

## Build and check

```sh
npm ci --ignore-scripts
npm run build
npm test
```

The package tests use synthetic contracts and loopback HTTP services. The repository's [local PostgreSQL acceptance scenario](../../tests/product/local-postgres-workflow.mjs) exercises the separate native authority and managed target path.

## Configure and use

Construct the client with the local API endpoint and a credential callback supplied by the workload runtime. Use HTTPS except for loopback development. Do not place a credential in an action body, source file, prompt, or log.

`client.actions.normalizePostgres(input)` stages an exact bounded SQL request for the included local PostgreSQL target. It returns a proposal; it does not authorize or execute it. Continue through the normal proposal, evaluation, required human review, managed execution, reconciliation, and receipt verification flow. See [SDK and agent integration](../../docs/02-sdk-and-agent-integration.md), [normalization](../../docs/tutorials/sdk-postgres-normalization.md), and the [local walkthrough](../../docs/tutorials/local-managed-database.md).

The client also contains purpose-bound application-data methods. The native source path is disabled by default, and the local launcher does not provide an operator setup flow for it. Read the [application-data status and boundary](../../docs/runbooks/application-secret-read.md) before using those methods; the current packaged workflow is the PostgreSQL scenario.

## Authority rules

The server resolves identity and tenant, applies current delegation and deterministic policy, checks required human approval, and rechecks authority before execution. Client responses and model signals are never permission. Mutation failures are not blindly replayed. If the caller can reach a target directly, it can bypass an SDK; protect the target write path at the managed boundary.
