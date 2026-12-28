# Veraxiv control-plane policy lifecycle

`src/policy-lifecycle.ts` provides the policy draft → OPA test → historical simulation → independent review → signed publish → canary → active workflow. `src/server.ts` exposes that workflow over HTTP and requires an injected `ControlAuthenticator` on every route. The HTTP body never determines tenant, principal, or roles. Responses do not expose policy source or signed bytes; the digest-pinned distribution route returns the exact immutable bundle and activation envelope.

## Local conformance

The runtime compiler requires an operator-configured OPA binary whose exact version matches the draft metadata. The acceptance suite uses the repository-pinned `.tools/opa/opa` 1.12.2. Run:

```sh
npm ci --offline --ignore-scripts --no-audit --no-fund
npm test
```

## Composition boundary and limitations

`PostgresPolicyStore` and `migrations/001_policy_lifecycle.sql` provide durable storage: forced tenant RLS, immutable-history triggers, and transactional activation-generation compare-and-swap. Each operation uses one checked-out client, a transaction-local `veraxiv.tenant_id`, and parameterized query values. `InMemoryPolicyStore` remains a unit-test adapter.

This package does not provide the trusted identity provider, server-side organization/role registry, or production signer. `TrustedControlContext` must come only from verified host middleware. `RustLocalPolicySigner` invokes the existing Rust `LocalSigner` and is limited to local/sandbox Ed25519 keys: its config must be an owner-only regular file, bundle and activation use separate key IDs and seeds, and the CLI fails closed on invalid schema, tenant/key mismatch, insecure permissions, or key reuse. Use temporary/local test keys only; do not use this file-backed adapter in production. KMS/HSM integration belongs to S17. The test-only signer in unit tests is not cryptographic. No runtime entrypoint is provided until human authentication, authoritative historical-case ingestion, provider/fleet configuration, rollout health/rollback controller, evidence indexing, telemetry, and independent reviews are complete.

Policy decisions and managed execution remain exclusively in the Rust enforcement boundary. A signed policy activation does not itself make a policy decision or authorize side effects.

PostgreSQL driver references: [node-postgres parameterized queries](https://node-postgres.com/features/queries) and [pool transactions](https://node-postgres.com/apis/pool). Tenant scope is bound locally in each transaction and enforced again by database RLS.

## Optional durable telemetry

The local Control runtime can optionally capture sanitized `action.proposed` ledger events and deliver them as OTLP/HTTP logs. Configure all three operator-owned settings `VERAXIV_DURABLE_TELEMETRY_DATABASE_URL`, `VERAXIV_DURABLE_TELEMETRY_TENANT`, and `VERAXIV_DURABLE_TELEMETRY_OTLP_ENDPOINT`; partial configuration refuses startup. Apply migration 123 and provision `vrx_telemetry_runtime` as a dedicated login; the worker requires that exact current database role. No credential values belong in source or logs. The worker checks its database role, binds one configured tenant and destination, and starts only after Control listens. HTTPS is required except for numeric loopback in the local sandbox. Database TLS follows Control's existing configuration.

Capture and delivery are asynchronous operational telemetry, not an authorization decision, a receipt or protected audit. The worker preserves a source marker to avoid replay after terminal-record retention, applies per-tenant backpressure, retries transient failures with bounded backoff and can duplicate a delivery when an acknowledgement is lost. The separate retention role can explicitly prune terminal rows older than 30 days in bounded batches; it is not scheduled by the worker. Uncaptured ledger events remain in their source ledger if the worker is unavailable. Production SIEM interoperability, full runtime lifecycle and independent security qualification remain open; see [T68 implementation notes](../../docs/generated/T68-implementation.md).

The current sender uses OTLP/HTTP **JSON** and does not attach SIEM credentials. Do not configure an endpoint that requires a different wire encoding or an authorization header and assume delivery is supported. For example, Elastic documents protobuf and API-key authentication for its [Elasticsearch OTLP/HTTP endpoint](https://www.elastic.co/docs/manage-data/ingest/otlp-endpoint); direct use of that endpoint is not qualified here. A separately configured collector gateway may provide translation and destination credentials, but its identity, tenant routing, durability and downstream delivery must be qualified for the installation. A receiver's successful response is not evidence that a downstream SIEM stored the record.

The 100,000 retained source-marker limit is a lifetime capture ceiling per tenant, including after outbox retention. Capture stops at that limit; a safe archival or rotation mechanism remains future work.
