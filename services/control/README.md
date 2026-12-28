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
