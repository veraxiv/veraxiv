# Request PostgreSQL normalization with any SDK

All four SDKs can stage exact SQL through the configured native PostgreSQL normalizer. The result is a proposal, not permission or an executed database change. Tenant, actor and managed database target come from authenticated server context and private configuration.

Prepare the closed input using your current immutable references:

```json
{
  "idempotency_key": "normalize-sql-1",
  "native_request": {"sql": "DELETE FROM app.sessions WHERE id=1"},
  "delegation_chain": [{"id": "grant-1", "digest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}],
  "task_refs": [],
  "artifact_refs": [],
  "context_refs": []
}
```

The SQL and reference above are synthetic examples. Replace them with the exact intended SQL and current registered grant/task/artifact/context references. Empty reference lists in this structural input do not satisfy policy evidence or grant requirements. Do not add connection strings, database credentials, target overrides, claimed tenant or approval.

| SDK | Normalize | Submit the returned proposal |
| --- | --- | --- |
| TypeScript | `await client.actions.normalizePostgres(input)` | `await client.actions.propose(proposal)` |
| Go | `client.NormalizePostgres(ctx, json.RawMessage(raw))` | `client.Propose(ctx, proposal)` |
| Rust | `client.normalize_postgres(input)` with `veraxiv_sdk::models::PostgresNormalizationRequest` | `client.propose(proposal)` |
| Python | `client.actions.normalize_postgres(input)` | `client.actions.propose(proposal)` |

Configure the ordinary SDK endpoint and original workload credential callback first. Each SDK captures/owns the closed input before credential processing, checks the SQL UTF8 limit of16384 bytes and the overall1MiB request limit, then validates the returned proposal against the exact SQL SHA256, idempotency key and ordered immutable references. Caller mutation or a different signed-looking/valid-shaped proposal cannot change those bindings. A lost normalization response is not automatically resent.

The configured native adapter enforces its supported SQL grammar, scope, database identity and encrypted staging boundary. The SDK does not parse arbitrary SQL into permission. Execution still needs current identity/delegation, deterministic policy, original human approval when required, exact one-use native admission and observed-state reconciliation. Jev and other models are optional and cannot grant authority.

The local SDK HTTP cases use actual loopback transport with synthetic protocol replies. They do not qualify database execution, external credentials or provider availability. For the separate native/local scenario and expected outcomes, see [local authority walkthrough](local-authority-walkthrough.md) and SQL custody implementation. Packages are unpublished development artifacts; no registry deployment is implied.
