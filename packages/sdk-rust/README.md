# Veraxiv Rust SDK

This unpublished development crate is a client for the Veraxiv API. It supports action lifecycle requests and local PostgreSQL normalization. The SDK validates transport contracts; it does not establish identity, apply policy, approve actions, or grant execution authority.

The crate uses Rust edition 2024 and pinned Cargo dependencies. It is a local source dependency, not a crates.io release or an offline dependency cache.

## Build and check

```sh
cargo test --locked --manifest-path packages/sdk-rust/Cargo.toml --test client
```

The tests use synthetic contracts and loopback HTTP services. The repository's [local PostgreSQL acceptance scenario](../../tests/product/local-postgres-workflow.mjs) exercises the separate native authority and managed target path.

## Use the client

Configure an authenticated Veraxiv endpoint and credential callback. Server-side identity, tenant, delegation, deterministic policy, required human approval, managed execution, reconciliation, and receipts remain authoritative. `normalize_postgres` stages bounded SQL and returns a proposal; it does not authorize the action. See the [SDK integration guide](../../docs/02-sdk-and-agent-integration.md) and [local managed database walkthrough](../../docs/tutorials/local-managed-database.md).

The crate also contains methods for purpose-bound application-data reads. Their native source path is disabled by default, and the local launcher has no operator setup flow for it. Read the [application-data status and boundary](../../docs/runbooks/application-secret-read.md) before using those methods.
