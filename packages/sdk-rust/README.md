# Veraxiv Rust SDK

This unpublished Rust client is part of the self-hosted local Veraxiv edition. It supports action lifecycle requests, local PostgreSQL normalization, and purpose-bound application-secret reads when a local source is explicitly enabled. It does not install target adapters or grant authority.

The crate uses Rust edition 2024 and its pinned Cargo dependencies. It is a local source dependency, not a crates.io release or an offline dependency cache.

## Build and test

```sh
cargo test --locked --manifest-path packages/sdk-rust/Cargo.toml --test client
```

The tests use synthetic contracts and loopback HTTP services. The repository's [local Docker workflow](../../tests/product/local-postgres-workflow.mjs) checks the native authority and managed PostgreSQL path.

## Use the client

Configure an authenticated Veraxiv endpoint and a credential callback. The server remains authoritative for identity, tenant, delegation, deterministic policy, required human approval, managed execution, reconciliation, and receipts. `normalize_postgres` stages the exact SQL and returns a proposal; it does not authorize the action. See the [local managed database walkthrough](../../docs/tutorials/local-managed-database.md).

Purpose-bound application-secret reads require an explicitly configured and enabled local source. The source is disabled by default. Read secret values once, clear them after use, and never log or serialize them. See the [application secret read runbook](../../docs/runbooks/application-secret-read.md).
