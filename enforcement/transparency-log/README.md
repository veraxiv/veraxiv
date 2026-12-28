# Veraxiv transparency log service

`veraxiv-logd` exposes the S11 append operation on one private Unix socket for
one configured tenant/log. The tenant is fixed in the service's owner-only
configuration and is never accepted from a request. The process verifies the
receipt schema and signature against its independently configured tenant
receipt-key history, then returns the signed checkpoint and Merkle inclusion
and consistency proofs.

## Build and run

Build with the repository-pinned Rust toolchain:

```sh
cargo build --manifest-path enforcement/transparency-log/Cargo.toml --offline --locked --bin veraxiv-logd
```

Run `veraxiv-logd /path/to/logd.json`. The config and `checkpoint_seed_file`
must be regular files owned by the service UID with no group/other access; the
seed file is exactly 32 raw Ed25519 seed bytes. The configured socket's parent
directory must be a private directory owned by the same UID. The config holds
the PostgreSQL runtime DSN, tenant/log identity, checkpoint key identity and
validity window, plus trusted Ed25519 execution-receipt public keys and their
validity history. There is intentionally no tenant override in the request.

Example request over the Unix socket:

```http
POST /v1/receipts/append HTTP/1.1
Host: local
Content-Type: application/json
Content-Length: ...
Connection: close

{"receipt":{"payload":{"...":"..."},"signature":"..."}}
```

The response contains `receipt_id`, `receipt_digest`, `tree_size`, `root_hash`,
the signed `checkpoint`, `inclusion`, `consistency`, and
`idempotent_replay`. Reposting the same signed receipt is idempotent; the same
receipt ID with different signed bytes is a conflict. Malformed, wrong-tenant,
untrusted, or schema-invalid receipts are rejected.

This is a local single-tenant service, not the hosted multi-tenant log API. It
does not issue receipts or authenticate a caller's tenant; callers must be
restricted to the trusted internal service UID. S07's separate
`veraxiv-receipt-worker` signs persisted terminal execution snapshots and
appends them to this service, then verifies the returned inclusion proof
before recording `COMMITTED`. External witnesses, gossip, key rotation,
backup/restore qualification and hosted multi-tenant receipt routing remain
unqualified.

## Acceptance

```sh
python3.12 -m unittest tests.product.S11.test_acceptance -v
```

The acceptance suite starts disposable PostgreSQL, launches the actual private
socket service, appends a signed receipt, verifies the checkpoint with an
independent trust key, checks same-byte retry, and rejects a request-supplied
tenant claim. No external provider or production target is contacted.
