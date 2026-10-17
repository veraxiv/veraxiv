# Local execution receipt worker

`veraxiv-receipt-worker` drains the S11/S07 tenant-scoped execution receipt
outbox. It is a distinct process from the runner and provider sidecars. It reads
terminal action/decision/admission rows through the `vrx_receipt_runtime` DB
role, constructs the receipt from those persisted values, signs only
`execution-receipt` envelopes, and sends the canonical signed envelope to the
configured private `veraxiv-logd` Unix socket.

## Build and configuration

```sh
cargo build --manifest-path enforcement/execution/Cargo.toml --offline --locked --bin veraxiv-receipt-worker
cargo build --manifest-path enforcement/transparency-log/Cargo.toml --offline --locked --bin veraxiv-logd
```

The one-shot worker accepts one owner-only JSON config path. The config and
seed files must be regular files owned by the service UID and mode `0600` or
stricter; the seed is exactly 32 raw Ed25519 bytes. Use different receipt and
checkpoint keys. The log socket must be owned by the same trusted service UID
and have no group/other permissions.

Configuration fields:

```json
{
  "runtime_dsn": "host=/private/postgres user=receipt-worker dbname=veraxiv",
  "tenant_id": "tenant-a",
  "issuer": "veraxiv-local-receipts",
  "key_id": "receipt-key-2026-01",
  "seed_file": "/private/keys/receipt.seed",
  "not_before": "2026-01-01T00:00:00.000Z",
  "not_after": "2027-01-01T00:00:00.000Z",
  "log_socket_path": "/private/veraxiv/logd.sock",
  "log_id": "local-transparency-log",
  "checkpoint_issuer": "veraxiv-local-log",
  "checkpoint_key_id": "checkpoint-key-2026-01",
  "checkpoint_public_key_hex": "<64 lowercase hex characters>",
  "checkpoint_not_before": "2026-01-01T00:00:00.000Z",
  "checkpoint_not_after": "2027-01-01T00:00:00.000Z",
  "max_batch": 32
}
```

The DB login must be explicitly granted membership in `vrx_receipt_runtime`;
the worker issues `SET ROLE` and then sets transaction-local tenant scope.
That role has column-limited reads for the action/admission snapshot and can
only advance receipt lifecycle columns on the forced-RLS outbox. Do not run the
worker with a superuser in deployments. A superuser DSN is used only by the
disposable acceptance fixture.

Run one drain pass with:

```sh
./enforcement/execution/target/debug/veraxiv-receipt-worker /private/veraxiv/receipt-worker.json
```

The worker commits `SIGNED`, then `COMMITMENT_PENDING`, before attempting the
log append. An unavailable log leaves exact signed bytes pending for an
idempotent retry. It advances to `COMMITTED` only after matching the receipt
ID/digest and independently verifying the trusted checkpoint signature and
inclusion proof. The process is intentionally one-shot; a local supervisor
may invoke it periodically. No target credentials or target APIs are present.

## Current limits

This is a single-tenant local reference worker with file-backed Ed25519
custody. Production must use the S17 KMS/HSM signer boundary and a trusted
tenant-to-key resolver. The verifier checks the receipt, empty evidence root,
checkpoint, and inclusion proof; action/policy proof disclosure and a signed
execution-result evidence record are not generated here. Approval references
are currently empty because the execution admission record does not yet retain
an approval-ref projection. The worker does not update the separate control
plane action-proposal state table. Those limitations must remain visible in
the UI and release claims.
