# Veraxiv T01 cryptographic primitives

Rust implements bounded duplicate-aware JSON, RFC8785 JCS, SHA256 framing,
Ed25519 by default and explicitly enabled P256 fixed-width low-S signatures.
Signing/verifying select the local catalog internally; callers cannot substitute
a validator. Results are cryptographic facts with no execution capability.

Use T00's pinned installed toolchain:

```sh
export PATH="$PWD/.tools/cargo/bin:$PATH"
export RUSTUP_HOME="$PWD/.tools/rustup" CARGO_HOME="$PWD/.tools/cargo"
cargo test --locked --offline --manifest-path enforcement/crypto/Cargo.toml
cargo clippy --locked --offline --manifest-path enforcement/crypto/Cargo.toml --all-targets -- -D warnings
printf '%s' '{"z":-0.0,"a":1}' | cargo run --locked --offline --quiet --manifest-path enforcement/crypto/Cargo.toml --bin veraxiv-canonical
```

`veraxiv-canonical [kind]` emits exact canonical bytes or a domain digest.
`veraxiv-validate <catalog-name>` emits canonical bytes after catalog validation.
`veraxiv-roundtrip <catalog-name>` additionally constructs the generated model
and revalidates serialization. These bounded subprocess interfaces require no
persistent service and return sanitized failures without input data.

`LocalSigner` requires explicit host-owned key material, purpose-scoped trusted
configuration and trusted time. No key is loaded from fixtures or defaults.
`verify_envelope` requires expected kind/tenant and independent key history.
`veraxiv-verify <operator-trust-config.json>` exposes the same offline signature
facts; its trust file is separate from stdin and must be operator-owned. It does
not read application state or interpret embedded key disclosures as trust roots.
The config has expected_kind, trusted_tenant, p256_enabled and keys; each key has
tenant_id, issuer, kind, key_id, algorithm, canonical base64url public_key,
not_before/not_after, optional retired_at/invalid_from and entire_history_invalid.

Historical verification survives routine rotation for issuance strictly before
retired_at. Issuance at or after retired_at or invalid_from rejects, including
signatures from external signers. Optional cutoffs must lie within the key
interval [not_before, not_after); malformed histories reject.
It does not establish present grant validity, replay eligibility, safe policy,
evidence roots, inclusion proofs or complete Appendix D verification. T07 owns
full receipt verification; T11 owns atomic admission.

`telemetry::InstrumentedCrypto` wraps canonicalize/sign/verify with allowlisted
OTLP/JSON spans, structured logs, delta counters and fixed-bucket histograms.
Supply a deadline-bounded `Exporter`; host transport, collector, tenant access
and retention configuration are separate. Correlation comes from authenticated
host context, never parsed payloads. Export failures preserve crypto outcomes.
No secret, signature, payload or high-cardinality identifier is a metric label.
Acceptance validates real file-exporter subprocess output; collector/network
availability is not claimed. See the T01 implementation note and ADR-03.
