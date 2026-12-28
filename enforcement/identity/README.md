# Local workload identity authority — T02

The Rust crate contains a strict RS256 verifier, PostgreSQL identity registry,
opaque authenticated context and restricted local service. It never issues ALLOW,
grants, approval, execution tokens or protected target credentials. Host-run database
and service qualification is pending: see docs/generated/T02-implementation.md.

## Build and test

```sh
export CARGO_HOME="$PWD/.tools/cargo" RUSTUP_HOME="$PWD/.tools/rustup"
.tools/cargo/bin/cargo build --offline --locked --manifest-path enforcement/identity/Cargo.toml
python3 harness/gate.py T02
```

The suite generates unique local OpenSSL issuer keys, verifies signatures using
actual Rust code, then initializes an owned private PostgreSQL cluster, starts the
real service, runs identity/replay/revocation/tenant negatives and cleans up. Its
local database trust authentication is restricted to that temporary 0700 directory;
TCP is disabled and host authentication rejected. This is local conformance, not
external provider evidence. The ten standalone signature/parser tests do not establish
registry authentication. No mock database or skipped prerequisite is accepted.

## Explicit operator setup

Apply migrations/001_identity.sql once to an empty dedicated installation with an
offline migration role. It creates non-owner/non-superuser/non-BYPASSRLS runtime
and admin logins, plus separate non-login authority/index owners. Configure their
PostgreSQL peer/password authentication and socket access; never run the service
with migration credentials. Remote PostgreSQL TCP is rejected, and no TLS database
support is claimed. This migration fails on existing names: it is not a reset or
upgrade tool.

Create operator-owned 0600 configuration/JWKS/telemetry files and 0700 socket
parent directories. Run enforcement/identity/target/debug/veraxiv-identity CONFIG.
The complete configuration shape is constructed in tests/product/T02/test_acceptance.py:
workload/admin sockets; exact runtime/admin Unix DSNs; fixed profile ID/configuration;
JWKS path and absolute freshness deadline; newly generated 32-byte base64url replay
key; explicit workload/admin UID allowlists, trust_uids and admin tenant allowlist; explicit
development_local; host clock uncertainty; bounded I/O timeout/connection limit;
and local telemetry path. No default key, issuer, database or admin exists.
Startup validates the issuer/claim policy, host clock uncertainty, absolute trust
freshness deadline and configured public JWKS before opening storage or sockets.
Expired or unsafe deadlines and unsupported key material reject startup; current
database trust and expiry are still rechecked on every authenticated operation.

The replay key must persist identically across workers and restart. Shared database
fingerprinting rejects a different key; live-key rotation is unsupported. Preserve
replay rows and the key during backup/restore. Never clear live tombstones for
capacity recovery. Lossy restore/rollback qualification is pending: do not resume
authentication after a restore that loses the non-reuse boundary.
Only one immutable workload profile per exact issuer may be installed, preventing
issuer-wide replay from being split across different HMAC keys/profile IDs.
Registry timestamps require exact whole seconds; fractional instants reject rather
than round into an earlier not-before boundary.

Unix mode 0600 trusts the local OS host account. Other accounts need an operator-
managed IPC permission layout. development_local=true explicitly permits fixture
clients and both roles under the operator UID; that UID retains operator authority.
This fixture does not isolate a hostile same-UID agent with access to operator
configuration/files. trust_uids is a required explicit subset of admin_uids. An empty list disables
global issuer-trust administration while retaining tenant administration; a missing
list rejects startup. Only installation trust operators should appear in it.
Non-development overlapping workload/admin UID allowlists reject. No general multi-user IPC or production network deployment is qualified.

## Local protocol

Each connection sends one header line, then a generated identity-service-request
JSON object and closes its write half. One bounded JSON response contains status
and data or a sanitized error. Request bytes, I/O and concurrency are bounded.

Workload header: Authorization: Bearer <fresh assertion>. Operation: identity;
body: generated identity-hints. Omitted hints use registry state; contradictions
reject. Every request needs a new issuer-wide jti. Exact issuer/subject/run enrollment
and current dependencies are required. The acting principal is the agent principal,
separate from its human/service owner, persistent agent and ephemeral instance.

Admin header: Admin. Kernel peer UID plus explicit server allowlists authenticate
operator authority. Operations enroll and revoke use closed generated schemas,
CAS, tenant/operator/operation idempotency, audit and outbox. refresh-trust takes an
expected revision and reads only server-owned profile/JWKS configuration, committing
shared trust revision and audit together. Both the router-derived operator and
the library require explicit trust_uids membership; tenant scope conveys no
global issuer authority. Workload endpoint admin calls and admin endpoint identity calls reject before
assertion admission or registry writes.
No token URLs, HTTP JWKS fetch or discovery occurs; arbitrary network requests and
request-triggered refresh are unavailable.

Admin revoke-assertion instead uses an Authorization bearer header plus generated
identity-credential-revocation body (tenant, expected credential version, idempotency
key and optional equality hints). Verify signature and exact enrolled tenant before
persisting digest/expiry metadata, including before first use. Tokens and raw claims
never enter the registry/audit. New jti assertions remain eligible unless a broader
dependency was revoked.

verify-assertion is a separate diagnostic binary taking configuration containing
profile, public jwks and clock_uncertainty, with the raw compact token on stdin.
It runs actual signature/claim verification, but reports authenticated:false and
never queries the registry. Do not use it as endpoint authentication.

## Security boundaries and scope

Authority relations have composite tenant/organization FKs and FORCE RLS. Private
exact-binding/replay indexes expose fixed parameterized SECURITY DEFINER functions
with minimal non-login owners, not tables or general SQL. Runtime cannot administer
trust/enrollment/revocation. Shared profile locks precede tenant locks. Current
projections recheck key digest, trust revision/freshness, tenant generation, credential
and every dependent status in their transaction. Mandatory audit failure rolls back
acceptance; optional local OTLP/JSON exporter loss cannot affect the result. IDs are
correlation attributes, never metric labels. No raw claims, token or subject is logged.

This service exposes its own registry projection only. T11 must compose identity
checks and final admission in one authority transaction; an earlier projection
cannot authorize a later side effect. Grants, policy, approval and managed adapters
remain later tasks. Remote identity RPC, TypeScript management workflows, human SSO,
internal token minting, discovery/JWKS fetch, SPIFFE and vendor federation are unqualified.
Single-use bearer tokens do not eliminate a thief's first-use race. Issuer, trusted
OS host, database administrator and key custody remain trust limits. No UI changes,
production credentials, deployment or publication are included.
