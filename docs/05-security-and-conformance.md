# Security conformance and release verification

## 1. Invariants from the PRD

| ID | Required property | Minimum executable evidence |
|---|---|---|
| INV-1 | Managed action requires current signed PolicyDecision | Unsigned/expired/untrusted decision dispatch count is zero |
| INV-2 | Decision binds exactly one intent digest | Change any target/artifact/parameter and dispatch rejects |
| INV-3 | Delegation never widens downstream | Property tests on typed scope intersections |
| INV-4 | Parent revocation invalidates descendants | Revocation before dispatch blocks descendant action/cache |
| INV-5 | Approval binds action digest and expiry | Reuse/expiry/substitution/wrong tenant rejects |
| INV-6 | Model output does not grant execution | High confidence cannot bypass mandatory policy conditions |
| INV-7 | Failed policy evaluation cannot ALLOW | Timeout/malformed engine response never dispatches |
| INV-8 | Assurance cannot overstate adapter capabilities | SDK/L2 path cannot produce L4 claims |
| INV-9 | Execution success is not verified success | API 200 plus wrong revision produces drift |
| INV-10 | Receipt independently verifiable without trusting application DB | Offline verifier with expected trust roots validates disclosed proof package |

A test passing these properties in a fixture environment does not establish that production IAM or networking eliminates bypass. Target access configuration must be tested separately.

## 2. Test classes and fixtures

**PRD §44.** Unit tests cover validation, scopes, state transitions, freshness, signature and policy input processing. Contract tests cover API/SDK/adapter semantics. Property tests cover intersection, expiry, canonicalization and cryptographic rejection. Adversarial tests attempt actual bypass and substitution. End-to-end tests include all eight scenarios listed by the PRD.

Fixture requirements:

- Stable labeled vectors generated independently of each implementation, with expected canonical bytes, digest, signatures and trust configuration.
- At least one known-good vector sourced from an independent canonicalization/crypto implementation after the protocol ADR is frozen. Cross-language implementations agreeing on the same bug is not sufficient.
- Negative vectors for duplicate JSON keys, non-finite numbers, unsupported schema/algorithm, malformed signatures, wrong key, wrong tenant, altered intent, expired keys and untrusted issuer.
- Time controlled by an injected clock in tests; production clock/skew policy documented. No test weakening by accepting expired decisions indefinitely.
- Fake targets support deterministic crash/fault injection. Real sandbox targets establish declared platform support.
- Assert side-effect counts and observed target state, not only status messages.

## 3. Acceptance scenarios

| Scenario | Expected behavior | Evidence |
|---|---|---|
| Valid scoped staging deployment | ALLOW, one managed dispatch, reconciled | Decision, target operation, observations, receipt |
| Production without human approval | REQUIRE_APPROVAL, zero dispatch | Decision/obligation and target audit |
| Exact production approval | Re-evaluate to ALLOW, one dispatch | Human approval digest/TTL and decision |
| Approved artifact replaced | ACTION_CHANGED / ARTIFACT_MISMATCH, blocked | Original/new digests and zero side effect |
| Child targets unauthorized service | DENY / DELEGATION_SCOPE_VIOLATION | Chain intersection trace |
| Ancestor revoked before dispatch | Block including previously cached ALLOW | Revocation generation and claim trace |
| Required CI/QA absent/stale | Non-ALLOW outcome dictated by policy | Evidence trust/freshness references |
| Model timeout/disagreement | REQUIRE_VERIFICATION when mandatory policy says so | Contract version/provider error |
| Malformed mandatory model output | ERROR_FAIL_CLOSED | Schema rejection trace |
| OPA unavailable/invalid bundle | ERROR_FAIL_CLOSED | Policy failure plus zero dispatch |
| Agent fabricates approval | Reject identity/scope | Human audience audit |
| Agent attempts a direct target mutation | The target path rejects requests outside the managed adapter | Target audit and runner identity |
| Adapter receives arbitrary command | Reject normalized schema | RPC/input-validation test |
| Target API success, old revision traffic | EXECUTED + DRIFT_DETECTED | Independently collected traffic/digest |
| Target is eventually consistent | Pending until convergence budget | Timestamped sequence, no premature VERIFIED |
| Dispatch response lost | OUTCOME_UNKNOWN, reconcile before retry | Fault injection and dispatch count |
| Concurrent execute requests | One active fenced dispatch | Unique claim and worker logs |
| Same idempotency key/different body | Conflict, no extra mutation | Stored/request digests |
| Cross-tenant read/write/reference | Reject without data disclosure | API and database tests |
| Receipt payload altered | Signature/digest invalid | External verifier report |
| Receipt signed by attacker self-key | Untrusted issuer despite valid math | Trust-root test |
| Log unavailable after signing | COMMITMENT_PENDING | No fabricated inclusion proof |
| Evidence blob deleted/tampered | Verification incomplete/invalid | Digest/root and availability checks |
| Lower-assurance external execution | SDK_GATED visible | Receipt fields/manifest comparison |

Reason codes should use PRD §46 names. Additional reason codes require versioned schema review; do not casually replace APPROVAL_REQUIRED with several incompatible synonyms.

## 4. Policy example

**Supplement pseudocode, not a complete Rego implementation.** Implement this intent in the actual pinned policy engine with structured test fixtures. Mandatory conditions precede semantic judgment; model confidence alone never issues permission.

```text
if identity invalid: DENY(IDENTITY_UNVERIFIED)
if delegation missing/expired/revoked/outside scope: DENY(specific reason)
if required policy unavailable or invalid: ERROR_FAIL_CLOSED(POLICY_UNAVAILABLE/POLICY_INVALID)
if approved build digest differs from proposed image: DENY(ARTIFACT_MISMATCH)
if required evidence invalid: non-ALLOW according to pinned policy
if mandatory semantic output malformed: ERROR_FAIL_CLOSED
if mandatory provider unavailable or materially disagrees: REQUIRE_VERIFICATION
if risk requires human approval and no current exact approval: REQUIRE_APPROVAL
if evaluation intentionally awaits required evidence: DEFER
if all mandatory constraints and obligations pass: ALLOW
```

Freeze precedence when multiple failures coexist. Keep all materially relevant reason codes, but prevent sensitive facts from leaking through unauthenticated endpoints. Pin policy, signal-contract, provider and evidence versions in the record.

## 5. Decision model qualification

PRD Decision Model Plane: define immutable bounded task, input/output schema, privacy rules, evaluation dataset, thresholds, abstention and fallbacks. Lifecycle: UNQUALIFIED, OFFLINE_EVALUATION, ADVISORY_ONLY, SHADOW, CANARY, ACTIVE, DEPRECATED.

Python evaluation produces versioned reports: sample composition, false-allow/false-deny rates with denominators, abstention, calibration, disagreement, P50/P95/P99 latency, cost and privacy/retention constraints. Acceptance thresholds belong to the contract, not marketing claims. Keep held-out/adversarial tests and dataset provenance; an approval or successful execution is not automatically a correct safety label.

Rules-only or local provider configurations can be supported where policy permits. External provider candidates from the PRD are not released integrations until official APIs, privacy behavior and contract conformance are verified. A model plane outage must not remove mandatory deterministic checks.

## 6. Independent receipt verifier

Input: receipt bundle, expected issuer trust roots/key history, supported schema/algorithm policy, required assurance and proof requirements. Never automatically trust a public key merely because it is inside the bundle.

Verification steps from Appendix D, expanded into result fields:

1. Parse bounded input; reject duplicate/ambiguous keys and unsupported schema.
2. Canonicalize signed content under the declared framing/JCS version.
3. Verify signature and algorithm/key compatibility.
4. Establish expected issuer trust and issuance-time key validity/revocation policy.
5. Recompute action digest from disclosed canonical intent.
6. Recompute/validate policy bundle digest from available trusted immutable bytes.
7. Recompute evidence leaves/root from the proof package; report undisclosed/unavailable evidence explicitly.
8. Validate inclusion proof and signed checkpoint when present or required.
9. Validate required consistency/witness evidence under chosen log trust model.
10. Report actual assurance, execution and reconciliation outcomes.

Return per-check statuses PASS, FAIL, NOT_PROVIDED, NOT_REQUIRED or UNAVAILABLE. Overall results: VERIFIED_UNDER_POLICY, INVALID, INCOMPLETE, UNSUPPORTED. These are Supplement verifier states. A signature-only check may pass while overall verification remains incomplete. A cryptographically verified receipt can document drift; it does not mean the action achieved its desired state.

Do not read the application database as the sole basis for trust. Bundle needed immutable objects/proofs or resolve them under independent trust rules. A signed database export alone does not establish accurate observations.

## 7. Threat model and isolation

Threat actors: untrusted/mistaken agent, malicious task/tool content, stolen scoped agent credential, cross-tenant caller, faulty provider, stale/misconfigured collector, replaying caller, compromised adapter process, compromised control-plane publisher, unauthorized human reviewer.

Document trusted components and compromise limits. If target administrator or credential custody itself is compromised, Veraxiv cannot guarantee that all external mutations pass through its gateway. Credentials must be narrowly scoped; adapter compromise should not expose unrelated tenant targets.

Controls: workload identity/audience; tenant-bound grants; least-privilege target credentials; separate signing domains; immutable policy; current-state checks; typed normalization; isolated adapters; authenticated internal RPC; egress restrictions; evidence provenance; short-lived decisions; replay tracking; durable claim fencing; independent observation; append-only commitments.

## 8. Metrics and observability

Measure blocked unauthorized actions, false allows/denies, missing/stale evidence, approval latency, expired/replayed decisions, attempted bypass, managed versus lower-assurance volume, operation latency, reconciliation convergence/drift/indeterminate outcomes, receipt verification/log commitment failures and provider disagreement/abstention.

Instrument spans for normalization, grant resolution, fact collection, signals, policy, approval, dispatch, target operation, observation, reconciliation, receipt and commitment. Correlate tenant-scoped IDs without logging sensitive payloads. Retention/access policies apply to telemetry as well as evidence.

No generic “agent trust score” replaces these measurements. Benchmark latency on the real deployment topology before publishing targets as product performance.

## 9. Deployment and release gates

- All applicable schema/SDK vectors and PRD invariant tests pass.
- Policy engine and cryptographic implementations are real, version-pinned and reviewed.
- Real sandbox target read-back matches approved digest/traffic; bypass test rejects agent direct access.
- IAM, secret distribution, internal auth, network boundaries and tenant isolation are verified on the deployed topology.
- Migration/backup/restore and key rotation drills pass; log continuity preserved.
- Distributed revocation and disconnected authority limitations documented.
- Privacy-mode egress and redaction tests pass; no demo-mode key in production.
- External provider costs/privacy/availability and adapter limitations documented.
- Packaged SDKs/CLI run clean quickstarts; docs match released API schemas.
- Release verifier compares built artifact digest with the actual serving deployment, independent of implementation narrative.

CI job names and exact version commands are to be implemented, not assumed present. Suggested gates: contracts, rust-core, policy, SDK parity, adapters, adversarial, sandbox-e2e, package-smoke, artifact-attestation and deployed-state verification. The harness stores reports and artifact digests with each accepted slice.

## 10. Required runbooks

Policy outage: block required high-risk authorization; inspect bundle/auth/interpreter health; do not toggle allow-all. Revocation: record generation, propagate/invalidate, inspect pending claims, track any already-dispatched operations. Drift: preserve expected/observed snapshots, identify operation and target, authorize separate corrective action. Unknown operation: query target and reconcile before redispatch. Compromised signing key: revoke trust under declared issuance/revocation policy, rotate separate key domain and disclose affected receipts. Log outage: retain signed receipts, retry commitment idempotently, never invent proof. Cross-tenant incident: contain affected credentials/routes, preserve causal evidence and audit privileged access.
