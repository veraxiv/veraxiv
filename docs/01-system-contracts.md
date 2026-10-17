# System contracts and API behavior

**How to read this document:** PRD language records the product contract; sections marked Supplement provide proposed schema and implementation detail. This document is not a statement that every listed endpoint or configuration flow is available in the packaged local product. Use [Capabilities and qualification](CAPABILITIES.md) for the actual local status and runnable scope.

## 1. Product boundary

**PRD §22–23, §38, §45.** Veraxiv authenticates an actor, checks its delegated authority for an exact intent, evaluates deterministic policy and optional bounded semantic signals, controls managed execution, reconciles target state, and issues evidence. The SDK is a client. The Rust enforcement plane owns authorization and the protected side-effect boundary. TypeScript operates control workflows; Go supplies integrations/collectors; Python evaluates models offline.

Two workflows must stay distinct:

- **Build Veraxiv:** implement the gateways, policy/delegation logic, SDKs, adapters, control plane and verifier using the work slices.
- **Use Veraxiv:** configure a protected action and call it from an application or agent tool. Do not insert calls into unrelated generated application functions.

For Codex/Claude engineering work, the deployment tool is protected. Editing files and compiling can remain normal development operations. For an application that itself contains an agent, protect its consequential application tool calls separately.

## 2. Authority ownership

| Data or operation | Authoritative owner | Caller may supply |
|---|---|---|
| Tenant/principal/agent instance | Authenticator + identity registry | Identifier hint; never proof of identity |
| Delegation | Verified grant issuer and current revocation state | Signed grant chain references/token |
| Proposed change | Immutable normalized intent store | Requested target, parameters, task/artifact references |
| CI/QA facts | Configured collectors and evidence registry | References to runs; not fabricated pass flags |
| Model signal | Qualified provider + contract record | Context references under processing policy |
| PolicyDecision | Trusted evaluator/signing authority | Evaluation request |
| Approval | Authenticated authorized reviewer + approval service | Review request, exact digest |
| Execution | Managed adapter dispatch service | Action ID or constrained execution reference |
| Target state | Independent target observer | Neither “done” nor agent assertions establish it |
| Receipt validity | External verifier with expected trust roots | Receipt bundle and disclosed evidence |

Treat task text, PR descriptions, provider outputs and target/tool responses as untrusted data. They cannot edit policies, expand scope, select arbitrary credentials, or create approval authority.

## 3. Canonical types

**Supplement: freeze these field names in ADRs and JSON Schema.** The following required semantics come from the PRD; detailed field names are a recommended contract.

### 3.1 ActionIntent

Fields: schema_version; tenant_id; organization_id; principal_id; agent_id; agent_instance_id; delegation_chain; action_type; resource; parameters; task_refs; artifact_refs; context_refs; idempotency_key; created_at; expires_at.

- `resource` is a typed target descriptor for an explicitly supported integration. The local distribution demonstrates this boundary with a disposable PostgreSQL target. A free-form shell command is not a typed action.
- `parameters` contains the exact mutation, including immutable image digest and traffic allocation. Mutable tags such as latest are rejected by the first production adapter.
- Bind all security-relevant fields in the action digest. Exclude transport headers and output signatures using an explicitly versioned signed-content schema.
- The authenticated tenant and actor must match body claims. Refuse contradictions; do not silently act on another principal's behalf.
- Identity remains distinct from the execution instance. Record both.
- Unknown fields must either fail schema validation or appear in an explicitly bounded extension map. Never ignore a field that another component interprets as authorization-relevant.
- No caller edits a stored intent. Changed parameters produce a new action, digest, evaluation and approval.

### 3.2 DelegationGrant

Required semantics: issuer, subject, tenant, parent references, allowed action/resource/task/environment scope, issuance/expiry, maximum uses/depth, redelegation permission, unique grant ID, signature algorithm/key ID and revocation state.

Compute effective authority as intersection of principal authority, every ancestor grant and applicable agent policy. Validate cycles, parent linkage, signatures, issuer permissions, expiry, depth, usage and redelegation limits. Resource scope containment must be typed; do not implement security matching with naive string prefixes or unrestricted regular expressions.

Revoke the ancestor and invalidate descendant authorizations and cache entries. A signed unexpired grant is insufficient when it has been revoked.

### 3.3 EvidenceRecord

Fields: evidence_id, tenant_id, type, source_id, trust_class, collected_at, observed_at, expires_at, content_digest, collector_identity, signature metadata if applicable, immutable object reference, related action/task/artifact IDs.

Trust classes: first_party_observed, third_party_signed, third_party_unsigned, agent_asserted, human_asserted. Policy selects acceptable classes and freshness for each fact. Uploading signed-looking JSON does not establish trust in its issuer.

The evidence root commits referenced evidence leaves using a specified construction. Merkle tree leaf framing, ordering, duplicate handling and empty-root semantics must be frozen; they are not determined simply by choosing SHA-256.

### 3.4 PolicyDecision

Fields: decision_id, action_id, action_digest, tenant_id, policy_bundle_digest, delegation_state_digest, evidence_root, optional signal references, outcome, reason_codes, required_obligations, risk_tier, issued_at, expires_at, nonce, issuer, signing_key_id, algorithm, signature.

Outcomes: ALLOW, DENY, REQUIRE_APPROVAL, REQUIRE_VERIFICATION, DEFER, ERROR_FAIL_CLOSED.

Only ALLOW can be eligible for dispatch. Validate current context even if signature verification succeeds. A client Boolean `allowed` is a convenience projection of the typed outcome; it is not an authorization token.

### 3.5 ApprovalRecord

Fields: approval_id, tenant_id, reviewer_principal_id, action_id, action_digest, decision_context_digest, disposition, approved_at, expires_at, nonce, required authentication/step-up evidence, signer/key metadata.

Validate reviewer role/scope and separation of duties. Approvals for one artifact, action or tenant do not authorize another. Rejection is preserved. Approving does not directly invoke the adapter; it triggers re-evaluation and a new signed decision.

### 3.6 ExecutionRecord

Fields: execution_id, action_id, tenant_id, action_digest, decision_id/digest, adapter_id/version, capability declaration, execution_claim_id, idempotency_key, pre_state_ref/digest, target_operation_id, timestamps, dispatch status, raw result evidence reference, post_state_ref/digest, reconciliation result and reason codes.

Keep authorization outcome separate from execution status and observed reconciliation. A target HTTP 200 cannot set reconciliation to VERIFIED.

### 3.7 ExecutionReceipt

Signed content binds identity and instance, intent/digest, delegation/digest, policy bundle/digest, decision, approvals, evidence root, adapter capability, execution result, observations, reconciliation, issuer/key and issuance time. Optional proof package includes evidence disclosures, policy bundle or independently resolvable immutable references, key history, inclusion proof and signed log checkpoint.

Signature algorithms and exact framing must be explicit. PRD recommends Ed25519, allows P-256, and specifies JCS plus SHA-256. The browser website's P-256 byte-signing demo is not this full protocol.

## 4. HTTP API

**PRD §23 defines these paths.** Request/response/error envelopes below are Supplement choices requiring OpenAPI freeze.

| Method/path | Behavior | Authorization |
|---|---|---|
| POST /v1/actions | Authenticate, normalize, persist immutable proposal | Propose within caller identity scope |
| POST /v1/actions/{id}/evaluate | Gather required facts; evaluate pinned contracts and policy | Tenant/action access; no dispatch |
| GET /v1/actions/{id}/decision | Retrieve latest decision and validity context | Tenant/action access |
| POST /v1/actions/{id}/approvals | Record exact human disposition; re-evaluate when needed | Human reviewer role and scope |
| POST /v1/actions/{id}/execute | Validate and claim execution; dispatch managed adapter | Executing workload; valid signed ALLOW |
| POST /v1/actions/{id}/execution | Record application-controlled execution | Bound application; lower assurance |
| POST /v1/receipts/verify | Verify supplied bundle under configured trust policy | Verification access; no target mutation |

**Supplement additional paths:** GET /v1/actions/{id}; GET /v1/actions/{id}/receipt; GET /v1/actions/{id}/events; GET /v1/policies/{digest}; GET /v1/keys/{issuer}/{key_id}; administrative grants/revocations and policy rollout APIs. Freeze route names and visibility before generating clients. Do not assume these supplemental endpoints exist in the original PRD.

Use `Authorization: Bearer <workload credential>` for requests as a proposed transport. Production issuer/audience validation is mandatory. Human console auth is a different audience and cannot be impersonated by a workload token.

### 4.1 Status and error envelopes

Recommended: 201 for created action; 202 for scheduled asynchronous evaluation/execution; 200 for a returned business decision; 400 schema invalid; 401 unauthenticated; 403 endpoint/tenant access denied; 404 absent/inaccessible record according to a consistent disclosure policy; 409 idempotency conflict/state/precondition conflict; 429 rate limited; 503 required infrastructure unavailable.

Policy DENY is a domain decision, not necessarily HTTP 403. Transport failure never becomes ALLOW. Use `{error:{code,message,request_id,retryable}}` without secrets. The SDK must preserve reason codes instead of parsing text.

Proposed evaluation returns `{action_id,evaluation_id,state}`; GET decision returns `{action_id,decision,state,required_obligations}` with decision containing the signed typed envelope. Initially pending evaluation is explicit; it is not an absent decision treated as permission.

### 4.2 Idempotency

The scope is tenant + principal/workload + operation + idempotency key. Store canonical request digest with the key. Same key and same request returns the original action/result; same key and different digest returns 409. Use separate proposal and execution semantics. Tenant A cannot collide with Tenant B's key.

Mutation retries are permitted only when the server or target can prove idempotent behavior. Generic HTTP client retries on POST /execute are forbidden. See chapter 03 for unknown outcomes.

### 4.3 Pagination and events

Supplement: bounded cursor pagination for actions/evidence and stable event IDs for SSE reconnect. Every event includes tenant, action, monotonic action version, event type and timestamp. Disconnect does not cancel a dispatched target mutation. SDK wait methods have deadlines, abort signals and explicit timeout outcomes; timeout is not completion.

## 5. State machine

PRD states include normalization, evaluation, denial, required verification, waiting approval, approval denied/approved, authorized, execution, execution failure, reconciliation, verified/drift, and receipted.

Supplement separates three axes to avoid ambiguous terminal states:

- Authorization: EVALUATING, DENY, REQUIRE_APPROVAL, REQUIRE_VERIFICATION, DEFER, ERROR_FAIL_CLOSED, ALLOW.
- Execution: NOT_STARTED, CLAIMED, DISPATCHING, IN_PROGRESS, EXECUTED, EXECUTION_FAILED, OUTCOME_UNKNOWN.
- Reconciliation: NOT_STARTED, IN_PROGRESS, VERIFIED, DRIFT_DETECTED, RECONCILIATION_FAILED, INDETERMINATE.

Receipt status: NOT_ISSUED, SIGNED, COMMITMENT_PENDING, COMMITTED. OUTCOME_UNKNOWN and INDETERMINATE are Supplement refinements and must be included in schemas/ADRs before implementation. They must never be mapped to VERIFIED.

Every transition has a current-version precondition. Append state events with a transactional outbox. Publish after commit; repeated events are idempotently consumed. Rejected transitions preserve diagnostic evidence.

## 6. Persistence and tenant isolation

PRD suggests PostgreSQL for authoritative relational state, immutable object storage for evidence, append-only transparency commitments, optional non-authoritative Redis-compatible cache.

Supplement database design:

- Tables: tenants, identities, agent_instances, grants, grant_edges, revocations, actions, evaluations, decisions, evidence, action_evidence, approvals, execution_claims, executions, observations, receipts, policy_bundles, contracts, provider_configs, outbox_events and idempotency_records.
- Every security-relevant object carries tenant_id; composite foreign keys include it. A relationship cannot reference another tenant's record.
- Unique tenant/operation/idempotency constraints; one active managed dispatch claim per action; immutable action and published policy rows.
- Use an append-only event ledger, not mutable logs as sole evidence. RLS and application authorization provide defense in depth; privileged migration/admin connections need separate controls.
- Evidence blobs are content-addressed/immutable, encrypted under tenant policy, and accessible only through authorized references. Retention deletion must disclose unavailable evidence; never pretend a digest alone supplies the missing bytes.
- Caches key tenant, intent digest, policy digest, delegation generation, evidence version/freshness and contract/provider version. Cache lifetime cannot exceed any dependency's expiry. Revocation must invalidate or render entries unusable through generation checks.
- Backups and restore tests must preserve tenant isolation, key references and log continuity. A database rollback cannot silently erase already published log commitments.
