# Managed execution and adapter implementation

## 1. What managed means

**PRD §22.1–22.4, §25, §37, §45.** The runtime owns the protected mutation path and executes the stored authorized action using credentials unavailable to the agent. Managed execution with reconciliation also independently reads target state and compares it with approved intent.

Adapter capability levels: L0 OBSERVE_ONLY; L1 ADVISORY; L2 PRE_EXECUTION_GATE; L3 MANAGED_EXECUTION; L4 MANAGED_EXECUTION_WITH_RECONCILIATION. SDK_GATED is an explicit application-controlled path and bypass caveat. Capability declarations must reflect tested behavior. Observing only an API success response cannot establish L4.

## 2. Trusted deployment dispatch

**Supplement algorithm**, implementing PRD invariants:

1. Authenticate workload and derive tenant/agent instance. Check execute permission on the action.
2. Load immutable normalized intent by tenant/action ID. Reject caller-supplied replacement parameters.
3. Load current signed decision, pinned policy bundle, dependencies and exact human approval if required.
4. Verify signature with expected issuer/key and validate issuance/expiry, tenant, actor, action digest, policy digest, delegation digest, evidence root and obligations.
5. Resolve current grant/agent revocation state. Check expiry, parent intersection and use budget. Reject stale cached authorization.
6. Observe pre-state required by policy and adapter; compare decision preconditions. Stale evidence, changed target version or changed artifact requires re-evaluation rather than silently retaining ALLOW.
7. Atomically reserve use counts and obtain one fenced execution claim bound to action digest, decision and dispatch generation. Enforce idempotency and current state/version.
8. Recheck expiry/current required state at the dispatch boundary. Send constrained dispatch to isolated managed adapter using internal workload identity.
9. Adapter verifies the execution authorization/audience, capability and exact normalized request. It loads only the configured credential handle for that tenant/target.
10. Execute with supported conditional mutation and target idempotency/operation identifier. Record dispatch evidence durably.
11. Read post-state with the observer until the bounded convergence deadline. Compare desired artifact and traffic, not response prose.
12. Persist separate execution and reconciliation outcomes. Sign receipt, enqueue log commitment, publish events through outbox.

Do not hold a database transaction open across a long external deployment call. Use durable claims, state versions/fencing and explicit crash recovery. The execution claim must not be an unrestricted bearer permission the agent can reuse for another target.

## 3. Execution authorization

Supplement signed payload: authorization_id, tenant_id, action_id/digest, decision_id/digest, adapter_id/version, allowed target, precondition digest, nonce, issued_at, expires_at, issuer/key, allowed use count, dispatch generation, audience.

The receiver checks all fields plus current revocation/fencing state according to the selected topology. TLS alone does not bind the exact action. A compromised or stale adapter process must not dispatch a different payload by reusing the same authorization.

The target's own API may not understand Veraxiv signatures. The adapter enforces the signature/claim locally before using its cloud credential. Credential custody, adapter workload identity and isolation therefore belong inside the trust boundary.

## 4. Adapter interface

PRD conceptual operations, expressed as an implementation interface with Supplement context fields:

```typescript
interface ManagedAdapter {
  manifest(): AdapterManifest;
  normalize(request: unknown): Promise<ActionIntent>;
  observeBefore(action: ActionIntent, ctx: ReadContext): Promise<ObservedState>;
  execute(action: ActionIntent, auth: ExecutionAuthorization,
          ctx: DispatchContext): Promise<ExecutionResult>;
  observeAfter(action: ActionIntent, ctx: ReadContext): Promise<ObservedState>;
  reconcile(action: ActionIntent, before: ObservedState,
            after: ObservedState): Promise<ReconciliationResult>;
}
```

Runtime core is Rust; Go integration runners can implement cloud-specific operations through an authenticated constrained RPC boundary. This is a Supplement architecture choice. Rust owns claim/authorization decisions, while the runner enforces constrained dispatch and target credentials. A Go runner that accepts arbitrary commands or caller-selected secrets violates the design even if the Rust front end checks a policy.

### Required manifest fields

Adapter ID/version, supported action schema versions, target resource kinds, normalize/managed/pre/post/reconcile capabilities, auth methods, evidence kinds, retry/idempotency support, conditional-write support, required permissions, timeout/convergence behavior and declared assurance.

Capability negotiation must reject unavailable features rather than downgrade silently. If the workflow requires L4 and the installed adapter provides only L2, evaluation must not issue an L4 authorization.

## 5. Local PostgreSQL demonstration target

The self-hosted distribution includes a disposable PostgreSQL target for demonstrating the managed execution boundary. The local target is configured by the Compose profile and uses local credentials. This repository does not include external customer action-target adapters.

The operator should treat the target as disposable and evaluate the complete authorization, approval, execution, reconciliation, and evidence lifecycle before relying on any action. The current source curation is not qualified as a combined release; see [capabilities and qualification](CAPABILITIES.md).
