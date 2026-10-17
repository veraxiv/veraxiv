# Architecture and trust boundaries

Veraxiv is an authority boundary for consequential actions proposed by AI agents. A single operator runs the local stack with Docker Compose. The caller submits an intent; the control service derives identity and tenant from authenticated context, resolves delegation and policy, and requests human review when the policy requires it. A managed local adapter performs only the approved action. Reconciliation reads the target's observed state, and evidence services produce a receipt for independent verification.

## Request and authority path

```mermaid
flowchart TD
  A[Agent, SDK, or MCP process] -->|intent plus workload proof| C[Control API]
  C --> I[Local identity and principal registry]
  C --> G[Delegation and revocation state]
  C --> N[Canonical action and immutable digest]
  N --> P[Deterministic policy evaluator]
  P -->|REQUIRE_APPROVAL| H[Authenticated reviewer and fresh MFA]
  H -->|approval evidence| P
  P -->|current signed ALLOW| X[Managed PostgreSQL adapter]
  X --> T[Disposable target database]
  T --> R[Independent target observation]
  R --> E[Receipt worker and evidence log]
  E --> V[Receipt verifier with independent trust roots]
```

The state transitions are intentionally separate:

1. **Proposal:** the normalizer validates a bounded request, stores the canonical action, and returns its digest. Changing a security-relevant field creates a different action.
2. **Evaluation:** identity, grant ancestry, policy, evidence freshness, target preconditions, and required signals are checked. `DENY`, `REQUIRE_APPROVAL`, `REQUIRE_VERIFICATION`, `DEFER`, and failure outcomes are not dispatch permission.
3. **Approval:** an authenticated reviewer approves or denies the exact action digest and decision context. Current role, original issuer proof, freshness, and replay checks are enforced.
4. **Reevaluation:** after required review, the system checks current policy and authority again. Approval is evidence for the decision flow, not a reusable execution token.
5. **Admission and execution:** the Rust enforcement boundary claims a one-use execution admission for the unchanged action and current decision. The managed adapter uses credentials that are not supplied by the agent.
6. **Reconciliation:** a separate observation determines whether target state matches the expected result. An API success or agent statement cannot set the observed state.
7. **Receipt:** the receipt binds the action, decision, approval, execution, observations, and trust metadata. A verifier checks the supplied receipt under separately provided trust roots.

## Components in the local profile

| Component | Responsibility |
|---|---|
| Web app and reverse proxy | Serve the landing page, local documentation, authentication routes, and read-only console over the local endpoints. |
| Local identity provider | Authenticate local human users, issue workload proofs, and maintain principal and session state. |
| Control API | Own authenticated browser/API context, action records, policy lifecycle, evidence references, and bounded request projections. |
| Delegation service | Issue and verify signed narrowing grants and current revocation state. |
| Policy evaluator and gateway | Canonicalize requests, resolve required facts, evaluate deterministic rules, and produce signed decisions. |
| Approval boundary | Check reviewer scope and fresh human proof, bind approval to the action and decision context, and preserve audit evidence. |
| Managed runner and target | Execute the allowed PostgreSQL action through a restricted role and private local socket. The target has no published database port in the demonstration profile. |
| Reconciliation and receipt worker | Read target state, record outcome, sign receipt content, and commit evidence to the local log. |
| SDK and MCP clients | Provide typed client operations. They transport requests; they do not own identity, policy, or execution authority. |

The public browser console is a read-only observation view. Some control workflows are exposed by service APIs and task scenarios rather than a general-purpose browser administration UI.

## Trust boundaries

- **Identity:** request-body tenant, principal, role, or MFA claims are not authority. The server resolves identity from authenticated context.
- **Delegation:** effective authority is the intersection of principal authority, every parent grant, and applicable policy. Expiry or revocation of an ancestor narrows or removes descendant authority.
- **Intent:** action, resource, parameters, task and artifact references, and relevant preconditions are bound into a canonical digest. Approval cannot be transferred to a modified action.
- **Models:** a model response is untrusted bounded input. It cannot write policy, create approval, change a target, or produce ALLOW by itself.
- **Human review:** review proves a scoped human disposition for one action and decision context. It does not bypass reevaluation or execution admission.
- **Credentials:** agent requests do not select target passwords or arbitrary credential paths. The managed adapter reads its own configured credential at the protected boundary.
- **Observed state:** target reads and reconciler output determine state. Agent assertions and successful HTTP responses do not.
- **Evidence:** verification requires a trusted issuer/key policy and complete bindings. Signature validity is not a safety judgment.
- **Failure:** unavailable identity, policy, approval, target, or required evidence cannot silently fall through to ALLOW. Unknown execution and reconciliation outcomes remain unknown until observed.

## Local target limits

The included target is a disposable PostgreSQL database populated for the demonstration. The normalizer supports a deliberately narrow, tenant-bounded SQL operation and rejects unbounded or multi-statement input. The adapter's restricted database role cannot administer the platform database or use unrestricted SQL. This is an inspectable example of the managed execution boundary, not a general PostgreSQL product.

## Data and keys

The local launcher writes generated credentials, signing configuration, and a self-signed identity certificate under the operator-selected private state directory. The Compose project uses separate service identities and private sockets for internal calls. Do not copy local keys into the source tree. Do not use the development signing material as a production key. A verifier should receive trust roots independently of the database or receipt it is checking.

See [System contracts](01-system-contracts.md), [Managed execution](03-managed-execution.md), and [Security and conformance](05-security-and-conformance.md) for field-level, state, and verification details.
