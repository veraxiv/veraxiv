# Architecture and trust boundaries

Veraxiv is an authority boundary for consequential actions proposed by AI agents. The self-hosted edition runs on one operator-managed Docker Compose installation. The agent submits an action proposal; the control service derives identity and tenant from its authenticated session, resolves delegation and policy, then requests a human decision when policy requires one. A managed local adapter performs only the approved action. Reconciliation reads observed state, and evidence services produce a receipt for independent verification.

```mermaid
flowchart LR
  A[Agent or SDK] --> C[Control API]
  C --> I[Authenticated identity]
  I --> D[Delegation and policy]
  D --> H[Human approval when required]
  D --> X[Managed local adapter]
  X --> T[Local PostgreSQL demonstration target]
  T --> R[Reconciliation]
  R --> E[Evidence and signed receipt]
  E --> V[Receipt verifier]
```

## Trust boundaries

- The request body cannot assert tenant identity or principal authority. Authenticated server context is authoritative.
- Policy evaluates canonical action data. An optional model can supply a bounded signal but cannot issue an ALLOW decision.
- Delegation narrows through each parent grant and is subject to expiry and revocation.
- Approval is bound to the exact action digest and is checked again before execution.
- Credentials remain inside the managed adapter boundary.
- Reconciliation reports target-observed state; a signature alone does not establish safe behavior.
- Unavailable policy, identity, approval, adapter, or evidence dependencies fail closed.

The self-hosted edition does not include Veraxiv hosted operations or external customer action-target adapters. The local PostgreSQL target is a demonstration integration.

For the behavior contract, see [system contracts](01-system-contracts.md), [managed execution](03-managed-execution.md), and [security and conformance](05-security-and-conformance.md).
