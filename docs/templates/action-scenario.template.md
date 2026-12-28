# Action scenario brief — copy this file

## Goal

- What should the operator or agent accomplish?
- Who owns the task and who can approve it?

## Target and boundary

- Target adapter and exact resource:
- Environment:
- How will the target reject direct access that bypasses Veraxiv?
- Which credential may the managed adapter use, and what is its narrowest scope?

## Exact action

- Action type:
- Canonical parameters:
- Fields that must not change after approval:
- Maximum intended effect:

## Authority and evidence

- Authenticated actor and tenant source:
- Parent delegation and allowed child scope:
- Expiry, revocation, and use limit:
- Required task, artifact, and context references:
- Which evidence source is independently trusted?

## Decision and review

- Deterministic allow conditions:
- Deny conditions:
- Conditions that require more evidence:
- When human review is required:
- Reviewer role and fresh authentication requirement:
- What must be reevaluated after approval?

## Execution and observation

- Exact managed operation:
- Idempotency and timeout recovery:
- How will the target state be read after execution?
- Expected state and drift/unknown outcomes:
- Receipt fields and independent trust roots:

## Example inputs and expected results

| Input or change | Expected decision | Expected dispatch count | Expected observed state |
|---|---|---:|---|
| Valid, in-scope action |  |  |  |
| Missing or expired authority |  |  |  |
| Changed action after review |  |  |  |
| Required evidence unavailable |  |  |  |
| Target response lost or state differs |  |  |  |

## Readiness

- [ ] The target is disposable or explicitly approved for this scenario.
- [ ] The normalizer rejects ambiguous and wider requests.
- [ ] The target blocks direct agent writes.
- [ ] Approval binds the exact action and current decision context.
- [ ] Execution rechecks live authority and uses one use admission.
- [ ] Reconciliation reads the target rather than trusting the agent response.
- [ ] Refusal paths prove zero side effects.
- [ ] Cleanup, retention, and recovery steps are documented.

## Status

- Runnable source present:
- Task scoped evidence:
- Missing implementation:
- Known limits:
