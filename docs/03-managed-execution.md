# Managed execution and receipts

Managed execution is the boundary where an authorized action becomes a target-side effect. The included local product demonstrates this boundary with one constrained PostgreSQL adapter. An SDK or agent can request execution; it cannot supply the target password, replace the action after approval, or claim success as observed truth.

## Admission before dispatch

Before any managed side effect, the Rust enforcement path verifies the current execution context. The relevant checks bind:

- the authenticated tenant, principal, agent, and workload instance;
- the canonical action digest and the stored immutable proposal;
- the current signed policy decision and policy generation;
- the current delegation state, including expiry and revocation;
- any required reviewer approval and its action/decision-context digest;
- target identity, preconditions, allowed operation, and request digest;
- idempotency and a one-use execution claim.

A caller-provided `allowed` flag, a stale signed decision, an approval for another action, or a successful evaluation response is not an execution credential. A dispatch must be authorized from current server-owned state at the managed boundary.

## Execution lifecycle

Keep the following results distinct:

1. **Authorization** — current policy returns `ALLOW`, `DENY`, `REQUIRE_APPROVAL`, `REQUIRE_VERIFICATION`, `DEFER`, or a fail-closed error.
2. **Execution** — the adapter reports `NOT_STARTED`, `CLAIMED`, `DISPATCHING`, `EXECUTED`, `EXECUTION_FAILED`, or an unknown result.
3. **Reconciliation** — a target observation reports `VERIFIED`, `DRIFT_DETECTED`, `RECONCILIATION_FAILED`, or `INDETERMINATE`.
4. **Receipt** — evidence is signed and recorded, then committed to the local evidence log.

An uncertain dispatch is not safe to blindly retry. Keep its original idempotency key and inspect the persisted action and target before taking recovery action. Do not convert timeouts, worker crashes, or missing target reads into success.

## Credential custody

The local demonstration target is reachable by the managed runner over a private service socket. The database role used for the action is restricted to the demonstration table and allowed mutation shape. The agent, SDK, browser, and MCP process do not receive that target password. The runner's fixed configuration chooses the database; callers cannot submit a connection string or change the peer.

The normalizer accepts a deliberately narrow SQL form, checks tenant and row predicates, binds the request digest, and stages the raw request under the local custody boundary. It refuses unbounded or multi-statement SQL. It is not a general SQL parser, database proxy, or permission to run arbitrary statements.

## Reconciliation and receipts

After dispatch, a separate observer reads the target and compares the observed state to the expected state bound to the action. It can report a mismatch or an unknown result. The agent's response, adapter's success message, and action status projection are not substitutes for that observation.

The receipt binds the action, decision, policy and delegation digests, approval evidence, adapter result, observed state, reconciliation result, issuer, and key information. The independent verifier checks the signed envelope and included evidence under trust roots supplied outside the database being verified. A valid signature confirms integrity under the selected trust policy; it does not judge policy quality or prove an action was beneficial.

## Local product boundary

The default Compose profile demonstrates the complete boundary against a disposable PostgreSQL target. Its exact row-level scenario and expected refusal cases are in the [local managed database walkthrough](tutorials/local-managed-database.md). The packaged path does not support arbitrary SQL or other target systems. The scenario is scoped development evidence, not a production qualification.
