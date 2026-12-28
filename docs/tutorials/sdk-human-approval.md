# Submit an original human approval with an SDK

All four application SDKs can submit the existing native-backed action approval operation. Obtain a fresh original human proof through the configured issuer and authorized MFA flow. A workload bearer, browser cookie, claimed `mfa:true`, reviewer ID or model answer cannot replace that proof.

Use the same exact action ID and a new idempotency key for the intended disposition. The SDK posts only `schema_version`, `disposition` and `idempotency_key` to `/v1/actions/{id}/approvals`. The explicit human bearer is selected for that request only; subsequent workload calls keep their original credential provider. No SDK stores a human token in configuration or mints an approval.

## TypeScript

```ts
const result = await client.actions.approve(actionId, "APPROVED", approvalKey, humanToken);
// actionHandle.approve("DENIED", approvalKey, humanToken) also exists.
```

## Go

```go
result, err := client.Approve(ctx, actionID, "APPROVED", approvalKey, humanToken)
// handle.Approve(ctx, "DENIED", approvalKey, humanToken) also exists.
```

## Rust

```rust
let result = client.approve(&action_id, "APPROVED", &approval_key, &human_token)?;
// handle.approve("DENIED", &approval_key, &human_token) also exists.
```

## Python

```python
result = client.actions.approve(action_id, "APPROVED", approval_key, human_token)
# handle.approve("DENIED", approval_key, human_token) also exists.
```

Tokens in these examples are in-memory variables supplied by the caller. Do not paste real proofs into source, issue bodies, command arguments, screenshots or logs. A proof must match the configured original issuer's required audience, current human/tenant authority, freshness and MFA requirements; syntactic bearer validation in the SDK does not establish any of them.

## Results and failures

Both `APPROVED` and `DENIED` use the generated request contract. Original native identity/MFA/action hash/current role/replay/evidence checks decide whether the submission is accepted. A returned operation/state is not an ALLOW decision. Re-read and authorize the unchanged action through its existing flow; managed execution still needs current deterministic authority.

All four SDK methods bind both the operation's outer action ID and its nested state action ID to the requested action. Malformed/extra response fields, action substitution and invalid input refuse. Human bearer syntax is bounded to 1–16,384 ASCII letters, digits, dot, underscore, tilde and hyphen. This is the existing TypeScript interface's bearer shape; other issuer token formats require a separately reviewed contract change.

Approval POSTs are not automatically retried or redirected. A timeout or transport loss may leave a completed server submission: observe the original action and its evidence before deciding how to recover. The SDK does not retry with a workload credential or treat a failed/unknown operation as approval. Error messages redact the bearer supplied to the request. Do not treat arbitrary server responses or an SDK error object as safe to publish.

TypeScript/Python accept their existing request cancellation signals; Go accepts a context. Rust uses its existing blocking HTTP timeout and has no added in-flight cancellation guarantee. Cancellation of local observation is not cancellation of native action execution.

The scoped approval transport checks use real owned loopback HTTP and controlled responses. They prove client request/response behavior, not successful MFA issuance, live external issuer availability or independently reviewed native authority. Existing actual local original-MFA SQL/MCP/native execution/reconciliation/receipt evidence is recorded separately in S54 notes.
