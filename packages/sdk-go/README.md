# Veraxiv Go SDK

Unpublished development module `github.com/veraxiv/veraxiv-go`, version 0.1.0. Requires Go 1.26.8. This source distribution includes the public generated `contracts` package and the private strict JSON/JCS validation runtime; it needs no other Veraxiv repository checkout.

Use an extracted source archive through a local module replacement while registry publication remains unconfigured:

```sh
go mod edit -replace github.com/veraxiv/veraxiv-go=/absolute/path/to/veraxiv-go-0.1.0
go get github.com/veraxiv/veraxiv-go
```

Import `github.com/veraxiv/veraxiv-go` for the client and `github.com/veraxiv/veraxiv-go/contracts` for wire models. Configure an authenticated Veraxiv endpoint and a credential callback using the existing constructor. Credentials do not confer authority: server identity, policy, approval and native execution checks still apply. Task attachments are agent assertions, not independent evidence. See the repository's `docs/tutorials/sdk-task-references.md` for task-reference examples.

Run `go test -race ./...` inside this module for scoped HTTP protocol checks. The bundled fixtures are synthetic. These checks do not qualify hosted providers or prove native managed execution. No dependencies, endpoint credentials or generated source are fetched from a Veraxiv server at import time.

Generated contract assets are maintained by `packages/contracts/tools/generate.py` in the product source. Do not edit them in the SDK distribution.

`NormalizePostgres(ctx, json.RawMessage(raw))` stages bounded SQL for the included local PostgreSQL target. It returns a proposal and grants no execution authority. Follow the normal evaluation, human-review, managed-execution, and receipt flow. See `docs/tutorials/local-managed-database.md` in the product repository.

## Explicit human approval

Submit an original human proof using a dedicated per-request bearer: Go `client.Approve(ctx, actionID, "APPROVED", key, humanToken)`; Rust `client.approve(action_id, "APPROVED", key, human_token)`; Python `client.actions.approve(action_id, "APPROVED", key, human_token)`. Each language also supports its action handle. The workload credential provider remains unchanged. APPROVED/DENIED is server state, not local permission. The source repository guide is `docs/tutorials/sdk-human-approval.md`. Local artifacts remain unpublished development packages.

## Purpose-bound application-data reads

Use `client.NormalizeApplicationSecret(ctx, input)` to request a normalized proposal for one configured secret ID and purpose. Complete the normal server-side proposal, evaluation and original approval flow, then call `client.ReadSecret(ctx, actionID, idempotencyKey)` once with a fresh original workload credential. Generic execution does not return secret bytes.

The returned value is []byte; clear it after use. Do not log or JSON-serialize it. Responses are bounded to 16 KiB. Refused, interrupted and lost responses are not automatically retried; the action may already be spent. Error bodies are never decoded or echoed by this method.

The first source requires explicit Linux/Docker LOCAL_SANDBOX configuration and a protected enabled source setting; it is disabled by default. Normalization and client methods do not install a source or confer authority. A receipt can attest source access and a release claim, not actual client receipt or safe use. See the repository guide `docs/runbooks/application-secret-read.md`.
