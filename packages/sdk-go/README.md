# Veraxiv Go SDK

This is the unpublished development module `github.com/veraxiv/veraxiv-go`, version `0.1.0`. The Go version is recorded in `go.mod`. The source distribution includes the generated `contracts` package and strict JSON/JCS validation runtime; it needs no other Veraxiv checkout at import time.

Use an extracted source archive through a local module replacement while registry publication is unconfigured:

```sh
go mod edit -replace github.com/veraxiv/veraxiv-go=/absolute/path/to/veraxiv-go-0.1.0
go get github.com/veraxiv/veraxiv-go
```

Import `github.com/veraxiv/veraxiv-go` for the client and `github.com/veraxiv/veraxiv-go/contracts` for wire models. Configure an authenticated API endpoint and a workload credential callback. Server identity, policy, human approval, and native execution checks remain authoritative. Task attachments are agent assertions, not independent evidence. See [task references](../../docs/tutorials/sdk-task-references.md) and [SDK human approval](../../docs/tutorials/sdk-human-approval.md).

`NormalizePostgres(ctx, json.RawMessage(raw))` stages bounded SQL for the included local PostgreSQL target. It returns a proposal and grants no execution authority. Continue through evaluation, required human review, managed execution, and receipt verification. See the [local database walkthrough](../../docs/tutorials/local-managed-database.md).

## Build and check

```sh
go test -race ./...
```

The bundled fixtures are synthetic loopback protocol checks. They do not exercise native managed execution. No endpoint credentials or generated source are fetched at import time.

## Purpose-bound application-data reads

The client also has dedicated application-data normalization and read methods. The corresponding native source path is disabled by default and has no packaged operator setup flow. Read the [application-data status and boundary](../../docs/runbooks/application-secret-read.md) before using these methods.
