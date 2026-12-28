# Veraxiv MCP tool server

This private development package exposes five typed tools to an MCP host over local stdio:

- `veraxiv_propose_release`
- `veraxiv_get_action`
- `veraxiv_evaluate_release`
- `veraxiv_execute_release`
- `veraxiv_get_receipt`

The proposal tool is restricted to `deploy.promote` for the one Cloud Run target configured by the trusted server process. It cannot run commands, select another target, or assert tenant/principal/agent identity. The target credential remains outside this process; execution is requested only through the Veraxiv gateway. A bearer token supplied to this process must be short-lived and scoped by the Veraxiv identity service; the API must validate it and derive the tenant and principal from authenticated server context.

Cloud Run proposal arguments also require `expected_current_image`, `expected_generation` (an exact opaque string), `expected_etag` and `expected_serving_revision`. Supply your explicit expected state; these fields are caller expectations, not independently observed evidence. The native collection/policy/execution path must compare them against its checked provider state. Missing expectations are refused instead of filled with placeholder defaults. Protected execution and reconciliation remain separate operations. Current source does not automatically discover these fields through MCP or qualify a real Cloud Run deployment without an owned provider configuration.

## Local development

For the new opt-in local PostgreSQL Docker stdio setup and both host registrations, see [coding-agent local guide](../../docs/tutorials/coding-agent-local.md). It uses fresh original development proofs outside MCP; source packaging is implemented, installed hosts have not been exercised.

MCP also supports [on-demand original assertion delivery](../../docs/runbooks/workload-assertion-delivery.md) through a fixed private broker/native helper. Configure all four `VERAXIV_ASSERTION_SOCKET`, `VERAXIV_ASSERTION_OWNER_UID`, `VERAXIV_ASSERTION_SOCKET_GID`, `VERAXIV_ASSERTION_QUERY_BIN` values instead of token/file options. Every request obtains a separate original proof; the broker must admit actual MCP UID and use its enrolled issuer client/run. The image packages the helper. No endpoint, token, identity or permission can be selected through tool arguments. Existing file setup below remains supported.

Build from the repository root so the workspace SDK package exists:

```sh
.tools/node/bin/npm ci --prefix integrations/mcp --ignore-scripts --no-audit --no-fund
.tools/node/bin/npm ci --prefix packages/sdk-typescript --ignore-scripts --no-audit --no-fund
.tools/node/bin/npm run build --prefix packages/sdk-typescript
.tools/node/bin/npm run build --prefix integrations/mcp
```

Run the server with these process environment values:

```text
VERAXIV_ENDPOINT=https://<your-veraxiv-api>
VERAXIV_TOKEN_FILE=/absolute/private/workload-identity/assertion.jwt
VERAXIV_CLOUD_RUN_TARGET={"project":"...","region":"...","service":"...","environment":"staging"}
```

HTTP is allowed only for loopback development. The stdio transport writes protocol messages to stdout; diagnostics go to stderr. Never put the token in a tool argument or commit a real credential. The server's output is a bounded projection; the receipt tool does not return evidence objects and therefore is not an offline assurance-verification substitute.

The assertion file must contain exactly one token with no newline, be owned by the non-root process UID with mode 0600, and have an owner-only containing directory. Every API request rereads the file; immediate reuse is rejected. The trusted external identity issuer must supply a fresh assertion for each request, including reads. Mount the directory rather than an individual file so atomic replacement remains visible. MCP does not create or refresh authority. API identity validation still owns replay and expiry enforcement.

`VERAXIV_TOKEN` remains a mutually exclusive local compatibility option. A single-use workload assertion in that environment variable cannot serve repeated requests. Hosted mode (`VERAXIV_RUNTIME_MODE=HOSTED_MANAGED`) requires a private file beneath `/run/workload-identity/` and rejects environment tokens.

## Container distribution

These are operator commands, not evidence of an executed build or host qualification:

```sh
docker build -f integrations/mcp/Dockerfile -t veraxiv-mcp:local .
```

Launch the image as the MCP host's stdio child using `docker run -i` without a TTY. Supply a reachable HTTPS product API, the fixed sandbox target, and a directory owned by UID 21034, mode 0700, containing the rotating assertion file owned by UID 21034, mode 0600:

```sh
docker run --rm -i --read-only --cap-drop=ALL --security-opt=no-new-privileges \
  --mount type=bind,src=/absolute/private/mcp-workload,dst=/run/workload-identity,readonly \
  --env VERAXIV_RUNTIME_MODE=HOSTED_MANAGED \
  --env VERAXIV_TOKEN_FILE=/run/workload-identity/assertion.jwt \
  --env VERAXIV_ENDPOINT=https://api.example.invalid \
  --env 'VERAXIV_CLOUD_RUN_TARGET={"project":"sandbox-project","region":"sandbox-region","service":"sandbox-service","environment":"staging"}' \
  veraxiv-mcp:local
```

Replace the example endpoint and sandbox target with explicitly configured resources. No provider keys, signing keys, administrator sockets or database mounts belong in this container. For a private HTTPS issuer, mount its public CA file read-only and configure `NODE_EXTRA_CA_CERTS`; keep certificate and hostname validation enabled. Docker bridge hostnames receive no HTTP exception. For an OSS Docker product exposing a loopback HTTP endpoint, run the native stdio server on the host with that loopback endpoint, or explicitly configure HTTPS ingress before using the image. No network service starts merely by adding this package.

The explicit evaluation tool fills the proposal-to-evaluation and post-approval reevaluation step; it returns an operation request, never an ALLOW claim. Use separate idempotency keys for different evaluation requests, and preserve the same key when inspecting/recovering the same submitted request. Human approvals remain in the human console, not agent tool arguments. Required source evidence must already be collected through the configured signed producer/queue. Missing evidence fails closed.

## Codex and Claude Code setup

After building the source and provisioning the actual private rotating assertion file, these documented commands register the native stdio server. They were not executed. Replace paths, endpoint and the fixed sandbox target; values below are non-secret configuration, not live credentials. Use an absolute reviewed Node binary and built server path.

```sh
codex mcp add veraxiv \
  --env VERAXIV_ENDPOINT=https://your-configured-veraxiv-origin \
  --env VERAXIV_TOKEN_FILE=/absolute/private/assertions/assertion.jwt \
  --env 'VERAXIV_CLOUD_RUN_TARGET={"project":"your-project","region":"your-region","service":"your-service","environment":"staging"}' \
  -- /absolute/path/to/node /absolute/path/to/repo/integrations/mcp/dist/server.js
```

```sh
claude mcp add \
  --env VERAXIV_ENDPOINT=https://your-configured-veraxiv-origin \
  --env VERAXIV_TOKEN_FILE=/absolute/private/assertions/assertion.jwt \
  --env 'VERAXIV_CLOUD_RUN_TARGET={"project":"your-project","region":"your-region","service":"your-service","environment":"staging"}' \
  --transport stdio --scope local veraxiv \
  -- /absolute/path/to/node /absolute/path/to/repo/integrations/mcp/dist/server.js
```

Configure the host to use only these Veraxiv release tools for the protected target. This server cannot prevent another unrelated host tool or external credential from acting; managed adapter credential custody and the target's access controls remain the enforcement boundary. Host consent is separate from native action authorization. No installed host or actual target was exercised. Current official setup sources:

- [Codex MCP](https://learn.chatgpt.com/docs/extend/mcp?surface=cli)
- [Claude Code MCP](https://code.claude.com/docs/en/mcp)
- [MCP TypeScript SDK v2 stdio and server guide](https://github.com/modelcontextprotocol/typescript-sdk/tree/main/docs)

The acceptance suite launches the built server as a child process and drives it with the official MCP client SDK over real stdio. Its HTTP Veraxiv endpoint is an in-process contract fixture, not a live service or target integration.

## PostgreSQL profile

S29 source extension adds veraxiv_attach_task_reference for exact local task-document evidence and the public resource veraxiv://tool-contracts/1.0. Use the returned action ID, already declared task ID and original document; native collector admission/digest binding remain mandatory and evidence stays agent_asserted. It does not approve or authorize an action. The TypeScript SDK exposes actions.registerTaskReference with strict bounded input and exact native response binding. These additions have not been built or exercised.

Every registered tool carries standard MCP effect hints from the versioned built-in inventory. Hints/resource metadata grant no authority and do not imply all mapped actions are granted in a deployment. Unknown tools are unavailable; this server does not forward arbitrary third-party upstream mutations. General upstream interception remains S29 work.

Set `VERAXIV_MCP_PROFILE=postgres` and omit `VERAXIV_CLOUD_RUN_TARGET`. This selects `veraxiv_propose_database`, `veraxiv_evaluate_database`, `veraxiv_execute_database`, `veraxiv_get_action` and `veraxiv_get_receipt`. The trusted native PostgreSQL adapter selects the target; tool arguments cannot provide a database connection, tenant, credential or approval. The proposal tool accepts exact bounded SQL and immutable delegation/task/artifact/context references. It normalizes/stages without a target effect, then proposes the normalized action. Human review/MFA remains in the console; reevaluate after approval before requesting managed execution.

Use the original assertion broker for a fresh assertion per request. Normalization and proposal use two separate requests; an unchanged assertion file/static token cannot complete that tool. A rotating file source needs an external original issuer delivering new proofs between requests.

The local [SDK/MCP task journey](../../tests/product/local-sdk-mcp-workflow.mjs) runs against the isolated disposable PostgreSQL profile. Its task-only stdio driver uses the existing local issuer CLI for each original proof. It starts no model worker and has no external cloud target. Build the SDK/MCP packages and affected local images before running it; base profile ports must be free. It does not stop unrelated projects.
