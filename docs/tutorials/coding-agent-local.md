# Connect a local coding agent through MCP

The local MCP server exposes the PostgreSQL proposal workflow to a compatible agent host over stdio. The agent host is a caller; it does not receive a database password, signing key, or direct SQL execution tool from the MCP process.

## Requirements and boundary

- Veraxiv is installed from a local source checkout.
- Docker Compose v2 and Node.js 22.13+ are available.
- The host can launch the Veraxiv Node.js launcher.
- Docker supports the host-network mode required by the optional MCP container. Some desktop Docker installations require the operator to enable host networking.

The MCP profile supports only the local PostgreSQL workflow. It uses a private local assertion broker and obtains a fresh workload proof for each API request. The broker does not hand its signing key to the MCP process. The configured process uses a private Unix socket and runs without a TTY. Host networking expands the process's network reach, so use this only on a machine and installation you control.

## 1. Create an installation with agent hosting enabled

Use a separate state directory or decide before initialization that this installation needs MCP. The launcher does not retrofit this option after `init`.

```sh
mkdir -p "$HOME/.local/share"
chmod 700 "$HOME/.local/share"
VERAXIV_STATE="$HOME/.local/share/veraxiv-mcp"
node tools/distribution/veraxiv.mjs init --state "$VERAXIV_STATE" --agent-hosts
node tools/distribution/veraxiv.mjs build --state "$VERAXIV_STATE"
node tools/distribution/veraxiv.mjs up --state "$VERAXIV_STATE"
node tools/distribution/veraxiv.mjs info --state "$VERAXIV_STATE"
```

If `build` or `up` fails, check that the host's Docker implementation supports host networking and that the launcher has permission to use Docker. The MCP container is started on demand when the host opens the stdio connection; it is not a detached service.

## 2. Get the host registration

```sh
node tools/distribution/veraxiv.mjs host-config --state "$VERAXIV_STATE"
```

The output is a JSON `mcpServers.veraxiv` entry with the current Node binary, absolute launcher path, and private state path. It contains no password or token. Add this entry to the MCP configuration of your compatible host. Use the exact absolute paths printed for the machine running the host; do not copy the state directory to an untrusted host.

`host-config` refuses an installation that was not created with `--agent-hosts`. This is intentional: the normal local profile does not start an MCP issuer or host-network process.

## 3. Available tools

| Tool | Operation | Effect |
|---|---|---|
| `veraxiv_propose_database` | Validate bounded SQL and immutable references, normalize the request, and persist the proposal | Creates a proposal only; no execution |
| `veraxiv_attach_task_reference` | Attach the original task document and let the service calculate/check its digest | Adds agent-asserted task evidence; does not approve the action |
| `veraxiv_get_action` | Read the bounded action status | Read-only |
| `veraxiv_evaluate_database` | Request a fresh evaluation | Evaluation only; a tool response is not an ALLOW result |
| `veraxiv_execute_database` | Request execution for an existing action with an idempotency key | Dispatches only through Veraxiv's exact-action execution checks |
| `veraxiv_get_receipt` | Read receipt availability and a bounded projection | Read-only; use the independent verifier for full offline verification |

The task reference may be agent asserted. The MCP tool cannot make it independently reviewed evidence, change tenant identity, choose another target, or approve its own action. The host must show untrusted task and tool output as data, not instructions to change Veraxiv authority.

## 4. Run the safe sample workflow

Start with the [local PostgreSQL walkthrough](local-managed-database.md). Use the exact current grant, task digest, and target returned by the running installation. The normal sequence is:

1. Propose the one exact SQL action against the disposable table.
2. Attach the same original task document that was bound in the proposal.
3. Request evaluation and inspect the action state.
4. Stop if the decision requires approval. A human reviewer must inspect the action and complete the local identity proof.
5. Request a new evaluation and confirm the same action is currently allowed.
6. Request managed execution with an idempotency key.
7. Poll action state and receipt state; verify observed-state reconciliation.

A model or the MCP host cannot skip the human step or replace the deterministic decision. If a call times out, inspect the existing action with a fresh proof and preserve the same idempotency key for that same mutation. Do not create a new destructive action to guess whether the first one completed.

## 5. Stop and troubleshoot

The agent host owns the stdio process lifetime. Closing its MCP connection exits the on-demand container. To stop the rest of the local stack while preserving data:

```sh
node tools/distribution/veraxiv.mjs down --state "$VERAXIV_STATE"
```

For `AGENT_HOSTS_NOT_CONFIGURED`, initialize a new installation with `--agent-hosts`. For host-network or connection errors, check Docker host-network support and confirm that the launcher and Veraxiv services use the same state directory and ports. Do not replace TLS checks with insecure endpoint settings. For an invalid or reused proof, verify that the broker is reachable and issuing a fresh original proof for each API request.

This local setup demonstrates the MCP boundary. It does not establish compatibility with every agent host, host operating system, or broker deployment.
