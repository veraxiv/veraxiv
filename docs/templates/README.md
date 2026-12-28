# Templates and sample configuration

These files help a single operator set up the supported local agent path and plan a protected action. They contain no credentials.

## 1. Generate the real MCP host entry

Initialize a separate installation with the local host option, then ask the launcher for its actual registration:

```sh
VERAXIV_STATE="$HOME/.local/share/veraxiv-mcp"
node tools/distribution/veraxiv.mjs init --state "$VERAXIV_STATE" --agent-hosts
node tools/distribution/veraxiv.mjs host-config --state "$VERAXIV_STATE"
```

Copy the returned `mcpServers.veraxiv` object into the host configuration on the same machine. The [sample JSONC](mcp-host.example.jsonc) shows the shape. Its paths are placeholders; use the paths printed by your own launcher. This registration contains no password or signing key. The normal install has MCP disabled unless it is initialized with `--agent-hosts`.

## 2. Describe the task before proposing an action

Copy [the task reference sample](task-reference.example.json). Replace the sample work item with the actual operator task and exact acceptance conditions. Generate the digest from the file with the local workload CLI. A task reference is a content commitment; it does not prove the external task exists or is approved.

```sh
node tools/distribution/veraxiv.mjs agent --state "$VERAXIV_STATE" task-digest < task-reference.json
```

## 3. Fill the normalization request

Use [the PostgreSQL request template](postgres-normalization.request.example.jsonc) to prepare the exact request. Get the current delegation ID and digest from `agent target`; use the task ID and digest generated from the unchanged task file. Choose a new idempotency key for each new action. Never include a claimed tenant, database connection, password, approval, or target override.

```sh
node tools/distribution/veraxiv.mjs agent --state "$VERAXIV_STATE" target
node tools/distribution/veraxiv.mjs agent --state "$VERAXIV_STATE" normalize-postgres < normalize-request.json
```

The template is JSONC because it marks values to replace; remove comments and replace placeholders before sending it as JSON. Keep the task file and request in a private working directory. Normalization creates a proposal only. Continue with proposal and evaluation only after checking the returned normalized content.

## 4. Plan a different protected action

Copy [the action scenario brief](action-scenario.template.md) and fill each section before implementation. Use [the action control profile](action-control-profile.template.yml) to capture identity, delegation, evidence, deterministic decision, review, execution, and observation requirements.

The profile is a human planning template, not a runtime configuration format. The current browser console does not import it, and changing it does not install or activate policy. The included local managed target supports only its documented disposable PostgreSQL operation; another target needs its own adapter and scoped implementation evidence.

For sample authority outcomes, read the [scenario cookbook](../examples/scenario-cookbook.md). For actual local policy signing and activation within the disposable task workflow, see the [managed database walkthrough](../tutorials/local-managed-database.md).
