# Examples and scenario library

This library makes the local authority workflow easier to explore and gives operators a reusable way to describe their own protected actions.

## Runnable examples

- [Local scenario cookbook](scenario-cookbook.md) — eight outcomes covered by the disposable PostgreSQL workflow, plus the separate SDK/MCP run.
- [Managed PostgreSQL walkthrough](../tutorials/local-managed-database.md) — install, prepare a task reference, normalize one exact request, review it, execute it, and inspect the receipt.
- [Coding-agent MCP setup](../tutorials/coding-agent-local.md) — create the optional host profile and connect a local agent.

Run the end-to-end database examples from the repository root:

```sh
node tests/product/local-postgres-workflow.mjs
node tests/product/local-sdk-mcp-workflow.mjs
```

Each command creates and removes its own temporary installation and target. The second command uses the actual local stdio MCP server and TypeScript SDK. Neither command targets an existing database.

## Copyable templates

- [Template index and instructions](../templates/README.md)
- [MCP host configuration shape](../templates/mcp-host.example.jsonc)
- [Synthetic task reference](../templates/task-reference.example.json)
- [PostgreSQL normalization request shape](../templates/postgres-normalization.request.example.jsonc)
- [Action scenario brief](../templates/action-scenario.template.md)
- [Action control profile](../templates/action-control-profile.template.yml)

The MCP configuration matches the shape printed by `veraxiv.mjs host-config`; replace paths and generate the final entry on the machine that runs the host. The task and normalization files are examples with synthetic identifiers. Fetch live grant references and task digests from the running installation before submitting a request. The control profile and scenario brief are planning templates; the current local console does not import them or edit policy.

## Patterns for your own adapter

The current managed action target is the disposable PostgreSQL demonstration. These patterns help you prepare a custom target adapter; they do not become executable through documentation alone:

| Pattern | Bind into the action | Required observation |
|---|---|---|
| Change one application setting | Setting name, current version, proposed value, environment, task | Read the setting version and value after execution |
| Read one protected record | Record identifier, purpose, caller, fields requested, data minimization rule | Record the exact disclosure result without treating the read as write permission |
| Add a narrow service permission | Principal, permission, resource, expiry, task, reviewer requirement | Read back the resulting permission and expiry |
| Publish one generated artifact | Content digest, destination, expected version, task, approval condition | Read back the published digest and destination |

Use the [action control profile template](../templates/action-control-profile.template.yml) to identify the policy, evidence, approval, execution, and reconciliation rules for a new adapter. Mark each requirement that has no implementation as an explicit gap.
