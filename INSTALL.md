# Install Veraxiv Open Core locally

This guide starts the self-hosted development edition on one machine.

## Requirements

- Docker Engine with the Compose plugin, running and available to your user.
- Node.js 22.13 or newer.
- OpenSSL.
- An absolute private state directory with enough free space for container images and PostgreSQL data.

The local profile includes its own development identity provider and does not require an external cloud account or model provider.

## Start

Choose a new state directory outside the source checkout. It stores local credentials, signing material, generated configuration, and persistent database data.

```sh
node tools/distribution/veraxiv.mjs init --state /absolute/path/veraxiv-local
node tools/distribution/veraxiv.mjs build --state /absolute/path/veraxiv-local
node tools/distribution/veraxiv.mjs up --state /absolute/path/veraxiv-local
node tools/distribution/veraxiv.mjs info --state /absolute/path/veraxiv-local
```

Open the console and identity-provider URLs printed by `info`. Sign in to the local identity provider and enroll an authenticator. Keep generated credentials and the state directory private; do not copy credentials into source files or logs.

The installer provisions separate local operator, reviewer, and publisher identities. It does not install an ALLOW policy or approve an action automatically. Configure a policy, reviewer, and local target explicitly before the first managed action.

## Try a managed action

Follow the [local managed database walkthrough](docs/tutorials/local-managed-database.md). It demonstrates a deterministic policy decision, human approval, managed PostgreSQL execution, independent state reconciliation, receipt creation, and receipt verification. The sample data and scenario are for learning and are not production evidence.

## Inspect the local console

The console reads current session, policy, action, approval, and evidence records from the local control API. It derives tenant and roles from the authenticated server session. For the agent-facing API and SDKs, see [SDK and agent integration](docs/02-sdk-and-agent-integration.md).

## Stop and resume

```sh
node tools/distribution/veraxiv.mjs down --state /absolute/path/veraxiv-local
node tools/distribution/veraxiv.mjs up --state /absolute/path/veraxiv-local
```

Stopping containers preserves the private state directory and database volume. Back up both before upgrades. Initial bootstrap is not a retained-data migration tool.

## Scope

This edition runs locally and includes a PostgreSQL demonstration target. Hosted deployment and external customer action-target adapters are not included. This development snapshot has not been qualified for production use; see [Capabilities and status](docs/CAPABILITIES.md).
