# Local installation operations runbook

This runbook complements the complete [installation guide](../../INSTALL.md). It is for an operator who has initialized one private state directory and wants to understand each local command and service boundary.

## Before you start

- Use Docker Compose v2, Node.js 22.13+, and OpenSSL.
- Run as a non-root local account with Docker access.
- Keep the absolute state directory outside the checkout, private to the operator, and backed up only in a protected location.
- Use the disposable PostgreSQL target only for demonstration data.

## Lifecycle

```sh
node tools/distribution/veraxiv.mjs init --state /absolute/private/veraxiv
node tools/distribution/veraxiv.mjs build --state /absolute/private/veraxiv
node tools/distribution/veraxiv.mjs up --state /absolute/private/veraxiv
node tools/distribution/veraxiv.mjs info --state /absolute/private/veraxiv
node tools/distribution/veraxiv.mjs status --state /absolute/private/veraxiv
```

`init` is create-only. It writes owner-only passwords, signing configuration, and the installation descriptor. `build` builds and records image IDs. `up` starts the recorded images and persistent volumes without rebuilding. `info` prints local URLs and file paths but does not reveal passwords. `status` reports the Compose project state.

Use `config-check` before starting if you want to parse Compose configuration without launching services:

```sh
node tools/distribution/veraxiv.mjs config-check --state /absolute/private/veraxiv
```

## Ports and endpoints

The default host ports are `5173` for the web app, `8443` for the local identity endpoint, and `55432` for the local database endpoint. They can be selected only during `init`, and must be distinct values from 1024 through 65535. The local Compose profile binds user-facing services to loopback. Do not expose development endpoints to a shared network.

The public console is an observation surface. Use it to inspect the authenticated session and records; it does not edit policy or target settings.

## Stop and resume

```sh
node tools/distribution/veraxiv.mjs down --state /absolute/private/veraxiv
node tools/distribution/veraxiv.mjs up --state /absolute/private/veraxiv
```

`down` preserves volumes, generated credentials, keys, and configuration. It is the normal pause operation. Do not add volume-removal options unless you intend to delete the local database and have confirmed the Compose project name.

## Task scenario

For a complete disposable local walkthrough, run `node tests/product/local-postgres-workflow.mjs` from the source root. That script owns its own temporary state and Compose project; it removes those resources at the end. It does not use the persistent state directory described above. Read [the scenario guide](../tutorials/local-managed-database.md) before interpreting its result.

## Troubleshooting checklist

1. Confirm `docker compose version` works for the same user that runs the launcher.
2. Run `info` and verify the state path and three ports.
3. Run `config-check` to catch invalid Compose configuration.
4. Run `status` and inspect only the services that are unhealthy.
5. Check for a port conflict or insufficient disk space if a service cannot start.
6. For sign-in, use the local account values in the private `local.env`; enroll an authenticator and handle the self-signed certificate only for the local identity endpoint.
7. For a refused action, inspect the current action state and its policy/evidence. Never supply tenant or principal authority through request fields to bypass the server boundary.

Avoid sharing unfiltered service logs: payloads can contain task text, action data, identities, or local configuration.

## Data preservation and removal

No tested backup/restore or retained-data upgrade workflow is included. The sample PostgreSQL target is disposable. `down` preserves its volume; if the data matters, do not delete the volume. Before a source update, use a separate disposable installation and verify the desired migration path independently.

Permanent removal requires stopping the exact Compose project, intentionally removing that project's volumes, then deleting only its private state directory. See the irreversible removal instructions in [Install and operate Veraxiv](../../INSTALL.md).
