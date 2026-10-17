# Install and operate Veraxiv Open Core

This guide runs the self-hosted Veraxiv stack on one machine. The default Compose profile includes the web app, local identity provider, control API, enforcement services, signing and evidence services, and a disposable PostgreSQL target. Installation state and generated secrets stay in a private directory outside the source tree.

Veraxiv is a development snapshot. The included PostgreSQL path is a demonstration and acceptance scenario; it is not a general database proxy or an approved place to store production data.

## 1. Prerequisites

- Docker Engine with Docker Compose v2, running for your user.
- Node.js 22.13 or newer.
- OpenSSL.
- A local account that is not root and has permission to run Docker.
- Disk space for the local images and PostgreSQL demonstration volume.

The launcher uses Node's standard library, Docker Compose, and OpenSSL. It does not need a separate npm install step.

Check the tools:

```sh
node --version
docker compose version
openssl version
```

## 2. Get the source and choose a private state directory

```sh
git clone https://github.com/franciscohumarang/veraxiv.git
cd veraxiv
mkdir -p "$HOME/.local/share"
chmod 700 "$HOME/.local/share"
VERAXIV_STATE="$HOME/.local/share/veraxiv"
```

Choose a new, absolute directory. Its parent must already exist and must not be a symlink. The launcher refuses a state directory inside the source checkout, an existing directory, a non-private directory, or a path it cannot verify as owned by the current user.

The state directory holds `local.env` passwords, local signing configuration, the identity certificate and key, the generated Compose overlay, the installation descriptor, and the exact image IDs built for this installation. Keep it private and out of backups that are not encrypted and access controlled.

## 3. Initialize and start

```sh
node tools/distribution/veraxiv.mjs init --state "$VERAXIV_STATE"
node tools/distribution/veraxiv.mjs build --state "$VERAXIV_STATE"
node tools/distribution/veraxiv.mjs up --state "$VERAXIV_STATE"
node tools/distribution/veraxiv.mjs info --state "$VERAXIV_STATE"
```

`init` creates the state directory and generates local credentials and a self-signed certificate. It never overwrites an existing installation. `build` builds the selected images and writes their exact IDs to private state. `up` starts only those recorded images and does not rebuild them. `info` prints the local web URL, identity URL, credential file path, certificate path, and account names without printing passwords.

The default ports are web `5173`, identity `8443`, and database `55432`. If one is already in use, choose three different ports during initialization, for example:

```sh
node tools/distribution/veraxiv.mjs init \
  --state "$VERAXIV_STATE" \
  --web-port 5174 \
  --idp-port 8444 \
  --db-port 55433
```

Ports are fixed in the installation descriptor. To change them later, initialize a separate new state directory and migrate only data you intend to preserve; the launcher does not rewrite an existing installation.

## 4. Sign in for the first time

1. Run `node tools/distribution/veraxiv.mjs info --state "$VERAXIV_STATE"` and open the printed web URL.
2. The local identity service is at the printed `https://identity.localhost:<port>` URL.
3. Use the local account names `operator`, `reviewer`, or `publisher` as appropriate. Their generated passwords are in the private `local.env` file. Read them locally; do not paste them into terminal transcripts, source files, screenshots, tickets, or chat.
4. Enroll an authenticator for the human account when prompted. Human step-up must use the actual fresh proof from the local identity service; a claimed `mfa: true` field is not proof.
5. The identity certificate is self-signed. If your browser requires normal certificate validation, add trust for this certificate only in the local development environment and remove that trust when you no longer need it. Do not turn off TLS validation globally or install the private key as a trust root.

The console is an authenticated read-only view of the local session, action records, policy records, approvals, and receipt history. It does not currently provide general policy authoring or installation configuration.

## 5. Understand the initial state

Initialization does not install an `ALLOW` policy, grant an agent unrestricted authority, or approve an action. The local services fail closed when identity, grant, evidence, policy, review, execution, or reconciliation inputs are missing or invalid.

No decision-model provider is configured by default. The core PostgreSQL workflow uses deterministic policy and does not need a model. Optional model workers are separate configurations; do not assume that an installed provider library is configured, available, or qualified for your policy.

## 6. Exercise the included end-to-end scenario

From the repository root, run the task-scoped local PostgreSQL scenario:

```sh
node tests/product/local-postgres-workflow.mjs
```

It creates a fresh disposable installation, builds its images, starts an isolated Compose project, exercises the local identity, policy, PostgreSQL, approval, reconciliation, and receipt path, then removes only that scenario's containers, volumes, networks, temporary state, and evidence directory on completion or failure. It does not use the persistent state directory in `VERAXIV_STATE`.

The scenario is a developer acceptance example, not a substitute for reviewing the product's policy or a recommendation to run destructive database actions against real data. Its SQL is limited to a disposable sample table. See [the walkthrough](docs/tutorials/local-managed-database.md) for the expected inputs, rows, decisions, and refusal cases.

## 7. Common operator commands

Always supply the same absolute state path:

```sh
node tools/distribution/veraxiv.mjs status --state "$VERAXIV_STATE"
node tools/distribution/veraxiv.mjs config-check --state "$VERAXIV_STATE"
node tools/distribution/veraxiv.mjs down --state "$VERAXIV_STATE"
node tools/distribution/veraxiv.mjs up --state "$VERAXIV_STATE"
```

- `status` shows the Compose resources for this installation.
- `config-check` parses its Compose configuration without starting services.
- `down` stops the installation and preserves database volumes and credentials.
- `up` restarts the previously built images without rebuilding.
- `build` is explicit; it records the local image IDs so a later `up` cannot silently select a different image.
- `info` reports URLs and private file locations, not secret values.
- `agent ...` invokes the local workload CLI inside the existing stack. The accepted operations are shown by the included CLI usage and guides.
- `mcp` runs the configured local stdio MCP process. Use `init --agent-hosts` before building if you need this optional integration.
- `host-config` prints a credential-free MCP registration object for the configured local state.

## 8. Persistent data, upgrades, and removal

`down` preserves the Compose volumes and private state. Do not delete `local.env`, the signing material, the certificate, or `private.compose.json` while the installation is still running. Do not treat `init` as an upgrade or migration command.

The PostgreSQL target in this package is disposable and the launcher does not provide a tested backup, restore, or schema migration procedure for valuable application data. Before changing source or container images, preserve the private state and any data you intend to keep. Verify recovery separately before relying on it.

To permanently remove an installation, first run `down`. If you also intend to discard all database data, use Docker Compose with the same project name and Compose files printed by the installation, adding `down --volumes --remove-orphans`. Confirm the project name and state path before doing so: removing volumes is irreversible. Afterward, remove only that installation's private state directory. There is no `destroy` command because normal `down` deliberately preserves data.

## 9. Troubleshooting

### `PRIVATE_STATE_REQUIRED`, `STATE_MUST_BE_OUTSIDE_PRODUCT_SOURCE`, or an ownership error

Use an absolute path outside the checkout. Ensure the parent already exists, belongs to your user, has no symlinked path components, and is not writable by other users. `init` creates the final state directory itself.

### `INSTALLATION_OPTIONS_ARE_IMMUTABLE`

Port values are set by `init`. The launcher will not change them on `up`, `build`, or `status`. Make a new state directory if you need a different set of ports.

### `IMAGE_LOCK_REQUIRED`

Run `build` once for this installation. `up`, `agent`, and `mcp` use only images recorded by the build step.

### Services fail to start

Confirm Docker is running, check `status`, and review only the local service logs you need. Avoid posting full logs because they may contain user or action data. Use `config-check` to catch Compose configuration errors without starting services. Check that the three selected host ports are available.

### Sign-in or certificate warning

Use the identity URL printed by `info` and the account names created by the installer. Read passwords from the private state file. The identity certificate is self-signed; establish trust only for this local development certificate if your browser requires it. Do not bypass TLS validation for other sites.

### MCP issuer or host networking error

The MCP issuer is optional. Initialize a separate or new installation with `--agent-hosts` before building it. That profile requires Docker host-network support so the isolated MCP process can reach the local web/API endpoint. Host support varies; see [the local MCP setup](docs/tutorials/coding-agent-local.md). The launcher does not expose the database password or signing key to the agent host.

### No action is allowed

An absent policy result is not permission. Inspect the action state and evidence; check current identity, grant scope, grant expiry/revocation, policy version, task references, required reviewer proof, target preconditions, and service health. Never work around a denial by passing a tenant or principal in the request body.

## Further reading

- [Capabilities and status](docs/CAPABILITIES.md)
- [Architecture and trust boundaries](docs/ARCHITECTURE.md)
- [Security and conformance](docs/05-security-and-conformance.md)
- [Local PostgreSQL walkthrough](docs/tutorials/local-managed-database.md)
- [SDK integration](docs/02-sdk-and-agent-integration.md)
- [Frequently asked questions](docs/FAQ.md)
