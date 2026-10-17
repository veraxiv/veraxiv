# Local product installation

This guide installs the self-hosted Veraxiv edition on one machine with Docker Compose. The distribution includes the web console, control API, local identity service, PostgreSQL, policy and evidence services, SDKs, and the disposable PostgreSQL demonstration target.

The local edition does not include hosted operations or external customer action-target adapters. Do not treat a local demonstration as a production qualification.

## Requirements

- Docker Engine with the Compose plugin, or Docker Desktop.
- Node.js 20 or newer for the local distribution command.
- Git, if installing from a source checkout.

## Start from a checkout

```sh
git clone https://github.com/franciscohumarang/veraxiv.git
cd veraxiv
npm --prefix tools/distribution ci
node tools/distribution/veraxiv.mjs init --state "$HOME/.local/share/veraxiv"
node tools/distribution/veraxiv.mjs up --state "$HOME/.local/share/veraxiv"
```

Open the local console URL printed by the command. The state directory contains generated local credentials and configuration. Keep it private and back it up only according to your own local data policy.

## Stop and resume

```sh
node tools/distribution/veraxiv.mjs down --state "$HOME/.local/share/veraxiv"
node tools/distribution/veraxiv.mjs up --state "$HOME/.local/share/veraxiv"
```

The named state directory is used to identify the local installation and its Docker resources. Do not delete it to troubleshoot a running installation; first preserve any data you need.

## Local scope

The included PostgreSQL target is a disposable demonstration integration. The services demonstrate policy evaluation, approval, bounded execution, reconciliation, and evidence recording within the local setup. External target credentials and hosted provider services are not configured by this guide.

Read [capabilities and qualification](../CAPABILITIES.md) before relying on any workflow. This source curation has not been tested or qualified as a combined release.
