# Veraxiv

[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-2563a6.svg)](LICENSE)
![Run locally with Docker Compose](https://img.shields.io/badge/run%20locally-Docker%20Compose-2496ED?logo=docker&logoColor=white)
![Development snapshot: 0.1.0-dev](https://img.shields.io/badge/version-0.1.0--dev-e64c38)

**Authority for autonomous systems.**

![Veraxiv: identity, delegation, deterministic policy, approval, local execution, and verified evidence](apps/web/public/veraxiv-oss-banner.svg)

**Development snapshot `0.1.0-dev` · Apache-2.0 · Docker Compose**

Veraxiv sits between an agent and a consequential action. It establishes who is acting, checks delegated scope, evaluates the exact requested change against deterministic policy, collects required human approval, invokes a managed adapter, observes the resulting state, and records evidence that can be verified independently.

The Open Core package is built for a single operator to run and understand locally. It includes the web application and read-only console, control API, local identity and policy services, enforcement components, four language SDKs, an MCP server, and a constrained PostgreSQL demonstration target. Build and run the stack on your own machine with Docker Compose.

<p align="center"><a href="https://github.com/franciscohumarang/veraxiv">Source</a> · <a href="INSTALL.md">Install</a> · <a href="docs/README.md">Documentation index</a> · <a href="docs/ARCHITECTURE.md">Architecture</a> · <a href="docs/CAPABILITIES.md">Capabilities and status</a></p>

## Community operator manual

Start with the [Community 101 operator manual](docs/community/COMMUNITY-MANUAL.md) or its [PDF edition](docs/community/COMMUNITY-MANUAL.pdf). It covers installation, the UI, CLI/YAML workflows, coding-agent prompts, real examples, operations and troubleshooting. Its version contract distinguishes this repository's read-only console from the later qualified candidate's CLI, skill, policy-editing UI and maintenance features, which are not added by this documentation change.

## Editions and deployment

This repository documents the **self-hosted Open Core** development snapshot: a single operator can build and run the included stack locally, including its web app and read-only console. The included managed workflow targets a disposable PostgreSQL demonstration database. Hosted and Enterprise are not currently generally available, production-supported Veraxiv releases; their features, service commitments, and support must not be inferred from roadmap material or source modules. See [Editions and deployment options](docs/DEPLOYMENT-OPTIONS.md) for the current scope and limitations.

## What Veraxiv is for

An agent credential can be valid while the proposed action is still unsafe. It may target the wrong resource, exceed a delegated grant, use stale evidence, change after approval, or report success without changing the target as expected. Veraxiv binds authority to the exact action and rechecks that authority at the managed execution boundary.

The core operating rule is: **without a current valid decision, there is no managed side effect.** A model may provide a bounded signal or explanation when explicitly configured. Deterministic policy, identity, delegation, and required human approval determine authority. A model never grants permission.

## What is included

| Capability | Included behavior and current limit |
|---|---|
| Human identity | Local OIDC sign-in with separate operator, reviewer, and publisher identities generated for the installation. Human step-up uses an authenticator. |
| Workload identity | Local workload issuance and authenticated service identity for the included runtime. Tenant and principal authority come from server-verified identity, never a request body. |
| Delegation | Signed grants narrow through their ancestors and are checked for scope, expiry, revocation, and use. |
| Deterministic policy | Canonical action facts are evaluated by the policy path. Missing, stale, or invalid authority fails closed. |
| Human approval | The included native flow binds review to the action and decision context, checks reviewer authority and fresh proof, and requires reevaluation before execution. |
| Managed execution | The packaged managed target is a disposable local PostgreSQL database with a narrow SQL action grammar and a restricted execution role. This is not a general-purpose database adapter. |
| Reconciliation and receipts | The runtime compares observed database state with the approved result and records signed evidence for independent verification. A signature by itself does not prove an action was safe. |
| Web console | The current console provides an authenticated, read-only view of policy, action, approval, and evidence records. It does not provide a general policy editor or deployment wizard. |
| Agent integration | TypeScript, Python, Go, and Rust SDK source packages plus a local stdio MCP server. The clients are development packages; availability and method coverage differ by language. |
| Model integrations | No model provider is selected or configured by the default installation. The deterministic workflow runs without a model. Optional model workers require separate, explicit operator configuration. |
| Purpose-bound application-data reads | The native and SDK source is present but disabled by default. The normal local launcher does not configure a protected data source; the feature guide documents its status and security boundary. |

The local PostgreSQL end-to-end scenario has been exercised against the curated source package. It covers identity, policy signing and activation, tenant-bounded SQL normalization and review, fresh MFA approval, managed execution, state reconciliation, signed receipt verification, and refusal paths. This is scoped local evidence for the included scenario. It is not a production qualification or a claim that arbitrary database operations are supported. See [Capabilities and status](docs/CAPABILITIES.md) for the exact scope.

## How authority flows

```mermaid
flowchart LR
  A[Agent, SDK, or MCP] --> I[Authenticated identity]
  I --> D[Delegation chain]
  D --> N[Canonical action and evidence]
  N --> P[Deterministic policy]
  P -->|when required| H[Human approval]
  P --> X[Managed local adapter]
  H --> X
  X --> T[PostgreSQL demonstration target]
  T --> R[Observed-state reconciliation]
  R --> E[Signed receipt]
  E --> V[Independent verifier]
```

1. The caller proposes an intent. The server derives the acting principal and tenant from authenticated context.
2. The normalizer produces a canonical action and immutable digest. Unsupported or ambiguous requests are refused.
3. Veraxiv resolves the active grant chain and required evidence, then evaluates the action against a versioned policy.
4. A policy result such as `REQUIRE_APPROVAL` is not permission to execute. An authorized human reviews the bound action using fresh authentication; a new evaluation checks current authority.
5. The managed adapter checks the exact action, current decision, approval, grant state, target identity, and one-use execution admission before using its own restricted target credential.
6. Reconciliation reads the target. The resulting state is reported as verified, drifted, or unknown; it is never inferred from the agent's message.
7. Veraxiv signs a receipt that binds the action and observed result. An independent verifier checks the receipt against separately supplied trust roots.

For data structures and state transitions, read [System contracts](docs/01-system-contracts.md) and [Managed execution](docs/03-managed-execution.md). For the security boundaries, read [Security and conformance](docs/05-security-and-conformance.md).

## Quick start

Requirements: Docker Engine with the Compose plugin, Node.js 22.13 or newer, and OpenSSL. Keep installation state outside the source checkout.

```sh
git clone https://github.com/franciscohumarang/veraxiv.git
cd veraxiv
mkdir -p "$HOME/.local/share"
chmod 700 "$HOME/.local/share"
VERAXIV_STATE="$HOME/.local/share/veraxiv"
node tools/distribution/veraxiv.mjs init --state "$VERAXIV_STATE"
node tools/distribution/veraxiv.mjs build --state "$VERAXIV_STATE"
node tools/distribution/veraxiv.mjs up --state "$VERAXIV_STATE"
node tools/distribution/veraxiv.mjs info --state "$VERAXIV_STATE"
```

`init` creates a new private state directory and refuses to overwrite an existing one. It generates local passwords, signing material, Compose configuration, and a self-signed identity certificate. `build` records the exact image IDs for this installation; `up` starts those images without rebuilding or deleting data.

`info` prints the console and identity URLs, the private credentials file path, the certificate path, and the local account names. Read passwords directly from the private `local.env` file on your own machine. Do not commit that file or paste its contents into logs, support tickets, or chat. Enroll an authenticator on first sign-in. Browser trust of the generated identity certificate is an explicit local setup step; do not disable certificate validation globally.

The starter does not install an `ALLOW` policy or automatically approve an action. The console is an observation surface. To exercise the full included authority path with disposable data, follow the [managed PostgreSQL scenario](docs/tutorials/local-managed-database.md).

## Operate the installation

Use the same absolute state path for every command:

```sh
node tools/distribution/veraxiv.mjs status --state "$VERAXIV_STATE"
node tools/distribution/veraxiv.mjs config-check --state "$VERAXIV_STATE"
node tools/distribution/veraxiv.mjs down --state "$VERAXIV_STATE"
node tools/distribution/veraxiv.mjs up --state "$VERAXIV_STATE"
```

`status` inspects only this installation's Compose project. `config-check` parses the selected Compose configuration without starting services or printing credentials. `down` stops services and keeps volumes, passwords, signing keys, and local state. Do not remove the state directory as a troubleshooting step.

For port changes, backup cautions, certificate handling, first sign-in, and troubleshooting, use the detailed [installation and operations guide](INSTALL.md).

## Example use cases

The [scenario cookbook](docs/examples/scenario-cookbook.md) covers eight concrete allow and refusal outcomes in the disposable target, plus a separate SDK/MCP workflow. Copy the [sample inputs and action templates](docs/templates/README.md) to plan your own operator workflow.

### Constrain an agent's database change

An agent proposes deleting one row from the local sample table. Veraxiv binds the normalized SQL, target, delegation, and task reference; policy requires review; the reviewer checks the exact SQL and authenticates; the adapter runs only the approved predicate; reconciliation confirms which rows changed; and the receipt can be checked independently. The [scenario guide](docs/tutorials/local-managed-database.md) explains each stage and the expected rows.

### Review an action after it runs

The console shows action, decision, execution, reconciliation, policy, approval, and receipt status returned by the local API. Use the receipt verifier and its independent trust roots for verification. A `VERIFIED` state describes the observed target comparison; it does not establish that the original policy was appropriate.

### Add Veraxiv to an agent

Use an SDK to normalize and submit a local PostgreSQL proposal, or connect a compatible agent host through the local MCP process. Keep the workload proof source outside prompts and source code. The [SDK guide](docs/02-sdk-and-agent-integration.md), [normalization tutorial](docs/tutorials/sdk-postgres-normalization.md), and [MCP guide](docs/tutorials/coding-agent-local.md) describe the integration boundary.

### Run without a model

The normal local policy and database scenario uses deterministic policy and does not need Jev or another model provider. The default installation has no model provider configured. Source includes optional Jev `jev-1.13.0` decision-signal and Ollama `qwen3:0.6b` summary profiles. The standard launcher does not start them; their operator inputs and limits are in [Model profiles and authority](docs/runbooks/model-profiles.md).

## Repository map

| Path | What it contains |
|---|---|
| `apps/web/` | Veraxiv landing page, local documentation view, and authenticated read-only console |
| `services/control/` | Control API, policy lifecycle, session boundary, and action records |
| `services/local-bootstrap/` | Local identity, delegation, signer, runtime, and service bootstrap |
| `enforcement/` | Identity, delegation, policy, approval, managed execution, evidence, cryptography, and receipt verification |
| `packages/` | Shared contracts and TypeScript, Python, Go, and Rust SDK source |
| `integrations/` | MCP, decision-signal, telemetry, and runtime components |
| `deploy/local/` | Docker Compose services, local identity, and PostgreSQL demonstration target |
| `docs/` | Architecture, operating guides, security contracts, SDK documentation, scenarios, and FAQ |
| `docs/examples/` and `docs/templates/` | Runnable scenario descriptions, sample local host/request configuration, and reusable action planning templates |
| `tests/product/` | Task-scoped acceptance scenarios, including the disposable local PostgreSQL workflow |

## Scope and maturity

Veraxiv Open Core is a self-hosted development snapshot. Its supported managed action is the included local PostgreSQL scenario. The SDKs and optional provider components are supplied as source; they are not all packaged as registry releases or enabled in the default installation. The browser console is read-only for records today. Read [Capabilities and status](docs/CAPABILITIES.md) before relying on a path beyond the exercised scenario.

No compliance certification, arbitrary SQL support, production recovery guarantee, or qualification for environments other than the tested local setup is claimed. The project is Apache-2.0; third-party components retain their own licenses. See [LICENSE](LICENSE), [Security policy](SECURITY.md), and [Contributing](CONTRIBUTING.md).

## Documentation

- [Documentation map](docs/README.md) · [Frequently asked questions](docs/FAQ.md)
- [Install and operate Veraxiv](INSTALL.md) · [Local operations runbook](docs/runbooks/local-product-installation.md)
- [Architecture and trust boundaries](docs/ARCHITECTURE.md) · [Capabilities and status](docs/CAPABILITIES.md)
- [System contracts](docs/01-system-contracts.md) · [SDK and agent integration](docs/02-sdk-and-agent-integration.md)
- [Managed execution and receipts](docs/03-managed-execution.md) · [Security and conformance](docs/05-security-and-conformance.md)
- [Local managed database scenario](docs/tutorials/local-managed-database.md) · [SDK normalization](docs/tutorials/sdk-postgres-normalization.md) · [MCP setup](docs/tutorials/coding-agent-local.md)
- [Model profile guide](docs/runbooks/model-profiles.md) · [Purpose-bound data-read status](docs/runbooks/application-secret-read.md)
- [Task references](docs/tutorials/sdk-task-references.md) · [Event traversal](docs/tutorials/sdk-event-traversal.md) · [Application-data read status](docs/runbooks/application-secret-read.md)

## License

Apache-2.0. See [LICENSE](LICENSE).
