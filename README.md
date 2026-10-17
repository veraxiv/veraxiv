# Veraxiv Open Core

**Local, self-hosted authority for consequential AI-agent actions.**

![Veraxiv: identity, delegation, deterministic policy, approval, local execution, and verified evidence](apps/web/public/veraxiv-oss-banner.svg)

**Development snapshot `0.1.0-dev` · Apache-2.0 · Docker Compose**

Veraxiv sits between an agent and a protected action. It checks who is acting, the full delegation chain, the exact requested change, deterministic policy, required human approval, and observed target state. The action runs through a managed adapter, and the result is recorded as evidence that another system can verify.

This repository is the self-hosted local edition. It includes the web console, control API, local identity and policy services, SDKs, MCP client, and a PostgreSQL demonstration target. The product can be built and run locally in Docker. Hosted deployment and external customer action-target adapters are outside this repository.

<p align="center"><a href="https://github.com/franciscohumarang/veraxiv">Source</a> · <a href="INSTALL.md">Install</a> · <a href="docs/ARCHITECTURE.md">Architecture</a> · <a href="docs/CAPABILITIES.md">Capabilities and status</a></p>

## Why Veraxiv

An agent credential can be valid while the action is wrong. The request may use the wrong resource, exceed delegated scope, carry stale evidence, change after approval, or produce an unexpected result. Veraxiv makes authority specific to the action and checks it again at the protected execution boundary.

The system is designed around one rule: **without a valid decision, there is no managed side effect.** Models can contribute bounded signals, but deterministic policy and configured human approval remain authoritative.

## Product capabilities

| Area | Local edition |
|---|---|
| Identity | OIDC-backed human console sessions and authenticated workload identity |
| Delegation | Scope narrowing through ancestors, with expiry, revocation, and use limits |
| Policy | Versioned policy bundles, deterministic evaluation, review, signing, and activation |
| Human review | Approval bound to the exact action and decision context |
| Execution | Local managed PostgreSQL action path; adapter credentials stay at the boundary |
| Reconciliation | Reads observed target state and records verified, drift, or unknown outcomes |
| Evidence | Signed receipts and independent receipt verification |
| Agent integration | TypeScript, Python, Go, and Rust SDKs, plus a local MCP client |
| Optional models | Explicitly configured bounded signals and summaries; models do not grant authority |
| Deployment | Local Docker Compose profile with local identity, control, enforcement, and PostgreSQL services |

The curated local Docker workflow has passed end-to-end against the included PostgreSQL demonstration target. This is task-scoped local evidence, not production qualification; see [Capabilities and status](docs/CAPABILITIES.md) for what was exercised and what remains unqualified.

## Authority lifecycle

```mermaid
flowchart LR
  A[Agent / SDK / MCP] --> I[Authenticated identity]
  I --> D[Delegation chain]
  D --> P[Deterministic policy]
  P -->|when policy requires| H[Human approval]
  P --> X[Managed local adapter]
  H --> X
  X --> T[Local PostgreSQL target]
  T --> R[Reconciliation]
  R --> E[Signed receipt]
  E --> V[Independent verifier]
```

The request body cannot set its own tenant or principal authority. A model response, signature, or agent claim is not permission. Approval binds to the canonical action. Execution checks live authority again. Reconciliation reports target-observed state.

## Run locally

Requirements: Docker Engine with the Compose plugin, Node.js 22.13 or newer, and OpenSSL. Choose a new private state directory outside the source checkout.

```sh
node tools/distribution/veraxiv.mjs init --state /absolute/path/veraxiv-local
node tools/distribution/veraxiv.mjs build --state /absolute/path/veraxiv-local
node tools/distribution/veraxiv.mjs up --state /absolute/path/veraxiv-local
node tools/distribution/veraxiv.mjs info --state /absolute/path/veraxiv-local
```

The installer creates the local identity provider, operator/reviewer/publisher identities, and private signing configuration. Sign in and enroll an authenticator. Bootstrap does not install an ALLOW policy or automatically approve an action. Configure the policy and reviewer explicitly before the first managed action.

See [Install Veraxiv](INSTALL.md) for requirements, state handling, start/stop commands, and the full [managed database walkthrough](docs/tutorials/local-managed-database.md).

## Use cases

### Guard a database change

An agent proposes a destructive SQL operation against the included local PostgreSQL target. Veraxiv authenticates the workload, normalizes the request, evaluates policy, requests approval where required, executes with adapter-held credentials, then reconciles the resulting state and records a receipt. The [walkthrough](docs/tutorials/local-managed-database.md) shows the complete scenario and failure cases.

### Review what an agent did

Inspect the proposal, exact action digest, policy result, approval status, execution outcome, observed state, and signed receipt in the local console. A receipt can be verified independently; its signature alone does not prove that the action was safe.

### Integrate an agent or tool

Use a typed SDK or the local MCP client to submit an action intent. The agent supplies workload credentials, but the server resolves the tenant and principal from trusted identity state. Start with [SDK and agent integration](docs/02-sdk-and-agent-integration.md).

### Use model signals without model authority

Decision models can return bounded signals when explicitly configured. A deterministic policy decides whether the action is permitted. The local installation can run without an external model provider.

## Repository map

| Path | Purpose |
|---|---|
| `apps/web/` | Local product landing page, documentation, and authenticated console |
| `services/control/` | Local control API, policy lifecycle, session boundary, and action proposals |
| `services/local-bootstrap/` | Local identity, delegation, signer, runtime, and service bootstrap |
| `enforcement/` | Identity, delegation, policy, approval, managed execution, evidence, cryptography, and receipt verification |
| `packages/` | Shared contracts and TypeScript, Python, Go, and Rust SDKs |
| `integrations/` | Local MCP, decision-signal, and telemetry integrations |
| `deploy/local/` | Self-hosted Docker Compose profile and local PostgreSQL target |
| `docs/` | Architecture, product contracts, security, SDK guides, and local tutorials |

## Scope

This is a local-only development snapshot. It does not include hosted deployment, billing, or external customer action-target adapters. External target credentials and production cloud configuration are not included. No hosted service availability, compliance certification, or production qualification is claimed. The packaging boundary and its relationship to the PRD are recorded in the [local edition ADR](adr/resolved/ADR-OSS-LOCAL-EDITION.md).

The full commercial hosted and enterprise solutions are maintained separately. This repository documents and builds the local self-hosted product only.

## Documentation

- [Install locally](INSTALL.md)
- [Architecture and trust boundaries](docs/ARCHITECTURE.md)
- [Capabilities and qualification](docs/CAPABILITIES.md)
- [System contracts](docs/01-system-contracts.md)
- [SDK and agent integration](docs/02-sdk-and-agent-integration.md)
- [Managed execution](docs/03-managed-execution.md)
- [Security and conformance](docs/05-security-and-conformance.md)
- [Local managed database walkthrough](docs/tutorials/local-managed-database.md)
- [Contribution guide](CONTRIBUTING.md) · [Security policy](SECURITY.md)

## License

Veraxiv Open Core is licensed under Apache-2.0. Third-party components retain their own licenses. See [LICENSE](LICENSE).
