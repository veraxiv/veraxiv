# Capabilities and qualification

This page distinguishes source code from an operator-ready workflow. Veraxiv Open Core is a self-hosted development snapshot for one operator. The default local profile supplies a complete, deliberately constrained PostgreSQL demonstration path and its core authority services.

The current release boundary is explicit: this repository contains the self-hosted Open Core snapshot. A hosted service and an Enterprise release are not generally available here. See [Editions and deployment options](DEPLOYMENT-OPTIONS.md) before treating any additional deployment, support, or organization-scale capability as available.

## Included capabilities

| Capability | Current state | Operator-visible behavior |
|---|---|---|
| Local installation | Runnable through `tools/distribution/veraxiv.mjs` and Docker Compose | Create private state, build pinned local image IDs, start, inspect, stop, and resume one Compose project. |
| Human identity | Included in the default local profile | Local OIDC login with operator, reviewer, and publisher identities; authenticator enrollment is explicit. |
| Workload identity | Included in the local runtime | Workload requests are authenticated by the local identity boundary. Tenant and principal come from verified server context. |
| Delegation | Included in the authority path | Signed grant chains are checked for scope narrowing, expiry, revocation, and use. |
| Deterministic policy | Included and used by the database scenario | Canonical action facts and current policy determine the authorization result. Missing or invalid inputs do not become ALLOW. |
| Human approval | Included in the authority path | Reviewer authority and a fresh original human proof are bound to the action and decision context. Approval triggers reevaluation; it does not itself dispatch an action. |
| Managed database action | Included for the disposable local PostgreSQL target | A bounded normalizer and restricted execution role handle the supported sample mutation. This is not an arbitrary SQL gateway. |
| Reconciliation | Included in the database scenario | The service reads target state after execution and distinguishes verified, drifted, or unknown outcomes. |
| Receipts and transparency evidence | Included in the database scenario | The receipt worker signs result evidence; the verifier checks it against separately supplied trust material. |
| SDK clients | TypeScript, Python, Go, and Rust source packages are included | Clients validate bounded wire contracts and call the API. They do not make authorization decisions or prevent callers from bypassing them. Packages are development source rather than published registry releases. |
| MCP server | Local PostgreSQL tool profile included | A stdio process forwards bounded proposal, evaluation, execution, and receipt operations to Veraxiv. Host setup and proof-source requirements are documented separately. |
| Web console | Included, authenticated, read-only | Displays the local session and current policy, action, approval, and evidence records. It is not currently a general policy editor or installation wizard. |
| Model workers | Optional source components; not enabled by default | No model provider is configured by `init`. Deterministic policy works without one. Source defines Jev `jev-1.13.0` decision-signal, Ollama `qwen3:0.6b` summary, and local signal profiles; none is started by the normal launcher. See [Model profiles and authority](runbooks/model-profiles.md). |
| Purpose-bound application-data reads | Native and SDK source only; disabled by default | The normal installer does not configure the encrypted source, key provider, or protected enablement flow. Use synthetic fixtures for development only; see the [feature status](runbooks/application-secret-read.md). |

## Demonstrated scenario

The recorded local acceptance run on 2026-10-17 built the Compose images, started healthy services, and exercised separate operator, reviewer, and publisher identities. The scenario signed and activated its sample policy; normalized and independently reviewed a tenant-bounded SQL mutation; required fresh human MFA approval; executed through the restricted adapter; reconciled observed database state; created and verified a signed receipt; and refused changed SQL, scope expansion, tenant override, wrong peer, premature execution, and replay paths. Its disposable Compose project, volumes, network, and temporary state were removed after the run.

The archived task record also reports a TypeScript SDK build, 27 local MCP checks, 33 Rust adapter-SDK checks, and a focused gateway-query compile. These are task-scoped source checks from the recorded snapshot. This documentation update does not rerun them. See the test source under `tests/product/` and each SDK package for the exact checks.

## Boundaries and remaining limits

- The only packaged managed action target is the local PostgreSQL demonstration. Do not point it at important data or assume it supports arbitrary schemas, SQL, accounts, or database servers.
- The console shows records but does not provide general policy editing, membership administration, or provider configuration. Do not mistake a visible policy or action for an editable workflow.
- SDK source packages are not published to package registries; install/build instructions and method coverage are package-specific.
- MCP has a local stdio server, but this repository's task evidence does not qualify every external agent host, host operating system, or workload assertion broker.
- Decision and summary models are not selected by default. Do not infer model egress, health, accuracy, or authority from a package, profile name, setting, or previous test.
- The recorded database scenario does not qualify arbitrary target integrations, large-scale operation, production recovery, upgrade migrations, compliance, or independent security review.
- A valid signature proves only that signed content matches a trusted key and verification policy. It does not prove that an action was safe or that a policy was appropriate.

## Reading the status correctly

“Implemented” means source exists. “Runnable” means the packaged local launcher can start it from a new state directory. “Scenario exercised” means the specific task journey was run with its stated fixtures and target. None of those terms means every product path has been independently qualified.

Before relying on an unexercised path, inspect the relevant source, identify the trust boundary and target, configure a disposable local environment, and run only that path's scoped checks. Do not promote synthetic evaluation fixtures into independent qualification evidence.
