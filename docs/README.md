# Veraxiv Open Core documentation

These guides explain the self-hosted local product from installation through agent integration and evidence review. They are written for a single operator who wants to understand the authority path, run the included database scenario, and inspect the current limits before relying on any component.

## Complete beginner and operator guide

[Community 101 operator manual](community/COMMUNITY-MANUAL.md) - a version-aware guide for users and agents, including a dedicated UI walkthrough, CLI tutorials, sample prompts, PostgreSQL/Kubernetes examples, capability limits, evidence, operations and troubleshooting. [Download the PDF](community/COMMUNITY-MANUAL.pdf).

Read its snapshot contract first: the current packaged console is read-only. Newer candidate-only procedures are clearly gated and do not claim missing product features are available here.

## Start here

1. [Install and operate Veraxiv](../INSTALL.md) — prerequisites, state, first sign-in, lifecycle commands, troubleshooting, and removal.
2. [Editions and deployment options](DEPLOYMENT-OPTIONS.md) — what this self-hosted release includes and which hosted or Enterprise options are not yet available.
3. [Capabilities and qualification](CAPABILITIES.md) — what is included, what has been exercised, and what remains limited.
4. [Architecture and trust boundaries](ARCHITECTURE.md) — components, state transitions, authority, credentials, and evidence flow.
5. [Frequently asked questions](FAQ.md) — practical answers about decisions, models, approvals, data, and the local target.
6. [Examples and templates](examples/README.md) — eight authority outcomes, a local MCP setup, sample inputs, and reusable action planning templates.

## Learn the authority model

- [System contracts](01-system-contracts.md) — canonical action, delegation, evidence, decision, approval, execution, receipt, errors, and state transitions.
- [Managed execution](03-managed-execution.md) — exact-action admission, dispatch, retries, reconciliation, and receipt behavior.
- [Security and conformance](05-security-and-conformance.md) — invariants, abuse cases, negative paths, and what a signature does and does not establish.

## Follow a working scenario

- [Scenario cookbook](examples/scenario-cookbook.md) — accepted and refused actions, review, evidence, and the local MCP journey.
- [Local managed PostgreSQL scenario](tutorials/local-managed-database.md) — exact steps, expected sample rows, policy decision, human review, execution, observed state, and receipt.
- [SDK PostgreSQL normalization](tutorials/sdk-postgres-normalization.md) — how SDK clients turn SQL input into a bounded proposal; why it does not authorize execution.
- [SDK human approval](tutorials/sdk-human-approval.md) — caller-supplied fresh human proof and exact-action approval contract.
- [SDK task references](tutorials/sdk-task-references.md) and [event traversal](tutorials/sdk-event-traversal.md) — evidence classes and bounded read behavior.
- [Local coding-agent and MCP setup](tutorials/coding-agent-local.md) — optional stdio process, host configuration, proof boundary, and usage sequence.

## API, source, and operations

- [SDK and agent integration](02-sdk-and-agent-integration.md) — language packages, credential rules, client lifecycle, and limits.
- [Local installation runbook](runbooks/local-product-installation.md) — inspect, start, stop, troubleshoot, preserve, and remove one installation.
- [Compose profile](../deploy/local/README.md) — services and local network boundaries.
- [MCP server](../integrations/mcp/README.md) — tools, local profile, credential source, and process behavior.
- [Model profiles and authority](runbooks/model-profiles.md) — Jev, the optional Qwen3 0.6B summary worker, local signal profiles, defaults, and setup limits.
- [Decision-signal source profile](../deploy/local/signal.README.md) — advanced local-only model worker configuration and its qualification limits.
- [Purpose-bound application-data read](runbooks/application-secret-read.md) — native and SDK source status, security requirements, and why it is not an operator-ready local workflow.
- [Templates and sample configuration](templates/README.md) — generate host configuration, prepare task and request inputs, and plan a new protected action.

## Read the current state honestly

Veraxiv's SDKs and optional provider components are source packages. The default local installation does not select a model provider. The browser console is read-only for records. The included managed target is a disposable PostgreSQL demonstration. Read [Capabilities and qualification](CAPABILITIES.md) before treating any other source module as an operator-ready workflow.
