# Capabilities and qualification

This is the self-hosted local edition of Veraxiv Open Core. The source tree includes the web console, TypeScript control service, local identity/bootstrap services, policy and evidence components, language SDKs, and a local Docker Compose profile.

## Intended local capabilities

- Authenticate a human operator and local workload.
- Create and constrain delegated grants.
- Evaluate deterministic policy over canonical local action proposals.
- Require human approval where configured.
- Execute approved actions through a managed local PostgreSQL adapter.
- Reconcile observed state and generate independently verifiable receipts.
- Integrate agents through SDKs and a local MCP client.

## Explicit exclusions

- Hosted Veraxiv deployment and hosted multi-tenant operations.
- Billing and hosted subscription management.
- External customer action-target adapters.

Hosted operations are maintained separately and are not included in this repository.

## Qualification status

The included local workflow was exercised from a curated source archive on 2026-10-17. Its Docker images built, the Compose services became healthy, and the PostgreSQL scenario passed through local OIDC logins for separate author, reviewer, and publisher identities; deterministic policy signing and activation; tenant-bounded SQL normalization and independent review; original-user MFA approval; managed execution; observed-state reconciliation; signed receipt creation and verification; and rejection of altered, expanded, cross-tenant, and wrong-peer requests. The disposable Compose project, volumes, and networks were removed after the run.

The final curated archive also passed the TypeScript SDK build, all 27 local MCP tests, all 33 Rust adapter-SDK unit tests, and a focused compile of the local gateway-query helper. Earlier candidate archives passed 55 TypeScript SDK tests, 46 Python SDK tests, Go race tests, and 32 Rust SDK client tests; the SDKs were unchanged in the final curation. These checks and the local end-to-end scenario exercise the included self-hosted paths. They do not establish production readiness, qualification on other operating systems, external target-provider behavior, hosted operations, scale, or production recovery and upgrade procedures. Read [security and conformance](05-security-and-conformance.md) before relying on the product in a sensitive environment.

No hosted tenant, external target credentials, or production deployment are included. Do not use synthetic fixtures as independently reviewed evaluation evidence. See [security and conformance](05-security-and-conformance.md) and the [local installation guide](../INSTALL.md).
