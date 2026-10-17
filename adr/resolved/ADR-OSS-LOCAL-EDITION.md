# ADR: Veraxiv Open Core local distribution

- Date: 2026-10-17
- Status: Resolved
- Scope: Public source package

## Context

The product owner directed that Veraxiv be published as Open Core while retaining a runnable self-hosted product for a single operator. The source package must include the local application, identity/bootstrap, control API, deterministic policy, approval, managed PostgreSQL demonstration, reconciliation, evidence, SDKs, and MCP client needed to understand and exercise the included workflow.

The product security invariants remain unchanged: deterministic policy is authoritative; invalid or missing decisions cannot cause managed side effects; tenant authority comes from authenticated server context; execution is bound to the approved action; and reconciliation determines observed-state truth.

## Decision

Distribute the curated local source package with its launcher, Docker Compose profile, documentation, development SDKs, local PostgreSQL scenario, and task-scoped evidence. Describe the exact implementation and qualification limits. Do not present a source module or profile as an operator-ready capability unless its configuration and runtime path are documented and exercised.

Publish one consistent edition and deployment statement in the README, documentation, and OSS landing page. The current source snapshot is self-hosted Open Core; hosted and Enterprise releases are not generally available in this package. Do not imply managed operations, service commitments, or Enterprise entitlements until a release defines and documents them.

## Consequences

- The local Compose installation is the supported packaged run path in this snapshot.
- The managed-action example is restricted to its disposable PostgreSQL target and bounded SQL operation.
- Generated passwords, signing material, local identity certificate, and runtime configuration remain in a private state directory outside the checkout.
- The console is described as read-only for records; documentation does not imply a general administration or policy-authoring interface.
- SDK and optional provider components are identified as source packages unless separately published and qualified.
- Edition availability is stated plainly: this snapshot is the self-hosted Open Core development release; hosted and Enterprise releases are not claimed as available.
- Changes to the source-package allowlist, supported local workflow, or stated qualification must update this record and `SOURCE-INVENTORY.json`.
