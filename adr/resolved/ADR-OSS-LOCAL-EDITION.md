# ADR: Public self-hosted local edition

- Date: 2026-10-17
- Status: Resolved
- Scope: Public repository packaging

## Context

PRD §§40 and 51 recommend publishing the schemas, receipt verifier, SDKs, policy examples, local gateway, adapter SDK, CLI, and transparency-log verifier. They classify the hosted control plane, dashboards, organization and fleet management, enterprise identity, hosted evidence, and enterprise adapters as commercial capabilities.

The product owner later directed that the existing local application remain runnable and publishable as the self-hosted Open Core edition, including its local API, local dashboard, local identity/bootstrap, policy, approval, PostgreSQL execution, reconciliation, and receipt flow. The hosted cloud service and billing remain private. Customer action-target adapters for Azure, Cloud Run, GitHub, and Kubernetes are excluded.

## Decision

Publish the tested local self-hosted product from the curated distribution archive. Keep hosted deployment, billing, and customer action-target adapters out of the public repository. Preserve the full source checkout separately. This packaging decision does not change the PRD security invariants: deterministic policy remains authoritative; invalid or missing decisions cannot cause managed side effects; tenant authority comes from authenticated server context; execution is bound to the approved action; and reconciliation determines observed-state truth.

## Consequences

- The public edition runs locally and includes the local console and control API; it does not include the hosted service or hosted multi-tenant operations.
- The supported managed action path in this edition is the local PostgreSQL demonstration target. Other external customer targets are not packaged.
- Billing, hosted deployment configuration, provider credentials, and hosted customer data are not included.
- The README and capabilities guide describe only the local edition and identify its development and production-qualification limits.
- Any change to the public/private feature boundary must update this ADR and the distribution allowlist.
