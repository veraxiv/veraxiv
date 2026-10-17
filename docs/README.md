# Veraxiv Open Core documentation

These guides describe the self-hosted local edition: its control API, deterministic authority flow, managed PostgreSQL demonstration, SDKs, and local Docker setup. Hosted deployment and external customer action-target adapters are outside this repository.

## Start here

- [Architecture and trust boundaries](ARCHITECTURE.md)
- [Capabilities and qualification status](CAPABILITIES.md)
- [Install locally with Docker Compose](../INSTALL.md)
- [Local managed PostgreSQL walkthrough](tutorials/local-managed-database.md)
- [Local authority walkthrough](tutorials/local-authority-walkthrough.md)

## Product contracts

- [System contracts](01-system-contracts.md)
- [SDK and agent integration](02-sdk-and-agent-integration.md)
- [Managed execution and receipts](03-managed-execution.md)
- [Security and conformance](05-security-and-conformance.md)
- [Operational analytics and fleet views](api/operational-analytics-and-fleet.md)

## Operator and developer guides

- [Local development](tutorials/local-development.md)
- [Coding-agent integration](tutorials/coding-agent-local.md)
- [Native SQL review](tutorials/native-sql-review.md)
- [Membership invitations](tutorials/membership-invitations.md)
- [Console ownership](tutorials/console-ownership.md)
- [Telemetry](runbooks/adapter-telemetry.md)
- [Threat model](security/T31-threat-model.md)

Examples use local or synthetic data. Read the qualification status before relying on a capability or integration.
