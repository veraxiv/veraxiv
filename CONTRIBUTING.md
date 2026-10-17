# Contributing

Contributions to Veraxiv Open Core should improve the local self-hosted product, deterministic authorization, human approval, managed local execution, reconciliation, receipts, SDK interoperability, security, examples, or documentation.

The public edition is local-only. Hosted deployment and external customer action-target adapters belong to separate hosted/enterprise offerings and are outside this repository.

Before changing authorization behavior, read [system contracts](docs/01-system-contracts.md), [security and conformance](docs/05-security-and-conformance.md), and the affected module documentation. Preserve fail-closed behavior, authenticated server authority, exact approval binding, credential boundaries, and evidence integrity.

Keep secrets, private configuration, customer data, and production credentials out of commits. Describe the affected modules and any task-scoped checks performed in the contribution. Do not claim a provider integration is live unless it was qualified against a real sandbox.
