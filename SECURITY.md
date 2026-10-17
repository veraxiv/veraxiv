=# Security policy

No production version is released in this seed repository. The harness and website demonstration are not an enforcement service.

For a suspected vulnerability, do not put credentials, customer evidence, or exploit details involving a real tenant into public issues. Once this repository is hosted and the owner has enabled private vulnerability reporting, use that private channel. Until then, this workspace has no monitored security inbox or assigned response owner; do not send sensitive reports to an unverified address. Before a release, the owner must publish a monitored contact, acknowledgement/triage expectations, supported-version policy, and coordinated-disclosure process. This policy is not an on-call or response-time commitment.

The managed execution boundary must resist direct tool bypass, revoked/stale delegation, changed approved artifacts, replay, confused deputy and cross-tenant access. See PRD §45 and docs/05-security-and-conformance.md. The harness orchestrates trusted local coding tools; it is not a hardened sandbox for hostile agents. Run it in an isolated development checkout with no production secrets. Hash checks detect accidental source drift but are not cryptographic attestations against an agent with the same operating-system privileges.
