# Security policy

Veraxiv protects consequential agent actions. We welcome reports that identify a concrete way to bypass identity, tenant isolation, delegation, deterministic policy, required human approval, action integrity, managed execution, reconciliation, or evidence verification.

## Report privately

Do not put credentials, customer evidence, personal data, or exploit details involving a real system into public issues or pull requests. Use the repository's private vulnerability reporting channel only after confirming that it is enabled and monitored. If private reporting is unavailable, do not send sensitive details to an unverified address; first ask the project owner to publish a monitored security contact and response process.

A useful report includes the affected commit or version, the security boundary, a minimal reproduction using synthetic data, expected versus observed behavior, and any preconditions. Redact tokens, private keys, customer records, and unrelated logs.

## Scope and response

The repository is a development snapshot. No on-call, response-time, supported-version, or coordinated-disclosure commitment is implied. The project owner should publish those details before declaring a stable security release.

## Safe testing

Use only local disposable environments that you own or are authorized to test. Do not test against another person's tenant, target, account, or installation. See [the local installation guide](INSTALL.md) and [security contracts](docs/05-security-and-conformance.md).
