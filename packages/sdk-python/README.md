# Veraxiv Python SDK

This is the Python client for the self-hosted local Veraxiv edition. It provides strict request and response validation, action lifecycle methods, local PostgreSQL normalization, and purpose-bound application-secret reads when a local source is explicitly enabled. It does not install target adapters or grant authority.

The package requires Python 3.12 or later and uses the standard library at runtime.

## Install locally

Build and install a wheel into a private virtual environment:

```sh
python3.12 -m venv .venv
.venv/bin/python -m pip install build
.venv/bin/python -m build
.venv/bin/python -m pip install dist/veraxiv-0.1.0-py3-none-any.whl
```

## Use the client

Configure an authenticated Veraxiv endpoint and a credential callback. The endpoint must use HTTPS; HTTP is allowed only for loopback development. Credentials do not grant authority: identity, tenant, delegation, policy, human approval, managed execution, and reconciliation remain server responsibilities.

`client.actions.normalize_postgres(input)` stages bounded SQL for the included local PostgreSQL target. It returns a proposal and does not authorize execution. Continue through evaluation, any policy-required original-user approval, managed execution, reconciliation, and receipt verification. See the [local managed database walkthrough](../../docs/tutorials/local-managed-database.md).

For one-time purpose-bound application-data reads, `normalize_application_secret` creates a proposal and `read_secret` performs the read after native authorization. The source is disabled by default. Returned bytes are bounded; clear them after use and never log or serialize them. See the [application secret read runbook](../../docs/runbooks/application-secret-read.md).

## Run SDK tests

```sh
python3.12 -m unittest discover -s tests -p 'test_*.py'
```

These tests exercise local client behavior against synthetic contracts and loopback HTTP services. They do not replace the repository's [local Docker workflow](../../tests/product/local-postgres-workflow.mjs), which checks the native managed PostgreSQL path.
