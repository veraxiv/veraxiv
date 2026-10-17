# Veraxiv Python SDK

This is an unpublished development client for the Veraxiv API. It provides strict request and response validation and action lifecycle methods. It does not establish identity, select a tenant, approve actions, or grant execution authority.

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

Configure an authenticated Veraxiv endpoint and a credential callback. Use HTTPS except for loopback development. A credential does not grant authority; server identity, tenant, delegation, policy, human approval, execution, and reconciliation checks remain in force.

`client.actions.normalize_postgres(input)` stages a bounded SQL request for the included local PostgreSQL target. It returns a proposal and does not authorize execution. Continue through evaluation, any policy-required original human approval, managed execution, reconciliation, and receipt verification. See the [local managed database walkthrough](../../docs/tutorials/local-managed-database.md) and [SDK integration guide](../../docs/02-sdk-and-agent-integration.md).

The client has dedicated purpose-bound application-data methods, but the native source path is disabled by default and does not have a packaged operator setup flow. Read the [application-data status and boundary](../../docs/runbooks/application-secret-read.md) before using those methods.

## Check the SDK

```sh
python3.12 -m unittest discover -s tests -p 'test_*.py'
```

These tests exercise client behavior against synthetic contracts and loopback HTTP services. They are not the repository's native local PostgreSQL acceptance scenario.
