# Contributing to Veraxiv Open Core

Contributions should make the self-hosted product easier to understand, operate, and secure. Useful work includes deterministic authorization, identity and delegation, exact human approval, managed local execution, reconciliation, receipts, SDK interoperability, local agent integration, examples, and operator documentation.

Before proposing a change:

1. Read [the product and security contracts](docs/README.md).
2. Identify the authority boundary and the exact failure behavior the change affects.
3. Add or update task-scoped checks for the affected module; avoid claiming broad product qualification from narrow checks.
4. Document actual commands, results, setup requirements, and limitations.
5. Keep secrets, private state files, and real credentials out of source, test fixtures, and logs.

The public console is read-only for records. Do not document a policy editor, provider wizard, or operation as available unless it exists in the packaged application and has a runnable scenario. Read [Capabilities and status](docs/CAPABILITIES.md) for the current scope.

## Local checks

Use the package-specific instructions in each affected module. The local acceptance journey is `node tests/product/local-postgres-workflow.mjs`; it creates and cleans up a disposable test environment. Do not point it at data you need to preserve.

## License

By contributing, you agree that your contributions are provided under the Apache-2.0 license in [LICENSE](LICENSE).
