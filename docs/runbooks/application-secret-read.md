# Purpose-bound application-data reads

This is an advanced source capability, not part of the normal PostgreSQL quick start. The SDKs contain dedicated normalization and byte-read methods, and the native enforcement source has a purpose-bound application-data read path. The default installation disables it. The current public launcher and console do not provide a guided source-provisioning workflow, so do not use it for valuable data based only on the API or SDK methods being present.

## What the feature is designed to do

A workload proposes one logical data identifier and purpose. Native normalization pins an immutable version and content commitment and derives the recipient identity from authenticated server state. A narrowly scoped grant, deterministic policy, and any required fresh human approval authorize one exact read. The dedicated read operation rechecks the current action and authority, claims access once, and returns bounded bytes on the authenticated request.

The value is not returned by generic action execution. It is not an ordinary evidence upload, task reference, model prompt, or reusable download URL. A read may have completed even if the caller loses its response; never automatically retry it with a new idempotency key.

## Security requirements in source

The native path expects a private encrypted source, a separate key provider, distinct non-root service identities, private Unix sockets, fixed purpose and recipient allowlists, original workload proof, current authorization and decision roots, and an explicit disabled-by-default setting. The source and keys do not belong in the agent, browser, SDK configuration, repository, environment variables, or logs. The response is bounded to 16 KiB, is not a JSON value, and uses no-store behavior. Clear returned bytes after use and do not serialize them.

The signed receipt can record metadata that a configured source version was accessed and a release claim was made. It does not prove the client used the value safely or that a client received it after a lost response.

## Current operator limit

The distribution does not include a documented, one-command local source installer and runtime profile for this feature. The default local stack does not configure the source, source key provider, trusted configuration roots, or enabled setting. Do not enable the feature by manually copying a private development configuration into a persistent installation. Until an operator-ready local setup and its complete scoped acceptance path are packaged, use the SDK and native source only for development against owned synthetic fixtures.

The ordinary action flow remains [the local PostgreSQL walkthrough](../tutorials/local-managed-database.md). Read [Capabilities and qualification](../CAPABILITIES.md) before treating any source-only path as available to an operator.
