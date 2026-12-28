# Editions and deployment options

This page describes what is available in the `0.1.0-dev` source snapshot. It separates the self-hosted product in this repository from deployment options that are not released here.

## Available now: self-hosted Veraxiv Open Core

One operator can build and run the included product locally with Docker Compose. The package includes the web application and authenticated, read-only console; control API; local identity and policy services; deterministic authorization, human approval, managed execution, reconciliation, and signed evidence; development SDKs; an MCP server; and a constrained PostgreSQL demonstration target.

The default authority workflow does not require a model provider or an external Veraxiv service. The included end-to-end database scenario is runnable with disposable data. See [Install and operate](../INSTALL.md), [Capabilities and qualification](CAPABILITIES.md), and the [scenario cookbook](examples/scenario-cookbook.md).

This is a development snapshot, not a production qualification. The managed target is the local PostgreSQL demonstration, the console is read-only, and backup/restore, retained-data upgrades, and production operations are not qualified. The [capability matrix](CAPABILITIES.md) describes these boundaries in detail.

## Hosted service

There is no generally available hosted Veraxiv service in this release. This repository does not include a hosted service commitment, service-level agreement, or managed operations offering. Do not interpret roadmap discussions or architecture options as current availability.

## Enterprise deployment

There is no generally available Enterprise release or feature entitlement in this source snapshot. Capabilities such as centralized organization administration, enterprise identity, customer-managed keys, fleet-wide operations, or contractual support must not be assumed available based on source modules or future plans. Availability and scope will need to be documented against a release before users rely on them.

## Choose a path

| If you need… | Current path |
|---|---|
| To inspect the authority lifecycle and run the included local scenario | Use the self-hosted Open Core package and disposable PostgreSQL target. |
| A supported hosted service, managed backups, an uptime commitment, or vendor-operated upgrades | Hosted Veraxiv is not currently a generally available, production-supported release. |
| Enterprise administration, a qualified production deployment, or contractual support | Veraxiv Enterprise is not currently a generally available, production-supported release. |

We will update this page when an additional deployment option has a defined release scope, operator documentation, and published availability. No feature should be considered available solely because its source code or a planning document exists.
