# Local Docker Compose profile

This profile runs Veraxiv Open Core on one operator-managed machine. It includes the web application, local identity provider, control API, delegation and policy services, approval and execution boundaries, evidence services, and a disposable PostgreSQL demonstration target.

The supported first run is documented in [Install and operate Veraxiv](../../INSTALL.md). The launcher binds user-facing services to loopback and writes generated credentials and signing configuration to the operator's private state directory. Internal services use separated container identities and private service networks/sockets.

`compose.yaml` is the base product profile. The local PostgreSQL demonstration is added through `postgres-target.compose.yaml`. Optional integration overlays are separate; review their own README before using one. An overlay file is not proof that its provider is configured, healthy, or qualified.

Do not expose the development profile to a shared network or reuse its generated credentials or keys outside the local installation.
