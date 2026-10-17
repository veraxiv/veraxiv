# Model profiles and their authority

Veraxiv's default local installation has no decision or summary model configured. `node tools/distribution/veraxiv.mjs info` reports this directly. The deterministic identity, delegation, policy, approval, managed execution, and reconciliation path works without a model.

A model profile in source is not evidence that a worker is running, connected, selected by policy, accurate, or qualified. The packaged browser console is read-only and does not provide the model configuration screens found in the full development source. The launcher builds and starts the base local profile; it does not automatically merge the optional model overlays below.

## What each model is for

| Use | Source profile | Model/runtime in source | Authority |
|---|---|---|---|
| Decision signal | `deploy/local/decision.compose.yaml` | TypeSafe Jev `jev-1.13.0` | May produce a bounded signal when a pinned contract and policy require it. Rust policy and execution checks remain authoritative. |
| Action-status summary | `deploy/local/advisory-bootstrap.compose.yaml` | `ollama/qwen3:0.6b` served by Ollama in an isolated local container | Produces unverified explanatory text. It cannot approve, execute, change evidence, or determine observed state. |
| Local semantic signal | `deploy/local/signal.compose.yaml` | Operator-selected preloaded Ollama model pinned by its content digest | Supplies a bounded signal only. A required signal that is unavailable fails closed. |

These are source-defined profiles, not the default runtime. The summary model is not downloaded or started by the normal installation. The model directory must be prepared separately and must match the exact registered model/version/digest.

## Decision models: where Jev fits

The default policy path is deterministic. Jev is optional and is useful only for a policy contract that needs a bounded semantic classification or score that cannot be expressed as a direct rule. The system must treat Jev's answer as an input to policy, not as the final permission decision. A model-required policy must deny or remain unavailable when the expected model result is missing, invalid, stale, or outside its contract.

The optional Jev profile pins model and provider metadata in a local runtime catalog and reads a provider token from a separate private operator directory. The profile names in the source are fixed (`sandbox`, `evidence-review`, or `managed-deployment`); the corresponding exact worker identity, provider registration, signed evaluation evidence, decision contract, and policy reference must agree. No token, catalog, contract, qualifying dataset, or active decision policy is created by `init`.

Do not turn a source profile into an active decision requirement until its contract, representative independently reviewed evaluation set, failure behavior, provider identity, data scope, and live worker behavior have been reviewed. Synthetic fixtures can check protocol and refusal logic; they cannot independently qualify the model.

## Summaries: Qwen3 0.6B

The optional local advisory source defines `ollama/qwen3:0.6b`. It is used for action-status explanations, not policy decisions. The local profile requires the operator to pre-load the model, provide a reviewed Ollama image, and supply separate private worker/control configuration plus fresh identity proofs. The model and worker run in an isolated network namespace; the Compose profile has no model download step.

Generated summaries are plain text labeled unverified. They are ephemeral display output. They cannot create or modify an action, policy, approval, receipt, or reconciliation result. A summary saying an action succeeded is not evidence; inspect the actual action and verified receipt.

## Local signal worker inputs

The `signal` overlay documents these private inputs in [its profile README](../../deploy/local/signal.README.md):

- reviewed Python and Ollama image references;
- a dedicated preloaded model directory owned by the configured model UID;
- a private `service.json` with the exact socket, provider ID, model tag, immutable version, and content digest;
- a registered decision contract/provider tuple, signed evaluation evidence, gateway socket settings, and independent verification roots.

Starting the overlay alone does not register or qualify a model, install a policy, or create ALLOW. Keep model files and configuration outside source control. Model and worker receive separate identities and mounts. If the required worker is unavailable or the model digest changes, the required signal cannot become permission.

## Operator status and safe expectations

The normal launcher does not accept a model option and does not start `decision`, `advisory`, or `signal` overlays. Adding an overlay is manual source-level work and requires a complete, consistent local catalog, trust configuration, private credentials where applicable, and policy/contract evidence. The public console currently has no general model setup screen. Read the related Compose files and service validation before attempting such a setup; a Compose file alone is not a supported one-command configuration flow.

For most actions, begin with deterministic policy and no model. Add a model only when a named use case needs its bounded signal or explanation. Keep the model request minimal, decide exactly which data it receives, set a timeout and fail-closed behavior, and test unavailable, malformed, stale, and contradictory outputs before relying on the profile.
