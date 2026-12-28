# Optional local decision-signal profile

This Compose overlay packages a local Ollama signal worker. The model supplies an untrusted semantic signal; Rust still enforces identity, current delegation, signed policy, approval, signal-contract binding, and execution authority. The default installation does not start this profile, download a model, or configure a decision contract.

## Operator inputs

Prepare these values before merging the overlay:

- `VERAXIV_SIGNAL_PYTHON_IMAGE`: a reviewed Python 3.12 slim Bookworm image reference.
- `VERAXIV_SIGNAL_OLLAMA_IMAGE`: a reviewed Ollama image reference with the required server entry point.
- `VERAXIV_SIGNAL_MODEL_DIRECTORY`: an absolute private directory containing the model files preloaded separately. Own it as UID/GID `21035`, mode `0700`. The profile does not pull model files.
- `VERAXIV_SIGNAL_CONFIGURATION_DIRECTORY`: a private directory containing `service.json`, owned by UID `21003` and inaccessible to other users. The file must be owner-only and contain exactly the service configuration below.

```json
{
  "socket_path": "/run/local-signal/evaluator.sock",
  "provider_id": "your-registered-local-provider",
  "model": "your-preloaded-model:version",
  "version": "your-immutable-provider-version",
  "model_digest": "<64-lowercase-hex-model-content-digest>"
}
```

An optional `telemetry_path` may point to `/var/lib/veraxiv/service/telemetry.jsonl`. Diagnostic failures do not change a policy decision. The worker verifies model content identity before and after inference. Model HTTP traffic stays on a private loopback interface in a separate model namespace; the model container has no external network.

## Required policy and trust configuration

Starting these containers does not create a decision contract, provider registration, evaluation evidence, lifecycle status, policy rule, or ALLOW result. The operator must independently register the exact DecisionContract and provider/model/version tuple, provide valid signed lifecycle and evaluation evidence through the configured inventory, and configure the gateway's `signal_evaluator_socket_path` and independent provider-evaluation trust. Any policy that requires the signal must refer to the exact immutable contract and fail closed when the signal is unavailable.

The worker and model use separate identities. The worker has only its private configuration, state, socket, and workload identity mounts. It does not receive gateway signing keys, ciphertext, database sockets, administrator IPC, or execution credentials. The model identity has access only to preloaded model storage and private temporary space.

## Compose overlay

From the repository root, add `-f deploy/local/signal.compose.yaml --profile local-signal` after the base local Compose file. Provide the four operator inputs through a private environment/configuration source and use the matching registered profile. Do not place tokens or private configuration in this repository.

The owner-only IPC profile checks process identity and socket ownership. Startup races or model-pin mismatches fail closed; required-signal evaluation does not become ALLOW while the worker is unavailable. This profile does not qualify the selected model's accuracy, hardware compatibility, resource sizing, or policy usefulness.

For model image and local storage behavior, see the [Ollama Docker documentation](https://docs.ollama.com/docker) and [Ollama local configuration FAQ](https://docs.ollama.com/faq). Those sources describe the upstream software, not a Veraxiv qualification.
