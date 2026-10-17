# Optional local decision-signal package

This composition packages the existing bounded LOCAL_ONLY Ollama worker. No Python source, test harness or model has been generated or executed by this work. The model supplies untrusted semantic signals; Rust still enforces facts, current delegation, signed policy, approvals, signal contract binding and execution authority.

## Configuration

Supply explicit image references including reviewed registry digests:

- `VERAXIV_SIGNAL_PYTHON_IMAGE`: Python 3.12 slim Bookworm image. The default Dockerfile tag is a convenience for standalone source builds; the composition requires an explicit reviewed reference. The [official Python image register](https://github.com/docker-library/official-images/blob/master/library/python) identifies supported Bookworm tags. No image digest has been invented or downloaded here.
- `VERAXIV_SIGNAL_OLLAMA_IMAGE`: reviewed official Ollama image with `/bin/ollama` entry point and `serve` command. Image availability, hardware compatibility and resource sizing are operator-owned and unqualified here.
- `VERAXIV_SIGNAL_MODEL_DIRECTORY`: an absolute private directory containing the actual model files preloaded separately. Own it as UID/GID 21035, mode 0700. No network is available to the model container, and no model is pulled by this composition. Existing data with incorrect ownership is rejected instead of recursively rewritten. The model directory must contain the exact model/version selected by the provider registration.
- `VERAXIV_SIGNAL_CONFIGURATION_DIRECTORY`: private configuration directory containing `service.json`, owned by UID 21003 and inaccessible to other users. The file must be owner-only and contain exactly the configuration below; replace every placeholder.

```json
{
  "socket_path": "/run/local-signal/evaluator.sock",
  "provider_id": "your-registered-local-provider",
  "model": "your-preloaded-model:version",
  "version": "your-immutable-provider-version",
  "model_digest": "<64-lowercase-hex-Ollama-model-content-digest>"
}
```

`telemetry_path` may optionally point to `/var/lib/veraxiv/service/telemetry.jsonl`; diagnostic failures do not alter decision results. The worker checks model content identity before and after inference. The model's configured HTTP endpoint is fixed to `127.0.0.1:11434` within a shared, isolated model namespace; there are no published model ports, bridge HTTP exceptions or external inference egress.

Register the actual DecisionContract, provider tuple and independently signed lifecycle/evaluation evidence through existing configured inventory workflows. Configure the gateway's private evaluation `signal_evaluator_socket_path` to `/run/local-signal/evaluator.sock` and its independent provider-evaluation trust. Required-signal policy references must match the exact immutable contract. No contract, qualification, CANARY/ACTIVE lifecycle, policy requirement or ALLOW result is installed by these containers.

## Composition

For local OSS, append `-f deploy/local/signal.compose.yaml --profile local-signal` after `-f deploy/local/compose.yaml`. For cloud-local, retain the cloud-local file between the base and this overlay. For a hosted customer cell, append the same overlay after `deploy/cloud/compose.yaml`; relative build paths resolve against the base file. Supply all hosted policy/provider trust and LOCAL_ONLY privacy requirements independently.

The model and worker use distinct identities. The current owner-only signal IPC profile requires worker UID 21003, matching the gateway client; the worker receives only its own configuration/state/socket mounts. It receives no gateway signing keys, ciphertext, database sockets, administrator IPC or execution credentials. Rust checks the actual peer as well as private socket ownership. The model UID 21035 receives only preloaded model storage and private temporary home space.

The existing Rust lifetime supervisor holds a per-service lock, forwards termination and conservatively removes only verified inactive stale sockets. Model startup races cause the worker's pin check to fail and restart; required-signal evaluation remains non-ALLOW while unavailable. No false readiness, inference success or production model qualification is claimed. No build, services, tests, image pull or inference was performed.

Official source references: [Ollama Docker](https://docs.ollama.com/docker) and [Ollama local binding/model storage/cloud controls](https://docs.ollama.com/faq). The composition explicitly disables cloud features with `OLLAMA_NO_CLOUD=1` in addition to denying external networking. These references describe configuration, not qualification of the selected image/model.
