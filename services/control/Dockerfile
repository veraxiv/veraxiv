# Shared control image source. Select runtime for local development or hosted
# for external identity, durable TLS storage and managed KMS signing.
FROM rust:1.98.1-bookworm@sha256:93ce27a88655056a51dbdd8f5f2d7ddc071c7b0070fb288a37b5a285fc83971e AS signer-build
WORKDIR /src
COPY services/control/signer/Cargo.toml services/control/signer/Cargo.lock services/control/signer/
COPY services/control/signer/src services/control/signer/src
COPY enforcement/crypto/Cargo.toml enforcement/crypto/Cargo.lock enforcement/crypto/
COPY enforcement/crypto/src enforcement/crypto/src
COPY enforcement/action-domains/Cargo.toml enforcement/action-domains/Cargo.lock enforcement/action-domains/
COPY enforcement/action-domains/src enforcement/action-domains/src
COPY enforcement/receipt-verifier/Cargo.toml enforcement/receipt-verifier/Cargo.lock enforcement/receipt-verifier/
COPY enforcement/receipt-verifier/src enforcement/receipt-verifier/src
COPY packages/contracts/generated/rust/Cargo.toml packages/contracts/generated/rust/
COPY packages/contracts/generated/rust/src packages/contracts/generated/rust/src
COPY packages/contracts/json-schema packages/contracts/json-schema
RUN cargo build --locked --release --manifest-path services/control/signer/Cargo.toml --features aws-kms
RUN cargo build --locked --release --manifest-path enforcement/crypto/Cargo.toml --bin veraxiv-validate
RUN cargo build --locked --release --manifest-path enforcement/crypto/Cargo.toml --bin veraxiv-verify --bin veraxiv-sql-review-access-verify
RUN cargo build --locked --release --manifest-path enforcement/crypto/Cargo.toml --bin veraxiv-identity-query
RUN cargo build --locked --release --manifest-path enforcement/crypto/Cargo.toml --bin veraxiv-registry-query --bin veraxiv-human-grant-query
RUN cargo build --locked --release --manifest-path enforcement/crypto/Cargo.toml --bin veraxiv-provisioning-query --bin veraxiv-console-root-request --bin veraxiv-workspace-catalog
RUN cargo build --locked --release --manifest-path enforcement/crypto/Cargo.toml --bin veraxiv-organization-retirement-request --bin veraxiv-organization-retirement-check --bin veraxiv-billing-account-request --bin veraxiv-billing-account-check --bin veraxiv-billing-portal-request --bin veraxiv-billing-portal-check --bin veraxiv-billing-checkout-request --bin veraxiv-billing-checkout-check --bin veraxiv-billing-checkout-binding-request --bin veraxiv-billing-checkout-binding-check --bin veraxiv-billing-checkout-resolution-request --bin veraxiv-billing-checkout-resolution-check --bin veraxiv-billing-checkout-read-check --bin veraxiv-billing-checkout-read-request --bin veraxiv-billing-observation-check --bin veraxiv-billing-financial-account-check --bin veraxiv-billing-financial-check --bin veraxiv-billing-financial-qualification-check --bin veraxiv-billing-financial-sign --bin veraxiv-billing-financial-qualification-sign --bin veraxiv-billing-financial-inspect
RUN cargo build --locked --release --manifest-path enforcement/crypto/Cargo.toml --bin veraxiv-fleet-policy-query --bin veraxiv-fleet-installation-check --bin veraxiv-fleet-installation-query
RUN cargo build --locked --release --manifest-path enforcement/crypto/Cargo.toml --bin veraxiv-gateway-query --bin veraxiv-assertion-query
RUN cargo build --locked --release --manifest-path enforcement/crypto/Cargo.toml --bin veraxiv-review-check
RUN cargo build --locked --release --manifest-path enforcement/action-domains/Cargo.toml --bin veraxiv-postgres-review
RUN cargo build --locked --release --manifest-path enforcement/crypto/Cargo.toml --bin veraxiv-console-access-request --bin veraxiv-console-access-check --bin veraxiv-membership-invitation-request --bin veraxiv-membership-invitation-check --bin veraxiv-console-ownership-request --bin veraxiv-console-ownership-check
RUN cargo build --locked --release --manifest-path enforcement/crypto/Cargo.toml --bin veraxiv-runtime-configuration-request --bin veraxiv-runtime-configuration-check --bin veraxiv-runtime-configuration-query
RUN cargo build --locked --release --manifest-path enforcement/crypto/Cargo.toml --bin veraxiv-channel-reviewer-request --bin veraxiv-channel-reviewer-check
RUN cargo build --locked --release --manifest-path enforcement/crypto/Cargo.toml --bin veraxiv-advisory-query

FROM signer-build AS secret-query-build
COPY enforcement/evidence/ /src/enforcement/evidence/
COPY enforcement/identity/ /src/enforcement/identity/
COPY enforcement/continuity-client/ /src/enforcement/continuity-client/
RUN --mount=type=cache,id=veraxiv-native-linux-target,target=/cargo-target,sharing=locked \
    CARGO_TARGET_DIR=/cargo-target CARGO_BUILD_JOBS=2 cargo build --locked --release \
      --manifest-path enforcement/evidence/Cargo.toml --bin veraxiv-secret-query \
    && cp /cargo-target/release/veraxiv-secret-query /veraxiv-secret-query

# Production generic authority and metadata tools; no acceptance features or
# test drivers enter the runtime image. Manifest support is compiled, but its
# private current-mode profiles and closed database floor remain mandatory.
FROM rust:1.98.1-bookworm@sha256:93ce27a88655056a51dbdd8f5f2d7ddc071c7b0070fb288a37b5a285fc83971e AS generic-runtime-build
WORKDIR /src
COPY packages/contracts/generated/rust/ /src/packages/contracts/generated/rust/
COPY packages/contracts/json-schema/ /src/packages/contracts/json-schema/
COPY services/control/signer/ /src/services/control/signer/
COPY enforcement/ /src/enforcement/
COPY integrations/agent-runner/docker_cleanup.go integrations/agent-runner/docker_boundary.go integrations/agent-runner/stdio_json.go integrations/agent-runner/stdio_server.go integrations/agent-runner/governed_server.go integrations/agent-runner/runner_server.go integrations/agent-runner/peer_linux.go integrations/agent-runner/engine_client.go integrations/agent-runner/stdio_manifest.go /src/integrations/agent-runner/
COPY integrations/cloudrun/generic_plan.go integrations/cloudrun/generic_decode.go /src/integrations/cloudrun/
ARG GENERIC_RUNTIME_FEATURES=manifest-bound-runtime
RUN --mount=type=cache,id=veraxiv-native-linux-target,target=/cargo-target,sharing=locked \
    --mount=type=cache,id=veraxiv-local-rust-registry,target=/usr/local/cargo/registry \
    case "${GENERIC_RUNTIME_FEATURES}" in manifest-bound-runtime|continuity-runtime) ;; *) exit 1;; esac \
    && CARGO_TARGET_DIR=/cargo-target CARGO_BUILD_JOBS=2 cargo build --locked --release --manifest-path enforcement/execution/Cargo.toml --features "${GENERIC_RUNTIME_FEATURES}" --bin veraxiv-signing-trust --bin veraxiv-generic-runtime --bin veraxiv-stdio-observer --bin veraxiv-docker-observer --bin veraxiv-workspace-observer --bin veraxiv-observation-ingest --bin veraxiv-generic-receipt-worker \
    && CARGO_TARGET_DIR=/cargo-target CARGO_BUILD_JOBS=2 cargo build --locked --release --manifest-path enforcement/connections/Cargo.toml --features manifest-bound-runtime --bin veraxiv-connections --bin veraxiv-docker-contract --bin veraxiv-stdio-manifest --bin veraxiv-workspace-store \
    && CARGO_TARGET_DIR=/cargo-target CARGO_BUILD_JOBS=2 cargo build --locked --release --manifest-path enforcement/policy/Cargo.toml --bin veraxiv-generic-policy \
    && CARGO_TARGET_DIR=/cargo-target CARGO_BUILD_JOBS=2 cargo build --locked --release --manifest-path enforcement/receipt-verifier/Cargo.toml --features manifest-bound-runtime --bin veraxiv-receipt-verify \
    && CARGO_TARGET_DIR=/cargo-target CARGO_BUILD_JOBS=2 cargo build --locked --release --manifest-path enforcement/transparency-log/Cargo.toml --bin veraxiv-logd \
    && mkdir -p /out && cp /cargo-target/release/veraxiv-signing-trust /cargo-target/release/veraxiv-generic-runtime /cargo-target/release/veraxiv-connections /cargo-target/release/veraxiv-docker-contract /cargo-target/release/veraxiv-stdio-manifest /cargo-target/release/veraxiv-generic-policy /cargo-target/release/veraxiv-stdio-observer /cargo-target/release/veraxiv-docker-observer /cargo-target/release/veraxiv-workspace-observer /cargo-target/release/veraxiv-workspace-store /cargo-target/release/veraxiv-observation-ingest /cargo-target/release/veraxiv-generic-receipt-worker /cargo-target/release/veraxiv-receipt-verify /cargo-target/release/veraxiv-logd /out/

FROM golang:1.26.8-bookworm@sha256:dc9ad6c05acc7a88e5b71bde60a5fe3bd4b9f0db209011711b464107438a8107 AS billing-collector-build
ENV GOTOOLCHAIN=local
WORKDIR /workspace/integrations/billing
COPY packages/contracts/runtime/go/ /workspace/packages/contracts/runtime/go/
COPY integrations/runtimeconfig/ /workspace/integrations/runtimeconfig/
COPY integrations/billing/ ./
RUN CGO_ENABLED=0 go build -trimpath -o /out/veraxiv-billing-collector ./cmd/veraxiv-billing-collector

FROM openpolicyagent/opa:1.12.2-static@sha256:a4a8a67173fd7c8673c20c67c2a8d3611f705518afba932538e911ba7aa72451 AS opa

FROM golang:1.26.8-bookworm@sha256:dc9ad6c05acc7a88e5b71bde60a5fe3bd4b9f0db209011711b464107438a8107 AS github-review-build
ENV GOTOOLCHAIN=local
WORKDIR /workspace/integrations/github
COPY packages/contracts/runtime/go/ /workspace/packages/contracts/runtime/go/
COPY integrations/runtimeconfig/ /workspace/integrations/runtimeconfig/
COPY integrations/github/ ./
RUN --mount=type=cache,id=veraxiv-github-review-go-mod,target=/go/pkg/mod \
    --mount=type=cache,id=veraxiv-github-review-go-build,target=/root/.cache/go-build \
    CGO_ENABLED=0 go build -trimpath -o /out/veraxiv-github-review-delivery ./cmd/veraxiv-github-review-delivery

FROM node:22.23.3-bookworm-slim@sha256:c3de60bf2f9dd0ac6370e6117950ff62d6e339527e7472301c9c78a017978392 AS sdk-build
WORKDIR /workspace/packages/sdk-typescript
COPY packages/sdk-typescript/package.json packages/sdk-typescript/package-lock.json ./
RUN npm ci --ignore-scripts --no-audit --no-fund
COPY packages/sdk-typescript/tsconfig.json ./
COPY packages/sdk-typescript/src ./src
COPY packages/sdk-typescript/bin ./bin
COPY packages/contracts/generated/typescript/ /workspace/packages/contracts/generated/typescript/
COPY packages/contracts/runtime/typescript/ /workspace/packages/contracts/runtime/typescript/
RUN npm run build

FROM node:22.23.3-bookworm-slim@sha256:c3de60bf2f9dd0ac6370e6117950ff62d6e339527e7472301c9c78a017978392 AS dependencies
COPY --from=sdk-build /workspace/packages/sdk-typescript/package.json /workspace/packages/sdk-typescript/package.json
COPY --from=sdk-build /workspace/packages/sdk-typescript/dist /workspace/packages/sdk-typescript/dist
COPY --from=sdk-build /workspace/packages/sdk-typescript/bin /workspace/packages/sdk-typescript/bin
WORKDIR /workspace/services/control
COPY services/control/package.json services/control/package-lock.json ./
RUN npm ci --ignore-scripts --no-audit --no-fund
COPY services/control/tsconfig.json ./
COPY services/control/src ./src
RUN npm run build

FROM node:22.23.3-bookworm-slim@sha256:c3de60bf2f9dd0ac6370e6117950ff62d6e339527e7472301c9c78a017978392 AS runtime
COPY --from=sdk-build /workspace/packages/sdk-typescript/package.json /workspace/packages/sdk-typescript/package.json
COPY --from=sdk-build /workspace/packages/sdk-typescript/dist /workspace/packages/sdk-typescript/dist
COPY --from=sdk-build /workspace/packages/sdk-typescript/bin /workspace/packages/sdk-typescript/bin
COPY --from=secret-query-build /veraxiv-secret-query /usr/local/bin/veraxiv-secret-query
COPY --from=generic-runtime-build /out/ /usr/local/bin/
COPY enforcement/policy/policy/veraxiv.rego /workspace/services/control/templates/base.rego
ENV NODE_ENV=development
WORKDIR /workspace/services/control
COPY services/control/package.json services/control/package-lock.json ./
RUN npm ci --omit=dev --ignore-scripts --no-audit --no-fund && npm cache clean --force
COPY --from=dependencies --chown=node:node /workspace/services/control/dist ./dist
RUN ln -s /workspace/services/control /app
WORKDIR /app
COPY --from=signer-build --chown=node:node /src/services/control/signer/target/release/veraxiv-local-policy-signer /usr/local/bin/veraxiv-local-policy-signer
COPY --from=signer-build --chown=node:node /src/enforcement/crypto/target/release/veraxiv-validate /usr/local/bin/veraxiv-validate
COPY --from=signer-build --chown=node:node /src/enforcement/crypto/target/release/veraxiv-verify /usr/local/bin/veraxiv-verify
COPY --from=signer-build --chown=node:node /src/enforcement/crypto/target/release/veraxiv-sql-review-access-verify /usr/local/bin/veraxiv-sql-review-access-verify
COPY --from=signer-build --chown=node:node /src/enforcement/crypto/target/release/veraxiv-identity-query /usr/local/bin/veraxiv-identity-query
COPY --from=signer-build --chown=node:node /src/enforcement/crypto/target/release/veraxiv-registry-query /usr/local/bin/veraxiv-registry-query
COPY --from=signer-build --chown=node:node /src/enforcement/crypto/target/release/veraxiv-channel-reviewer-request /usr/local/bin/veraxiv-channel-reviewer-request
COPY --from=signer-build --chown=node:node /src/enforcement/crypto/target/release/veraxiv-channel-reviewer-check /usr/local/bin/veraxiv-channel-reviewer-check
COPY --from=signer-build --chown=node:node /src/enforcement/crypto/target/release/veraxiv-gateway-query /usr/local/bin/veraxiv-gateway-query
COPY --from=signer-build --chown=node:node /src/enforcement/crypto/target/release/veraxiv-assertion-query /usr/local/bin/veraxiv-assertion-query
COPY --from=signer-build --chown=node:node /src/enforcement/crypto/target/release/veraxiv-review-check /usr/local/bin/veraxiv-review-check
COPY --from=signer-build --chown=node:node /src/enforcement/action-domains/target/release/veraxiv-postgres-review /usr/local/bin/veraxiv-postgres-review
COPY --from=signer-build --chown=node:node /src/enforcement/crypto/target/release/veraxiv-console-access-request /usr/local/bin/veraxiv-console-access-request
COPY --from=signer-build --chown=node:node /src/enforcement/crypto/target/release/veraxiv-console-access-check /usr/local/bin/veraxiv-console-access-check
COPY --from=signer-build --chown=node:node /src/enforcement/crypto/target/release/veraxiv-membership-invitation-request /usr/local/bin/veraxiv-membership-invitation-request
COPY --from=signer-build --chown=node:node /src/enforcement/crypto/target/release/veraxiv-membership-invitation-check /usr/local/bin/veraxiv-membership-invitation-check
COPY --from=signer-build --chown=node:node /src/enforcement/crypto/target/release/veraxiv-console-ownership-request /usr/local/bin/veraxiv-console-ownership-request
COPY --from=signer-build --chown=node:node /src/enforcement/crypto/target/release/veraxiv-console-ownership-check /usr/local/bin/veraxiv-console-ownership-check
COPY --from=signer-build --chown=node:node /src/enforcement/crypto/target/release/veraxiv-provisioning-query /usr/local/bin/veraxiv-provisioning-query
COPY --from=signer-build --chown=node:node /src/enforcement/crypto/target/release/veraxiv-console-root-request /usr/local/bin/veraxiv-console-root-request
COPY --from=signer-build --chown=node:node /src/enforcement/crypto/target/release/veraxiv-workspace-catalog /usr/local/bin/veraxiv-workspace-catalog
COPY --from=signer-build --chown=node:node /src/enforcement/crypto/target/release/veraxiv-fleet-policy-query /usr/local/bin/veraxiv-fleet-policy-query
COPY --from=signer-build --chown=node:node /src/enforcement/crypto/target/release/veraxiv-fleet-installation-check /usr/local/bin/veraxiv-fleet-installation-check
COPY --from=signer-build --chown=node:node /src/enforcement/crypto/target/release/veraxiv-fleet-installation-query /usr/local/bin/veraxiv-fleet-installation-query
COPY --from=signer-build --chown=node:node /src/enforcement/crypto/target/release/veraxiv-runtime-configuration-request /usr/local/bin/veraxiv-runtime-configuration-request
COPY --from=signer-build --chown=node:node /src/enforcement/crypto/target/release/veraxiv-runtime-configuration-check /usr/local/bin/veraxiv-runtime-configuration-check
COPY --from=signer-build --chown=node:node /src/enforcement/crypto/target/release/veraxiv-runtime-configuration-query /usr/local/bin/veraxiv-runtime-configuration-query
COPY --from=signer-build --chown=node:node /src/enforcement/crypto/target/release/veraxiv-advisory-query /usr/local/bin/veraxiv-advisory-query
# The manifest-capable verifier is supplied by generic-runtime-build above.
COPY --from=opa --chown=node:node /opa /usr/local/bin/opa
COPY --from=signer-build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --chown=node:node services/control/docker-entrypoint.sh /usr/local/bin/veraxiv-control-entrypoint
RUN chmod 0555 /usr/local/bin/veraxiv-control-entrypoint
COPY --from=signer-build --chown=node:node /src/enforcement/crypto/target/release/veraxiv-organization-retirement-request /usr/local/bin/veraxiv-organization-retirement-request
COPY --from=signer-build --chown=node:node /src/enforcement/crypto/target/release/veraxiv-organization-retirement-check /usr/local/bin/veraxiv-organization-retirement-check
COPY --from=signer-build --chown=node:node /src/enforcement/crypto/target/release/veraxiv-billing-account-check /usr/local/bin/veraxiv-billing-account-check
COPY --from=signer-build --chown=node:node /src/enforcement/crypto/target/release/veraxiv-billing-account-request /usr/local/bin/veraxiv-billing-account-request
COPY --from=signer-build --chown=node:node /src/enforcement/crypto/target/release/veraxiv-billing-portal-request /usr/local/bin/veraxiv-billing-portal-request
COPY --from=signer-build --chown=node:node /src/enforcement/crypto/target/release/veraxiv-billing-portal-check /usr/local/bin/veraxiv-billing-portal-check
COPY --from=signer-build --chown=node:node /src/enforcement/crypto/target/release/veraxiv-billing-checkout-request /usr/local/bin/veraxiv-billing-checkout-request
COPY --from=signer-build --chown=node:node /src/enforcement/crypto/target/release/veraxiv-billing-checkout-check /usr/local/bin/veraxiv-billing-checkout-check

COPY --from=signer-build --chown=node:node /src/enforcement/crypto/target/release/veraxiv-billing-checkout-binding-request /usr/local/bin/veraxiv-billing-checkout-binding-request
COPY --from=signer-build --chown=node:node /src/enforcement/crypto/target/release/veraxiv-billing-checkout-binding-check /usr/local/bin/veraxiv-billing-checkout-binding-check

COPY --from=signer-build --chown=node:node /src/enforcement/crypto/target/release/veraxiv-billing-checkout-read-check /usr/local/bin/veraxiv-billing-checkout-read-check
COPY --from=signer-build --chown=node:node /src/enforcement/crypto/target/release/veraxiv-billing-checkout-read-request /usr/local/bin/veraxiv-billing-checkout-read-request
COPY --from=signer-build --chown=node:node /src/enforcement/crypto/target/release/veraxiv-billing-observation-check /usr/local/bin/veraxiv-billing-observation-check
COPY --from=signer-build --chown=node:node /src/enforcement/crypto/target/release/veraxiv-billing-financial-account-check /usr/local/bin/veraxiv-billing-financial-account-check
COPY --from=signer-build --chown=node:node /src/enforcement/crypto/target/release/veraxiv-billing-financial-check /usr/local/bin/veraxiv-billing-financial-check
COPY --from=signer-build --chown=node:node /src/enforcement/crypto/target/release/veraxiv-billing-financial-qualification-check /usr/local/bin/veraxiv-billing-financial-qualification-check

COPY --from=signer-build --chown=node:node /src/enforcement/crypto/target/release/veraxiv-billing-checkout-resolution-request /usr/local/bin/veraxiv-billing-checkout-resolution-request
COPY --from=signer-build --chown=node:node /src/enforcement/crypto/target/release/veraxiv-billing-checkout-resolution-check /usr/local/bin/veraxiv-billing-checkout-resolution-check

USER node
EXPOSE 8080
COPY --from=signer-build --chown=node:node /src/enforcement/crypto/target/release/veraxiv-human-grant-query /usr/local/bin/veraxiv-human-grant-query
HEALTHCHECK --interval=15s --timeout=3s --start-period=30s --retries=4 CMD ["node", "-e", "const origin=new URL(process.env.VERAXIV_CONTROL_PUBLIC_ORIGIN);require('node:http').get('http://127.0.0.1:'+process.env.VERAXIV_CONTROL_PORT+'/auth/login-methods',{headers:{host:origin.host}},r=>{r.resume();process.exit(r.statusCode===200?0:1)}).on('error',()=>process.exit(1))"]
ENTRYPOINT ["/usr/local/bin/veraxiv-control-entrypoint"]

FROM runtime AS hosted
USER root
RUN rm /usr/local/bin/veraxiv-local-policy-signer
COPY --from=signer-build --chown=node:node /src/services/control/signer/target/release/veraxiv-kms-policy-signer /usr/local/bin/veraxiv-kms-policy-signer
COPY --from=signer-build --chown=node:node /src/services/control/signer/target/release/veraxiv-kms-scoped-signer /usr/local/bin/veraxiv-kms-scoped-signer
ENV NODE_ENV=production VERAXIV_CONTROL_RUNTIME_MODE=HOSTED_MANAGED
USER node

# Explicit private manifest-administration workers. Fixed OS identities match
# the separately installed peer maps; these targets never enable DB logins,
# install trust or mount operator/task files by themselves. Keep their private
# directories and socket-file views separate from the browser-facing runtime.
FROM runtime AS mcp-trust-worker
USER root
RUN groupadd --gid 21000 veraxiv-services \
    && groupadd --gid 21080 veraxiv-mcp-trust \
    && useradd --uid 21080 --gid 21080 --groups veraxiv-services --no-create-home --shell /usr/sbin/nologin veraxiv-mcp-trust \
    && mkdir /private /private-db-21080 \
    && chown 21080:21080 /private /private-db-21080 \
    && chmod 0700 /private /private-db-21080
USER veraxiv-mcp-trust
HEALTHCHECK NONE
ENTRYPOINT ["/usr/local/bin/veraxiv-signing-trust", "/private/profile.json"]
CMD []

FROM runtime AS signing-trust-worker
USER root
RUN groupadd --gid 21000 veraxiv-services \
    && groupadd --gid 21081 veraxiv-signing-trust \
    && useradd --uid 21081 --gid 21081 --groups veraxiv-services --no-create-home --shell /usr/sbin/nologin veraxiv-signing-trust \
    && mkdir /private /private-db-21081 \
    && chown 21081:21081 /private /private-db-21081 \
    && chmod 0700 /private /private-db-21081
USER veraxiv-signing-trust
HEALTHCHECK NONE
ENTRYPOINT ["/usr/local/bin/veraxiv-signing-trust", "/private/profile.json"]
CMD []

# One explicitly scheduled bound-receipt batch, not an implicit background
# poller. No signer, trust, DB socket or log socket is included in this image.
FROM runtime AS mcp-receipt-worker
USER root
RUN groupadd --gid 21000 veraxiv-services \
    && groupadd --gid 21013 veraxiv-receipt-log \
    && groupadd --gid 21082 veraxiv-mcp-receipt \
    && useradd --uid 21082 --gid 21082 --groups veraxiv-services,veraxiv-receipt-log --no-create-home --shell /usr/sbin/nologin veraxiv-mcp-receipt \
    && mkdir /private-db-21082 /private-log-21082 /run/receipt-config \
    && chown 21082:21082 /private-db-21082 /run/receipt-config \
    && chmod 0700 /private-db-21082 /run/receipt-config \
    && chown 21006:21013 /private-log-21082 \
    && chmod 0710 /private-log-21082
USER veraxiv-mcp-receipt
HEALTHCHECK NONE
ENTRYPOINT ["/usr/local/bin/veraxiv-generic-receipt-worker", "--bound-receipts", "/run/receipt-config/worker.json"]
CMD []


# Explicit private worker profile. No provider key/seed is baked into the image;
# do not mount its private directory into the browser-facing control runtime.
# Opt-in combined manifest runtime. Control and its trusted native children
# use one fixed service UID; updater/receipt/observer/log profiles stay private
# under their separate UIDs. Operator mounts are required, never baked in.
FROM runtime AS mcp-control-worker
USER root
RUN groupadd --gid 21000 veraxiv-services \
    && groupadd --gid 21083 veraxiv-mcp-control \
    && useradd --uid 21083 --gid 21083 --groups veraxiv-services --no-create-home --shell /usr/sbin/nologin veraxiv-mcp-control \
    && mkdir /private-db-21083 /run/generic-private \
    && chown 21083:21083 /private-db-21083 /run/generic-private \
    && chmod 0700 /private-db-21083 /run/generic-private
USER veraxiv-mcp-control
ENV TMPDIR=/run/generic-private
ENTRYPOINT ["/usr/local/bin/veraxiv-control-entrypoint"]

FROM runtime AS mcp-observation-worker
USER root
RUN groupadd --gid 21000 veraxiv-services \
    && groupadd --gid 21084 veraxiv-mcp-observation \
    && useradd --uid 21084 --gid 21084 --groups veraxiv-services --no-create-home --shell /usr/sbin/nologin veraxiv-mcp-observation \
    && mkdir /private-db-21084 /run/observation-config \
    && chown 21084:21084 /private-db-21084 /run/observation-config \
    && chmod 0700 /private-db-21084 /run/observation-config
USER veraxiv-mcp-observation
HEALTHCHECK NONE
ENV VERAXIV_OBSERVER_DSN="host=/private-db-21084 dbname=veraxiv user=vrx_observation_runtime"
ENTRYPOINT ["/usr/local/bin/veraxiv-observation-ingest", "--bound-observation", "/run/observation-config/trust.json", "/run/observation-config/observation.json"]
CMD []

FROM runtime AS mcp-log-worker
USER root
RUN groupadd --gid 21000 veraxiv-services \
    && groupadd --gid 21013 veraxiv-receipt-log \
    && groupadd --gid 21006 veraxiv-log \
    && useradd --uid 21006 --gid 21006 --groups veraxiv-services,veraxiv-receipt-log --no-create-home --shell /usr/sbin/nologin veraxiv-log \
    && mkdir /private-db-21006 /run/log-config /run/log-socket \
    && chown 21006:21006 /private-db-21006 /run/log-config \
    && chmod 0700 /private-db-21006 /run/log-config \
    && chown 21006:21013 /run/log-socket && chmod 0710 /run/log-socket
USER veraxiv-log
HEALTHCHECK NONE
ENTRYPOINT ["/usr/local/bin/veraxiv-logd", "/run/log-config/log.json"]
CMD []

FROM runtime AS financial-worker
COPY --from=billing-collector-build --chown=node:node /out/veraxiv-billing-collector /usr/local/bin/veraxiv-billing-collector
COPY --from=signer-build --chown=node:node /src/enforcement/crypto/target/release/veraxiv-billing-financial-sign /usr/local/bin/veraxiv-billing-financial-sign
COPY --from=signer-build --chown=node:node /src/enforcement/crypto/target/release/veraxiv-billing-financial-qualification-sign /usr/local/bin/veraxiv-billing-financial-qualification-sign
COPY --from=signer-build --chown=node:node /src/enforcement/crypto/target/release/veraxiv-billing-financial-inspect /usr/local/bin/veraxiv-billing-financial-inspect
HEALTHCHECK NONE
ENTRYPOINT ["node","/app/dist/billing-qualified-financial-worker.js"]
CMD []

FROM signer-build AS slack-capture-build
COPY enforcement/ /src/enforcement/
COPY services/local-bootstrap/ /src/services/local-bootstrap/
RUN --mount=type=cache,id=veraxiv-native-linux-target,target=/cargo-target,sharing=locked \
    --mount=type=cache,id=veraxiv-local-rust-registry,target=/usr/local/cargo/registry \
    CARGO_TARGET_DIR=/cargo-target CARGO_BUILD_JOBS=2 cargo build --locked --release \
      --manifest-path services/local-bootstrap/Cargo.toml --bin veraxiv-slack-capture-bridge \
    && cp /cargo-target/release/veraxiv-slack-capture-bridge /veraxiv-slack-capture-bridge

# Explicit private one-action local channel task. No base/reader service starts it.
FROM runtime AS local-slack-delivery
COPY --from=slack-capture-build /veraxiv-slack-capture-bridge /usr/local/bin/veraxiv-slack-capture-bridge
USER 21059:21059
ENV VERAXIV_LOCAL_SLACK_DELIVERY=original-local-review-task
HEALTHCHECK NONE
ENTRYPOINT ["node","/app/dist/local-slack-delivery-task.js"]
CMD []

# Distinct grantless Teams runtime and credential boundary; opt-in only.
FROM runtime AS local-teams-delivery
COPY --from=slack-capture-build /veraxiv-slack-capture-bridge /usr/local/bin/veraxiv-slack-capture-bridge
USER 21062:21062
ENV VERAXIV_LOCAL_TEAMS_DELIVERY=original-local-review-task
HEALTHCHECK NONE
ENTRYPOINT ["node","/app/dist/local-teams-delivery-task.js"]
CMD []

# GitHub review notifications use an independently scoped App, never merge keys.
FROM runtime AS local-github-review-delivery
COPY --from=slack-capture-build /veraxiv-slack-capture-bridge /usr/local/bin/veraxiv-slack-capture-bridge
COPY --from=github-review-build /out/veraxiv-github-review-delivery /usr/local/bin/veraxiv-github-review-delivery
USER 21065:21065
ENV VERAXIV_LOCAL_GITHUB_REVIEW_DELIVERY=original-local-review-task
HEALTHCHECK NONE
ENTRYPOINT ["node","/app/dist/local-github-review-delivery-task.js"]
CMD []

FROM runtime AS local-scim-provisioner
COPY --from=slack-capture-build /veraxiv-slack-capture-bridge /usr/local/bin/veraxiv-slack-capture-bridge
USER 21077:21077
HEALTHCHECK NONE
ENTRYPOINT ["node", "/app/dist/local-scim-provisioner.js"]
CMD []

# Optional signed-notification listener; no provider or database defaults.
FROM runtime AS billing-webhook
ENTRYPOINT ["node", "/app/dist/billing-webhook-worker.js"]

