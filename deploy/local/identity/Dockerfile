# Local provisioning uses the existing identity and delegation authorities.
FROM rust:1.98.1-bookworm@sha256:93ce27a88655056a51dbdd8f5f2d7ddc071c7b0070fb288a37b5a285fc83971e AS build
WORKDIR /workspace
COPY enforcement/ ./enforcement/
COPY packages/contracts/generated/rust/ ./packages/contracts/generated/rust/
COPY packages/contracts/json-schema/ ./packages/contracts/json-schema/
COPY services/control/signer/ ./services/control/signer/
RUN --mount=type=cache,id=veraxiv-native-linux-target,target=/cargo-target,sharing=locked \
    --mount=type=cache,id=veraxiv-local-rust-registry,target=/usr/local/cargo/registry \
    CARGO_TARGET_DIR=/cargo-target CARGO_BUILD_JOBS=2 cargo build --locked --release --manifest-path enforcement/identity/Cargo.toml --bin veraxiv-identity --bin veraxiv-registry-admin --bin veraxiv-console-root-admin \
    && mkdir -p /out && cp /cargo-target/release/veraxiv-identity /cargo-target/release/veraxiv-registry-admin /cargo-target/release/veraxiv-console-root-admin /out/
RUN --mount=type=cache,id=veraxiv-native-linux-target,target=/cargo-target,sharing=locked \
    --mount=type=cache,id=veraxiv-local-rust-registry,target=/usr/local/cargo/registry \
    CARGO_TARGET_DIR=/cargo-target CARGO_BUILD_JOBS=2 cargo build --locked --release --manifest-path enforcement/delegation/Cargo.toml --bin veraxiv-delegation \
    && mkdir -p /out && cp /cargo-target/release/veraxiv-delegation /out/
RUN --mount=type=cache,id=veraxiv-native-linux-target,target=/cargo-target,sharing=locked \
    --mount=type=cache,id=veraxiv-local-rust-registry,target=/usr/local/cargo/registry \
    CARGO_TARGET_DIR=/cargo-target CARGO_BUILD_JOBS=2 cargo build --locked --release --manifest-path enforcement/execution/Cargo.toml --bin veraxiv-gateway --bin veraxiv-runner --bin veraxiv-receipt-worker --bin veraxiv-secret-custodian \
    && mkdir -p /out && cp /cargo-target/release/veraxiv-gateway /cargo-target/release/veraxiv-runner /cargo-target/release/veraxiv-receipt-worker /cargo-target/release/veraxiv-secret-custodian /out/
RUN --mount=type=cache,id=veraxiv-native-linux-target,target=/cargo-target,sharing=locked \
    --mount=type=cache,id=veraxiv-local-rust-registry,target=/usr/local/cargo/registry \
    CARGO_TARGET_DIR=/cargo-target CARGO_BUILD_JOBS=2 cargo build --locked --release --manifest-path enforcement/evidence/Cargo.toml --bin veraxiv-evidence-import \
    && mkdir -p /out && cp /cargo-target/release/veraxiv-evidence-import /out/
RUN --mount=type=cache,id=veraxiv-native-linux-target,target=/cargo-target,sharing=locked \
    --mount=type=cache,id=veraxiv-local-rust-registry,target=/usr/local/cargo/registry \
    CARGO_TARGET_DIR=/cargo-target CARGO_BUILD_JOBS=2 cargo build --locked --release --manifest-path enforcement/transparency-log/Cargo.toml --bin veraxiv-logd \
    && mkdir -p /out && cp /cargo-target/release/veraxiv-logd /out/
COPY services/local-bootstrap/ ./services/local-bootstrap/
RUN --mount=type=cache,id=veraxiv-native-linux-target,target=/cargo-target,sharing=locked \
    --mount=type=cache,id=veraxiv-local-rust-registry,target=/usr/local/cargo/registry \
    CARGO_TARGET_DIR=/cargo-target CARGO_BUILD_JOBS=2 cargo build --locked --release --manifest-path services/local-bootstrap/Cargo.toml \
    && mkdir -p /out && cp /cargo-target/release/veraxiv-local-bootstrap /out/

FROM openpolicyagent/opa:1.12.2-static@sha256:a4a8a67173fd7c8673c20c67c2a8d3611f705518afba932538e911ba7aa72451 AS opa

FROM debian:bookworm-20260824-slim@sha256:88200866dfff7ea7f5cbcb6ec7c8a701889efe6fe859fe64d6990e4b07ea4171
COPY --from=build /out/veraxiv-identity /usr/local/bin/veraxiv-identity
COPY --from=build /out/veraxiv-registry-admin /usr/local/bin/veraxiv-registry-admin
COPY --from=build /out/veraxiv-console-root-admin /usr/local/bin/veraxiv-console-root-admin
COPY --from=build /out/veraxiv-delegation /usr/local/bin/veraxiv-delegation
COPY --from=build /out/veraxiv-gateway /usr/local/bin/veraxiv-gateway
COPY --from=build /out/veraxiv-runner /usr/local/bin/veraxiv-runner
COPY --from=build /out/veraxiv-receipt-worker /usr/local/bin/veraxiv-receipt-worker
COPY --from=build /out/veraxiv-secret-custodian /usr/local/bin/veraxiv-secret-custodian
COPY --from=build /out/veraxiv-evidence-import /usr/local/bin/veraxiv-evidence-import
COPY --from=build /out/veraxiv-logd /usr/local/bin/veraxiv-logd
COPY --from=opa /opa /usr/local/bin/opa
COPY --from=build /out/veraxiv-local-bootstrap /usr/local/bin/veraxiv-local-bootstrap
USER 21001:21001
ENTRYPOINT ["/usr/local/bin/veraxiv-local-bootstrap"]
CMD ["serve"]
