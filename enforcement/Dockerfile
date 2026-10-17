# Build one existing Rust service binary from a repository-root context.
# Example: --build-arg CRATE=identity --build-arg BINARY=veraxiv-identity
FROM rust:1.98.1-bookworm@sha256:93ce27a88655056a51dbdd8f5f2d7ddc071c7b0070fb288a37b5a285fc83971e AS build
WORKDIR /workspace
COPY enforcement/ ./enforcement/
COPY packages/contracts/generated/rust/ ./packages/contracts/generated/rust/
COPY packages/contracts/json-schema/ ./packages/contracts/json-schema/
COPY services/runtime-launcher/ ./services/runtime-launcher/
COPY services/control/signer/ ./services/control/signer/
ARG CRATE
ARG BINARY
ARG FEATURES=
ARG CARGO_BUILD_JOBS=2
RUN --mount=type=cache,id=veraxiv-native-linux-target,target=/cargo-target,sharing=locked \
    export CARGO_TARGET_DIR=/cargo-target CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS}" \
    && test -n "${CRATE}" && test -n "${BINARY}" \
    && cargo build --locked --release \
      --manifest-path "enforcement/${CRATE}/Cargo.toml" --bin "${BINARY}" --features "${FEATURES}" \
    && mkdir -p /out \
    && cp "/cargo-target/release/${BINARY}" /out/veraxiv-service \
    && cargo build --locked --release --manifest-path services/runtime-launcher/Cargo.toml \
    && cp /cargo-target/release/veraxiv-runtime-launcher /out/veraxiv-runtime-launcher

FROM openpolicyagent/opa:1.12.2-static@sha256:a4a8a67173fd7c8673c20c67c2a8d3611f705518afba932538e911ba7aa72451 AS opa

FROM debian:bookworm-20260824-slim@sha256:88200866dfff7ea7f5cbcb6ec7c8a701889efe6fe859fe64d6990e4b07ea4171 AS runtime
ARG CRATE
ARG BINARY
COPY --from=build /out/veraxiv-service /usr/local/bin/veraxiv-service
COPY --from=build /out/veraxiv-runtime-launcher /usr/local/bin/veraxiv-runtime-launcher
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=opa /opa /usr/local/bin/opa
USER 65532:65532
ENV VERAXIV_SERVICE_STATE_DIRECTORY=/var/lib/veraxiv/service
ENTRYPOINT ["/usr/local/bin/veraxiv-runtime-launcher"]
CMD ["/run/secrets/service.json"]
