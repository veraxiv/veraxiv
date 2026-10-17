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
RUN cargo build --locked --release --manifest-path services/control/signer/Cargo.toml
RUN cargo build --locked --release --manifest-path enforcement/crypto/Cargo.toml --bin veraxiv-validate
RUN cargo build --locked --release --manifest-path enforcement/crypto/Cargo.toml --bin veraxiv-verify --bin veraxiv-sql-review-access-verify
RUN cargo build --locked --release --manifest-path enforcement/crypto/Cargo.toml --bin veraxiv-identity-query
RUN cargo build --locked --release --manifest-path enforcement/crypto/Cargo.toml --bin veraxiv-registry-query
RUN cargo build --locked --release --manifest-path enforcement/crypto/Cargo.toml --bin veraxiv-provisioning-query --bin veraxiv-console-root-request --bin veraxiv-workspace-catalog
RUN cargo build --locked --release --manifest-path enforcement/crypto/Cargo.toml --bin veraxiv-organization-retirement-request --bin veraxiv-organization-retirement-check
RUN cargo build --locked --release --manifest-path enforcement/crypto/Cargo.toml --bin veraxiv-fleet-policy-query --bin veraxiv-fleet-installation-check --bin veraxiv-fleet-installation-query
RUN cargo build --locked --release --manifest-path enforcement/crypto/Cargo.toml --bin veraxiv-gateway-query --bin veraxiv-assertion-query
RUN cargo build --locked --release --manifest-path enforcement/crypto/Cargo.toml --bin veraxiv-review-check
RUN cargo build --locked --release --manifest-path enforcement/action-domains/Cargo.toml --bin veraxiv-postgres-review
RUN cargo build --locked --release --manifest-path enforcement/crypto/Cargo.toml --bin veraxiv-console-access-request --bin veraxiv-console-access-check --bin veraxiv-membership-invitation-request --bin veraxiv-membership-invitation-check --bin veraxiv-console-ownership-request --bin veraxiv-console-ownership-check
RUN cargo build --locked --release --manifest-path enforcement/crypto/Cargo.toml --bin veraxiv-runtime-configuration-request --bin veraxiv-runtime-configuration-check --bin veraxiv-runtime-configuration-query
RUN cargo build --locked --release --manifest-path enforcement/crypto/Cargo.toml --bin veraxiv-channel-reviewer-request --bin veraxiv-channel-reviewer-check
RUN cargo build --locked --release --manifest-path enforcement/crypto/Cargo.toml --bin veraxiv-advisory-query
RUN cargo build --locked --release --manifest-path enforcement/receipt-verifier/Cargo.toml --bin veraxiv-receipt-verify

FROM signer-build AS secret-query-build
COPY enforcement/evidence/ /src/enforcement/evidence/
COPY enforcement/identity/ /src/enforcement/identity/
RUN --mount=type=cache,id=veraxiv-native-linux-target,target=/cargo-target,sharing=locked \
    CARGO_TARGET_DIR=/cargo-target CARGO_BUILD_JOBS=2 cargo build --locked --release \
      --manifest-path enforcement/evidence/Cargo.toml --bin veraxiv-secret-query \
    && cp /cargo-target/release/veraxiv-secret-query /veraxiv-secret-query

FROM openpolicyagent/opa:1.12.2-static@sha256:a4a8a67173fd7c8673c20c67c2a8d3611f705518afba932538e911ba7aa72451 AS opa

FROM node:22.23.3-bookworm-slim@sha256:c3de60bf2f9dd0ac6370e6117950ff62d6e339527e7472301c9c78a017978392 AS dependencies
WORKDIR /app
COPY services/control/package.json services/control/package-lock.json ./
RUN npm ci --ignore-scripts --no-audit --no-fund
COPY services/control/tsconfig.json ./
COPY services/control/src ./src
RUN npm run build

FROM node:22.23.3-bookworm-slim@sha256:c3de60bf2f9dd0ac6370e6117950ff62d6e339527e7472301c9c78a017978392 AS runtime
COPY --from=secret-query-build /veraxiv-secret-query /usr/local/bin/veraxiv-secret-query
ENV NODE_ENV=development
WORKDIR /app
COPY --from=dependencies --chown=node:node /app/package.json /app/package-lock.json ./
RUN npm ci --omit=dev --ignore-scripts --no-audit --no-fund && npm cache clean --force
COPY --from=dependencies --chown=node:node /app/dist ./dist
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
COPY --from=signer-build --chown=node:node /src/enforcement/receipt-verifier/target/release/veraxiv-receipt-verify /usr/local/bin/veraxiv-receipt-verify
COPY --from=opa --chown=node:node /opa /usr/local/bin/opa
COPY --from=signer-build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --chown=node:node services/control/docker-entrypoint.sh /usr/local/bin/veraxiv-control-entrypoint
RUN chmod 0555 /usr/local/bin/veraxiv-control-entrypoint
COPY --from=signer-build --chown=node:node /src/enforcement/crypto/target/release/veraxiv-organization-retirement-request /usr/local/bin/veraxiv-organization-retirement-request
COPY --from=signer-build --chown=node:node /src/enforcement/crypto/target/release/veraxiv-organization-retirement-check /usr/local/bin/veraxiv-organization-retirement-check




USER node
EXPOSE 8080
HEALTHCHECK --interval=15s --timeout=3s --start-period=30s --retries=4 CMD ["node", "-e", "const origin=new URL(process.env.VERAXIV_CONTROL_PUBLIC_ORIGIN);require('node:http').get('http://127.0.0.1:'+process.env.VERAXIV_CONTROL_PORT+'/auth/login-methods',{headers:{host:origin.host}},r=>{r.resume();process.exit(r.statusCode===200?0:1)}).on('error',()=>process.exit(1))"]
ENTRYPOINT ["/usr/local/bin/veraxiv-control-entrypoint"]
