# Build context is the repository root. Stdio only; no HTTP listener or provider keys.
FROM rust:1.98.1-bookworm@sha256:93ce27a88655056a51dbdd8f5f2d7ddc071c7b0070fb288a37b5a285fc83971e AS assertion-build
WORKDIR /workspace
COPY enforcement/crypto/ ./enforcement/crypto/
COPY packages/contracts/generated/rust/ ./packages/contracts/generated/rust/
COPY packages/contracts/json-schema/ ./packages/contracts/json-schema/
RUN cargo build --locked --release --manifest-path enforcement/crypto/Cargo.toml --bin veraxiv-assertion-query
FROM node:22.23.3-bookworm-slim@sha256:c3de60bf2f9dd0ac6370e6117950ff62d6e339527e7472301c9c78a017978392 AS build
WORKDIR /workspace
COPY packages/sdk-typescript/package.json packages/sdk-typescript/package-lock.json packages/sdk-typescript/
RUN npm ci --prefix packages/sdk-typescript --ignore-scripts --no-audit --no-fund
COPY packages/sdk-typescript/src packages/sdk-typescript/src
COPY packages/sdk-typescript/tsconfig.json packages/sdk-typescript/tsconfig.json
COPY packages/sdk-typescript/bin packages/sdk-typescript/bin
COPY packages/contracts/generated/typescript packages/contracts/generated/typescript
COPY packages/contracts/runtime/typescript packages/contracts/runtime/typescript
RUN npm run build --prefix packages/sdk-typescript
COPY integrations/mcp/package.json integrations/mcp/package-lock.json integrations/mcp/
RUN npm ci --prefix integrations/mcp --ignore-scripts --no-audit --no-fund
COPY integrations/mcp/src integrations/mcp/src
COPY integrations/mcp/tsconfig.json integrations/mcp/tsconfig.json
RUN npm run build --prefix integrations/mcp
RUN npm prune --prefix integrations/mcp --omit=dev --ignore-scripts --no-audit --no-fund

FROM node:22.23.3-bookworm-slim@sha256:c3de60bf2f9dd0ac6370e6117950ff62d6e339527e7472301c9c78a017978392
WORKDIR /workspace/integrations/mcp
COPY --from=assertion-build /workspace/enforcement/crypto/target/release/veraxiv-assertion-query /usr/local/bin/veraxiv-assertion-query
COPY --from=build /workspace/integrations/mcp/package.json ./package.json
COPY --from=build /workspace/integrations/mcp/dist ./dist
COPY --from=build /workspace/integrations/mcp/node_modules ./node_modules
# Preserve the npm file-dependency link at its original relative path.
COPY --from=build /workspace/packages/sdk-typescript/package.json /workspace/packages/sdk-typescript/package.json
COPY --from=build /workspace/packages/sdk-typescript/dist /workspace/packages/sdk-typescript/dist
COPY --from=build /workspace/packages/sdk-typescript/bin /workspace/packages/sdk-typescript/bin
USER 21034:21034
ENV NODE_ENV=production
ENTRYPOINT ["node", "dist/server.js"]
