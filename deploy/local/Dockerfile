FROM docker.io/library/node:24.19.0-alpine@sha256:2a49bdf71e9fd965a58c1703fd9ddd205b34e5782b692a72dd1d248abb0beb43 AS build
WORKDIR /workspace
RUN corepack enable && corepack prepare pnpm@11.20.0 --activate
COPY package.json pnpm-lock.yaml pnpm-workspace.yaml .npmrc ./
COPY apps/admin-web/package.json apps/admin-web/
COPY packages/ packages/
COPY services/control-api/package.json services/control-api/
COPY services/identity-service/package.json services/identity-service/
COPY services/module-registry/package.json services/module-registry/
COPY services/participant-service/package.json services/participant-service/
RUN --mount=type=cache,id=openpc-pnpm-store,target=/root/.local/share/pnpm/store,sharing=locked \
    --mount=type=cache,id=openpc-pnpm-cache-v11,target=/root/.cache/pnpm,sharing=locked \
    pnpm install --frozen-lockfile --ignore-scripts --filter @openpc/control-api... --filter @openpc/identity-service... --filter @openpc/participant-service... --filter @openpc/module-registry...
COPY tsconfig.base.json ./
COPY generated/ generated/
COPY schemas/ schemas/
COPY services/control-api/ services/control-api/
COPY services/identity-service/ services/identity-service/
COPY services/module-registry/ services/module-registry/
COPY services/participant-service/ services/participant-service/
# Only the selected adapter entrypoints are bundled into the final image.
# No test runner, QA bootstrap or demo provisioning is executed.
COPY deploy/local/ deploy/local/
RUN pnpm --filter @openpc/control-api exec esbuild /workspace/deploy/local/signing-provider.ts \
      --bundle --platform=node --format=esm \
      --banner:js='import { createRequire } from "node:module"; const require = createRequire(import.meta.url);' \
      --outfile=/adapters/signing-provider.mjs && \
    pnpm --filter @openpc/control-api exec esbuild /workspace/deploy/local/providers/workload-issuer-runtime.ts \
      --bundle --platform=node --format=esm \
      --banner:js='import { createRequire } from "node:module"; const require = createRequire(import.meta.url);' \
      --outfile=/adapters/workload-issuer-runtime.mjs && \
    pnpm --filter @openpc/identity-service exec esbuild /workspace/deploy/local/platform-initial-install.ts \
      --bundle --platform=node --format=esm \
      --banner:js='import { createRequire } from "node:module"; const require = createRequire(import.meta.url);' \
      --outfile=/adapters/platform-initial-install.mjs && \
    pnpm --filter @openpc/identity-service exec esbuild /workspace/deploy/local/platform-initial-activate.ts \
      --bundle --platform=node --format=esm \
      --banner:js='import { createRequire } from "node:module"; const require = createRequire(import.meta.url);' \
      --outfile=/adapters/platform-initial-activate.mjs && \
    pnpm --filter @openpc/identity-service exec esbuild /workspace/deploy/local/foundation-policy-stage.ts \
      --bundle --platform=node --format=esm \
      --banner:js='import { createRequire } from "node:module"; const require = createRequire(import.meta.url);' \
      --outfile=/adapters/foundation-policy-stage.mjs && \
    pnpm --filter @openpc/control-api exec esbuild /workspace/deploy/local/module-release-build.ts \
      --bundle --platform=node --format=esm \
      --banner:js='import { createRequire } from "node:module"; const require = createRequire(import.meta.url);' \
      --outfile=/adapters/module-release-build.mjs && \
    pnpm --filter @openpc/identity-service exec esbuild /workspace/deploy/local/setup-participant-module-signing.ts \
      --bundle --platform=node --format=esm \
      --banner:js='import { createRequire } from "node:module"; const require = createRequire(import.meta.url);' \
      --outfile=/adapters/setup-participant-module-signing.mjs && \
    pnpm --filter @openpc/identity-service exec esbuild /workspace/deploy/local/setup-participant-module-upgrade-signing.ts \
      --bundle --platform=node --format=esm \
      --banner:js='import { createRequire } from "node:module"; const require = createRequire(import.meta.url);' \
      --outfile=/adapters/setup-participant-module-upgrade-signing.mjs && \
    pnpm --filter @openpc/identity-service exec esbuild /workspace/deploy/local/setup-platform-ceiling-signing.ts \
      --bundle --platform=node --format=esm \
      --banner:js='import { createRequire } from "node:module"; const require = createRequire(import.meta.url);' \
      --outfile=/adapters/setup-platform-ceiling-signing.mjs && \
    pnpm --filter @openpc/identity-service exec esbuild /workspace/deploy/local/setup-participant-envelope-signing.ts \
      --bundle --platform=node --format=esm \
      --banner:js='import { createRequire } from "node:module"; const require = createRequire(import.meta.url);' \
      --outfile=/adapters/setup-participant-envelope-signing.mjs

FROM docker.io/library/rust:1.98.0-bookworm@sha256:82150a52ec202c1b14d7817e14516c392bb7f5cfebd88f1ed531cb37ebd39922 AS openssl
FROM docker.io/library/node:24.19.0-bookworm-slim@sha256:a9f5f7c91a432850b2a8a7797adf5eadb6c733ceed61167806cee7ea7fbc29df
WORKDIR /app
ENV OPENSSL_CONF=/etc/ssl/openssl.cnf
COPY --from=openssl /usr/bin/openssl /usr/bin/openssl
COPY --from=openssl /usr/lib/x86_64-linux-gnu/libssl.so.3 /usr/lib/x86_64-linux-gnu/libssl.so.3
COPY --from=openssl /usr/lib/x86_64-linux-gnu/libcrypto.so.3 /usr/lib/x86_64-linux-gnu/libcrypto.so.3
COPY --from=openssl /etc/ssl/openssl.cnf /etc/ssl/openssl.cnf
COPY --from=build /adapters/ /app/adapters/
COPY deploy/local/providers/oidc-emulator.mjs /app/oidc.mjs
COPY policies/modules/generated/module-manifest.schema.json /app/module-manifest.schema.json
COPY policies/modules/generated/module-manifest.compat.schema.json /app/module-manifest.compat.schema.json
COPY policies/modules/generated/manifests/ /app/manifests/
COPY config/toolchain/artifact-lock.json /app/artifact-lock.json
COPY deploy/local/init.mjs /app/init.mjs
ENTRYPOINT ["node"]
CMD ["/app/init.mjs"]
