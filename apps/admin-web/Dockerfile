FROM node:24.19.0-bookworm-slim@sha256:a9f5f7c91a432850b2a8a7797adf5eadb6c733ceed61167806cee7ea7fbc29df AS build
WORKDIR /workspace
RUN corepack enable && corepack prepare pnpm@11.20.0 --activate
COPY . .
RUN --mount=type=cache,id=openpc-admin-web-pnpm,target=/root/.local/share/pnpm/store,sharing=locked pnpm install --frozen-lockfile --ignore-scripts --filter @openpc/admin-web... --filter @openpc/control-api... --filter @openpc/module-registry... --filter @openpc/identity-service... --filter @openpc/participant-service...
ARG NEXT_PUBLIC_BASE_PATH=
ARG OPENPC_NEXT_BUILD_NODE_OPTIONS=--max-old-space-size=2200
ENV NEXT_PUBLIC_BASE_PATH=$NEXT_PUBLIC_BASE_PATH NEXT_TELEMETRY_DISABLED=1
RUN NODE_OPTIONS="$OPENPC_NEXT_BUILD_NODE_OPTIONS" pnpm --filter @openpc/admin-web build
FROM node:24.19.0-bookworm-slim@sha256:a9f5f7c91a432850b2a8a7797adf5eadb6c733ceed61167806cee7ea7fbc29df AS runtime
WORKDIR /workspace
ENV NODE_ENV=production PORT=8090 HOSTNAME=0.0.0.0 NEXT_TELEMETRY_DISABLED=1
RUN rm -rf -- /usr/local/lib/node_modules/npm /usr/local/lib/node_modules/corepack && \
    rm -f -- /usr/local/bin/npm /usr/local/bin/npx /usr/local/bin/corepack \
    /usr/local/bin/pnpm /usr/local/bin/pnpx /usr/local/bin/yarn /usr/local/bin/yarnpkg \
    /usr/local/bin/tsc /usr/local/bin/tsx
COPY --from=build --chown=node:node /workspace/apps/admin-web/.next/standalone ./
COPY --from=build --chown=node:node /workspace/apps/admin-web/.next/static ./apps/admin-web/.next/static
COPY --from=build --chown=node:node /workspace/apps/admin-web/public/brand/*.svg ./apps/admin-web/public/brand/
USER node
EXPOSE 8090
ENTRYPOINT ["node", "apps/admin-web/server.js"]
