# Minimal non-root image for the self-hosted relay.
#
#   docker build -t poolfuse/relay .
#   cp pack.json ./pack.json
#   docker run -d --name relay -p 8787:8787 \
#     --env-file relay.env -v relay-state:/data \
#     -v "$PWD/pack.json:/data/pack.json:ro" poolfuse/relay
#
# The relay bundles to one file at build time, so the runtime image has no package
# manager, no dev dependencies and no source tree.
FROM node:24.19.0-alpine AS build
WORKDIR /build
RUN corepack enable
COPY package.json pnpm-lock.yaml pnpm-workspace.yaml ./
RUN pnpm install --frozen-lockfile
COPY src ./src
COPY node ./node
COPY scripts ./scripts
RUN node scripts/build-node.mjs dist/relay.mjs

FROM node:24.19.0-alpine
WORKDIR /app
ENV NODE_ENV=production \
    PORT=8787 \
    HOST=0.0.0.0 \
    RELAY_DB_PATH=/data/relay.sqlite \
    RELAY_PACK_FILE=/data/pack.json
RUN mkdir -p /data && chown node:node /data /app
COPY --from=build --chown=node:node /build/dist/relay.mjs /app/relay.mjs
COPY --chown=node:node LICENSE /app/LICENSE
USER node
VOLUME /data
EXPOSE 8787
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:'+(process.env.PORT||8787)+'/healthz').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"
ENTRYPOINT ["node", "/app/relay.mjs"]
