# Developer Portal Dockerfile — production image.
#
# The portal is a TanStack Start app built by Start's Vite plugin alone (no
# Nitro). `nx build` emits a self-contained, self-listening Node server at
# `dist/apps/developer-portal/server/index.mjs` (src/node-entry.ts, a small
# srvx server, with every runtime dep bundled in) plus static assets under
# `public/`. So the runner just copies that output and runs
# `node server/index.mjs`; no `pnpm deploy` step is needed.
#
# Requires BuildKit (default on Docker 23+) for the `--mount=type=cache`
# pnpm-store mount. A sibling `Dockerfile.dockerignore` lifts the root
# `.dockerignore`'s exclusion of `apps/developer-portal` for this build only.
#
# syntax=docker/dockerfile:1.7@sha256:a57df69d0ea827fb7266491f2813635de6f17269be881f696fbfdf2d83dda33e

# Stage 1: Workspace install + Nx build.
FROM node:26-alpine@sha256:5f34ae846dc28d3666d2929d94301a3cf79ca946c36f467525ee869dfb171e33 AS builder
WORKDIR /app
# pnpm comes from npm at the exact version CI uses. Node 26 no longer ships
# corepack, and a pinned global install means nothing fetches pnpm later.
ARG PNPM_VERSION=12.14.0
RUN npm install --global pnpm@${PNPM_VERSION}
COPY package.json pnpm-lock.yaml pnpm-workspace.yaml ./
COPY nx.json tsconfig.base.json ./
COPY vitest.config.mts ./
COPY libs ./libs
COPY apps ./apps

# Install with a cache mount for pnpm's package store.
RUN --mount=type=cache,id=pnpm,target=/pnpm/store \
    pnpm install --frozen-lockfile --store-dir /pnpm/store

# Build the TanStack Start app. Output (server/ with its deps bundled,
# public/) lands in dist/apps/developer-portal. No build argument names a host:
# the server reads every address at run time (src/environment.test.ts), so one
# image serves any deployment (#1513).
RUN pnpm nx build developer-portal

# Stage 2: Runner.
FROM node:26-alpine@sha256:5f34ae846dc28d3666d2929d94301a3cf79ca946c36f467525ee869dfb171e33 AS runner
WORKDIR /app
ENV NODE_ENV=production

# Non-root user, created before COPY --chown so layers land owned correctly.
RUN addgroup -g 1001 -S nodejs && \
    adduser -S nodejs -u 1001

# Self-contained build output: the Node server (with its bundled deps) plus
# the static assets it serves. Nothing else is required at runtime.
COPY --from=builder --chown=nodejs:nodejs /app/dist/apps/developer-portal/server ./server
COPY --from=builder --chown=nodejs:nodejs /app/dist/apps/developer-portal/public ./public

USER nodejs

# The Node server listens on PORT (default 3000); pin it for the image.
ENV PORT=3001
EXPOSE 3001

# Liveness only: confirm the process is up and accepting connections, without
# depending on SSR rendering or the upstream auth-server being reachable.
HEALTHCHECK --interval=30s --timeout=10s --start-period=20s --retries=3 \
  CMD node -e "require('net').connect(3001, 'localhost').on('connect', function () { process.exit(0); }).on('error', function () { process.exit(1); })"

CMD ["node", "server/index.mjs"]
