# The reference ceremony app's production image (#571).
#
# A TanStack Start app built by Start's Vite plugin alone, like the developer
# portal's image: `nx build` emits a self-contained Node server at
# `dist/apps/ceremony-app/server/index.mjs` (src/node-entry.ts on srvx, with
# every runtime dependency bundled) and the client build under `public/`. The
# runner copies that output and runs `node server/index.mjs`.
#
# The app holds no secret and no key: its one setting that matters is
# INTERACTION_API_URL, given at run time. It serves its pages under /ui/ and
# answers GET /health outside it for the health check.
#
# Requires BuildKit (default on Docker 23+) for the `--mount=type=cache`
# pnpm-store mount. A sibling `Dockerfile.dockerignore` lifts the root
# `.dockerignore`'s exclusion of `apps/ceremony-app` for this build only.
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

# Build the app. Output (server/ with its dependencies bundled, public/)
# lands in dist/apps/ceremony-app.
RUN pnpm nx build ceremony-app

# Stage 2: Runner.
FROM node:26-alpine@sha256:5f34ae846dc28d3666d2929d94301a3cf79ca946c36f467525ee869dfb171e33 AS runner
WORKDIR /app
ENV NODE_ENV=production

# Non-root user, created before COPY --chown so layers land owned correctly.
RUN addgroup -g 1001 -S nodejs && \
    adduser -S nodejs -u 1001

# Self-contained build output: the Node server (with its bundled
# dependencies) and the client build it serves under /ui/assets/.
COPY --from=builder --chown=nodejs:nodejs /app/dist/apps/ceremony-app/server ./server
COPY --from=builder --chown=nodejs:nodejs /app/dist/apps/ceremony-app/public ./public

USER nodejs

# The reference proxy's upstream is ceremony-app:3000
# (deploy/reference/distributed/proxy/site/upstreams.conf).
ENV PORT=3000
EXPOSE 3000

# GET /health answers 200 once the server listens, without rendering a page
# or reaching the Interaction API.
HEALTHCHECK --interval=30s --timeout=10s --start-period=20s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:3000/health').then((r) => process.exit(r.ok ? 0 : 1), () => process.exit(1))"

CMD ["node", "server/index.mjs"]
