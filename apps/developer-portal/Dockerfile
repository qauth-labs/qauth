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
FROM node:26-trixie-slim@sha256:a74d637856659a6f5bb7e8e815a0c9c0be1901711ae0d0279c1e8a53e8d0c27e AS builder
WORKDIR /app
# The runner's user. The runner has no shell to add one with, so it takes these
# accounts from here.
RUN groupadd --gid 1001 nodejs && \
    useradd --uid 1001 --gid nodejs --no-create-home --shell /usr/sbin/nologin nodejs
# pnpm comes from npm at the exact version CI uses. Node 26 no longer ships
# corepack, and a pinned global install means nothing fetches pnpm later.
ARG PNPM_VERSION=12.14.0
RUN npm install --global pnpm@${PNPM_VERSION}
COPY package.json pnpm-lock.yaml pnpm-workspace.yaml ./
COPY nx.json tsconfig.base.json ./
COPY vitest.config.mts vitest.browser.mts ./
COPY libs ./libs
COPY apps ./apps

# Install with a cache mount for pnpm's package store, one build at a time: see
# the auth-server Dockerfile.
RUN --mount=type=cache,id=pnpm,target=/pnpm/store,sharing=locked \
    pnpm install --frozen-lockfile --store-dir /pnpm/store

# Build the TanStack Start app. Output (server/ with its deps bundled,
# public/) lands in dist/apps/developer-portal. No build argument names a host:
# the server reads every address at run time (src/environment.test.ts), so one
# image serves any deployment (#1513).
#
# Every user may read it and none but root may change it, whatever the umask of
# the checkout was: some of its files are copies of the sources.
RUN pnpm nx build developer-portal && \
    chmod -R u=rwX,go=rX dist/apps/developer-portal

# Stage 2: Runner. Node on Debian 13, the builder's Debian, and nothing else
# (#1550): no shell, no package manager and no npm.
FROM gcr.io/distroless/nodejs26-debian13:nonroot@sha256:1999add58ac3e8267655ac284abb7a518edd4bc39c2d41fa77beb50844421661 AS runner
# The base's user is `nonroot`, who would own /app and could write to it.
USER root
WORKDIR /app
# The base keeps node in /nodejs/bin, off the PATH. The healthcheck below, and
# the Compose files' own, name it `node`.
ENV PATH=/nodejs/bin:${PATH}
ENV NODE_ENV=production

# The user the program runs as.
COPY --from=builder /etc/passwd /etc/group /etc/

# Self-contained build output: the Node server (with its bundled deps) plus
# the static assets it serves. Nothing else is required at runtime.
# It belongs to root, so the program cannot change itself (#1844).
COPY --from=builder /app/dist/apps/developer-portal/server ./server
COPY --from=builder /app/dist/apps/developer-portal/public ./public

USER nodejs

# The Node server listens on PORT (default 3000); pin it for the image.
ENV PORT=3001
EXPOSE 3001

# Liveness only: confirm the process is up and accepting connections, without
# depending on SSR rendering or the upstream auth-server being reachable.
HEALTHCHECK --interval=30s --timeout=10s --start-period=20s --retries=3 \
  CMD ["node", "-e", "require('net').connect(3001, 'localhost').on('connect', function () { process.exit(0); }).on('error', function () { process.exit(1); })"]

# The script alone: the base's entrypoint is node.
CMD ["server/index.mjs"]
