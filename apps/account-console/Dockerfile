# The account console's production image (#573).
#
# A TanStack Start app built by Start's Vite plugin alone, like the developer
# portal's image: `nx build` emits a self-contained Node server at
# `dist/apps/account-console/server/index.mjs` (src/node-entry.ts on srvx, with
# every runtime dependency bundled) and the client build under `public/`. The
# runner copies that output and runs `node server/index.mjs`.
#
# The app holds no key. Its one secret is its own session secret,
# ACCOUNT_CONSOLE_SESSION_SECRET, given at run time and never baked into the
# image: the server refuses to start without it. It answers GET /health for
# the health check.
#
# Requires BuildKit (default on Docker 23+) for the `--mount=type=cache`
# pnpm-store mount. A sibling `Dockerfile.dockerignore` lifts the root
# `.dockerignore`'s exclusion of `apps/account-console` for this build only.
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

# Build the app. Output (server/ with its dependencies bundled, public/)
# lands in dist/apps/account-console.
#
# Every user may read it and none but root may change it, whatever the umask of
# the checkout was: some of its files are copies of the sources.
RUN pnpm nx build account-console && \
    chmod -R u=rwX,go=rX dist/apps/account-console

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

# Self-contained build output: the Node server (with its bundled
# dependencies) and the client build it serves under /assets/.
# It belongs to root, so the program cannot change itself (#1844).
COPY --from=builder /app/dist/apps/account-console/server ./server
COPY --from=builder /app/dist/apps/account-console/public ./public

USER nodejs

ENV PORT=3000
EXPOSE 3000

# GET /health answers 200 once the server listens, without rendering a page
# or reading a session. The probe follows PORT, which the README lists as a
# setting, so a container moved to another port is not marked unhealthy.
HEALTHCHECK --interval=30s --timeout=10s --start-period=20s --retries=3 \
  CMD ["node", "-e", "fetch('http://127.0.0.1:' + (process.env.PORT || '3000') + '/health').then((r) => process.exit(r.ok ? 0 : 1), () => process.exit(1))"]

# The script alone: the base's entrypoint is node.
CMD ["server/index.mjs"]
