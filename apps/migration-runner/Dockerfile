# Migration Runner Dockerfile (#474, ADR-018 §5).
#
# Every upgrade ends by running this image. It holds Node and one bundled
# program, `main.js`, with the generated migrations in `drizzle/` beside it:
# no pnpm, nx, tsx or drizzle-kit, and no workspace. The program applies the
# pending migrations to DATABASE_URL under a Postgres advisory lock, so a
# second runner waits and then finds nothing to do; `--check` reports the
# pending migrations and changes nothing. See apps/migration-runner/src/main.ts.
#
# Requires BuildKit (default on Docker 23+) for the `--mount=type=cache`
# pnpm-store mount.
#
# syntax=docker/dockerfile:1.7@sha256:a57df69d0ea827fb7266491f2813635de6f17269be881f696fbfdf2d83dda33e

# Stage 1: build the bundle with the workspace's own tools.
FROM node:26-trixie-slim@sha256:a74d637856659a6f5bb7e8e815a0c9c0be1901711ae0d0279c1e8a53e8d0c27e AS builder
WORKDIR /app
# The runner's user. The runner has no shell to add one with, so it takes these
# accounts from here.
RUN groupadd --gid 1001 nodejs && \
    useradd --uid 1001 --gid nodejs --no-create-home --shell /usr/sbin/nologin nodejs
# pnpm comes from npm at the exact version CI uses. Node 26 no longer ships
# corepack. It stays in this stage.
ARG PNPM_VERSION=12.14.0
RUN npm install --global pnpm@${PNPM_VERSION}
COPY package.json pnpm-lock.yaml pnpm-workspace.yaml ./
COPY nx.json tsconfig.base.json ./
COPY vitest.config.mts vitest.browser.mts ./
COPY libs ./libs
COPY apps ./apps

# Install with a cache mount for pnpm's package store — see the auth-server
# Dockerfile for the full rationale.
RUN --mount=type=cache,id=pnpm,target=/pnpm/store,sharing=locked \
    pnpm install --frozen-lockfile --store-dir /pnpm/store

# dist/apps/migration-runner: main.js (the program, pg and drizzle-orm in one
# file) and drizzle/ (a copy of libs/infra/db/drizzle).
#
# Every user may read it and none but root may change it, whatever the umask of
# the checkout was.
RUN NX_DAEMON=false NX_NO_CLOUD=true \
    pnpm nx run migration-runner:build --skip-nx-cache && \
    chmod -R u=rwX,go=rX dist/apps/migration-runner

# The image must stay free of development tools (#474). The runner's base
# holds Node alone, so a tool could only come in with the build's output: this
# fails the build when that holds an installed package. It also fails without
# the program or its migrations.
RUN set -eu; \
    found="$(find dist/apps/migration-runner -type d -name node_modules)"; \
    if [ -n "$found" ]; then \
      echo "The migration runner image must not contain installed packages:" >&2; \
      echo "$found" >&2; exit 1; \
    fi; \
    test -f dist/apps/migration-runner/main.js; \
    test -f dist/apps/migration-runner/drizzle/meta/_journal.json

# Stage 2: Node on Debian 13, the builder's Debian, and the bundle, nothing
# else (#1550): no shell, no package manager and no npm.
FROM gcr.io/distroless/nodejs26-debian13:nonroot@sha256:1999add58ac3e8267655ac284abb7a518edd4bc39c2d41fa77beb50844421661 AS runner
# The base's user is `nonroot`, who would own /app and could write to it.
USER root
WORKDIR /app
# The base keeps node in /nodejs/bin, off the PATH: a job that names its own
# command calls it `node`.
ENV PATH=/nodejs/bin:${PATH}

COPY --from=builder /etc/passwd /etc/group /etc/

# Owned by root and only readable by the runtime user: the program cannot
# change itself or the migrations it applies.
COPY --from=builder /app/dist/apps/migration-runner/main.js ./main.js
COPY --from=builder /app/dist/apps/migration-runner/drizzle ./drizzle

USER nodejs

ENTRYPOINT ["node", "/app/main.js"]
