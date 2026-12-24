# Auth Server Dockerfile — production image.
#
# Strategy: `pnpm deploy` for a self-contained tree, then run TypeScript
# sources under tsx at startup.
#
# An earlier iteration of this Dockerfile tried to ship the Nx esbuild
# prod bundle. That path hit a chain of mismatches — pnpm's no-hoist
# layout scattered deps, Nx emitted `package.js` where Node expected
# `package.json`, the custom main.js resolver's manifest was empty, and
# transitive workspace deps couldn't be resolved via file-system lookups.
# pnpm-deploy-plus-tsx is substantially simpler and idiomatic for pnpm
# workspaces. If we later want a bundled image, the right fix is in
# qauth's Nx config (populating the main.js manifest), not here.
#
# Requires BuildKit (default on Docker 23+) for the `--mount=type=cache`
# pnpm-store mount.
#
# syntax=docker/dockerfile:1.7@sha256:a57df69d0ea827fb7266491f2813635de6f17269be881f696fbfdf2d83dda33e

# Stage 1: Workspace + install.
FROM node:26-trixie-slim@sha256:a74d637856659a6f5bb7e8e815a0c9c0be1901711ae0d0279c1e8a53e8d0c27e AS builder
WORKDIR /app
# pnpm comes from npm at the exact version CI uses. Node 26 no longer ships
# corepack, and a pinned global install means nothing fetches pnpm later.
ARG PNPM_VERSION=12.14.0
RUN npm install --global pnpm@${PNPM_VERSION}

# The native ML-DSA-65 binding's toolchain (#1196): a C compiler and the
# Linux kernel headers for the crypto library's C sources (its random number
# source includes <linux/random.h>; both come with build-essential), cmake for
# its crate's fallback build, and the Rust compiler
# libs/core/crypto-native/rust-toolchain.toml pins, through Debian's rustup,
# which downloads it over TLS (ca-certificates). Only that file decides this
# layer, so a source change does not install the toolchain again.
COPY libs/core/crypto-native/rust-toolchain.toml /tmp/rust-toolchain.toml
RUN apt-get update && \
    apt-get install -y --no-install-recommends \
      build-essential ca-certificates cmake rustup && \
    rm -rf /var/lib/apt/lists/* && \
    channel="$(sed -n 's/^channel = "\(.*\)"$/\1/p' /tmp/rust-toolchain.toml)" && \
    test -n "$channel" && \
    rustup toolchain install "$channel" --profile minimal \
      --component rustfmt --component clippy && \
    rustup default "$channel"

COPY package.json pnpm-lock.yaml pnpm-workspace.yaml ./
COPY nx.json tsconfig.base.json ./
COPY vitest.config.mts vitest.browser.mts ./
COPY libs ./libs
COPY apps ./apps

# Install with a cache mount for pnpm's package store.
RUN --mount=type=cache,id=pnpm,target=/pnpm/store \
    pnpm install --frozen-lockfile --store-dir /pnpm/store

# The native ML-DSA-65 binding (#1196), built for this image's own platform
# (linux-x64-gnu on linux/amd64, linux-arm64-gnu on linux/arm64) with the
# recipe the crypto-native workflow runs and attests,
# libs/core/crypto-native/scripts/build-addon.mjs: the locked crates, the
# pinned compiler, an offline build. The binding and its .sha256 sidecar land
# in the package directory, so the deploy below carries both, and the server
# checks one against the other before it loads the binding
# (QAUTH_NATIVE_ADDON_INTEGRITY, `enforce` unless set). The target directory
# stays outside the package, or the deploy would copy it as well.
#
# NATIVE_SOURCE_DATE_EPOCH: the commit's time, which release-images.yml and
# the crypto-native workflow pass so that both build the same bytes (unset:
# 0). NATIVE_REPRODUCIBLE: `require` rebuilds into another target directory
# and fails unless the bytes are identical; the crypto-native workflow sets it.
ARG NATIVE_SOURCE_DATE_EPOCH
ARG NATIVE_REPRODUCIBLE
RUN cd libs/core/crypto-native && \
    SOURCE_DATE_EPOCH="${NATIVE_SOURCE_DATE_EPOCH:-0}" \
    CARGO_TARGET_DIR=/tmp/crypto-native-target \
    node scripts/build-addon.mjs ${NATIVE_REPRODUCIBLE:+--reproducible=$NATIVE_REPRODUCIBLE} && \
    rm -rf /tmp/crypto-native-target && \
    mkdir -p /native && \
    cp qauth-crypto-native.*.node qauth-crypto-native.*.node.sha256 /native/

# Produce a self-contained deploy bundle at /deploy containing:
#   - apps/auth-server's full source
#   - all workspace deps (real copies, not symlinks) under node_modules/@qauth-labs/
#   - all external prod deps under node_modules/
# We keep devDeps out via --prod.
#
# NOT `--legacy`: that mode links workspace deps as symlinks back into
# /app/libs, which does not exist in the runner stage, so the image booted
# straight into `Cannot find module '@qauth-labs/fastify-plugin-cache'`. The
# real copies this produces depend on `injectWorkspacePackages: true` in
# pnpm-workspace.yaml — the two must change together. Each copy holds every
# file of its package, `files` field or not (`deployAllFiles: true` there):
# `@qauth-labs/plugin-sdk` lists only its npm build, and runs here from source.
RUN --mount=type=cache,id=pnpm,target=/pnpm/store \
    pnpm --filter @qauth-labs/auth-server deploy --prod \
    --store-dir /pnpm/store /deploy

# Test support never reaches the image (#623): `src/testing` holds the
# test-only approval factor, the software passkey and the test harness. No
# module the server loads imports it (`src/production-reach.test.ts`), and a
# production image does not carry it either.
RUN rm -rf /deploy/src/testing && test ! -e /deploy/src/testing

# The deploy must hold the binding with its sidecar, and the two must match:
# the server would otherwise start on the TypeScript backend (no binding) or
# refuse to start (a mismatch), and the image build is the place to learn it.
RUN set -eu; \
    found=0; \
    for binding in $(find /deploy/node_modules -path '*/@qauth-labs/crypto-native/qauth-crypto-native.*.node'); do \
      (cd "$(dirname "$binding")" && sha256sum -c "$(basename "$binding").sha256"); \
      found=$((found + 1)); \
    done; \
    test "$found" -gt 0

# The binding alone, for the crypto-native workflow, which builds the Linux
# targets through this stage and attests what it exports:
#   docker build --target native-binding --output type=local,dest=<dir> ...
FROM scratch AS native-binding
COPY --from=builder /native/ /

# Stage 2: Runner. The slim Debian image rather than a distroless one (#1550):
# the entrypoint is a shell script, and operators run the server's commands in
# the container (`docker compose exec auth-server tsx src/keys-create.ts`).
FROM node:26-trixie-slim@sha256:a74d637856659a6f5bb7e8e815a0c9c0be1901711ae0d0279c1e8a53e8d0c27e AS runner
WORKDIR /app

# tsx is a lightweight TypeScript runner (zero config) that we use as
# the production entrypoint. Kept global so the deployed bundle's
# node_modules stays tight to the app's own runtime deps. Pinned to the
# version pnpm-lock.yaml resolves, so a published image never picks up a
# tsx release the workspace has not taken; bump it with the lockfile.
ARG TSX_VERSION=4.23.15
RUN npm install --global tsx@${TSX_VERSION}

# Create the non-root user up-front so the subsequent COPY --chown can
# reference it. Chowning at COPY time avoids a trailing `chown -R /app`
# pass, which would otherwise rewrite the entire ~450MB deploy layer.
RUN groupadd --gid 1001 nodejs && \
    useradd --uid 1001 --gid nodejs --create-home --shell /usr/sbin/nologin nodejs

# Debian's setuid and setgid programs (su, mount, passwd and others) lose
# those bits (#1550): the server needs none of them, and each is a way from
# its user to root.
RUN find / -xdev -type f -perm /6000 -exec chmod a-s {} + && \
    test -z "$(find / -xdev -type f -perm /6000)"

# The system's CA certificates, which the slim base leaves out, at Debian's
# usual path: DATABASE_URL's `sslrootcert` or SSL_CERT_FILE may name them. Node
# itself trusts the roots it is built with.
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt

# Copy the self-contained deploy.
COPY --from=builder --chown=nodejs:nodejs /deploy ./

# Entrypoint: tsx on auth-server's TS entry. Since this is a deploy bundle,
# workspace packages live as real copies under ./node_modules/@qauth-labs/
# and external deps under ./node_modules/ — Node's normal resolution finds
# both without any custom resolver or generated manifest.
COPY --chown=nodejs:nodejs apps/auth-server/docker-entrypoint.sh ./docker-entrypoint.sh
RUN sed -i 's/\r$//' ./docker-entrypoint.sh && \
    chmod +x ./docker-entrypoint.sh

USER nodejs

# The QAuth release this image is built from: the OpenAPI document's
# `info.version` (`openapiVersion()` in src/app/openapi-options.ts).
# release-images.yml passes the tag's version; any other build is 0.0.0-dev.
# Declared after every heavy layer, so a release build reuses them all.
ARG QAUTH_VERSION=0.0.0-dev
ENV QAUTH_VERSION=${QAUTH_VERSION}

EXPOSE 3000

# Liveness: `/health` answers 200 while the process serves, whatever its
# dependencies do, so a runtime that restarts an unhealthy container does not
# restart it for a database outage. Readiness is `/ready`, which the Compose
# file's healthcheck and an orchestrator's readiness probe call (#500).
HEALTHCHECK --interval=30s --timeout=10s --start-period=40s --retries=3 \
  CMD node -e "require('http').get('http://localhost:3000/health', (r) => {process.exit(r.statusCode === 200 ? 0 : 1)})"

ENTRYPOINT ["/bin/sh", "/app/docker-entrypoint.sh"]
