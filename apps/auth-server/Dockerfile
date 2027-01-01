# Auth Server Dockerfile — production image.
#
# It holds Node and the output of `auth-server:build`, nothing else (#1549):
# `main.js`, one program for each operator command (`node keys-create.js`),
# and beside them what a bundle cannot hold, such as the native bindings. No
# pnpm, nx or tsx, no TypeScript and no workspace. See
# apps/auth-server/esbuild.config.cjs for what the build puts there.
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

# Install with a cache mount for pnpm's package store. `docker compose up
# --build` builds the images at the same time, and two installs that write one
# store at once can leave a package's file incomplete (pnpm/pnpm#18433), so each
# waits for the store (`sharing=locked`). Every image mounts it the same way.
RUN --mount=type=cache,id=pnpm,target=/pnpm/store,sharing=locked \
    pnpm install --frozen-lockfile --store-dir /pnpm/store

# The native ML-DSA-65 binding (#1196), built for this image's own platform
# (linux-x64-gnu on linux/amd64, linux-arm64-gnu on linux/arm64) with the
# recipe the crypto-native workflow runs and attests,
# libs/core/crypto-native/scripts/build-addon.mjs: the locked crates, the
# pinned compiler, an offline build. The binding and its .sha256 sidecar land
# in the package directory, from which the server's build below copies both,
# and the server checks one against the other before it loads the binding
# (QAUTH_NATIVE_ADDON_INTEGRITY, `enforce` unless set).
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

# dist/apps/auth-server: everything the runner needs. The type check is CI's
# (`auth-server:typecheck`): it covers the tests too, some of which read apps
# that .dockerignore keeps out of this build. No library is built first, since
# the bundle is made of their sources.
#
# Every user may read it and none but root may change it, whatever the umask of
# the checkout was: some of its files are copies of the sources.
RUN NX_DAEMON=false NX_NO_CLOUD=true \
    pnpm nx run auth-server:build --skipTypeCheck --skip-nx-cache --exclude-task-dependencies && \
    chmod -R u=rwX,go=rX dist/apps/auth-server

# The binding alone, for the crypto-native workflow, which builds the Linux
# targets through this stage and attests what it exports:
#   docker build --target native-binding --output type=local,dest=<dir> ...
FROM scratch AS native-binding
COPY --from=builder /native/ /

# Stage 2: Runner. The slim Debian image rather than a distroless one (#1550):
# operators work in the container (`docker compose exec auth-server node
# keys-create.js`), and an image of their own on top of it, such as one with a
# KEK adapter, can `RUN` what it needs.
FROM node:26-trixie-slim@sha256:a74d637856659a6f5bb7e8e815a0c9c0be1901711ae0d0279c1e8a53e8d0c27e AS runner
WORKDIR /app

# The user the server runs as.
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

# It belongs to root, so the server cannot change the code it runs (#1844).
COPY --from=builder /app/dist/apps/auth-server/ ./

# The image must hold no development tool and no TypeScript (#1549), and it
# must hold the native binding with its sidecar, and the two must match: the
# server would otherwise refuse to start, or sign on the TypeScript backend
# where ML_DSA_BACKEND allows it. The image build is the place to learn both.
RUN set -eu; \
    for tool in pnpm nx tsx tsc esbuild; do \
      if command -v "$tool" >/dev/null 2>&1; then \
        echo "The auth-server image must not contain $tool" >&2; exit 1; \
      fi; \
    done; \
    tools="$(find / -xdev -type d \( -path '*/node_modules/pnpm' -o -path '*/node_modules/nx' \
      -o -path '*/node_modules/tsx' -o -path '*/node_modules/typescript' -o -path '*/node_modules/esbuild' \) \
      2>/dev/null)"; \
    sources="$(find /app -type f \( -name '*.ts' -o -name '*.tsx' -o -name '*.mts' -o -name '*.cts' \))"; \
    if [ -n "$tools$sources" ]; then \
      echo "The auth-server image must not contain these:" >&2; \
      printf '%s\n' "$tools" "$sources" >&2; exit 1; \
    fi; \
    ls qauth-crypto-native.*.node >/dev/null; \
    for binding in qauth-crypto-native.*.node; do sha256sum -c "$binding.sha256"; done

USER nodejs

# Production mode, unless the container sets another (#1843, ADR-019 Decision
# 9). The server's own default is development mode, for a run from source:
# without a KEK it then starts all the same, and wraps its keys with the
# development KEK that this repository publishes. The operator commands in the
# image inherit it.
ENV NODE_ENV=production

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

ENTRYPOINT ["node", "/app/main.js"]
