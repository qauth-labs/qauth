---
title: Docker Guide
description: Running QAuth with Docker Compose — production and development, service details, and troubleshooting.
sidebar:
  order: 1
lastVerified: '2026-12-31'
---

This guide covers the Docker setup for QAuth: **production** (prod build, no watch) and **development** (dev image, Compose Watch + `nx serve --watch`).

## Overview

QAuth uses Docker Compose to orchestrate the following services:

| Service              | Image                | Purpose                                                                           |
| -------------------- | -------------------- | --------------------------------------------------------------------------------- |
| **postgres**         | `postgres:18-alpine` | Primary database (PostgreSQL 18 with `uuidv7()` support)                          |
| **redis**            | `redis:7-alpine`     | Session cache and rate limiting                                                   |
| **migration-runner** | Custom               | Applies the pending database migrations, then exits                               |
| **auth-server**      | Custom               | Main authentication API server                                                    |
| **ceremony-app**     | Custom               | The sign-in and consent pages, under `/ui/`                                       |
| **realm-origin**     | `nginx:1.30-alpine`  | `http://localhost:3000`: `/ui/*` to the ceremony app, the rest to the auth server |
| **developer-portal** | Custom               | TanStack Start web UI for sign-in and OAuth clients                               |

The admin console and the account console are services too, behind the
`consoles` profile: [Consoles](/operate/consoles/) turns them on.

Compose builds the custom images from source. Each release from 0.4.0 on also
publishes every one of them, signed and attested, and the account and admin
consoles' images too, so a deployment can pin their digests instead of
building them: see [Published images](/operate/images/).

The Compose files and the Dockerfiles name every other image by its tag and its
digest, `postgres:18-alpine@sha256:…`, so a checkout always runs and builds on the
same bytes. `docker compose pull` therefore brings no newer PostgreSQL, Redis or
nginx build: updating the checkout does, since its digests are moved as the images
are built again. To run a newer build before that, name it for the service in an
override file (`docker-compose.override.yml`).

### Production vs development

| Use case        | Compose file(s)                                 | Service image                                | Watch                |
| --------------- | ----------------------------------------------- | -------------------------------------------- | -------------------- |
| **Production**  | `docker-compose.yml`                            | `Dockerfile` (multi-stage prod build)        | No                   |
| **Development** | `docker-compose.yml` + `docker-compose.dev.yml` | `Dockerfile.dev` (deps + source, dev server) | Yes (sync + rebuild) |

Both `auth-server` and `developer-portal` follow this convention: a multi-stage
`Dockerfile` for production and a `Dockerfile.dev` for the watch-based dev flow.

## Prerequisites

- Docker **23.0+** (BuildKit on by default) or earlier Docker with `DOCKER_BUILDKIT=1` set. The auth-server and migration-runner Dockerfiles use `# syntax=docker/dockerfile:1.7` and a `--mount=type=cache` pnpm-store mount, both of which require BuildKit.
- Docker Compose 2.0+
- Docker Compose **2.24.4+** for development and for the [consoles](/operate/consoles/) (`docker-compose.dev.yml` and `docker-compose.consoles.yml` use the `!reset` merge tag; `--watch` needs 2.22+)
- OpenSSL (for generating the KEK)

## Quick Start

### 1. Signing keys

You generate none. The first boot generates each realm's key set in the
encrypted key store: a P-384 key, with an ML-DSA-87 and an SLH-DSA-SHA2-128f
key beside it while hybrid signing is on, its default (#1195). See the
[Keys guide](/operate/keys/) to keep a key a deployment already signs with,
and for RS256 keys.

### 2. Configure Environment

```bash
# Copy the example environment file
cp .env.docker.example .env

# Edit .env: set DB_PASSWORD, REDIS_PASSWORD, JWT_ISSUER and KEK
```

Example `.env` content:

```bash
# One password each for PostgreSQL and Redis: openssl rand -hex 24
DB_PASSWORD=...
REDIS_PASSWORD=...

JWT_ISSUER=http://localhost:3000

# The key-encryption key: openssl rand -base64 32. Back it up apart from the
# database backups: losing it loses every stored key.
KEK=...
```

> **Set both passwords.** `docker compose` stops while `DB_PASSWORD` or
> `REDIS_PASSWORD` is unset or empty. `DB_PASSWORD` is part of a URL, so keep it
> to letters and digits.
>
> **Set a KEK.** At its first boot the server imports the JWT keys and
> `SESSION_COOKIE_SECRET`, when set, into the realm's encrypted key store,
> wrapped with `KEK`, and refuses to start without one. See
> [the key store](/operate/keys/#the-key-store).
>
> **`SESSION_COOKIE_SECRET` is optional.** The session cookie is signed with
> the realm's cookie key in the key store, which the first boot generates. Set
> it only to keep the secret a deployment already signs with.

> **The JWT keys are optional.** Tokens are signed with the realm's keys in
> the key store. Set `JWT_PRIVATE_KEY` to keep the key a deployment already
> signs with; leave it unset and the first boot generates the keys.
> `JWT_PUBLIC_KEY` is derived from the private key when unset. While hybrid
> signing is on, a lone Ed25519 or P-384 key in `JWT_PRIVATE_KEY` stops the
> boot: boot once with `HYBRID_SIGNING_ENABLED=false`, which imports it, then
> remove it. See [the key store](/operate/keys/#the-key-store).

### 3. Start Services

**Production** (prod build, no watch):

```bash
docker compose up -d
docker compose logs -f
```

**Development** (dev image, Compose Watch, `nx serve --watch`; requires Docker Compose 2.24.4+):

```bash
# In .env: NODE_ENV=development, LOG_LEVEL=debug
docker compose -f docker-compose.yml -f docker-compose.dev.yml up --watch
```

- Sync: changes in an app's own directory and in `libs/` are synced into its container, and its dev server restarts or reloads.
- Rebuild: changes to `package.json`, lockfile, `nx.json`, etc. trigger a full image rebuild.
- See [Compose file watch](https://docs.docker.com/compose/file-watch/).

### 4. Verify Setup

```bash
# Check all services are healthy
docker-compose ps

# Test the auth-server readiness endpoint, through the realm-origin service
curl http://localhost:3000/ready
```

Expected response:

```json
{
  "status": "ok",
  "roles": ["web", "api", "admin", "signer", "delivery"],
  "checks": {
    "database": { "status": "ok" },
    "redis": { "status": "ok" },
    "kek": { "status": "ok" },
    "outbox": { "status": "ok" }
  }
}
```

`/ready` answers `503` with the failing check while a dependency is down;
`/health` answers `200` while the process runs, whatever its dependencies do.
See [Health and readiness](/operate/observability/#health-and-readiness).

The developer-portal has no dedicated health endpoint (see
[Developer Portal](#developer-portal) below); confirm it's up by opening
`http://localhost:3001` in a browser, or checking that Compose reports its
container `healthy`:

```bash
docker compose ps developer-portal
```

## Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                      Docker Network                          │
│                                                              │
│  ┌──────────────┐  ┌──────────────┐  ┌──────────────────┐   │
│  │   postgres   │  │    redis     │  │ migration-runner │   │
│  │   :5432      │  │    :6379     │  │   (runs once)    │   │
│  └──────┬───────┘  └──────┬───────┘  └────────┬─────────┘   │
│         │                 │                   │              │
│         │  health check   │                   │ waits for    │
│         │  dependency     │                   │ postgres     │
│         ▼                 ▼                   ▼              │
│  ┌────────────────────────────────────────────────────────┐  │
│  │                    auth-server                          │  │
│  │                      :3000                              │  │
│  │  Waits for: postgres (healthy), redis (healthy),       │  │
│  │             migration-runner (completed)                │  │
│  └───────────────────────────┬────────────────────────────┘  │
│                              │ health check dependency        │
│                              ▼                                 │
│  ┌────────────────────────────────────────────────────────┐  │
│  │            realm-origin (host port 3000)                │  │
│  │  /ui/* → ceremony-app:3000                              │  │
│  │  every other path → auth-server:3000                    │  │
│  └────────────────────────────────────────────────────────┘  │
│  ┌────────────────────────────────────────────────────────┐  │
│  │                 developer-portal                        │  │
│  │                      :3001                              │  │
│  │  Waits for: auth-server (healthy). Calls it server-     │  │
│  │  side at http://auth-server:3000 over the network.      │  │
│  └────────────────────────────────────────────────────────┘  │
└─────────────────────────────────────────────────────────────┘
```

## Service Details

### PostgreSQL

- **Image**: `postgres:18-alpine`
- **Port**: 5432, published on the host's loopback address (`127.0.0.1`) alone
- **Password**: `DB_PASSWORD`
- **Database**: `qauth`
- **User**: `qauth`
- **Features**: `uuidv7()` native support (PostgreSQL 18+)

Connect via psql:

```bash
docker exec -it qauth-postgres psql -U qauth -d qauth
```

PostgreSQL keeps the password its volume was made with, so a new `DB_PASSWORD`
in `.env` alone locks the services out. Change both. `\password` asks for the
new one and keeps it out of the logs:

```bash
docker compose exec postgres psql -U qauth -d qauth -c '\password qauth'
# Set the same password as DB_PASSWORD in .env, then:
docker compose up -d
```

Keep both ports on the loopback address. A program on another machine that needs
the database reaches it through a tunnel, such as SSH's.

### Redis

- **Image**: `redis:7-alpine` (Redis 7)
- **Port**: 6379, published on the host's loopback address (`127.0.0.1`) alone
- **Password**: `REDIS_PASSWORD`; `redis-cli` in the container signs in with it by itself

Connect via redis-cli:

```bash
docker exec -it qauth-redis redis-cli
```

### Migration Runner

A dedicated service that applies the pending database migrations before
auth-server starts.

- The image holds Node and one bundled program with the migrations beside it:
  no pnpm, nx or drizzle-kit. It reads `DATABASE_URL`, and the optional
  system-client and database-user variables below, and the
  [`DB_MIGRATION_*` time limits](/operate/database-limits/#the-migration-runners-limits).
- It takes a Postgres advisory lock, so a second runner waits, then finds
  nothing to do. It logs each migration it applies with its duration.
- It exits `0` when the database is current, whether it applied migrations or
  found none pending, and non-zero with a message naming the failed migration
  otherwise; a failed run rolls back. The exit codes are on the
  [Upgrades](/operate/upgrades/) page.
- Exits after completion (restart: "no"); auth-server waits for it to complete
  successfully.

Run migrations manually, or only check what is pending:

```bash
docker-compose run --rm migration-runner
docker-compose run --rm migration-runner --check
```

The auth server also checks at boot: when the database lacks migrations of its
release, it waits up to `DB_MIGRATION_WAIT_MS` (60 seconds) for the runner,
then exits naming them.

> Upgrading an existing deployment past the ADR-002 identity migration
> (0011)? Read the [Upgrades runbook](/operate/upgrades/) before running this
> — that migration is destructive and has a required backfill precondition.

#### The system client

The developer portal signs in through the **system client**, the client named
by `SYSTEM_CLIENT_ID` (`system` by default) in the default realm. The operator
provisions it
([ADR-017](/reference/records/adr/017-first-party-login/) phase F0): a
`private_key_jwt` client with the portal's public keys, the first-party profile
`web_redirect` and the portal's callback as its redirect URI. Set these on the
migration runner, and every run provisions it once the migrations are applied:

| Variable                     | Required                          | Meaning                                                                             |
| ---------------------------- | --------------------------------- | ----------------------------------------------------------------------------------- |
| `SYSTEM_CLIENT_REDIRECT_URI` | to provision                      | The portal's callback: `https`, or `http` on a loopback address for a local portal. |
| `SYSTEM_CLIENT_JWKS_URI`     | one of the two, with the callback | An `https` URL of the portal's JWK Set.                                             |
| `SYSTEM_CLIENT_JWKS`         | one of the two, with the callback | The portal's JWK Set inline, as JSON: public keys only.                             |
| `SYSTEM_CLIENT_ID`           | no                                | The system client's id, `system` by default. The same value as on the auth server.  |
| `DEFAULT_REALM_NAME`         | no                                | The realm, `master` by default. The same value as on the auth server.               |

- Without `SYSTEM_CLIENT_REDIRECT_URI` the runner leaves the system client
  alone. A key variable set without it, or the callback without exactly one key
  variable, is a usage error (exit `2`) and the runner does nothing at all.
- The runner rewrites only the authentication method, the keys, the redirect
  URI, the `authorization_code` and `refresh_token` grants, PKCE, the profile,
  and what the portal's sign-in needs: the sign-out page, the developer API's
  audience, the portal's scopes and the hosted sign-up (`hosted_flows` naming
  `register`). The row keeps its id, name and an operator's suspension. Its
  audience becomes the developer API's alone: the one the portal's tokens
  carried before, so those stay valid, while any other audience an operator gave
  the row is dropped. A second run with the same values changes nothing.
- A new deployment has no realm yet when the runner first runs: the auth server
  creates it at its first boot. The runner reports that and still exits `0`;
  run it once more after that boot, or provision through the seed manifest's
  `system_client` section (see
  [First-party clients](#first-party-clients-adr-017)).
- A row named by `SYSTEM_CLIENT_ID` that a developer owns, an agent, or a
  dynamic or CIMD registration can never be first party: the runner names it,
  changes nothing and exits `4`.

The runner also gives the system client the portal's sign-out page,
`<origin>/login` of each callback's origin, the developer API's audience
(`urn:qauth:aud:developer:v1-rc.1`) and the scopes the portal signs in with
(`openid`, `email`, `qauth:developer:read`, `qauth:developer:write`). It sets
`hosted_flows` to `["register"]`, so the portal's "Create account" may start the
realm's [hosted sign-up](#clients-that-may-start-a-registration-hosted_flows)
while the realm allows sign-up.

The portal signs in as the system client only once it is provisioned and the
portal has its sign-in settings (see [Developer Portal](#developer-portal-1)
under Environment Variables). With them, it checks the row before it listens
and refuses to start when the row does not take its key. Until the system
client is provisioned, the auth server creates a placeholder that holds no
secret and no key, and so authenticates nowhere.

#### The account console's client

The account console (`apps/account-console`) signs people in as a client of
the realm it serves: a `private_key_jwt` client with the console's public
keys, the first-party profile `web_redirect`, the console's callback and
signed-out page, and the account API's audience
(`urn:qauth:aud:account:v1-rc.1`) and scopes (`openid`, `qauth:account:read`,
`qauth:account:write`). Only an operator gives a client those. Set these on
the migration runner, and every run provisions it once the migrations are
applied:

| Variable                          | Required            | Meaning                                                                                                                             |
| --------------------------------- | ------------------- | ----------------------------------------------------------------------------------------------------------------------------------- |
| `ACCOUNT_CONSOLE_CLIENT_JWKS_URI` | one of the two      | An `https` URL of the console's JWK Set. Setting it turns provisioning on.                                                          |
| `ACCOUNT_CONSOLE_CLIENT_JWKS`     | one of the two      | The console's JWK Set inline, as JSON: public keys only. Setting it turns provisioning on.                                          |
| `ACCOUNT_CONSOLE_URL`             | with a key variable | The console's origin: `https`, or `http` on a loopback address. The client gets `<origin>/auth/callback` and `<origin>/signed-out`. |
| `ACCOUNT_CONSOLE_CLIENT_ID`       | no                  | The client's id, `account-console` by default. The same value as on the console.                                                    |
| `ACCOUNT_CONSOLE_REALM`           | no                  | The realm the console serves, the one its issuer names: `DEFAULT_REALM_NAME` by default, so `master`.                               |

- Without a key variable the runner leaves the console's client alone, so
  `ACCOUNT_CONSOLE_URL` alone changes nothing in the database. The console
  itself takes its sign-in settings all or none: on the console,
  `ACCOUNT_CONSOLE_URL` without `ACCOUNT_CONSOLE_ISSUER` and
  `ACCOUNT_CONSOLE_CLIENT_KEY_FILE` stops it at startup. A key variable
  without the URL, both key variables, an invalid value, or a client id that
  names the system client of the same realm is a usage error (exit `2`) and
  the runner does nothing at all.
- The runner writes the authentication method, the keys, the redirect and
  post-logout redirect URIs, the `authorization_code` and `refresh_token`
  grants, PKCE, the profile, the audience and the scopes, so a row changed by
  hand comes back to what the console needs. It keeps the row's id, name and
  an operator's suspension. A second run with the same values changes nothing.
- A realm that does not exist yet is reported, and the runner still exits `0`.
- A row named by `ACCOUNT_CONSOLE_CLIENT_ID` that a developer owns, an agent, a
  dynamic or CIMD registration or a service account's can never be first
  party: the runner names it, changes nothing and exits `7`.

The seed manifest can write the same row as a `clients` entry instead, with
these members, the `name` every entry has, `first_party_profile: web_redirect`
and the `first_party_reason` a profile requires. [Consoles](/operate/consoles/)
does it that way, with a script that makes the console's key too.

#### The roles' database users

A split deployment can give each service role a Postgres user of its own,
with only the grants the role needs
([#498](https://github.com/qauth-labs/qauth/issues/498); see
[Topology](/operate/topology/#one-user-per-role)). Create the users, then name
them to the migration runner, whose `DATABASE_URL` stays the owner of the
tables. Every run then gives each user exactly the grants of its roles once
the migrations are applied:

| Variable           | Meaning                                     |
| ------------------ | ------------------------------------------- |
| `DB_USER_WEB`      | The database user the `web` role uses.      |
| `DB_USER_API`      | The database user the `api` role uses.      |
| `DB_USER_ADMIN`    | The database user the `admin` role uses.    |
| `DB_USER_SIGNER`   | The database user the `signer` role uses.   |
| `DB_USER_DELIVERY` | The database user the `delivery` role uses. |

- None of them set, the runner grants nothing: every role connects as the one
  user, which owns the tables. That is the single deployment's default.
- Set one, set all five: roles that run in one process name the same user. A
  partial set, or a name Postgres would cut short (over 63 bytes), is a usage
  error (exit `2`), and the runner does nothing at all.
- The grants are applied in one transaction under the migration lock: each
  user's grants on the schema are revoked, the map's are granted, and the run
  commits only once every user holds exactly them. A second run gives the same
  grants.
- A user that does not exist, a superuser, the owner of the tables or a member
  of the owner, a user with `REPLICATION`, `CREATEROLE` or a predefined role
  that reads past the grants, or a user that would still hold more through
  `PUBLIC` or any role it is a member of, fails the run (see
  [Topology](/operate/topology/#one-user-per-role)): the runner names it,
  leaves the grants as they were and exits `5`, the migrations applied.

### Auth Server

The main authentication API server.

- **Port**: 3000, on the Compose network only. The host's port 3000 is the
  [`realm-origin` service](#realm-origin)'s, which passes requests on to it.
- **Health Check**: `GET /ready` in `docker-compose.yml`: the container is
  `healthy` once Postgres, Redis, the KEK and the event delivery queue
  answer. The image's own
  `HEALTHCHECK` calls `GET /health`, liveness only, for a runtime that
  restarts an unhealthy container.
- **Metrics**: `GET /internal/metrics` on the internal listener,
  `127.0.0.1`, port `3443`, inside the container, never on port 3000 (see
  [Observability](/operate/observability/#who-can-read-the-metrics)).
- **Production**: `Dockerfile` → the output of `auth-server:build` on `node:26-trixie-slim`,
  started by `node /app/main.js`. The image holds no TypeScript and no development tool.
  Each operator command is a program beside it, such as
  `docker compose exec auth-server node keys-create.js`.
- **Development**: `Dockerfile.dev` → `pnpm nx serve auth-server --watch`; use with `docker-compose.dev.yml` and `--watch`.

### Realm Origin

The `realm-origin` service is the realm's origin on this machine,
`http://localhost:3000`: what a browser and a client open. It is nginx with the
rules of the [reference proxy](/operate/reverse-proxy/), over plain HTTP. It
sends `/ui/*` to the ceremony app, with QAuth's cookies stripped, and every
other path to the auth server, so a browser sign-in works after
`docker compose up` with nothing else set up.

- **Port**: 3000 (mapped to host).
- **Files**: `deploy/reference/proxy/` and, in place of its TLS servers,
  `deploy/local/`.
- **Not for a deployment**: it serves no TLS and passes on every host.

Three defaults of `docker-compose.yml` go with it. Each address is a fixed one on
the Compose network, where `<prefix>` is `QAUTH_NETWORK_PREFIX`:

| Variable                       | Default                           | What it does                                                                                                                                                                                                             |
| ------------------------------ | --------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `CEREMONY_INTERACTION_API_URL` | `http://realm-origin:3001`        | Where the ceremony app reads each step: a listener of this service that passes on step reads only, as `localhost`. With a `JWT_ISSUER` whose host is not `localhost`, set the realm's public origin                      |
| `TRUST_PROXY`                  | `<prefix>.10,.30,.50,.60` in full | The proxies whose forwarded headers the auth server believes: this service, the developer portal and the consoles, which report the visitor each request is for. A list of your own names each of them too while it runs |
| `CEREMONY_APP_PEERS`           | `<prefix>.40`                     | The ceremony app's address: its step reads count per interaction (`CEREMONY_APP_PEER_RATE_LIMIT`, 60 a minute), not against one address                                                                                  |

**With a reverse proxy of your own,** do not put it in front of port 3000. This
service replaces `X-Forwarded-For` with the address that connected to it, and
reports `http`, so every person would share your proxy's address and its rate
limits. Let your proxy take this service's place:

1. Run it on `qauth-network`, at a fixed address below `<prefix>.128`, and send
   `/ui/*` to `ceremony-app:3000` and every other path to `auth-server:3000`, by
   [the proxy's rules](/operate/reverse-proxy/#the-rules).
2. Name its address in `TRUST_PROXY`, beside the portal's and the consoles', and
   in `CEREMONY_TRUST_PROXY`.
3. Set `CEREMONY_INTERACTION_API_URL` to the realm's public origin, and make the
   realm's host lead to your proxy on `qauth-network` (a network alias), so the
   ceremony app's step reads reach it from the address `CEREMONY_APP_PEERS`
   names. By another way they arrive from the network's gateway, and every
   browser shares one limit of step reads.
4. Take away the published ports of `realm-origin` and `ceremony-app`
   (`ports: !reset []` in an override file).

The `proxy` service is such a proxy, ready to configure
([With Docker Compose](/operate/reverse-proxy/#with-docker-compose)).

### Ceremony App

The reference ceremony app draws every sign-in, consent and account ceremony
page ([Hosted UI](/integrate/hosted-ui/)). Open its pages on the realm origin:
port 3002 of the host is the app alone, where no one can sign in, because its
forms post to the origin of the page.

### Developer Portal

The TanStack Start web UI where a developer manages OAuth clients and resource servers.
Sign-in and sign-up happen on the realm's hosted pages. It renders server-side
and calls the auth-server only from its server functions — tokens never reach
the browser.

- **Port**: 3001 (mapped to host)
- **Health Check**: a raw TCP connect check on port 3001
  (`docker-compose.yml`, `developer-portal.healthcheck`) — liveness only, and
  does **not** depend on the auth-server being reachable. The portal build has
  no dedicated `/healthz` route, so there is nothing to `curl`.
- **Production**: `Dockerfile` → runs `node server/index.mjs`, the
  self-contained server the build emits (see below).
- **Development**: `Dockerfile.dev` → `pnpm nx dev developer-portal` (Vite dev
  server); use with `docker-compose.dev.yml` and `--watch`.
- **Depends on**: `auth-server` (healthy).
- **Address**: fixed at `172.30.80.10` on the Compose network, so the
  auth-server's `TRUST_PROXY` can name it (see Production Considerations
  below). If Compose reports that an existing `qauth-network` must be
  recreated, run `docker compose down` once (named volumes are kept).

The portal is built by TanStack Start's Vite plugin alone, which emits a
**self-contained, self-listening** Node server at
`dist/apps/developer-portal/server/index.mjs` (a small srvx server,
`apps/developer-portal/src/node-entry.ts`, with every runtime dependency bundled
in) plus static assets under `public/`. The production image's runner
stage just copies `server/` and `public/` and runs `node server/index.mjs` — no
separate `pnpm deploy` step is needed (`apps/developer-portal/Dockerfile`).
The build takes no address: the server reads each one when it starts, so the
image a release publishes serves any deployment.

> **Build context note:** the portal source is excluded from the auth-server /
> migration-runner build contexts by the root `.dockerignore` (see the build
> note below). The portal image lifts that exclusion for its own build via a
> sibling `apps/developer-portal/Dockerfile.dockerignore`, which BuildKit
> prefers over the root file when present. No action is needed — this is wired
> up already.

Open the portal at `http://localhost:3001` once the stack is up. Without its
sign-in settings it starts with sign-in not set up (see Environment
Variables). Its sign-in page links to the realm's hosted sign-up while the realm
allows sign-up (`accounts.allowSignUp`, off by default). A sign-up needs the
code mailed to the address, so the stack needs a mail provider that delivers
(see the note under Environment Variables).

### What a QAuth container can do

`docker-compose.yml` and the
[reference distributed deployment](https://github.com/qauth-labs/qauth/tree/main/deploy/reference/distributed)
start every service that runs a QAuth image with four settings, written once in
their `x-qauth-least-privilege` block. No QAuth program needs more. If you run
the images with something else, give them the same:

| In the Compose files                     | `docker run`                            | In a Kubernetes container                                     | What it does                                                                                                    |
| ---------------------------------------- | --------------------------------------- | ------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------- |
| `read_only: true`                        | `--read-only`                           | `securityContext.readOnlyRootFilesystem: true`                | Nothing in the container's own file system can be written.                                                      |
| `tmpfs: [/tmp]`                          | `--tmpfs /tmp`                          | An `emptyDir` volume with `medium: Memory`, mounted at `/tmp` | The one place a program writes. It is in memory, counts towards the container's memory limit, and ends with it. |
| `cap_drop: [ALL]`                        | `--cap-drop ALL`                        | `securityContext.capabilities.drop: [ALL]`                    | The process has no Linux capability.                                                                            |
| `security_opt: [no-new-privileges:true]` | `--security-opt no-new-privileges:true` | `securityContext.allowPrivilegeEscalation: false`             | No program the process starts gets more rights than it has, not from a setuid file either.                      |

Each image also runs as uid 1001, and its program
[belongs to root](/operate/images/#what-the-images-are-built-on). Kubernetes
needs `runAsUser: 1001` beside `runAsNonRoot: true`, because the images name
their user and give no number.

PostgreSQL, Redis and nginx are not QAuth's images and keep their own settings.

What follows from a read-only container:

- **`docker compose cp` cannot write into it,** and cannot read from its `/tmp`.
  Send a file through a command instead. The auth server's container has a shell
  for it:

  ```bash
  # In, and out again
  docker compose exec -T auth-server sh -c 'cat > /tmp/clients.json' < clients.json
  (umask 077 && docker compose exec -T auth-server cat /tmp/report.jsonl > report.jsonl)
  docker compose exec auth-server rm /tmp/clients.json /tmp/report.jsonl
  ```

  `umask 077` keeps the copy on this machine readable by you alone. A file in
  `/tmp` stays, and the server can read it, until you remove it or the container
  restarts.

- **A secret comes from a file.** Compose refuses a secret or a config with
  `environment:` or `content:` in a read-only service: that service does not
  start, though what it depends on may have run by then. Use `file:`, with a file
  that uid 1001 alone can read, made as
  [the KEK's](/operate/keys/#the-kek) is. `docker-compose.consoles.yml` takes
  the consoles' keys from `.env`, so it sets `read_only` back for the two
  consoles and keeps the other three settings.
- **What you add may need a place of its own.** Mount a volume where a plugin, a
  KEK adapter or an HSM's library writes, in an override file.

`docker-compose.dev.yml` sets all four back for the auth server, the developer
portal and the ceremony app: Compose Watch writes your changes into those
containers.

## Common Operations

### Rebuild Images

**Production:**

```bash
docker compose up -d --build
# Or rebuild a single service
docker compose build auth-server && docker compose up -d auth-server
docker compose build developer-portal && docker compose up -d developer-portal
```

Build the portal image directly (from the repo root, BuildKit on):

```bash
DOCKER_BUILDKIT=1 docker build -f apps/developer-portal/Dockerfile -t qauth-developer-portal .
```

**Development:** use `docker compose -f docker-compose.yml -f docker-compose.dev.yml up --watch`; sync/rebuild is automatic. For dependency or config changes, the dev setup will rebuild the auth-server image when those files change.

### View Logs

```bash
# All services
docker-compose logs -f

# Specific service
docker-compose logs -f auth-server

# Last 100 lines
docker-compose logs --tail=100 auth-server
```

### Stop Services

```bash
# Stop all services (keeps data)
docker-compose stop

# Stop and remove containers (keeps volumes)
docker-compose down

# Stop and remove everything including volumes
docker-compose down -v
```

### Reset Database

```bash
# Remove postgres volume and restart
docker-compose down -v
docker-compose up -d
```

### Shell Access

```bash
# Auth server
docker exec -it qauth-auth-server sh

# PostgreSQL
docker exec -it qauth-postgres sh

# Redis
docker exec -it qauth-redis sh
```

The production images of the migration runner, the ceremony app, the consoles and the developer
portal have no shell ([What the images are built on](/operate/images/#what-the-images-are-built-on)).
Run `node` in them instead:

```bash
docker exec qauth-developer-portal node -p process.version
```

## Environment Variables

> **The Compose `environment:` map is an allowlist.** The `auth-server` service
> in `docker-compose.yml` configures itself through an explicit `environment:`
> map. There is no `env_file:`, no bind mount of the repo into the container, and
> the root `.dockerignore` excludes `.env` from the build context — so the
> container never reads `.env` itself. Compose reads `.env` only to resolve the
> entries **the map already contains**. A variable the map does not name resolves
> to its schema default inside the container no matter what `.env` says,
> silently.
>
> Every setting of the auth server is on that map, so `.env` works for all of
> them, but for a few the file sets itself, such as `DATABASE_URL`, and the
> ones that belong to a test or to another service. A test in
> `libs/server/config` lists those with the reason, and fails when a new
> setting is neither on the map nor on its list. Entries take one of two forms: `VAR: ${VAR:-default}` restates a
> default in the file, while a bare `VAR:` is a null value that Compose resolves
> from `.env` (or the shell) and omits entirely when unset, letting the schema
> default apply without this file having to track it. Prefer the bare form when
> adding a variable — restating defaults in two places is what let them drift
> apart before.

See `.env.docker.example` for all available variables. Key variables:

| Variable                       | Required | Description                                                                                                                                                      |
| ------------------------------ | -------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `DB_PASSWORD`                  | Yes      | PostgreSQL password                                                                                                                                              |
| `REDIS_PASSWORD`               | Yes      | Redis password                                                                                                                                                   |
| `JWT_PRIVATE_KEY`              | No       | EdDSA private key (PEM format), imported into the realm key store; unset, the first boot generates the signing keys                                              |
| `JWT_PUBLIC_KEY`               | No       | EdDSA public key (PEM format); derived from the private key when unset                                                                                           |
| `KEK`                          | Yes      | Key-encryption key, the base64 of 32 random bytes; wraps every key in the realm key store (or `KEK_PATH`, a file holding it, mounted into the container)         |
| `JWT_ISSUER`                   | No       | JWT issuer URL (default: http://localhost:3000). At first boot it becomes the default realm's permanent issuer; a later boot with another value refuses to start |
| `DEFAULT_REALM_ENDPOINT_HOSTS` | No       | Names server-side callers reach the auth-server by (default: `auth-server`, the developer portal's)                                                              |
| `EMAIL_PROVIDER`               | No       | Email provider of a new realm: mock, resend, smtp (default: mock); the realm row decides afterwards                                                              |
| `REQUIRE_VERIFIED_ACCOUNT`     | No       | Ask an unverified account for a mailed code before its sign-in completes (`true`), in a new realm; the realm row decides afterwards                              |
| `NODE_ENV`                     | No       | `production` (default) or `development` for dev                                                                                                                  |
| `LOG_LEVEL`                    | No       | `info` (default); use `debug` for development                                                                                                                    |

> **The `mock` email provider delivers nothing, and a sign-up needs the code
> mailed to its address.** The hosted pages create an account only once that
> code is entered, whatever `REQUIRE_VERIFIED_ACCOUNT` says, so a stack on
> `EMAIL_PROVIDER=mock` cannot complete a sign-up. Point `smtp` at a real
> server or a local mail catcher. `REQUIRE_VERIFIED_ACCOUNT` (`true` by
> default) is about an account that exists and is not verified yet, such as
> one an earlier release registered: with it on, its sign-in asks for a mailed
> code too. It seeds the default realm's `accounts.requireVerifiedAccount`
> when the realm is created: on a stack that already started once, the realm
> keeps its stored value, so remove the volumes (`docker-compose down -v`,
> which deletes all data) to start over with it. The server logs a mail's text
> only with `NODE_ENV=development`; in production it logs that a mail was not
> delivered, and names each realm on `mock` at boot.

#### Developer Portal

| Variable                 | Required | Default                   | Description                                                                                   |
| ------------------------ | -------- | ------------------------- | --------------------------------------------------------------------------------------------- |
| `PORTAL_ISSUER`          | Sign-in  | _(unset)_                 | The issuer of the realm the system client is in: `https`, or `http` on a loopback host        |
| `PORTAL_CLIENT_KEY_FILE` | Sign-in  | _(unset)_                 | File, mounted into the container, holding the system client's private JWK with its `alg`      |
| `PORTAL_URL`             | Sign-in  | _(unset)_                 | The portal's public origin: callback `<origin>/auth/callback`, sign-out page `<origin>/login` |
| `SYSTEM_CLIENT_ID`       | No       | `system`                  | Passed to the portal as `PORTAL_CLIENT_ID`                                                    |
| `PORTAL_AUTH_SERVER_URL` | No       | `http://auth-server:3000` | Base URL the portal uses (server-side) to reach auth-server                                   |
| `QAUTH_NETWORK_PREFIX`   | No       | `172.30.80`               | Compose network `/24` (first three octets); the portal is `<prefix>.10`                       |
| `PORTAL_TRUST_PROXY`     | No       | _(unset)_                 | Address of a reverse proxy in front of the portal (single addresses, comma-separated)         |
| `SECURITY_HSTS_ENABLED`  | No       | `true`                    | `Strict-Transport-Security`, in the auth server, the portal and both consoles alike           |
| `SECURITY_HSTS_MAX_AGE`  | No       | `31536000`                | The `max-age` of that header, in seconds                                                      |

The three sign-in settings go together, all or none. With none, the portal
starts with sign-in not set up, and its sign-in page says so. The portal signs
developers in through the realm's `/oauth/authorize` and keeps their tokens on
its server; its cookie holds a session id only. The issuer must be `https`, so
the portal cannot sign in over `PORTAL_AUTH_SERVER_URL`'s plain `http` on the
Compose network: give it the realm's public `https` issuer, behind the reverse
proxy that terminates TLS.

For **development** with `docker-compose.dev.yml`, set `NODE_ENV=development` and `LOG_LEVEL=debug` in `.env`.

### Client ID Metadata Documents (CIMD)

CIMD is the recommended MCP client-registration mechanism (see [ADR-007](/reference/records/adr/007-mcp-first-positioning/)) — MCP Authorization 2026-07-28 says authorization servers and MCP clients **SHOULD** support it, and deprecates RFC 7591 dynamic registration in its favour. When a `client_id` is an HTTPS URL, the auth-server fetches and validates the client's metadata document on demand instead of persisting a registration record. All settings have safe defaults — none are required to run.

Whether a realm accepts CIMD clients, and from which hosts, is the realm's own policy: `registration.cimd.enabled`, `trustPolicy` and `trustedDomains` on [Realm policies](/reference/realm-policies/) ([#534](https://github.com/qauth-labs/qauth/issues/534)). The authorization, consent and token endpoints and the realm's discovery documents read it off the realm row, so two realms of one deployment can differ. `CIMD_ENABLED`, `CIMD_TRUST_POLICY` and `CIMD_TRUSTED_DOMAINS` only seed it, for a new realm and for a realm that had no policies at the first boot after the upgrade that put them on the row: a later change of them leaves every existing realm as it is (see [Changing a realm's CIMD policy](#changing-a-realms-cimd-policy)). The cache, size and timeout settings stay the deployment's.

| Variable                  | Required | Default            | Description                                                                                                                                                                                                                                                          |
| ------------------------- | -------- | ------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `CIMD_ENABLED`            | No       | `true`             | Seeds a new realm's switch. A realm with it off treats a URL-formatted `client_id` as an unknown client and does not advertise `client_id_metadata_document_supported`.                                                                                              |
| `CIMD_TRUST_POLICY`       | No       | `accept-any-https` | Seeds a new realm's trust policy: `accept-any-https` (any validating HTTPS document) or `allowlist` (only the realm's trusted domains).                                                                                                                              |
| `CIMD_TRUSTED_DOMAINS`    | No       | _(empty)_          | Seeds a new realm's trusted domains, comma/space-separated, for the `allowlist` policy. A leading `*.` permits subdomains. An `allowlist` realm with no domains accepts no CIMD client.                                                                              |
| `CIMD_CACHE_DEFAULT_TTL`  | No       | `300`              | Cache TTL (seconds) when the document carries no usable `Cache-Control`/`Expires`.                                                                                                                                                                                   |
| `CIMD_CACHE_MAX_TTL`      | No       | `3600`             | Hard upper bound (seconds) on how long a fetched document is served from the cache, regardless of upstream `max-age`. Its last valid copy is kept this much longer, served only while a refetch fails transiently, so the defaults keep a copy at most 7200 seconds. |
| `CIMD_MAX_DOCUMENT_BYTES` | No       | `65536`            | Maximum document size in bytes.                                                                                                                                                                                                                                      |
| `CIMD_FETCH_TIMEOUT_MS`   | No       | `5000`             | Per-fetch timeout in milliseconds.                                                                                                                                                                                                                                   |

A fetched document is cached per URL, for every realm. Each realm's switch and trust policy are checked before the cache is read, so a document one realm resolved never lets its client into a realm that refuses the host.

A fetch that fails for a reason that may pass, a timeout, a network error, an egress client too busy to make the call (`busy`), a `429` or a `5xx`, does not refuse the client ([#1178](https://github.com/qauth-labs/qauth/issues/1178), CIMD `-03` §6.1). The server serves the document's last valid copy, which it keeps for `CIMD_CACHE_MAX_TTL` past the copy's own lifetime and never for a response the client marked not to be cached (`no-store`, `no-cache`, `max-age=0` or an `Expires` in the past; such a response also drops any copy an earlier one left), and logs `CIMD document fetch failed transiently; serving the last valid copy`. With no copy, the authorization and token endpoints answer `503` with `Retry-After: 10`, and the client's refresh tokens stay valid. A host whose address is not public is answered exactly as one that does not resolve, the last valid copy included; the event's `reason` is `cimd_document_blocked`. A `client_id` that is such an address itself, not a name, is refused with `invalid_client`. Every other failure is terminal: the copies are dropped and the client is refused with `invalid_client` until its document is right again. When the document at a client's URL names another `client_id`, the server also revokes the refresh tokens of the client it had stored under that URL, and logs `CIMD document names another client_id: the client refresh tokens were revoked`. A revocation whose database write fails stays marked in Redis, and the client is refused until a later one goes through, even once its document is right again.

A metadata document and a client's `jwks_uri` are fetched through the egress client and never reach a private, loopback or link-local address, whatever the configuration: the client named them, and the [egress allowlist](#outbound-calls-and-the-egress-allowlist) applies only to destinations the operator or an admin set.

> **Note:** the `CIMD_*` variables are optional and default-safe, so the stack runs without them, and `.env.docker.example` does not list them. The `auth-server` `environment:` map does, so setting them in `.env` seeds the realms the server creates. Be deliberate about the trust policy: it defaults to `accept-any-https`, which returns before the trusted domains are consulted — so populating the domain list alone changes nothing until the trust policy is also `allowlist`.

#### Changing a realm's CIMD policy

The admin API's realm policy update, `realms.policies.update` ([#517](https://github.com/qauth-labs/qauth/issues/517)), changes a realm's CIMD policy; the environment keys no longer do. On a deployment that runs no admin listener, switch CIMD off for a realm, or hold it to an allowlist, by changing its stored policies in Postgres:

```sql
-- Switch CIMD off for the realm `master`.
UPDATE realms
   SET policies = jsonb_set(policies, '{registration,cimd,enabled}', 'false')
 WHERE name = 'master' AND policies_version > 0;

-- Or accept CIMD clients of the realm `master` only from these hosts.
UPDATE realms
   SET policies = jsonb_set(
         jsonb_set(policies, '{registration,cimd,trustPolicy}', '"allowlist"'),
         '{registration,cimd,trustedDomains}', '["client.example.com", "*.example.org"]')
 WHERE name = 'master' AND policies_version > 0;
```

The update raises the realm's `policies_version`, and every node applies it within the realm resolver's cache time (30 s by default), with no restart; a client may hold the realm's discovery documents for up to an hour (`max-age=3600`). Write a domain in lower case, with at least two labels and no IP address: a value the [policy schema](/reference/realm-policies/#registration) refuses fails the realm's token, authorization and discovery requests until it is corrected. `policies_version > 0` leaves alone a realm that has no policies yet, which runs on the environment until a boot fills it.

#### New clients of one domain

A CIMD client is stored in the realm when its document first resolves there. Under `accept-any-https`,
one registrable domain (`example.com`, whatever the host names under it) adds at most 50 new clients to
a realm in an hour; all IP addresses count as one domain. Past that, a new client of the domain is
answered `503` with `Retry-After`, and the event of the refusal has the reason `cimd_new_client_limit`.
Clients the realm already has are not counted, and neither is any client under the `allowlist` policy.
A realm caches at most 1,000 documents an hour of clients that never obtained a token; past that such
a client still resolves, from a fetch at each use until the hour ends.

A client that obtains no token within a day of being stored is deleted by the hourly `purge-expired`
job, unless something refers to it (a consent, a code, a session, a role) or an operator configured,
disabled or suspended it. It is stored again when its document next resolves. Clients of dynamic
registration are not deleted.

#### Hostile document hosts

Under `accept-any-https`, anyone can make the server fetch a document from a host they choose, by
sending its URL as a `client_id`. The fetch includes a TLS handshake with that host, and a hostile
host can keep the TLS library busy for seconds per handshake, in one call nothing interrupts. QAuth
never runs that handshake on the thread that serves requests:

- The SSRF-safe egress client, which makes the CIMD and `jwks_uri` fetches and every other call to a
  configured or named host, runs each exchange in a fetch process of its own. A process is killed at its deadline and a fresh one takes its place,
  so a hostile host holds a slot for no longer than the deadline. At most 8 processes run, and the
  host names under one registrable domain (`a.example.com`, `b.example.com`) share 2 of them. A
  process starts with an empty environment and, on Linux, none of the server's open files (on
  other systems, a descriptor the server inherited without close-on-exec reaches it). Each takes about
  70 MB, so a full pool needs about 600 MB beside the server; Linux ends a fetch process first
  when memory runs out.
- The fetches of hosts a client names (CIMD documents and `jwks_uri` key sets) hold at most 4 of the 8
  processes, and at most 32 of the 64 places in the queue. They count per registrable domain apart
  from the other calls, and all IP addresses among them count as one domain. So sign-in at an
  upstream provider, webhooks, back-channel logout and event deliveries keep the other 4 processes
  however many hosts clients name.
- SMTP mail is sent the same way, each mail in a process of its own that is killed after 60 seconds:
  at most 12 at a time, about 60 MB each, and 4 for the hosts under one registrable domain.

This does not make a hostile host free: a caller who names enough domains still keeps the 4 processes
of the client fetches busy until their deadlines. CIMD documents and key sets that are not cached then
load late or not at all, and their clients are asked to try again. The mitigation is the `allowlist` trust policy, in every realm that accepts CIMD
clients: the server then fetches a Client ID Metadata Document only from the realm's trusted
domains, so an unauthenticated caller can no longer pick the host. `CIMD_TRUST_POLICY=allowlist`
and `CIMD_TRUSTED_DOMAINS` seed it for a new realm; set an existing realm's as in
[Changing a realm's CIMD policy](#changing-a-realms-cimd-policy).

#### What the consent screen shows for a CIMD client

The consent screen names a CIMD client by the host of its `client_id` URL,
which the server verified by fetching the document from it. Under
`accept-any-https`, a host that serves anyone's files (a code hosting service,
a shared static site, an object store bucket on a provider's domain) lets
anyone publish a document there, and the screen shows that client under the
provider's host. So under the host of a client that no allowlist vouches for,
the screen also shows the whole `client_id` URL, with its port, path and query,
as text and not as a link: `https://files.example.com/alice/client.json` and
`https://files.example.com/mallory/client.json` differ only there. In a realm
whose `allowlist` trust policy accepts the host, the screen shows the host
alone. Domains left in `trustedDomains` under `accept-any-https` change
nothing, on this screen as elsewhere: that policy never reads them.

The registrable domain is in bold and a host under a shared-hosting suffix of
the Public Suffix List is flagged, but a provider's own domain that is not on
that list is not, and only a person who looks at the path sees whose document
it is. A deployment that accepts third-party agents or MCP clients should give
each realm the `allowlist` trust policy and list in its trusted domains only
hosts whose every document comes from the party the user expects.

A CIMD client that is new to the realm gets the notice "New app", as a client
that registered itself does, on the consent screen and in the account and admin
consoles. It stays for `DYNAMIC_CLIENT_BADGE_DAYS` days (30 by default) after
the realm first stored the client, at its first request or when the seed granted
it scopes in `cimd_clients`. Reading the document again does not start the count
again. A client that was
[deleted because it obtained no token](#new-clients-of-one-domain) is new again
when it comes back.

The notice never makes the server ask again: a person who
allowed the client is not asked again for the same request because of it, since
the server verified the address the client comes from. A client that registered
itself has no such address, so a stored consent does not skip the screen for it
while it has the notice. `DYNAMIC_CLIENT_BADGE_DAYS=0` turns the notice off for
both, and with it these repeated questions about a client that registered itself.

The notice says how long the realm has known the address, not how old the name
and the redirect URIs in the document are: whoever publishes the document can
change them at any time, and a client that has been used for longer than these
days gets no notice then. Against a hostile document, the `allowlist` trust
policy is the control.

#### Registering a protected resource's scopes

An MCP server, or any resource server, whose clients are whoever its users bring cannot be granted to its clients one `client_id` at a time. Register its protected resource in the realm instead: its resource indicator (RFC 8707), the scopes it defines with the words the consent screen shows for each, and who may ask for them. Use the `resources` section of the seed manifest, and run `db:seed-oauth-clients` as for any other manifest:

```json
{
  "realm": "master",
  "resources": [
    {
      "resource": "https://mcp.example.com/mcp",
      "scopes": [
        {
          "scope": "files:read",
          "text": { "en": "Read your files", "tr": "Dosyalarınızı okusun" }
        },
        {
          "scope": "files:write",
          "text": { "en": "Change your files" },
          "sensitive": true
        }
      ],
      "clients": "any_client"
    }
  ]
}
```

- A scope the resource defines is granted only when an authorization request names the resource in `resource`, and then to any client the resource is open to, a CIMD or a dynamically registered client included, whatever the client's own `scopes` hold. The user still consents, and the consent is recorded for the resource.
- Asked for without the resource, or with another one, the scope is dropped. A request that names several resources gets it only when each of them is registered, defines it and is open to the client, since a token is one credential for every audience it names. So in a token a user's authorization issues, the `aud` and the resource scopes always agree, for a client that lists the scope itself too. Every other scope keeps the client's own list as its ceiling.
- A first-party client's administrative consent does not cover a resource's scope its own list does not hold: the user sees the consent screen for it.
- The grants no user authorizes keep the client's own list: `client_credentials` and the JWT bearer grant grant a scope it lists with any `resource`, and token exchange narrows the subject token's scopes. Do not list a registered resource's scope on a client that uses them unless it may have that scope for any audience.
- `clients` is `"any_client"`, every client of the realm, or a list of `client_id`s: a client outside the list gets none of the resource's scopes.
- `resource` is matched exactly against the request's `resource`: write it as your server's canonical URL, the value of its RFC 9728 metadata's `resource`. An absolute URI with no fragment, at most 2048 characters, never a QAuth API audience (`urn:qauth:aud:`).
- Each scope has a text in English (`en`) at least, and in up to 16 locales. The consent screen shows the text in the first locale of the request's `ui_locales` the resource has one for, then by its language alone (`pt-BR` falls back to `pt`), and English otherwise. A text is at most 280 characters, with no `<` or `>` and no control or invisible character. `sensitive: true` marks the scope as sensitive on the Interaction API's consent step.
- A resource never defines one of QAuth's own scopes: `openid`, `profile`, `email`, `offline_access`, an agent mode (`agent:*`) or a `qauth:` scope.
- Discovery's `scopes_supported` keeps listing QAuth's own scopes: your server advertises its scopes in its own [protected resource metadata](https://datatracker.ietf.org/doc/html/rfc9728#section-2).
- Each entry sets the realm's registration of its resource to the entry's values, and the seed prints every scope it added, changed or removed and every change of who may ask. A resource the section does not list is left alone: removing an entry removes nothing. The admin API's `resourceServers.*` operations change and remove a registration; they are security operations, so each change needs a fresh passkey approval.
- The token endpoint applies the rule again when it redeems a code and on every refresh: a `resource` that narrows the audience drops the scopes of the resources it leaves out, and closing a resource to a client drops its scopes from the client's next token. Removing a scope from the resource, or the resource itself, makes a refresh that still carries the scope fail with `invalid_scope`, as taking a scope off a client's own list does: the client goes on by narrowing `scope`, or asks the user again.
- Register a resource only once every node runs a release that has this section: during a rolling upgrade, a node of an earlier release grants a scope by the client's own list alone, with any `resource` or none.
- `access_token_signing_alg: "RS256"` has the resource's access tokens signed with the realm's RS256 key, for a resource server that verifies RSA signatures only; `"ML-DSA-44"`, `"ML-DSA-65"` or `"ML-DSA-87"` has them signed as plain ML-DSA tokens with the realm's key of that set ([Keys for plain ML-DSA tokens](/operate/keys/#keys-for-plain-ml-dsa-tokens)); left out, they take the realm's own algorithm, EdDSA or ES384. Such a token is issued only to a client whose `audience` lists the resource, whatever `clients` says, and a request whose audiences take different algorithms is refused with `invalid_target`: ask for a token per resource. See [Access tokens for a resource that verifies RSA only](/operate/keys/#access-tokens-for-a-resource-that-verifies-rsa-only). Set it only once every node runs a release that reads it: a node of an earlier release signs the resource's tokens with the realm's own algorithm.
- `name` is what the consoles call the resource server, and `status` where it stands (#605): `approved`, or `pending`, `rejected` or `disabled`, in which it binds no scope and no token names it (`invalid_target`); one a developer registered that no admin has ever approved binds no scope either, and refuses no request unless it is `disabled`. The seed registers an entry without a `status` approved, and a run leaves the stored name and status as they are unless the entry states them, so a resource an admin disabled stays disabled. The seed refuses an entry whose indicator a developer registered through the developer API.

#### Granting scopes to a CIMD client

A CIMD client starts with no scopes, so it is granted none of the scopes it asks for, except those of a [registered resource](#registering-a-protected-resources-scopes) open to it, for that resource. Its document owns its name, redirect URIs and grant types; which other scopes it may receive is the operator's decision, which a document cannot make. Grant them in the `cimd_clients` section of the seed manifest, and run `db:seed-oauth-clients` as for any other manifest:

```json
{
  "realm": "master",
  "cimd_clients": [
    {
      "client_id": "https://client.example.com/oauth/metadata.json",
      "scopes": ["mcp:read", "mcp:write", "offline_access"],
      "audience": ["https://mcp.example.com/mcp"]
    }
  ]
}
```

- Write `client_id` exactly as the client sends it: an `https` URL of at most 255 ASCII characters, with a path beyond `/` and no fragment.
- An entry sets only `scopes`, `audience` and `client_credentials_scopes` (below). `audience` is the token audience when the client names no `resource`. An empty `scopes` list withdraws the grant.
- `audience` cannot hold a value in the reserved `urn:qauth:aud:` namespace, such as the developer API's `urn:qauth:aud:developer:v1-rc.1`: a CIMD client never gets an API family audience ([API conventions](/reference/api-conventions/#issuing-a-family-audience)). A `clients` entry may list one, and the token endpoint then issues it to that client.
- An entry has no secret, so the seed prints none and `--rotate` does not apply. Every run sets the row to the entry's values and leaves the rest of it alone.
- Until the client's first authorization, its row has no redirect URI. That authorization reads the document and fills the row in, and later re-resolutions never change the grant.
- The grant is a ceiling: the user still consents, for each resource.
- The seed refuses an entry whose `client_id` belongs to a client that is not a CIMD client, and changes nothing for it.
- The client resolves only while its realm's CIMD policy is on and the realm's trust policy accepts its host.

##### Tokens a CIMD client gets as itself

A document that declares `token_endpoint_auth_method: private_key_jwt` and a key set (`jwks` or `jwks_uri`) may also declare the `client_credentials` grant. A token from that grant names no user: its `sub` is the client's `client_id`. The document's host chooses the grant, not you, while `scopes` holds what you granted the client for its users. So the grant issues a CIMD client no token until its entry lists the scopes it may get as itself, out of `scopes`, in `client_credentials_scopes`:

```json
{
  "realm": "master",
  "cimd_clients": [
    {
      "client_id": "https://client.example.com/oauth/metadata.json",
      "scopes": ["notes:read", "ssf:stream"],
      "client_credentials_scopes": ["ssf:stream"],
      "audience": ["https://auth.example.com"]
    }
  ]
}
```

- Without the list, the token endpoint refuses every `client_credentials` request of the client with `invalid_scope`; for a scope in `scopes`, the event reason is `scope_not_allowed_for_grant`. With it, the client gets a token of its own for the listed scopes only, and the scopes its users grant it, `notes:read` here, reach only the tokens a user granted.
- List only scopes a token without a user may carry, such as `ssf:stream` for a relying party that manages its [SSF stream](/operate/ssf-transmitter/#register-a-receiver). A resource server that does not check `sub` may act on such a token for every user.
- The seed refuses a scope that `scopes` does not hold and an empty list. It cannot check the grant: the document may add or drop `client_credentials` at any resolution, and the list applies whenever it does.
- Each run writes the list to the row, without `--rotate`, as it writes `scopes`. An entry without the list removes it, which closes the grant again, and the seed prints the list it removed: a node of an earlier release, during a rolling upgrade, issues every scope of `scopes` to a CIMD client without one. A resolution of the document never changes the list.
- The token endpoint reads the row on every request, so the next token request follows the list. A token issued before keeps its scopes until it expires.

### Redirect URI schemes for native apps

A redirect URI must be `https`, `http` to a loopback host, or a private-use scheme written as a reverse domain name, such as `com.example.app:/callback` (RFC 8252 §7.1). Some native apps call back on a scheme without a period instead. Cursor's desktop app, for one, uses `cursor://anysphere.cursor-mcp/oauth/callback`. List each such scheme you accept in `REDIRECT_URI_CUSTOM_SCHEMES`:

```bash
# .env — accept the Cursor desktop app's callback
REDIRECT_URI_CUSTOM_SCHEMES=cursor
```

| Variable                      | Required | Default   | Description                                                                                                       |
| ----------------------------- | -------- | --------- | ----------------------------------------------------------------------------------------------------------------- |
| `REDIRECT_URI_CUSTOM_SCHEMES` | No       | _(empty)_ | Scheme names, separated by spaces or commas, that a redirect URI may use besides the three kinds above. No colon. |

- A listed scheme is accepted everywhere a redirect URI is: dynamic client registration, `POST /api/clients`, CIMD documents, a seeded client, `/oauth/authorize` and the consent screen. Matching stays exact.
- Without it, registration refuses such a URI with `invalid_redirect_uri: unsupported scheme`, and `/oauth/authorize` refuses one already stored with `redirect_uri not permitted for this environment`. The client's `https` and loopback callbacks keep working either way.
- The default is empty on purpose. The reverse-domain form only makes an accidental clash between two apps unlikely. Neither form stops a malicious app on the same device from claiming the scheme; PKCE, which QAuth requires of every client, is what protects the code (RFC 8252 §8.1). Which apps to trust on your users' devices is your choice, one scheme at a time.
- The server refuses to start when an entry is not a scheme name, or names a scheme a browser or the operating system acts on itself: `http`, `https`, `javascript`, `data`, `file`, `blob`, `intent`, `mailto` and the like. Such schemes are refused at authorization whatever the list holds.

### ID-JAG / enterprise-managed authorization (ADR-011)

**Off by default**, and doubly fail-closed: with `ID_JAG_ENABLED` off the
`jwt-bearer` grant is neither advertised nor accepted, and even with it on an
empty `ID_JAG_TRUSTED_ISSUERS` rejects every assertion and keeps the grant out
of the discovery metadata. See
[ID-JAG](/integrate/oauth-flow/#id-jag--enterprise-managed-authorization-adr-011).

| Variable                         | Required          | Default   | Description                                                                                                                                                                                                                                                                                                          |
| -------------------------------- | ----------------- | --------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `ID_JAG_ENABLED`                 | No                | `false`   | Master switch. Gates both the `jwt-bearer` grant and the discovery members that advertise it.                                                                                                                                                                                                                        |
| `ID_JAG_TRUSTED_ISSUERS`         | Yes, when enabled | _(empty)_ | Allowlist of enterprise IdP issuers whose assertions may be redeemed. Empty rejects everything — an assertion never nominates its own trust.                                                                                                                                                                         |
| `ID_JAG_MAX_ASSERTION_LIFETIME`  | No                | `300`     | Seconds. Bounds the replay window a `jti` is tracked for.                                                                                                                                                                                                                                                            |
| `ID_JAG_ISSUED_LIFETIME`         | No                | `300`     | Seconds. Lifetime stamped on assertions QAuth **mints**, capped at the subject token's remaining lifetime.                                                                                                                                                                                                           |
| `ID_JAG_CLOCK_SKEW_LEEWAY`       | No                | `60`      | Seconds of tolerance on `exp` / `nbf` / `iat`.                                                                                                                                                                                                                                                                       |
| `ID_JAG_JWKS_CACHE_TTL`          | No                | `300`     | Seconds to cache a trusted issuer's discovery document and JWKS. At most `3600`: a larger value stops the server at boot. `0` turns the cache off, and every assertion then costs the issuer two fetches.                                                                                                            |
| `ID_JAG_JWKS_REFRESH_COOLDOWN`   | No                | `30`      | Seconds between two refreshes that an assertion with an unknown `kid` may force for one issuer. Inside the cooldown such an assertion is refused without a fetch, so a rotated key is picked up at most this long after it is first presented, or after the negative cache below lapses if a fetch failed. 1 to 300. |
| `ID_JAG_JWKS_NEGATIVE_CACHE_TTL` | No                | `30`      | Seconds a failed discovery or JWKS fetch is remembered. Meanwhile nothing is fetched from that issuer, so an outage costs one attempt per window; keys already cached keep working. 1 to 300.                                                                                                                        |
| `ID_JAG_FETCH_TIMEOUT_MS`        | No                | `5000`    | Timeout for issuer discovery / JWKS fetches.                                                                                                                                                                                                                                                                         |
| `ID_JAG_MAX_DOCUMENT_BYTES`      | No                | `65536`   | Size cap on a fetched discovery or JWKS document.                                                                                                                                                                                                                                                                    |

> **Note:** the `auth-server` `environment:` map forwards every `ID_JAG_*`
> variable, so setting them in `.env` takes effect. A trusted issuer's
> discovery URL is an operator-set destination: an
> [egress allowlist](#outbound-calls-and-the-egress-allowlist) entry can open
> its private host for a realm. The `jwks_uri` its discovery document names
> never reaches a private address, so an issuer whose keys sit on a private
> network cannot be used from discovery alone yet.

#### Provisioning a client for ID-JAG

The switches above turn the feature on. Each client still needs its own list of
targets: the foreign authorization servers and MCP servers it may name when it
mints an ID-JAG, and the MCP servers it may redeem an assertion for. Set it with
`id_jag_targets` on the client's entry in the `db:seed-oauth-clients` manifest:

```json
{
  "realm": "master",
  "clients": [
    {
      "client_id": "partner-agent",
      "name": "Partner agent (mints ID-JAGs)",
      "grant_types": ["urn:ietf:params:oauth:grant-type:token-exchange"],
      "scopes": ["chat.read"],
      "token_endpoint_auth_method": "client_secret_basic",
      "is_agent": true,
      "id_jag_targets": [
        "https://auth.partner.example",
        "https://mcp.partner.example/mcp"
      ]
    },
    {
      "client_id": "enterprise-mcp-client",
      "name": "MCP client (redeems ID-JAGs)",
      "grant_types": ["urn:ietf:params:oauth:grant-type:jwt-bearer"],
      "scopes": ["chat.read"],
      "token_endpoint_auth_method": "client_secret_basic",
      "id_jag_targets": ["https://mcp.example.com/mcp"]
    }
  ]
}
```

Two client columns hold resource identifiers, and each does one job:

| Manifest field   | Column                         | What it bounds                                                                                                                                                                                  |
| ---------------- | ------------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `audience`       | `oauth_clients.audience`       | The tokens QAuth issues to the client: the `resource` values `client_credentials` accepts, the token `aud` when a grant names no `resource`, and the token audiences the client may introspect. |
| `id_jag_targets` | `oauth_clients.id_jag_targets` | ID-JAG only. Minting: the `audience` (the target authorization server's issuer) and the `resource` (the MCP server) must both be listed. Redeeming: the assertion's `resource` must be listed.  |

- Neither list falls back to the other. A server listed only in `audience` is not
  an ID-JAG target, and one listed only in `id_jag_targets` is not a
  `client_credentials` audience.
- An empty or missing `id_jag_targets` denies both minting and redeeming.
- Only the manifest's `clients` entries set it. Dynamic registration,
  `POST /api/clients`, a CIMD metadata document and the manifest's `cimd_clients`
  entries cannot, and a client created by one of them has an empty list.
- The seed skips a client that already exists. To change the list of an existing
  client, re-run its entry with `--sync`, which keeps its secret, or with
  `--rotate`, which also issues a new secret to a client that authenticates with
  one.
- Before migration 0027 the targets were read from `audience`. The migration
  copies nothing, so a client set up that way mints and redeems nothing until its
  targets are listed here.

#### Linking enterprise subjects to accounts

An ID-JAG names its person by the identity provider's `iss` and `sub`. QAuth
redeems it only for the account an operator linked that pair to: it never
creates an account for an assertion, and never finds one by an email address
([ADR-011](/reference/records/adr/011-enterprise-managed-authorization/) gate 14).
An assertion whose subject no account holds is refused with `invalid_grant`.

Link a subject through the admin API
([Admin API](/reference/admin-api/#accounts)). It is a security operation: it
needs `users.security` and an approval, filed with `approvals.create` against
the account as it stands, and a second admin's where the realm's mandatory set
lists `users.idJagSubjects.create`. `qauth:admin:write` reaches none of these
operations.

```http
POST /admin/v1-rc.0/realms/<realm id>/users/<user id>/id-jag-subjects
If-Match: "<the account's etag>"
QAuth-Approval: <approval id>
Content-Type: application/json

{ "issuer": "https://idp.example.com", "subject": "00u1a2b3c4" }
```

- The issuer must be one `ID_JAG_TRUSTED_ISSUERS` lists, as the admin node
  reads it: set the list the same on every node. `ID_JAG_ENABLED` may still be
  off, so subjects can be linked before the grant is switched on. The link
  holds the issuer as the list canonicalizes it, without a trailing slash.
- A subject maps to one account at most: a subject another account holds is
  refused with `409`. A service account's account and an admin's are refused
  too.
- An unclaimed account is refused (`409`): one its password created, whose
  address no mailbox proved and no operator verified. Verify it first
  (`users.verify`), or link once its owner confirms the address.
- So is an account whose mailed invitation is still open: a mailed set-up link
  opens nothing for an account that holds any credential, the link included.
  Link once the person has used it, or replace it with a copied link
  (`users.links.copy`) first.
- The account shows the link among its credentials (`users.get`): its type is
  `oidc_<issuer>`, its identifier the `sub`. Nobody signs in with it, so it is
  never the account's last way in and ends no session.
- Unlink with `DELETE …/users/<user id>/id-jag-subjects/<credential id>`,
  whatever the issuer: one the list no longer holds, and a link written by
  hand before this release, included. An ID-JAG for that subject is refused
  from then on; an access token the grant issued before works until it
  expires.
- Each link and unlink records `user.id_jag_subject_linked` or
  `user.id_jag_subject_unlinked` on the account, writes the account, the
  issuer and the subject to the admin audit log, never an assertion, and tells
  the person at the account's contact address.

To link many at once, plan an import and apply it. The dry run answers the
links it would make, those already in place, and the digest its approval
binds to; it changes nothing:

```http
POST /admin/v1-rc.0/realms/<realm id>/id-jag-subjects/imports
Content-Type: application/json

{ "mode": "dry-run",
  "links": [{ "userId": "<user id>", "issuer": "https://idp.example.com", "subject": "00u1a2b3c4" }] }
```

The apply sends the same links with `"mode": "apply"` and the plan's `digest`
as `planDigest` and in `If-Match`, under one approval that shows the approver
every link whole. An import holds at most 40 links. It links all of them in one
transaction or none, answers `409 plan_changed` when a link or an account
changed since the dry run, and refuses each link a single link would refuse
(`422`, naming the link at fault).

### First-party clients (ADR-017)

A client is **first party** only when the operator says so
([ADR-017 Decision 2](/reference/records/adr/017-first-party-login/)): an app
that the entity operating this server controls and that users see under that
entity's brand. Another entity's app, a tenant's included, stays a third-party
client on `/oauth/authorize`. Set the profile on the client's entry in the
`db:seed-oauth-clients` manifest, with a written reason:

```json
{
  "realm": "master",
  "clients": [
    {
      "client_id": "notes-backend",
      "name": "Notes",
      "grant_types": ["authorization_code", "refresh_token"],
      "redirect_uris": ["com.example.notes:/callback"],
      "token_endpoint_auth_method": "private_key_jwt",
      "jwks_uri": "https://notes.example.com/.well-known/jwks.json",
      "first_party_profile": "native_backend",
      "first_party_policy": { "flows": ["login", "register", "reset"] },
      "first_party_reason": "Notes is our own app, published under our brand."
    }
  ],
  "system_client": {
    "redirect_uris": ["https://portal.example.com/auth/callback"],
    "jwks_uri": "https://portal.example.com/.well-known/jwks.json"
  }
}
```

| Manifest field             | Meaning                                                                                                                                                                                                                                                                                                         |
| -------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `first_party_profile`      | `web_redirect`: a web front-end on the redirect flow; it earns only the consent waiver at `/oauth/authorize`. `native_backend`: the backend of a native app, for the authorization challenge endpoint; at `/oauth/authorize` it gets the same waiver, and every request of it counts as `prompt=login`.         |
| `first_party_policy`       | `native_backend` only: `flows` (a non-empty set of `login`, `register`, `reset`; default `["login"]`), `email_code_after_password` (only `false`: the check is not available yet, and a client whose policy holds `true` is not first party) and `pkce_required` (default `true`). No other member is accepted. |
| `dpop_bound_access_tokens` | Whether the client's access tokens are DPoP-bound while `DPOP_ENABLED` is on. Default `true` for `native_backend` and, while `AUTHORITY_TREE_ENABLED` is on, for an agent type, which is refused with `false`; `false` for every other client.                                                                  |
| `first_party_reason`       | Required with a profile, refused without one: why the app is first party. It is stored with the client and recorded in the change's event.                                                                                                                                                                      |
| `system_client`            | The developer portal's system client, as the migration runner provisions it: `redirect_uris`, `jwks` or `jwks_uri`, and optionally `client_id` (by default the seed's `SYSTEM_CLIENT_ID` when it is set, else `system`: the auth server's id) and `first_party_reason`. It always converges.                    |

- A profile needs `token_endpoint_auth_method: "private_key_jwt"` and is refused
  on an agent. `native_backend` also needs `jwks` or `jwks_uri`, the
  `authorization_code` grant and at least one redirect URI for the browser leg:
  `https`, a private-use scheme in reverse domain-name form
  (`com.example.app:/callback`) or an `http` loopback IP literal
  (`http://127.0.0.1/callback`). The seed cannot check that an `https` URI is
  claimed by the app and never served by its backend; that stays the
  operator's to ensure.
- With `pkce_required: false` the seed prints a warning naming the client. PKCE
  stays required on the redirect flow for every client.
- With `dpop_bound_access_tokens: false` on a `native_backend` client the seed
  prints a warning naming it: its access tokens are Bearer tokens
  ([DPoP, the default](/integrate/first-party-login/#dpop-the-default)).
- A `--rotate` or `--sync` entry for a client a developer, dynamic
  registration or a CIMD document created, or a service account's, is refused
  by name before anything is written for it, and that client is left
  unchanged. The other entries run as usual, and the seed exits `1`.
- The system client is provisioned only through `system_client` (or the
  migration runner): a `clients` entry with its id is refused before anything
  is written. The seed takes that id from the manifest's `system_client`, or
  else from `SYSTEM_CLIENT_ID` (default `system`), so set one of them when the
  auth server uses another id.
- The database holds the rules on every path: no profile on a dynamic, CIMD,
  agent or developer-owned client, a profile only with `private_key_jwt`, a
  policy exactly on `native_backend`, `native_backend` only with the
  `authorization_code` grant, and a written reason of at most 1000 characters
  exactly with a profile. Dynamic registration, `POST /api/clients` and a
  CIMD document can never set one.
- A first-party client authenticates with `private_key_jwt`, so the seed
  issues and prints no secret for it, on creation, `--sync` or `--rotate`: the row
  holds a hash no secret matches. QAuth 0.2.6 and earlier printed a secret
  for every `clients` entry, a `private_key_jwt` or `none` one too; running
  that entry once more with `--rotate` replaces its hash, and the printed
  secret then verifies nowhere, whatever the client's method becomes later.
- The seed skips a client that already exists. Changing or removing a profile
  goes through `--sync` or `--rotate`. Removing it revokes every refresh token of the
  client not already revoked, in every family and for every user.
  Each change of the profile, its policy or its reason is recorded as a
  `client.first_party_changed` event (see [Events](/reference/events/)).

### Clients that may start a registration (`hosted_flows`)

A client sends a person to register with `prompt=create` on
`/oauth/authorize` ([Registration](/integrate/oauth-flow/#registration-promptcreate)),
and the person can pick "Create an account" on that client's sign-in
([Creating an account from the sign-in](/integrate/hosted-ui/#creating-an-account-from-the-sign-in)).
Registration is off unless two operators' switches both allow it:

- the realm's `accounts.allowSignUp` policy, seeded by `ALLOW_SIGN_UP` and off
  by default ([Realm policies](/reference/realm-policies/)), the same switch
  that lets an upstream identity create an account; and
- the client's `hosted_flows`, a list on its entry in the
  `db:seed-oauth-clients` manifest. `["register"]` is the only flow it takes
  today.

```json
{
  "realm": "master",
  "clients": [
    {
      "client_id": "notes-web",
      "name": "Notes",
      "grant_types": ["authorization_code", "refresh_token"],
      "redirect_uris": ["https://notes.example.com/callback"],
      "hosted_flows": ["register"]
    }
  ]
}
```

- A client cannot set its own list. Dynamic registration, `POST /api/clients`
  and a CIMD document never write `hosted_flows`, so no client can turn on its
  own sign-up. The developer portal's client gets `register` when it is
  provisioned. A client with no list, or an empty one, starts no registration.
- `hosted_flows` needs the `authorization_code` grant: a registration ends in
  an authorization code.
- The seed skips a client that already exists. `--sync` and `--rotate` write the
  list the manifest names, and clear it when the entry no longer names one.
- A `native_backend` client's own flows (`first_party_policy.flows`) are for
  the authorization challenge endpoint. On `/oauth/authorize` it registers
  only through `hosted_flows`, like every other client.

### A bot challenge before a client's registrations (`registration_challenge`)

A registration can be made to pass the bot challenge before its address is
asked for: for every client of a realm, with the realm's
`botChallenge.requiredAtSignUp` policy ([Realm policies](/reference/realm-policies/)),
or for one client, with `"registration_challenge": true` on its entry in the
`db:seed-oauth-clients` manifest.

- With the built-in proof of work (`BOT_CHALLENGE_PROVIDER=pow`, the default),
  the page solves a puzzle from the realm origin, so it needs JavaScript; a
  person without it is told so, and the registration is refused, never
  passed.
- A client that cannot serve the `captcha` step is refused the registration
  it requires, never sent to the browser in its place.
- Like `hosted_flows`, only the manifest writes it: dynamic registration,
  `POST /api/clients` and a CIMD document never do, so no client can lift its
  own. `--sync` and `--rotate` clear it when the entry no longer names it.

### A client for scripts' management tokens (`management_api_access`)

The developer portal gets its developer tokens through its own client, the
system client. A script gets them through a client the operator lists for it
(#656, [ADR-017 Decision 12](/reference/records/adr/017-first-party-login/)):
a public client on the code flow with PKCE and a loopback redirect, the way a
command-line tool signs a person in
([Tokens for scripts and CI](/integrate/api-reference/#tokens-for-scripts-and-ci)).
Its entry in the `db:seed-oauth-clients` manifest:

```json
{
  "realm": "master",
  "clients": [
    {
      "client_id": "qauth-cli",
      "name": "QAuth CLI",
      "grant_types": ["authorization_code"],
      "token_endpoint_auth_method": "none",
      "redirect_uris": ["http://127.0.0.1/callback"],
      "scopes": ["openid", "qauth:developer:read", "qauth:developer:write"],
      "audience": ["urn:qauth:aud:developer:v1-rc.1"],
      "management_api_access": true
    }
  ]
}
```

- The client's tokens carry the developer API's audience when the script
  names it as the `resource` of its authorization request, which the
  client may ask for because its `audience` lists it. The developer API
  (`/developer/v1-rc.1`) reads that audience alone: it takes the token of
  any client an operator lists it on, with or without the flag.
- `management_api_access: true` lets the routes `assertManagementToken`
  guards take the client's tokens as well: the deprecated `/api/clients`, and
  the developer a dynamic registration is attributed
  to. Left out or `false`, they refuse its tokens.
- Every other check stays: the token's only audience is the developer API's
  (`urn:qauth:aud:developer:v1-rc.1`), it carries no `act` claim (a delegated
  token of token exchange is refused), its user is enabled, and the client is
  enabled and not suspended.
- The seed requires the `authorization_code` grant and the developer API's
  audience in `audience`, allows no grant but `authorization_code` and
  `refresh_token` beside the flag, and refuses it on an agent and on a
  first-party client. The person sees the consent screen at every sign-in
  through the client, even after allowing it before: the client is public
  and its redirect a loopback, which any program on the machine can name.
  `prompt=none` is answered with `consent_required`.
- Register the loopback redirect URI with no port: any port on it matches
  ([Redirect URI matching](/integrate/oauth-flow/#redirect-uri-matching)).
- Only the manifest writes it. Dynamic registration, `POST /api/clients`, the
  developer API, a CIMD document and the admin API's realm-file import never
  do, and the database refuses it on a dynamic, CIMD, agent or
  developer-owned client, on a first-party one, without the
  `authorization_code` grant, and beside any other grant. `--sync` and
  `--rotate` clear it when the entry no longer names it; the deprecated
  routes and the attribution refuse the client's tokens from then on, those
  already issued included. To cut the client off the developer API too,
  suspend it (`db:suspend-oauth-client`, or `clients.disable` of the admin
  API, [Clients](/operate/clients/#suspend-enable-and-delete)), which
  refuses every token it was issued before. Taking the developer API's
  audience off its entry is no cut-off: it only stops new tokens for that
  audience, and a token already issued keeps its `aud` until it expires.

### Outbound calls and the egress allowlist

The outbound calls the server makes for a configuration value or a request (the
CIMD, client `jwks_uri` and ID-JAG issuer fetches, the status lists of wallet
credentials, the SSF push) go through one
SSRF-safe egress client: `https` only, every address of the
host checked, the connection pinned to the checked addresses, redirects checked
the same way, time and size capped
([ADR-019 Decision 8](/reference/records/adr/019-deployment-topology-and-trust-boundaries/)).
It never reaches a private, loopback or link-local address, unless the
deployment allowlist names the host or range **and** the destination was set by
the operator or a realm admin, for a realm the entry names. A destination that a
client, an end user or a fetched document supplies (a CIMD `client_id`, a
client's `jwks_uri`, the `jwks_uri` of an issuer's discovery document) never
uses the allowlist. A status list is fetched only under a prefix you put in
`OID4VP_STATUS_LIST_URI_ALLOWLIST`, so its host counts as set by the operator: an
entry can open a private one for a realm. The OpenTelemetry export and a KEK
custody adapter (`KEK_PROVIDER`) make their own connections: their destinations
are deployment-wide configuration, outside the egress client by ADR-019's
amendments of 2026-10-24 and 2026-10-27.

`EGRESS_ALLOWLIST_PATH` names the allowlist, a JSON file the operator writes:

```json
{
  "entries": [
    { "host": "idp.corp.example", "realms": ["master"] },
    {
      "cidr": "10.20.0.0/16",
      "realms": ["master", "acme"],
      "note": "partner VPN"
    }
  ]
}
```

- Each entry names one `host` (exact, no wildcard) or one `cidr` range, and the
  realms it applies to, by realm name.
- A `host` entry opens the private (`10.0.0.0/8`, `172.16.0.0/12`,
  `192.168.0.0/16`), shared (`100.64.0.0/10`) and unique-local (`fc00::/7`)
  addresses its name resolves to. Loopback, link-local and other special
  ranges open only through a `cidr` entry that names them.
- A `cidr` entry is not tied to a host: any operator or admin destination of
  the realms it names that resolves into the range is allowed. It may be no
  wider than `/8` (IPv4) or `/32` (IPv6), and may not overlap a range that
  reaches other addresses only through translation (IPv4-mapped
  `::ffff:0:0/96`, NAT64 `64:ff9b::/96` and `64:ff9b:1::/48`, 6to4
  `2002::/16`, Teredo `2001::/32`).
- The server reads the file once, at boot. A file that cannot be read, does
  not validate or others can write stops the boot, naming the variable, the
  file and the mistake; a file its group can write, or that neither root nor
  the server's user owns, gives a warning.
- The list is not in the database, and no API reads or edits it, so a realm
  admin cannot widen it.
- No entry opens an unspecified (`0.0.0.0`) or multicast address, or a cloud
  metadata endpoint (`169.254.169.254`, `169.254.170.0/24`, `100.100.100.200`,
  `fd00:ec2::/32`), and a redirect to another host never uses the entry that
  let the first request through.

With Compose, mount the file read-only and name its path in `.env`:

```yaml
# docker-compose.override.yml
services:
  auth-server:
    volumes:
      - ./egress-allowlist.json:/etc/qauth/egress-allowlist.json:ro
```

```bash
# .env
EGRESS_ALLOWLIST_PATH=/etc/qauth/egress-allowlist.json
```

`CIMD_ALLOW_PRIVATE_ADDRESSES` and `ID_JAG_ALLOW_PRIVATE_ADDRESSES` are gone:
set to a value that is not blank, they stop the boot with a message that names
`EGRESS_ALLOWLIST_PATH`. `docker-compose.yml` still forwards both, blank by
default, only so that a value left in `.env` reaches that check
([the upgrade to 0.2](/operate/upgrades/#the-private-address-switches-are-gone)). Tests reach a local fixture server through the
test-only `createTestEgressClient` instead.

### Wallet federation (OID4VP, T4)

Wallet sign-in is **off by default**. With `WALLET_FEDERATION_ENABLED` unset or
`false` the wallet routes are never registered and the paths 404 — nothing below
has any effect. See the [wallet sign-in guide](/integrate/wallet-login/) for the
full flow and [ADR-009](/reference/records/adr/009-wallet-account-resolution/)
for the resolution model.

| Variable                            | Required          | Default        | Description                                                                                                                                                                              |
| ----------------------------------- | ----------------- | -------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `WALLET_FEDERATION_ENABLED`         | No                | `false`        | Master switch. When off, no wallet route is registered and no sign-in offers a wallet. The pages are the ceremony app's.                                                                 |
| `OID4VP_VERIFIER_PROFILE`           | Yes, when enabled | _(unset)_      | `oid4vp-1.0-base` or `haip-1.0`. There is no fallback — an unset or unprovisioned profile refuses every flow. `haip-1.0` awaits #377.                                                    |
| `OID4VP_REQUESTED_VCT`              | Yes, when enabled | _(unset)_      | The credential type to request. Unset means a DCQL query with no type constraint, which is refused.                                                                                      |
| `OID4VP_TRUSTED_ISSUERS`            | Yes, when enabled | _(unset)_      | Per-realm issuer allowlist. An issuer absent here is refused before any claim is read.                                                                                                   |
| `OID4VP_ISSUER_JWKS`                | Yes, when enabled | _(unset)_      | The key each trusted issuer signs with.                                                                                                                                                  |
| `OID4VP_SUBJECT_RESOLUTION`         | No                | _(unset)_      | `asserted-lookup` (the ADR-009 default), `issuer-scoped-claim`, `session-binding`, `key-thumbprint`, or `rp-pseudonym`.                                                                  |
| `OID4VP_SUBJECT_BINDING_CLAIMS`     | Yes, when enabled | _(unset)_      | Comma-separated claims the wallet binding is derived from — the entitlement check of `asserted-lookup`. Missing means every refusal.                                                     |
| `OID4VP_SUBJECT_CLAIM`              | Conditional       | _(unset)_      | The claim carrying the subject, for `issuer-scoped-claim`.                                                                                                                               |
| `OID4VP_SUBJECT_CLAIM_ISSUERS`      | Conditional       | _(unset)_      | Which issuers may assert `OID4VP_SUBJECT_CLAIM`.                                                                                                                                         |
| `OID4VP_EMAIL_VERIFYING_ISSUERS`    | No                | _(unset)_      | Issuers whose wallet `email` counts as verified without a disclosed `email_verified: true`. Unset means none. List only issuers that never issue unverified addresses.                   |
| `OID4VP_ISSUER_ASSURANCE`           | No                | _(unset)_      | Per-issuer eIDAS level of assurance, mapped to the OIDC `acr` claim ([ADR-010](/reference/records/adr/010-acr-assurance-mapping/)). Listing an issuer here does **not** make it trusted. |
| `OID4VP_STATUS_LIST_TRUST_ANCHORS`  | No                | _(empty)_      | Trust anchors for Token Status List revocation checking (or `_PATH` to read them from a file).                                                                                           |
| `OID4VP_STATUS_LIST_URI_ALLOWLIST`  | No                | _(empty)_      | Permitted status-list URIs.                                                                                                                                                              |
| `OID4VP_STATUS_LIST_MAX_AGE`        | No                | `172800`       | The oldest a status list whose token has no `exp` may be, in seconds since it was issued.                                                                                                |
| `OID4VP_STATUS_LIST_SIGNERS`        | No                | _(unset)_      | Which status issuer may sign the lists under a URI prefix on another host (a CDN), as JSON. Unset: the signer's certificate must name the list host.                                     |
| `OID4VP_WALLET_INVOCATION_ENDPOINT` | No                | `openid4vp://` | The wallet deep-link / QR target. Script-capable schemes (`javascript:`, `data:`) are refused at boot.                                                                                   |

**A status list anchor should issue status signing certificates and no TLS
certificates.** A list is accepted when its signing certificate chains to an
anchor in `OID4VP_STATUS_LIST_TRUST_ANCHORS` and names the host that serves the
list, or a signer you named for it in `OID4VP_STATUS_LIST_SIGNERS`. A TLS
certificate of that host names it too, so with a CA that also issues
those, whoever runs the web server could sign a list that calls a revoked
credential valid. QAuth refuses a certificate whose extended key usage names only
TLS server or client authentication. It cannot tell one that the CA issued
without the extension, or with another purpose beside these.

`OID4VP_STATUS_LIST_URI_ALLOWLIST` says which lists are fetched, not which
addresses are reached. When the host of an allowed list resolves to a private
address, the fetch and the credential are refused, unless
[the egress allowlist](#outbound-calls-and-the-egress-allowlist) names the host or
its range for the realm of the sign-in.

### Post-quantum hybrid signing (ADR-005)

**On by default** since 0.2.11 (#1195): each realm's token keys are a P-384,
an ML-DSA-87 and an SLH-DSA-SHA2-128f key, generated in the key store, and its
access tokens are `ES384` JWSs with two detached post-quantum signatures. A
realm of an earlier release moves to such a set once. See the
[PQC Operator Runbook](/operate/pqc-runbook/) and the
[verifier guide](/operate/pqc-verifier-guide/).

| Variable                 | Required | Default                                  | Description                                                                                                                                                                     |
| ------------------------ | -------- | ---------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `SIGNING_ALGORITHM_MODE` | No       | `ecdsa-p384+ml-dsa-87+slh-dsa-sha2-128f` | Unset, follows `HYBRID_SIGNING_ENABLED`: `ecdsa-p384` with it off. A mode that names no ML-DSA set with hybrid signing on **stops the boot**.                                   |
| `HYBRID_SIGNING_ENABLED` | No       | `true`                                   | Hybrid token issuance. Set `false` to sign classical tokens only.                                                                                                               |
| `JWT_MLDSA_PRIVATE_KEY`  | No       | _(unset)_                                | Imports an ML-DSA-65 seed (base64url, 32 bytes) with `JWT_PRIVATE_KEY` as a pair the realm keeps, or `JWT_MLDSA_PRIVATE_KEY_PATH`. Not needed: the key store generates the set. |
| `JWT_MLDSA_KID`          | No       | _(unset)_                                | Stable `kid` for the imported ML-DSA key published in the `AKP` JWK.                                                                                                            |

The bearer stays a small classical JWS: a verifier gets the post-quantum
signatures from introspection or from `GET /pqc/signature`, and no setting
chooses how. `PQC_TOKEN_DELIVERY` was removed in 0.2.11 and stops the boot when
set. With hybrid signing on, a `JWT_PRIVATE_KEY` that holds a lone classical
key stops the boot: remove it, or set `HYBRID_SIGNING_ENABLED=false`.

> **Note:** `.env.docker.example` does not list the wallet-federation or
> post-quantum variables. Wallet federation is off by default, and hybrid
> signing needs none of them, so the stack runs without them. The `auth-server` `environment:` map does list them — every
> wallet variable above including the four `OID4VP_SUBJECT_*`, and every
> post-quantum one (`SIGNING_ALGORITHM_MODE`, `HYBRID_SIGNING_ENABLED`,
> `JWT_MLDSA_*`, `PQC_*`) — so all of them can be set from `.env`. Note that
> `OID4VP_SUBJECT_BINDING_CLAIMS` is required once the wallet flag is on: leaving
> it unset refuses every sign-in rather than falling back to a default.

## Troubleshooting

### Port Conflicts

If ports 3000, 5432, or 6379 are in use:

```bash
# Check what's using the port
lsof -i :3000

# Modify port mappings in docker-compose.yml
ports:
  - '127.0.0.1:5433:5432'  # Map to different host port
```

Port 3000 is the `realm-origin` service's, and part of the issuer: with another
host port, set `JWT_ISSUER` to match before the first start.

### Migration Errors

```bash
# Check migration-runner logs
docker-compose logs migration-runner

# Check postgres is ready
docker-compose ps postgres

# List the pending migrations without changing anything
docker-compose run --rm migration-runner --check

# Re-run migrations
docker-compose run --rm migration-runner
```

A failed run names the migration that failed and rolls the whole run back, so
running it again after fixing the cause is safe.

If migration-runner fails specifically on the ADR-002 migration (0011), that
is very likely a required backfill step you skipped — see the
[Upgrades runbook](/operate/upgrades/), not this section.

### JWT Key Errors

Ensure your JWT keys in `.env`:

- Include the `-----BEGIN/END-----` lines
- Are properly quoted with double quotes
- Have no extra whitespace
- Are **PKCS#8** for private keys (`-----BEGIN PRIVATE KEY-----`). The key
  boot step also reads an RSA key in PKCS#1, but a 0.1 release refuses it —
  see the [Keys guide](/operate/keys/#pem-keys-pkcs8-recommended).

### Build Failures

```bash
# Clean Docker build cache
docker builder prune

# Rebuild without cache
docker-compose build --no-cache
```

If the build fails on `Cannot find module '@tailwindcss/vite'` or a similar dev-portal-scoped import while building **auth-server** or **migration-runner**: `apps/developer-portal` is intentionally excluded from those build contexts via the root `.dockerignore`. The exclusion keeps Nx's project-graph processor from trying to parse the portal's configs (which import portal-scoped dev deps) during an auth-server build. This exclusion is load-bearing and should not be removed.

The **developer-portal** image needs its own source, so it ships a sibling `apps/developer-portal/Dockerfile.dockerignore`. BuildKit prefers a `<dockerfile>.dockerignore` over the root `.dockerignore`, so that file applies to the portal build only and deliberately does **not** exclude `apps/developer-portal`. Build the portal image with BuildKit enabled (default on Docker 23+) so this per-Dockerfile ignore is honored.

### Watch: "no space left on device"

When running `docker compose ... up --watch`, Compose uses inotify. The error often means **inotify limits** (not disk space):

1. **Close other watchers** (Nx graph, IDE, etc.):
   ```bash
   pkill -f 'nx graph.*watch'
   ```
2. **Increase inotify instance limit**:
   ```bash
   sudo sysctl fs.inotify.max_user_instances=4096
   echo "fs.inotify.max_user_instances=4096" | sudo tee -a /etc/sysctl.d/99-inotify.conf
   ```
3. **Use watch-free dev** if it still fails:
   ```bash
   docker compose -f docker-compose.yml -f docker-compose.dev.yml up -d --build
   # After code changes:
   docker compose -f docker-compose.yml -f docker-compose.dev.yml up -d --build auth-server
   ```

### Container Won't Start

```bash
# Check container logs
docker logs qauth-auth-server

# Check container status
docker inspect qauth-auth-server | jq '.[0].State'
```

## Production Considerations

This Docker setup is designed for **local development**. For production:

1. **Use secrets management** (Vault, AWS Secrets Manager) instead of `.env` files
2. **Use managed databases** (RDS, Cloud SQL) instead of containerized PostgreSQL
3. **Use managed Redis** (ElastiCache, Memorystore) for high availability
4. **Add reverse proxy** (nginx, Traefik) with TLS termination, and set
   `TRUST_PROXY` to the addresses allowed to report the client address. Every
   per-IP rate limit, the sign-in's round limits among them, keys on the client
   address. With a proxy that `TRUST_PROXY` does not name, the auth-server sees
   every request as coming from the proxy, so all users share one bucket and one
   caller can lock everyone out. The developer portal and the consoles count as
   proxies too: each forwards one address, the client of the connection it is
   serving. List only
   the addresses of the proxies in front of the auth-server and of the developer
   portal, never a range that clients can connect from. A broad private range
   such as `uniquelocal`, or the whole Docker network, also covers the bridge
   gateway, which host-local and published-port clients appear from. In this
   Compose stack the portal has a fixed address, `172.30.80.10`, as have the
   `realm-origin` service, `172.30.80.30`, the account console, `172.30.80.50`,
   and the admin console, `172.30.80.60`: the default names all four. With a
   proxy of your own, name it in place of `realm-origin`, such as
   `TRUST_PROXY=172.30.80.10,172.30.80.20,172.30.80.50,172.30.80.60`. `TRUST_PROXY=true` and hop counts
   are rejected, because they would let any caller choose its own address. With
   a TLS proxy in front of the portal, set `PORTAL_TRUST_PROXY` on the portal to
   that proxy's address, so the portal forwards each visitor's address rather
   than the proxy's, and set `TRUST_PROXY` on the auth-server to the portal's
   fixed address, plus the proxy's if the auth-server is behind it too. Every
   reverse proxy named in `PORTAL_TRUST_PROXY` or `TRUST_PROXY` must append the
   address it accepted the connection from to `X-Forwarded-For` (for example,
   nginx: `proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;`), so
   the last entry is always one it wrote; the portal sets the header itself. The
   first hop, the proxy clients connect to, may instead replace the header with
   that address, as the reference configuration does; a proxy behind another
   trusted hop must append, or [restore the client's
   address](/operate/reverse-proxy/#when-the-address-is-not-the-clients) first. Use single addresses in both, never a client range;
   on the Compose network, give the proxy a fixed address below `<prefix>.128`,
   such as `172.30.80.20`. If `172.30.80.0/24` overlaps a network on your host,
   set `QAUTH_NETWORK_PREFIX` to the first three octets of a free `/24`; the
   portal is then `<prefix>.10`. The proxy must also pass the host the client
   asked for. The auth-server answers a request only on the realm host, the host
   of `JWT_ISSUER`, and on the names in `DEFAULT_REALM_ENDPOINT_HOSTS`; any
   other host gets `421 Misdirected Request`, and only `/health` and `/ready`
   answer on every host. Keep the client's `Host` header (nginx:
   `proxy_set_header Host $host;`), or send it as `X-Forwarded-Host` from an
   address listed in `TRUST_PROXY`; from any other address that header is
   ignored. A proxy listed in `TRUST_PROXY` must set `X-Forwarded-Host` itself
   or remove it (nginx: `proxy_set_header X-Forwarded-Host $host;`), because the
   auth-server believes the value it forwards, and one passed through from the
   client would let the client pick the realm. An endpoint host answers the API
   routes only: the sign-in pages and `/oauth/authorize` answer 421
   there. [Run QAuth behind a reverse proxy](/operate/reverse-proxy/) lists
   every rule the proxy follows, and the reference nginx configuration that
   implements them, which `docker-compose.yml` runs as the `proxy` service
   (`docker compose --profile proxy up -d`, [With Docker
   Compose](/operate/reverse-proxy/#with-docker-compose)).
5. **Configure resource limits** in Docker/Kubernetes. `docker-compose.yml`
   caps the auth-server at 1 GiB and the developer portal at 512 MiB and
   restarts both after a crash (`restart: unless-stopped`); size the limits to
   your load. The portal also reads at most 1 MiB of any request body.
6. **Size the Argon2 thread pool to the host.** Every presented
   `client_secret`, password and API key is checked with Argon2id on Node's
   libuv thread pool, which also verifies and signs every JWT (through
   WebCrypto) and runs the database's SCRAM handshake. The pool has
   `UV_THREADPOOL_SIZE` threads, 4 unless set, and QAuth lets Argon2 use at
   most half of them, so that token checks keep threads during a burst of
   logins or client secrets. With the default, two Argon2 checks run at once
   whatever the host has. **On a host with four or more cores, raise
   `UV_THREADPOOL_SIZE`**, for example to the core count, so that more checks
   run at once. It is Node's setting, not QAuth's: set it in the process
   environment (`docker-compose.yml` forwards it from `.env`). Each
   concurrent check holds `PASSWORD_MEMORY_COST` (64 MiB by default), so raise
   the memory limit with it.

   Checks beyond the running ones wait in queues: one for client secrets, one
   for sign-ins, one for the secrets of dynamic registrations and one for the
   rest, such as the hash of a new password. A
   free thread goes to each in turn. A client-secret check
   (`/oauth/token`, `/oauth/introspect`, `/oauth/revoke`) that would wait
   behind `PASSWORD_HASH_QUEUE_LIMIT` others (32 by default) is refused at
   once, before any hash, with `503 Service Unavailable`,
   `"error": "temporarily_unavailable"` and `Retry-After: 1`, rather than
   waiting until its caller times out. Each refusal is logged at `warn` with
   the client and the queue length, and counted in
   `qauth_client_secret_checks_shed_total` (see
   [Observability](/operate/observability/#metrics-get-internalmetrics)). A
   sign-in that would wait behind `PASSWORD_SIGN_IN_QUEUE_LIMIT` others (64 by
   default) is refused with `503` and `Retry-After` too, whether or not its
   address has an account, and logged at `error` as
   `sign-in engine store unavailable` with `The Argon2 queue is full`. A
   confidential client's `POST /oauth/register` is refused the same way behind
   `PASSWORD_HASH_QUEUE_LIMIT` other registrations. Raise a
   limit if legitimate clients or people see these refusals while the host has
   CPU to spare; lower it to fail faster.

7. **Set up monitoring** (Prometheus, Grafana)
8. **Enable logging aggregation** (ELK, Loki)

See [ADR-001: JWT Key Management](/reference/records/adr/001-jwt-key-management/) for production key management strategy, and the [Keys guide](/operate/keys/) for how to generate each key type today.

## Testing the Setup

A comprehensive test script is available:

```bash
./scripts/test-docker.sh
```

:::caution[Run it on a machine with no QAuth install.]
The test starts the stack as a Compose project of its own, `qauth-docker-test`,
with its own volumes, and leaves it running. It uses the same container names
and ports as an install, so it stops without changing anything when the machine
has QAuth containers. It also stops when an earlier run left data;
`./scripts/test-docker.sh --reset` deletes that data, and no other. The
script of earlier releases, 0.3.1 among them, runs `docker-compose down -v` on
the installed project, which deletes its database: never run that one beside an
install.
:::

This verifies:

- Environment configuration
- Docker image builds
- Service startup and health
- Database migrations
- API endpoint functionality
- Data persistence

## See also

- [Keys](/operate/keys/) — generating EdDSA, RS256, and ML-DSA key material, and the PKCS#8 pitfall.
- [Upgrades](/operate/upgrades/) — the upgrade procedure (back up, run `migration-runner`, start the new version) and the runbook of the destructive ADR-002 migration 0011.
- [Observability](/operate/observability/) — logging, metrics, and alerting once the stack is up.
- [Environment-Aware Authorization](/operate/environment-authorization/) — the `environment` policy dimension referenced throughout this stack.
