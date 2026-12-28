<br />

<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="logos/qauth-logo-light.svg">
    <img src="logos/qauth-logo.svg" alt="QAuth Logo" height="140">
  </picture>
</div>

<br />

<div align="center">

<h3>Open-source identity for the agent era.<br />OAuth 2.1 · OpenID Connect · MCP and AI-agent authorization · federation · post-quantum ready</h3>

[![Latest release](https://img.shields.io/github/v/release/qauth-labs/qauth?include_prereleases&sort=semver)](https://github.com/qauth-labs/qauth/releases)
[![CI](https://github.com/qauth-labs/qauth/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/qauth-labs/qauth/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-Apache%202.0-blue)](./LICENSE)

🇪🇺 Made in Europe · 🇪🇪 Made in Estonia · 🇹🇷 Made in Türkiye

</div>

QAuth is an open-source OAuth 2.1 and OpenID Connect 1.0 server. You run it
yourself. Your apps, MCP servers and AI agents get standard access tokens and
ID tokens from it.

It is built for three jobs:

- **Agents.** An AI agent acts for a user with narrower rights than the user,
  and every step is audited ([ADR-007](./docs/adr/007-mcp-first-positioning.md)).
- **Federation.** Identity sources plug in behind one interface. Apps
  integrate once, whatever the user signs in with
  ([ADR-003](./docs/adr/003-credential-provider-interface.md)).
- **Post-quantum.** Signing sits behind algorithm-agnostic interfaces, and
  hybrid signing is on by default: every access token carries a P-384
  signature, with an ML-DSA-87 and an SLH-DSA-SHA2-128f signature beside it
  ([ADR-005](./docs/adr/005-pqc-hybrid-signing.md),
  [ADR-022](./docs/adr/022-pqc-signature-delivery.md)).

## Status

QAuth is ready for production. It is pre-1.0 only because the features planned
for 1.0 are not finished yet: releases are 0.x, and `main` runs ahead of the
latest one. The [changelog](./CHANGELOG.md) lists every change.

1.0 arrives one area at a time: the core and its UIs, then the Authority Tree,
then federation. [ADR-018](./docs/adr/018-1-0-scope-and-stability.md) sets what
1.0 covers and what it promises, including an independent security audit and
OpenID Foundation certification.

The [status page](https://docs.qauth.dev/reference/status/) tracks each
feature. The [milestones](https://github.com/qauth-labs/qauth/milestones) hold
the open work.

## What works today

**OAuth 2.1 and OpenID Connect**

- Authorization code flow with mandatory PKCE (S256), for confidential and
  public clients.
- `client_credentials` and `refresh_token` grants. Refresh tokens rotate, and
  a replayed one revokes its whole family.
- Discovery, JWKS, ID tokens, userinfo, introspection (RFC 7662) and
  revocation (RFC 7009).
- RP-initiated logout: an app sends the browser to `/oauth/end-session` to
  sign it out, and gets it back at a URI it registered. Without a valid
  `id_token_hint` for the signed-in account, the person confirms first.
- Back-channel logout: whenever a session ends, each app it signed in to that
  registered a `backchannel_logout_uri` gets a signed logout token there,
  queued with the sign-out and retried while the app is unreachable.
- Resource indicators (RFC 8707): each token is bound to its audience.
- Client registration by Client ID Metadata Document (CIMD). RFC 7591 dynamic
  registration remains as a fallback.
- [`@qauth-labs/node`](./libs/sdk/node/README.md) signs users in to a
  server-side app or a backend for frontend: redirect login with PKCE, `state`,
  `nonce` and `iss` checked, and the ID token validated. Its experimental
  `/first-party` subpath signs users in on a native app's own screens, through
  the app's backend.

**MCP servers and AI agents**

- The MCP authorization profile, revision 2026-07-28: protected-resource
  metadata (RFC 9728), audience binding and step-up challenges.
  [`@qauth-labs/resource-guard`](./libs/sdk/resource-guard/README.md) handles
  the resource-server side, DPoP-bound tokens and the `act` chain included.
- An agent client type. An agent acts for a user through token exchange
  (RFC 8693), and the `act` claim names it.
- Scope modes (read-only, admin, exec), step-up before dangerous operations,
  and an audit trail per agent.
- A policy per environment (development, staging, production). It sets token
  lifetimes, PKCE, redirects, rate limits and step-up
  ([ADR-008](./docs/adr/008-environment-aware-authorization.md)).

**Accounts and operations**

- Email and password sign-up with account verification. Passwords are hashed
  with Argon2id. Repeated failed logins lock the account.
- Sign-in, and sign-up when a realm allows it (`ALLOW_SIGN_UP`), through a
  realm's upstream OpenID Connect providers: a button per provider on the
  sign-in page, or `qauth_upstream=<type>` on the authorization request. An
  account is found by the provider's subject under its issuer, never matched by
  email. An upstream account links to
  an existing account after a fresh sign-in to it, and the account API lists
  and unlinks linked accounts. A provider's claims are copied into the account's
  attributes by its mappers, which the admin API manages. Admins add, test,
  change and delete the providers through the admin API or in the admin console;
  each change needs a passkey approval, and no client secret is ever returned.
- User import from another identity provider: `db:import-users` takes over
  Argon2id and PBKDF2 password hashes, replaces a weaker one at the person's
  first sign-in, keeps a person's `sub` when it is a UUID, and reports each new
  one
  ([guide](https://docs.qauth.dev/operate/importing-users/)).
- Realms: separate tenants, each with its own issuer and hosts.
- A developer portal for OAuth clients and API keys.
- Security headers, CSRF protection and `__Host-` cookies.
- Structured logs, liveness and readiness probes (`/health`, `/ready`), and
  Prometheus metrics on an internal listener. Events can also go out as
  OpenTelemetry logs, once `OTEL_EVENTS_ENABLED` is set.
- Signing keys stored encrypted under a key-encryption key (KEK). Admins see a
  realm's keys, rotate one before it is due and retire one that may be
  compromised, and sign a whole realm out, through the admin API or in the admin
  console.
- Hybrid post-quantum access tokens: a P-384 signature in the token, and its
  ML-DSA-87 and SLH-DSA-SHA2-128f signatures beside it, which verifiers get
  without credentials. `HYBRID_SIGNING_ENABLED=false` turns it off. See the
  [verifier guide](https://docs.qauth.dev/operate/pqc-verifier-guide/).

**Behind switches that are off by default**

| Switch                      | What it turns on                                                                                                                                                            |
| --------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `WALLET_FEDERATION_ENABLED` | Linking a wallet to an account and signing in with it, over OID4VP 1.0 with SD-JWT VC. Tested against a mock wallet so far; the pass against a real wallet is still open.   |
| `ID_JAG_ENABLED`            | Enterprise-managed authorization: accepting and minting ID-JAG assertions ([ADR-011](./docs/adr/011-enterprise-managed-authorization.md)).                                  |
| `DPOP_ENABLED`              | DPoP-bound tokens (RFC 9449): the token endpoint binds tokens to the client's key, `userinfo` accepts them, and a first-party `native_backend` client uses them by default. |

## Quick start

You need Docker 23 or later with Compose 2, and OpenSSL.

```bash
git clone https://github.com/qauth-labs/qauth.git
cd qauth
cp .env.docker.example .env
```

Fill in these values in `.env`:

| Variable         | How to make it                                                                                        |
| ---------------- | ----------------------------------------------------------------------------------------------------- |
| `KEK`            | `openssl rand -base64 32`. Keep a copy with your backups: without it, the stored keys cannot be read. |
| `DB_PASSWORD`    | `openssl rand -hex 24`. PostgreSQL's password.                                                        |
| `REDIS_PASSWORD` | `openssl rand -hex 24`. Redis's password.                                                             |

The signing keys are not set here: the first boot generates each realm's key
set in the encrypted key store, a P-384 key with an ML-DSA-87 and an
SLH-DSA-SHA2-128f key beside it. Leave `JWT_PRIVATE_KEY` unset unless you
keep a key a deployment already signs with
([keys](https://docs.qauth.dev/operate/keys/)).

Then start the stack and check it:

```bash
docker compose up -d
curl http://localhost:3000/ready
```

Compose builds the images from source and runs the database migrations. It
then starts the auth server and the ceremony app, which draws the sign-in
pages, behind one origin on port 3000, and the developer portal on port 3001,
with PostgreSQL 18 and Redis 7. The interactive API docs at `/docs` are
off in production; `ENABLE_SWAGGER=true` turns them on.
The admin console and the account console start once you turn them on:
[Consoles](https://docs.qauth.dev/operate/consoles/) takes you from here to
your first admin, signed in with a passkey.

The [Docker guide](https://docs.qauth.dev/operate/docker/) covers the
development setup and troubleshooting.

## Documentation

Guides and reference live at **[docs.qauth.dev](https://docs.qauth.dev)**:

| Section                                        | Start with                                                                                                                                                                                                                                                                                                                                                                                             |
| ---------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| [Integrate](https://docs.qauth.dev/integrate/) | [MCP quickstart](https://docs.qauth.dev/integrate/mcp-quickstart/) · [OAuth 2.1 flow](https://docs.qauth.dev/integrate/oauth-flow/) · [Agent authorization](https://docs.qauth.dev/integrate/agent-authorization/) · [API reference](https://docs.qauth.dev/integrate/api-reference/)                                                                                                                  |
| [SDKs](https://docs.qauth.dev/sdks/)           | [resource-guard](https://docs.qauth.dev/sdks/resource-guard/) · [node](https://docs.qauth.dev/sdks/node/) · [admin](https://docs.qauth.dev/sdks/admin/) · [Raw HTTP](https://docs.qauth.dev/sdks/raw-http/)                                                                                                                                                                                            |
| [Operate](https://docs.qauth.dev/operate/)     | [Docker](https://docs.qauth.dev/operate/docker/) · [Consoles](https://docs.qauth.dev/operate/consoles/) · [Topology](https://docs.qauth.dev/operate/topology/) · [Configuration](https://docs.qauth.dev/operate/configuration/) · [Keys](https://docs.qauth.dev/operate/keys/) · [Reverse proxy](https://docs.qauth.dev/operate/reverse-proxy/) · [Upgrades](https://docs.qauth.dev/operate/upgrades/) |
| [Extend](https://docs.qauth.dev/extend/)       | [Architecture](https://docs.qauth.dev/extend/architecture/) · [Repository map](https://docs.qauth.dev/extend/repo-map/) · [Adding a credential provider](https://docs.qauth.dev/extend/adding-a-credential-provider/) · [Testing](https://docs.qauth.dev/extend/testing/)                                                                                                                              |
| [Reference](https://docs.qauth.dev/reference/) | [Status](https://docs.qauth.dev/reference/status/) · [Events](https://docs.qauth.dev/reference/events/) · [API conventions](https://docs.qauth.dev/reference/api-conventions/) · [Experimental features](https://docs.qauth.dev/reference/experimental-features/) · [Design records](https://docs.qauth.dev/reference/records/)                                                                        |

For language models, [docs.qauth.dev/llms.txt](https://docs.qauth.dev/llms.txt)
indexes every page and [llms-full.txt](https://docs.qauth.dev/llms-full.txt) holds
their full text. The flows, written as delurio graphs, are rendered at
[docs.qauth.dev/graphs](https://docs.qauth.dev/graphs/). None of them is approved
yet; [`graphs/`](./graphs/README.md) holds their source of record.

In this repository:

- [`docs/adr/`](./docs/adr/README.md): the architecture decision records.
- [`docs/security/threat-model.md`](./docs/security/threat-model.md): what
  QAuth promises and how findings are rated.
- [`docs/`](./docs/README.md): the other engineering records, such as the
  spec pin log and the conformance matrix.
- Each library documents itself in its own `README.md` under `libs/`.

## Repository layout

| Path                                   | What it holds                                                     |
| -------------------------------------- | ----------------------------------------------------------------- |
| `apps/auth-server`                     | The OAuth 2.1 and OpenID Connect server                           |
| `apps/ceremony-app`                    | The sign-in, consent and account pages, under `/ui/`              |
| `apps/developer-portal`                | The developer portal                                              |
| `apps/migration-runner`                | Applies the database migrations                                   |
| `apps/docs-site`                       | The documentation site, docs.qauth.dev                            |
| `apps/wire-suite`, `apps/upgrade-test` | Black-box HTTP tests and upgrade tests against a running server   |
| `libs/`                                | Server, Fastify plugin, database, crypto, SDK, shared and UI code |
| `examples`                             | Runnable apps that use the SDKs, which CI runs against the stack  |
| `docs/`                                | Design records and other engineering records                      |

The stack is TypeScript on Node.js 26: Fastify, Drizzle ORM, PostgreSQL 18 and
Redis 7 on the server; React 19 and TanStack Start for the UIs. The monorepo
runs on Nx and pnpm.

## Contributing

[CONTRIBUTING.md](./CONTRIBUTING.md) covers setup, conventions and the pull
request checklist. Everyone who takes part follows the
[Code of Conduct](./CODE_OF_CONDUCT.md).

## Security

Report a vulnerability privately, as [SECURITY.md](./SECURITY.md) describes.
Please do not open a public issue for it.

## License

Apache License 2.0. See [LICENSE](./LICENSE).

Copyright © 2025–2026 QAuth Labs

## Acknowledgments

QAuth learns from the open-source identity servers that came before it. It
builds on the open standards of the IETF, the OpenID Foundation, the W3C and
NIST.

[Website](https://qauth.dev) · [Documentation](https://docs.qauth.dev) ·
[Foundation](https://qauth.org)
