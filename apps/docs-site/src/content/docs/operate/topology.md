---
title: Topology
description: How a QAuth deployment is laid out — one host and one issuer per realm on a dedicated host, DNS and TLS per realm, endpoint hosts for server-side callers, service roles and mutual TLS between them, database users, and the reverse proxy in front.
sidebar:
  order: 1
lastVerified: '2026-12-25'
---

This page describes the layout of a QAuth deployment, as
[ADR-019](/reference/records/adr/019-deployment-topology-and-trust-boundaries/)
fixes it. It says what this release does, and marks what a later release adds.
The pages it links to have the details.

A deployment in its simplest form, which this release runs by default:

```text
browser ──https──▶ reverse proxy ──▶ auth server (SERVICE_ROLES=all) ──▶ Postgres, Redis
                   auth.example.com     │
                                        └─ internal listener, 127.0.0.1:3443: /internal/metrics
developer portal ──http://auth-server:3000──▶ auth server   (an endpoint host)
```

## One host and one issuer per realm

Each realm has its own host and its own issuer. The issuer's host is the
realm's **primary host**. Every URL the realm publishes is built from its row
in the database, never from the request: the issuer, the discovery and JWKS
URLs, every endpoint URL, the links in mail, redirect targets, and the cookie
and passkey settings.

- **The default realm** takes its issuer from `JWT_ISSUER` at its first boot,
  and its name from `DEFAULT_REALM_NAME` (`master` by default).
- **The issuer and the primary host are permanent.** Tokens, registered
  clients, enrolled passkeys and federation partners depend on them. A
  database trigger refuses to change them, and a boot whose `JWT_ISSUER`
  differs from the stored issuer refuses to start. Choose the host with care:
  it cannot be fixed later.
- **A host belongs to one realm.** A host is the primary host or an endpoint
  host of exactly one realm. The `realm_hosts` table keeps it, unique across
  every realm and both kinds. A wildcard host is refused.
- **The host is a name.** An IP address cannot be a primary host, because a
  passkey RP ID cannot be one. Plain `http` is accepted for `localhost` and
  `*.localhost` only.

A deployment starts with one realm, the default realm. An operator-realm admin
adds more through the admin API's realm lifecycle operations
([#694](https://github.com/qauth-labs/qauth/issues/694)): `realms.create`
takes the new realm's name and issuer, and the issuer's host becomes its
primary host, permanent from then on. The answer says so, and that the
operator sets up the host's DNS name and TLS certificate
([Admin API](/reference/admin-api/#realms)).

## A dedicated host, never a path

QAuth needs a host of its own. It never runs under a path of a shared host,
such as `https://example.com/auth`:

- the browser session lives in a `__Host-` cookie, which must carry `Path=/`
  and no `Domain`, so it belongs to the whole host;
- a passkey is bound to its relying party ID, which is a host, not a path.

Two realms on one host would share one session cookie and one RP ID, so
path-based realms are refused. A deployment upgraded from 0.1 whose
`JWT_ISSUER` has a path keeps working, with a warning at every boot: only the
host routes requests. A new realm's issuer is an origin with no path.

## DNS and TLS per realm

The operator provisions a DNS name and a TLS certificate for every realm host.
QAuth requests no certificate itself: automatic certificates (ACME) are not
part of 1.0. The reverse proxy terminates TLS and reads the certificate and
its key from files. One certificate may cover several realm hosts, or each
host may have its own ([Reverse proxy](/operate/reverse-proxy/#the-reference-configuration)).

Plan the hosts before the first boot. The default realm's host is permanent,
and the operator realm gets a host of its own in the operator-realm split
([below](#the-operator-realm)). A realm the admin API adds gets its own host,
which is permanent too.

## How a request finds its realm

A request belongs to the realm whose primary host or endpoint host equals the
request's host:

- The host comes from `Host` (`:authority` in HTTP/2). `X-Forwarded-Host`
  counts only when the hop that sent it is listed in `TRUST_PROXY`.
- The match is exact, ignores letter case and drops the port.
- A request for any other host gets `421 Misdirected Request`, before any
  route runs: no cookie, no realm data and no fallback to the default realm.
  The body is a problem document, or the OAuth error shape on an OAuth
  endpoint, with the detail `This server does not answer for the requested host`.
- `/health` and `/ready` answer on every host. They carry no realm data.

## Endpoint hosts

A server-side caller often reaches the auth server by another name than the
issuer's host: a container name, an internal load balancer, an IP address. The
operator lists such names as **endpoint hosts** of the realm. For the default
realm that is `DEFAULT_REALM_ENDPOINT_HOSTS`, a comma-separated list:

```bash
# The developer portal's AUTH_SERVER_URL is http://auth-server:3000.
DEFAULT_REALM_ENDPOINT_HOSTS=auth-server
```

- Each boot adds every listed host the realm lacks, and never removes one.
- A host already used by a realm, the issuer's own host included, refuses the
  boot.
- An endpoint host may be an IP address. A port is dropped; a scheme, path or
  wildcard refuses the boot.

An endpoint host answers the API endpoints: token, introspection, revocation,
userinfo, registration, discovery, JWKS, and the account and developer APIs. It
refuses the browser-session endpoints with `421`: `/oauth/authorize`, `/ui/*`,
the Interaction API, and everything under `/auth/`. A browser
session lives only on the realm's primary host.

Keep endpoint hosts on the internal network: the reference proxy configuration
answers `421` for them.

An operator-realm admin adds and removes a realm's endpoint hosts through the
admin API (`realms.hosts.add` and `realms.hosts.remove`,
[Admin API](/reference/admin-api/#realms)). The rules are those of the boot:
a host any realm has is refused (`409`), and so is a wildcard (`422`). The
realm's issuer host is never removed. Each node other than the one that
answered may answer a removed host for 30 seconds more, from its host cache.
To remove an endpoint host of the default realm:

1. Take it out of `DEFAULT_REALM_ENDPOINT_HOSTS` on every node and restart
   them. Every boot adds the listed hosts again, so this comes first.
2. Remove it with `realms.hosts.remove`, or delete its row:

   ```sql
   DELETE FROM realm_hosts WHERE host = 'auth.internal.example' AND kind = 'endpoint';
   ```

## Service roles and mutual TLS

The auth server is one codebase that starts as one or more service roles,
picked by `SERVICE_ROLES`:

| Role       | Serves                                                                                                        |
| ---------- | ------------------------------------------------------------------------------------------------------------- |
| `web`      | The browser-session endpoints: authorize, the sign-in, consent and wallet pages.                              |
| `api`      | Token, introspection, revocation, userinfo, registration, discovery, JWKS and the account and developer APIs. |
| `admin`    | The admin API, on its own listener.                                                                           |
| `signer`   | The KEK, every private key and the signer.                                                                    |
| `delivery` | Event delivery: the SSF streams.                                                                              |

The default, `all`, runs every role in one process. That is one trust domain:
the key separation below protects keys only once the roles run on separate
nodes, and guards against forged tokens only once each role has its own
[database user](#database-users). [Service roles](/operate/service-roles/)
gives the details.

- **Keys stay on the signer.** Only a process that holds `signer` receives the
  KEK and the private key variables; any other process refuses to boot with
  one. A process without the signer verifies tokens with each realm's published
  keys, which it reads without a KEK.
- **The internal listener.** A second HTTP server of each process, on
  `INTERNAL_HOST` and `INTERNAL_PORT` (`127.0.0.1` and `3443` by default),
  serves what only other parts of the deployment call: the signer service,
  to the other roles, and the metrics, to a scraper. It is not routed by host, and the public port serves none of its
  paths.
- **Mutual TLS.** While the roles are split, the internal listener speaks
  mutual TLS 1.3 only, with the certificates in `INTERNAL_TLS_CERT_PATH`,
  `INTERNAL_TLS_KEY_PATH` and `INTERNAL_TLS_CA_PATH`. `INTERNAL_PEER_ROLES`
  maps a peer certificate's SAN, such as a SPIFFE ID, to the role it calls as,
  or to `metrics` for a scraper. A peer without a mapped SAN gets `403`.
- **The signer service.** A process without the signer signs through it, at
  `SIGNER_URL`, over mutual TLS with its own role's certificate, and accepts
  only a server whose certificate holds `SIGNER_SAN`. The signer holds each
  call to the caller's role: only `web` gets the cookie keys, and only `api`
  signs access tokens. While the signer is down, what signs answers `503`,
  and what reads public keys (the JWKS, token verification, `/userinfo`,
  introspection) keeps working.
  [The signer service](/operate/service-roles/#the-signer-service) gives the
  details and a deployment with every role apart.

Every role shares one Postgres database and one Redis. Refresh-token rotation,
single-use codes and consent revocation never split across databases.

## Database users

ADR-019 gives each role its own Postgres user with only the grants it needs.
Only the signer's user reads the private keys in `realm_keys`, and only the
signer's user writes the published keys in `realm_public_keys`.

A single deployment keeps one user. Every role connects with the one
`DATABASE_URL`, as the owner of the tables, so every process can read and
write every table, the key tables included. The KEK, which only signer
processes hold, keeps the private keys in `realm_keys` secret from the
others: they are wrapped under it. It does not keep a process from writing a
key. Any process can store a public key of its own in `realm_public_keys`,
and every process then verifies tokens with it and publishes it in the JWKS.
While every role connects as that one user, a compromised node of any role can
sign tokens that verify, split or not.

### One user per role

A split deployment gives each role a user of its own
([#498](https://github.com/qauth-labs/qauth/issues/498)):

1. Create a login user for each role, and keep the owner of the tables for the
   migration runner. QAuth creates no user and sets no password. Roles that run
   in one process share one user.

   ```sql
   CREATE ROLE qauth_web LOGIN PASSWORD '…';
   CREATE ROLE qauth_api LOGIN PASSWORD '…';
   CREATE ROLE qauth_admin LOGIN PASSWORD '…';
   CREATE ROLE qauth_signer LOGIN PASSWORD '…';
   CREATE ROLE qauth_delivery LOGIN PASSWORD '…';
   ```

2. Name them to the migration runner, beside its `DATABASE_URL`, which stays
   the owner's: `DB_USER_WEB`, `DB_USER_API`, `DB_USER_ADMIN`,
   `DB_USER_SIGNER` and `DB_USER_DELIVERY`. Name the same user for the roles
   that share one. After its migrations, each run gives every user exactly the
   grants of its roles, so a table a release adds reaches the roles that use it
   before they start (see [the migration runner](/operate/docker/#migration-runner)).
   `pnpm nx run infra-db:db:grants` does the same from a checkout; `--check`
   reports how the users differ from their grants and changes nothing, and
   `--print` prints the statements.

3. Give each role's processes a `DATABASE_URL` that connects as its user:

   ```bash
   # The web nodes
   SERVICE_ROLES=web
   DATABASE_URL=postgresql://qauth_web:…@db.internal:5432/qauth
   # The signer nodes
   SERVICE_ROLES=signer
   DATABASE_URL=postgresql://qauth_signer:…@db.internal:5432/qauth
   ```

With none of the `DB_USER_*` variables set, nothing is granted: that is the
single deployment above. Once one is set, all five must be.

What the grants give, from the map in
`libs/infra/db/src/lib/database-users/grants-map.ts`:

| Table                       | Who                                                                                                             |
| --------------------------- | --------------------------------------------------------------------------------------------------------------- |
| `realm_keys`                | `signer` alone reads and writes it. `admin` reads the keys' metadata, never their material, through a function. |
| `realm_public_keys`         | Every role reads it; only `signer` writes it.                                                                   |
| `events`                    | `web`, `api`, `admin` insert, and read their own rows by function. `delivery` reads, and prunes by function.    |
| `event_chain_anchors`       | `delivery` reads it; no role writes it: the function that prunes `events` moves the anchor.                     |
| `audit_logs`                | No role: it has no writer since #458.                                                                           |
| `admin_grants`              | `web`, `api` and `admin` read it; no role writes it.                                                            |
| `service_accounts`          | `web`, `api` and `admin` read it; no role writes it: the host's `service-accounts` command does.                |
| `realm_upstream_providers`  | `admin` writes it and `web` reads it; `api` reads all but `config`, which holds each provider's client.         |
| `realm_auth_method_plugins` | `admin` writes it and `web` reads it; `api` and `signer` read some columns, never the config or secrets.        |
| `realm_session_revocations` | `admin` writes and reads the realm-wide sign-outs; `api` reads them before a device collects its tokens.        |
| The outbox and its queue    | `delivery`, with only the columns of `realms`, `oauth_clients` and the stream subjects it reads.                |

The function through which `delivery` prunes deletes only events whose retention
has ended, and an admin event never before 90 days
([Event retention](/operate/observability/#event-retention)).

No role user holds `TRUNCATE`, `REFERENCES` or `TRIGGER`, owns a table, or can
create one in the schema (a temporary table, which lasts as long as its own
session, is Postgres's default for every user): only the owner, the migration
runner's user, changes the schema.

The run refuses, and changes nothing, when a user:

- does not exist, is a superuser, owns the tables or is a member of their
  owner;
- has `REPLICATION`, `CREATEROLE` or `BYPASSRLS`, is a member of
  `pg_read_all_data`, `pg_write_all_data` or a predefined role that reads,
  writes or runs the server's files, or may create schemas in the database;
- would hold other privileges than the map gives it, a sequence included,
  through `PUBLIC` or through any role it is a member of, one it can only
  `SET ROLE` to included.

It also refuses while `PUBLIC` may execute a `SECURITY DEFINER` function in the
schema. It never revokes what `PUBLIC` holds: a grant to `PUBLIC` the map does
not give is yours to revoke, and the run names it.

A process whose only role is `delivery` skips the default realm's boot step,
which writes `realms`: on a new database, start another role's process first.
A process without the signer signs through the signer service:
[Service roles](/operate/service-roles/#the-signer-service) says how it calls
it and what each role may ask of it.

The statements for some roles are also in `@qauth-labs/infra-db`, for an
operator who grants by hand; the map gives each role these and more:

| Helper                               | For                                                        |
| ------------------------------------ | ---------------------------------------------------------- |
| `eventsWriterGrantStatements`        | A role that writes events, with no read of the event table |
| `eventDeliveryGrantStatements`       | The `delivery` role                                        |
| `eventRetentionGrantStatements`      | The event retention job                                    |
| `adminAuditLogWriterGrantStatements` | A role that writes the admin audit log                     |

## The reverse proxy

QAuth runs behind a reverse proxy, which terminates TLS and enforces the host
and path rules. [Reverse proxy](/operate/reverse-proxy/) states the rules
and ships a reference nginx configuration. In short:

- Send each realm's primary host to the auth server, with the realm host as
  `Host`, and answer `421` for any other host. Only `/health` and `/ready`
  answer on every host.
- Route on the normalised path, and refuse encoded separators and `/ui`
  variants with `404`.
- Send `/ui/*` to the ceremony app, strip QAuth's cookies from it both ways,
  and set its security headers.
- At the first hop, overwrite `X-Forwarded-For`, `X-Forwarded-Host` and
  `X-Forwarded-Proto`, and set `TRUST_PROXY` on the auth server to the proxy's
  address.
- Answer `404` on the public side for `/metrics` and `/internal/*`.
- Limit how many requests one client can have open, and how long it may take to
  send one.
- Make the auth server reachable only through the proxy.
- List the ceremony app server's egress addresses in `CEREMONY_APP_PEERS`,
  with `CEREMONY_APP_PEER_RATE_LIMIT`, when that server reads the current step
  of the Interaction API for every browser. The step read counts per address,
  so without the list everyone signing in shares the server's one address
  bucket. A listed address's reads count per interaction instead. The auth
  server takes the address from `request.ip`, as `TRUST_PROXY` resolves it.
  Never list the proxy's address or a range browsers reach the auth server
  from: every caller from a listed address counts per interaction. The
  auth server cannot tell apart the browsers behind a listed address, so the
  ceremony app's server must itself limit the step reads it makes for each
  browser. The reference ceremony app makes at most 60 a minute for each
  browser address in each of its replicas, which count apart, and answers the
  rest with its rate-limited page. The pages another site opens count apart,
  60 a minute too, and past those the page asks the person to continue with a
  click. Without the list, the auth server's one count holds for both. Set its
  `CEREMONY_TRUST_PROXY` to the proxy's address, or every browser shares the
  proxy's one count.

The auth server serves nothing under `/ui/`, so every browser sign-in needs a
ceremony app behind the proxy ([Hosted UI](/integrate/hosted-ui/)). Each release
from 0.4.0 on publishes the reference app's image
([Published images](/operate/images/#one-image-any-host)).

## The operator realm

The operator realm is the realm whose admins administer the deployment: its
admins manage every realm, by grant, its service accounts automate the admin
API, and the admin console is its client.

In **simple mode**, one realm on one host, the default realm is also the
operator realm. Its first boot marks it so (`realms.is_operator`), and a
one-host deployment needs no second realm, host or issuer for administration.
[Consoles](/operate/consoles/) sets up its admin console and its first admin.

Adding a second realm splits the two, in the **operator-realm split**. The
default realm keeps its host and its issuer, which are permanent. The operator
realm becomes a realm of its own, on a host of its own, and the operator's
admins sign in there, to the admin console too.

The split is one security operation of the admin API,
`realms.operator.split`, which the operator CLI runs as `qauth realm split`.
The admin or service account that runs it holds `security-admin` on every
realm. It creates the operator realm on its own permanent host, with its own keys,
moves the operator flag to it, revokes the grants on every realm the default
realm's admins held and enrols the operator realm's first admin. It comes
before any other realm: until it has run, `realms.create` answers `409`. It
runs once: from then on `realms.delete` keeps a realm beside the operator
realm. After it, an operator-realm admin adds realms on the admin console's
Realms page, or through the admin API
(`realms.create`, [Admin API](/reference/admin-api/#realms)). The
[upgrade guide](/operate/upgrades/#the-operator-realm) gives the steps.

## See also

- [Upgrades](/operate/upgrades/#upgrading-from-01-to-02) — moving a 0.1
  deployment onto this topology.
- [Service roles](/operate/service-roles/) — the roles, the internal listener
  and the admin listener.
- [Keys](/operate/keys/) — the key store and the KEK.
- [Reverse proxy](/operate/reverse-proxy/) — the proxy rules and the reference
  configuration.
- [Docker](/operate/docker/) — the Compose stack, which runs one process with
  every role.
- `deploy/reference/distributed/` in the repository — a Compose deployment
  with every role of this page apart: one signer, two web and two api nodes,
  a database user per role, mutual TLS between them and the reference proxy
  in front. Its README says what it leaves out.
