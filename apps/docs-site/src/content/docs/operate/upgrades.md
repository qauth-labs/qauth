---
title: Upgrades
description: How to upgrade QAuth — back up the database, run the new version's migration runner, start the new version — the upgrade from 0.1 to 0.2 with its hosts, keys, sessions and roles, and the history of migration 0011, the destructive ADR-002 identity migration.
sidebar:
  order: 7
lastVerified: '2027-01-01'
---

Every upgrade takes the same three steps: back up the database, run the new
version's migration runner, then start the new version. Migrations only go
forward and downgrades are not supported, so the backup is your only way back
([ADR-018 §5](/reference/records/adr/018-1-0-scope-and-stability/)).

## Upgrade procedure

### 1. Back up the database

```bash
# Adjust host, container and credentials to your deployment.
docker exec qauth-postgres pg_dump -U qauth -d qauth -F c -f /tmp/qauth-pre-upgrade.dump
docker cp qauth-postgres:/tmp/qauth-pre-upgrade.dump ./qauth-pre-upgrade.dump
```

Confirm the dump is not empty. Restoring it later discards every write made
after it was taken.

### 2. Run the migration runner of the new version

The runner is the `migration-runner` image built from
`apps/migration-runner/Dockerfile`. Each release also publishes it, signed, as
`ghcr.io/qauth-labs/qauth/migration-runner` (see
[Published images](/operate/images/)). It holds Node and one program, with the
new version's migrations beside it, and needs only `DATABASE_URL`:

```bash
# Docker Compose: build the new version's image, then run it once.
docker compose build migration-runner
docker compose run --rm migration-runner

# Any other platform: run the image as a one-off job.
docker run --rm -e DATABASE_URL='postgresql://qauth:…@db:5432/qauth' qauth/migration-runner

# From a checkout of the new version, with pnpm installed.
pnpm nx run migration-runner:migrate
```

It applies every pending migration in one transaction and logs each with its
duration:

```text
Applying 2 migrations in one transaction: 0034_webauthn_rp_id_lock, 0035_event_deliveries.
  0034_webauthn_rp_id_lock ran in 14 ms
  0035_event_deliveries ran in 34 ms
Applied 2 migrations in 212 ms. The database is current.
```

It is safe to run twice. A run on a current database prints
`The database is current: all 36 migrations are applied. Nothing to do.` and
exits `0`. The runner holds a Postgres advisory lock while it works, so a second
runner started beside it, for example by every node of a cluster at once, waits
for the first, then finds nothing to do.

| Exit code | Meaning                                                                                                                                                                                          |
| --------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `0`       | The database is current: the run applied the pending migrations, or there were none.                                                                                                             |
| `1`       | A migration failed. The error names it, and the whole run rolled back: no migration of the run was applied. With `--check`: migrations are pending.                                              |
| `2`       | Usage error: an unknown flag, `DATABASE_URL` is not set, or the system-client, account-console-client, `DB_USER_*` or `DB_MIGRATION_*` variables are incomplete or invalid. Nothing was done.    |
| `3`       | The run could not start: the database is unreachable, or the migrations folder cannot be read.                                                                                                   |
| `4`       | Every migration is applied, but the system client set by `SYSTEM_CLIENT_REDIRECT_URI` could not be provisioned. The error names why.                                                             |
| `5`       | Every migration is applied, but the grants of the roles' database users named by `DB_USER_*` could not be applied. They are as they were. It wins over `4` when both fail; the errors name both. |
| `7`       | Every migration is applied, but the account console's client set by `ACCOUNT_CONSOLE_CLIENT_JWKS_URI` or `ACCOUNT_CONSOLE_CLIENT_JWKS` could not be provisioned. `4` and `5` win over it.        |

`--check` reports the pending migrations and changes nothing: it takes no lock
and creates nothing, so a read-only database role can run it.

```bash
docker compose run --rm migration-runner --check
```

```text
The database lacks 1 of 36 migrations: 0035_event_deliveries. Run the migration runner without --check to apply them.
```

A failed run changed nothing. Fix the cause the error names, then run the
runner again. A migration that waits more than two minutes for a lock, or a
statement that runs more than an hour, fails too (`55P03` and `57014`):
[the migration runner's limits](/operate/database-limits/#the-migration-runners-limits)
says what to do and which variables change them.

### 3. Start the new version

```bash
docker compose up -d --build auth-server
```

`--build` builds the new version's image first: without it, Compose starts the
image it built for the old version. Rebuild `developer-portal` the same way when
you run it.

With the reverse proxy of the `proxy` profile, restart it once the new auth
server runs. nginx resolves `auth-server` once, at start, and the new container
may have another address
([Run QAuth behind a reverse proxy](/operate/reverse-proxy/#with-docker-compose)):

```bash
docker compose --profile proxy restart proxy
```

At boot the auth server compares the database with the migrations of its own
release. When the database lacks some, the server waits for the migration
runner, up to `DB_MIGRATION_WAIT_MS` (60 seconds by default, `0` to check once),
then exits non-zero with a message that names the missing migrations:

```text
The database lacks 1 migration this release needs: 0035_event_deliveries. Waited 60 s for the migration runner. Run it against this database, then start the server again.
```

So a server started beside the runner, as a platform without job ordering
does, waits for it instead of failing on a missing table.

A database **ahead** of the release does not stop the server: during a rolling
upgrade the old version keeps running on the new schema for a short time. The
server logs a warning with the number of newer migrations and starts.

### Release notes that need more than these steps

Read the release's `CHANGELOG.md` entry before you upgrade. These upgrades need
more:

- the upgrade from 0.1 to 0.2, in the next section;
- to 0.4.2, a KEK for an `auth-server` container that sets neither `NODE_ENV` nor
  a KEK, which does not start any more
  ([The auth-server image runs in production mode](#the-auth-server-image-runs-in-production-mode));
- to 0.4.2 too, a look at the client addresses in the log of the reference proxy,
  where you run it: clients that share an address now share a limit
  ([The reference proxy limits the requests of one client](#the-reference-proxy-limits-the-requests-of-one-client));
- to 0.3.1, two grants of the `admin` role, where you apply the roles' grants by
  hand
  ([The admin role reads consents and refresh-family links](#the-admin-role-reads-consents-and-refresh-family-links));
- to 0.4.1, one grant of the `api` role, where you apply the roles' grants by
  hand
  ([The api role reads whether a sign-in plugin is on](#the-api-role-reads-whether-a-sign-in-plugin-is-on));
- to the release that makes the ceremony app the only sign-in: without one,
  nobody can sign in with a browser
  ([The ceremony app is the only sign-in](#the-ceremony-app-is-the-only-sign-in-and-the-auth-server-serves-nothing-under-ui));
- to 0.4.1, an SSF receiver that creates or replaces its stream without `delivery`, and,
  where you apply the roles' grants by hand, new grants of the `api` and `delivery` roles
  ([A stream without delivery is a poll stream](#a-stream-without-delivery-is-a-poll-stream));
- to 0.4.1, a quiet time for the migrations, and one grant of the `api` role where you
  apply the roles' grants by hand
  ([The agent token ledger](#the-agent-token-ledger));
- to 0.4.2, a look at your webhook receivers and scripts that read admin events:
  they get more of them
  ([Every change through the admin API writes an admin event](#every-change-through-the-admin-api-writes-an-admin-event));
- to 0.4.2, one new grant of the `delivery` role and three to take back,
  where you apply the roles' grants by hand
  ([The `delivery` role deletes only events whose retention has ended](#the-delivery-role-deletes-only-events-whose-retention-has-ended));
- to 0.4.2 too, a look at what reads your events through the admin API: stop it
  for the upgrade, and see how much room it has for a cursor; and, where you apply
  the roles' grants by hand, one grant of the `admin` role
  ([The event API's cursor is sealed](#the-event-apis-cursor-is-sealed));
- to 0.4.2, a look at your realm files, where a job runs
  `qauth realm diff --exit-code`
  ([The realm drift check counts what only the realm has](#the-realm-drift-check-counts-what-only-the-realm-has));
- to 0.4.3, a look at your agent clients before you turn `AUTHORITY_TREE_ENABLED`
  on; the upgrade itself changes nothing while it is off
  ([Turning the Authority Tree on stops some agent types](#turning-the-authority-tree-on-stops-some-agent-types));
- to 0.4.4, new grants of the `web`, `api` and `admin` roles, where you apply the
  roles' grants by hand, and a look at the agents that call one of QAuth's own APIs,
  where `AUTHORITY_TREE_ENABLED` is on
  ([The tables of a realm's agents](#the-tables-of-a-realms-agents));
- to 0.4.5, the grants of `agents_lock` to the `api` and `admin` roles and of
  `agent_trees_end` to `admin`, where you apply the roles' grants by hand: without them
  the deletion of an account fails, with the switch off too
  ([An account is deleted with its agents](#an-account-is-deleted-with-its-agents));
- to 0.4.2 too, the signer nodes before the others, where the `signer` role runs
  on nodes of its own
  ([New recovery codes wait encrypted](#new-recovery-codes-wait-encrypted));
- to 0.4.2 too, a look at the host names of the consoles and the developer portal,
  where one of them also answers plain `http`
  ([The consoles and the portal tell browsers to use `https`](#the-consoles-and-the-portal-tell-browsers-to-use-https));
- to 0.4.2 too, the address of the proxy in front of the admin listener, where
  there is one, in a new setting
  ([The admin listener counts each client of a proxy you name](#the-admin-listener-counts-each-client-of-a-proxy-you-name));
- to 0.4.2 of `@qauth-labs/resource-guard`, a look at the addresses you gave it,
  where one of them redirects or is plain `http`
  ([resource-guard follows no redirect and warns about plain `http`](#resource-guard-follows-no-redirect-and-warns-about-plain-http));
- to 0.4.2 too, a look at an image of your own and at your Compose override
  files, where one of them writes into a QAuth container
  ([The images' files belong to root, and Compose starts them read-only](#the-images-files-belong-to-root-and-compose-starts-them-read-only));
- to 0.4.2 too, a look at the realm files that you import through the admin API,
  where one lists a client with very many scopes or redirect URIs, or a resource
  with an `access_token_signing_alg`
  ([A realm-file import is held to the limits of the single operations](#a-realm-file-import-is-held-to-the-limits-of-the-single-operations));
- to 0.4.2 too, a look at the table `oauth_clients`, where somebody has changed a
  client in the database by hand
  ([A client's list columns hold only lists](#a-clients-list-columns-hold-only-lists));
- migration 0011 in QAuth's history, at the end of this page.

## Upgrading from 0.1 to 0.2

:::caution[Back up first. Downgrades are not supported.]
Take the backup of [step 1](#1-back-up-the-database) before anything else.
There is no way back from 0.2 to 0.1 but to restore that backup: every write
made after it is lost. Keep the 0.1 release's environment, its key variables
included: a restored 0.1 deployment needs them again. Keep it apart from the
database backups, as you keep the KEK: the key variables hold the private keys
in the clear, and 0.2 goes on signing with them.
:::

0.2 brings the deployment topology of
[ADR-019](/reference/records/adr/019-deployment-topology-and-trust-boundaries/):
one host and one issuer per realm, keys in an encrypted key store, browser
sessions in Postgres, service roles, and health, readiness and metrics per
process. [Topology](/operate/topology/) describes the result. Most of it needs
no action. This section says what does, in order.

| What changes                                         | What breaks when you do nothing                                                                        |
| ---------------------------------------------------- | ------------------------------------------------------------------------------------------------------ |
| The default realm answers on its issuer's host only. | A caller that reaches the server by another name, such as an internal name, gets `421`.                |
| Keys move into a key store, wrapped by a KEK.        | With `NODE_ENV=production`, the server does not start without a KEK.                                   |
| Browser sessions move to Postgres.                   | Every signed-in user signs in once more.                                                               |
| `/health` checks nothing; `/ready` does.             | A probe on `/health` no longer takes a process out of rotation when Postgres or Redis is down.         |
| The metrics leave the public port.                   | A scrape of `/metrics` gets `404`.                                                                     |
| Two private-address switches are removed.            | A deployment that sets `CIMD_ALLOW_PRIVATE_ADDRESSES` or `ID_JAG_ALLOW_PRIVATE_ADDRESSES` won't start. |

### The upgrade, step by step

1. **Back up the database** ([step 1](#1-back-up-the-database)). Keep the 0.1
   environment apart from it, as you keep the KEK.
2. **Make a KEK and keep it apart from the database.** Run
   `openssl rand -base64 32`. Set the output as `KEK`, or put it in a file and
   set `KEK_PATH`. Store a copy where your database backups are not. See
   [The KEK](#the-kek).
3. **Keep `JWT_ISSUER` as it is.** It becomes the default realm's issuer, and
   its host the realm's host, for good. See
   [The issuer becomes permanent](#the-issuer-becomes-permanent).
4. **List your internal host names in `DEFAULT_REALM_ENDPOINT_HOSTS`.** Name
   every host a server-side caller uses to reach the auth server, such as the
   host of the developer portal's `AUTH_SERVER_URL`. See
   [Endpoint hosts](#endpoint-hosts-for-server-side-callers).
5. **Leave the key variables set for the first boot, and do not change
   them.** The first boot imports them into the key store. See
   [The key import](#the-key-import-and-its-boot-warnings).
6. **Unset `CIMD_ALLOW_PRIVATE_ADDRESSES` and `ID_JAG_ALLOW_PRIVATE_ADDRESSES`.**
   If you set either, read
   [The private-address switches are gone](#the-private-address-switches-are-gone).
7. **Move your probes.** Point readiness probes and load balancer health
   checks at `/ready`, and liveness probes at `/health`. Move the Prometheus
   scrape to the internal listener. See
   [Health, readiness and metrics](#health-readiness-and-metrics).
8. **Read the notes of this release below, from
   [Users sign in once more](#users-sign-in-once-more-after-the-upgrade-to-v02)
   on, then run the migration runner** ([step 2](#2-run-the-migration-runner-of-the-new-version)).
   Some migrations pause token requests while they run.
9. **Start 0.2** ([step 3](#3-start-the-new-version)) **and read the boot
   log.** A good first boot logs `default realm ready` and `realm keys ready`,
   and one warning for each key variable that is still set.
10. **Check the deployment.** See [Check the upgrade](#check-the-upgrade).
11. **Remove the old key variables after the first good boot.** See
    [Remove the key variables](#remove-the-key-variables).
12. **Tell your users.** Each user signs in once more, and developers sign in
    to the portal again
    ([the portal's token](#the-developer-portals-token-moves-to-the-developer-apis-audience)).
    Relying parties that verify tokens themselves follow
    [the JWKS rule](/operate/keys/#what-relying-parties-do-with-the-jwks).

With Docker Compose, `docker-compose.yml` already forwards `KEK`, sets
`DEFAULT_REALM_ENDPOINT_HOSTS` to `auth-server`, the portal's name for the
server, and checks `/ready`. Add `KEK` to your `.env`, or set `KEK_PATH` and
mount the file into `auth-server` as a Compose secret, as the comment above
`KEK_PATH` in `docker-compose.yml` shows: without the mount the server does
not start. Set `DEFAULT_REALM_ENDPOINT_HOSTS` only when other callers reach the
server by other names, and list `auth-server` among them.

### New settings

The settings 0.2 adds for hosts, keys, sessions and roles.
[Configuration](/operate/configuration/) lists every key, those of other areas
new in 0.2 among them.

| Setting                              | Default                                          | What it sets                                                                                                                                   |
| ------------------------------------ | ------------------------------------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------- |
| `DEFAULT_REALM_ENDPOINT_HOSTS`       | empty                                            | Host names, comma-separated, that server-side callers reach the default realm by. Added as endpoint hosts at boot.                             |
| `WEBAUTHN_RP_ID`                     | the default realm's host, from `JWT_ISSUER`      | The default realm's passkey RP ID. Locked once the realm has a passkey.                                                                        |
| `WEBAUTHN_RP_ID_ALLOW_PARENT_DOMAIN` | `false`                                          | Allows a parent domain of the realm host as the RP ID. The server warns at every boot.                                                         |
| `KEK_PROVIDER`                       | `local`                                          | Where the KEK lives. `local` reads `KEK` or `KEK_PATH`. Another name loads the adapter package `@qauth-labs/keys-<name>`.                      |
| `KEK`                                | none; outside production, a published dev KEK    | The KEK, as the base64 of 32 random bytes. `NODE_ENV=production` refuses to start without a KEK.                                               |
| `KEK_PATH`                           | none                                             | A file holding the KEK. It wins over `KEK`.                                                                                                    |
| `KEK_PREVIOUS`                       | none                                             | The KEK in use before a KEK rotation. Keys wrapped under it still open.                                                                        |
| `KEK_PREVIOUS_PATH`                  | none                                             | A file holding the previous KEK. It wins over `KEK_PREVIOUS`.                                                                                  |
| `KEK_AWS_*`, `KEK_VAULT_*`           | see [Keys](/operate/keys/#environment-variables) | The settings of the two KEK adapter packages.                                                                                                  |
| `SESSION_LAST_SEEN_INTERVAL`         | `60`                                             | How often, at most, in seconds, a browser session's last-seen time is written.                                                                 |
| `SESSION_RETENTION_DAYS`             | `30`                                             | The days an ended browser session is kept before the purge job deletes it.                                                                     |
| `SERVICE_ROLES`                      | `all`                                            | The roles this process runs: `all`, or a list of `web`, `api`, `admin`, `signer` and `delivery`. See [Service roles](/operate/service-roles/). |
| `SIGNER_URL`                         | none                                             | The `https` URL of the signer service, on a process without the `signer` role.                                                                 |
| `INTERNAL_HOST`                      | `127.0.0.1`                                      | The address the internal listener binds to.                                                                                                    |
| `INTERNAL_PORT`                      | `3443`                                           | The port of the internal listener. It must differ from `PORT` and `ADMIN_API_PORT`.                                                            |
| `INTERNAL_TLS_CERT_PATH`             | none                                             | This process's certificate for mutual TLS between the roles.                                                                                   |
| `INTERNAL_TLS_KEY_PATH`              | none                                             | The private key of that certificate.                                                                                                           |
| `INTERNAL_TLS_CA_PATH`               | none                                             | The CA certificates that issue every peer's certificate.                                                                                       |
| `INTERNAL_PEER_ROLES`                | none                                             | A JSON object from a peer certificate's SAN to the role it calls as, or to `metrics` for a scraper.                                            |
| `EGRESS_ALLOWLIST_PATH`              | none                                             | A JSON file of private hosts and ranges that operator- and admin-set destinations may reach, per realm.                                        |

These settings change meaning:

| Setting                                                                                                                                             | In 0.2                                                                                                                                                                                                                                            |
| --------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `JWT_ISSUER`                                                                                                                                        | The default realm's permanent issuer. A later boot with another value refuses to start.                                                                                                                                                           |
| `JWT_PRIVATE_KEY`, `JWT_RS256_PRIVATE_KEY`, `JWT_MLDSA_PRIVATE_KEY`, `SESSION_COOKIE_SECRET`, `OID4VP_VERIFIER_SIGNING_KEY` and their `_PATH` forms | Optional. The key boot step imports them into the key store, where a new value replaces the stored key. `JWT_PRIVATE_KEY` or `JWT_PUBLIC_KEY` also picks the key that verifies 0.1's tokens without a `kid` ([below](#remove-the-key-variables)). |
| `METRICS_ENABLED`                                                                                                                                   | Serves the metrics at `GET /internal/metrics` on the internal listener, never on the public port.                                                                                                                                                 |
| `OID4VP_RESPONSE_KEY_SECRET`                                                                                                                        | Read only to open wallet request states written by 0.1, which expire within 15 minutes.                                                                                                                                                           |

`CIMD_ALLOW_PRIVATE_ADDRESSES` and `ID_JAG_ALLOW_PRIVATE_ADDRESSES` are removed.

### The issuer becomes permanent

At the first boot, `JWT_ISSUER` becomes the issuer of the default realm
(`DEFAULT_REALM_NAME`, `master` by default), and its host the realm's primary
host. Both are permanent: a database trigger refuses to change them. Every
issued token, registered client and enrolled passkey depends on them.

- **The realm row.** 0.1 created the default realm with no issuer. The first
  boot of 0.2 fills in its issuer and host. Existing clients, tokens and
  consents keep working.
- **A later change refuses the boot.** A boot whose `JWT_ISSUER` differs from
  the stored issuer stops with
  `A realm's issuer and its host are permanent: set JWT_ISSUER to "<stored>".`
  The comparison is exact, letter case and port included, after one trailing
  slash is removed.
- **A trailing slash.** The realm stores the issuer without it, and its
  discovery documents and tokens name it that way. Each boot warns
  `JWT_ISSUER ends with a slash: ... remove the slash`. 0.1 named the issuer
  with the slash in its tokens, and 0.2 checks `iss` against the stored form.
  So 0.2 refuses every access token issued before the upgrade: a client gets
  `401` until it uses its refresh token, which still works, or signs in again.
  A relying party that compares `iss` with the slashed form must drop the
  slash. Upgrade such a deployment all at once, not node by node: in a mixed
  fleet each release refuses the other's access tokens until they expire.
- **A path.** `https://example.com/auth` keeps working: the issuer keeps its
  path, and only the host routes requests to the realm. Each boot warns that
  `JWT_ISSUER has a path`. A new realm's issuer is an origin with no path, and
  QAuth needs a [dedicated host](/operate/topology/#a-dedicated-host-never-a-path).
- **A host it refuses.** The host must be a name, not an IP address, because a
  passkey RP ID cannot be one. Plain `http` is accepted for `localhost` and
  `*.localhost` only. Either refusal stops the first boot, and nothing is
  written.

The port is part of the issuer, not of the host: `https://auth.example.com:8443`
has the host `auth.example.com`.

Keep `DEFAULT_REALM_NAME` as it is too: the boot finds the default realm by
that name.

### Endpoint hosts for server-side callers

From 0.2 a request belongs to the realm whose host it names. The server reads
the host from `Host`, or from `X-Forwarded-Host` when the hop that sent it is
listed in `TRUST_PROXY`. The match ignores case and the port. A request for any
other host gets `421 Misdirected Request`, with no cookie and no fallback to the
default realm. Only `/health` and `/ready` answer on every host.

So a server-side caller that reaches the auth server by another name breaks,
unless that name is an **endpoint host** of the realm. List every such name in
`DEFAULT_REALM_ENDPOINT_HOSTS`, comma-separated:

- the host of the developer portal's `AUTH_SERVER_URL` (`auth-server` in the
  Compose file);
- the host a resource server introspects tokens at, or fetches the JWKS from,
  when it is not the issuer's host;
- an internal load balancer's name, or an IP address that a monitor calls.

```bash
DEFAULT_REALM_ENDPOINT_HOSTS=auth-server,auth.internal.example
```

Write bare host names: a port is dropped, and a scheme, path or wildcard
refuses the boot. Each boot adds every listed host the realm lacks, and never
removes one: a shorter list later changes nothing. A host belongs to one realm
only, as one kind, so the boot refuses the issuer's own host, or a host of
another realm.

An endpoint host answers the API routes: token, introspection, revocation,
userinfo, registration, discovery, JWKS, the `/auth/*` API routes and the
account and developer APIs. It refuses the browser-session routes with `421`:
`/oauth/authorize`, `/ui/*`, the Interaction API, `/consents`,
`/auth/link/wallet` and the email verification page (`GET /auth/verify`). A
browser always uses the issuer's host.

A reverse proxy in front of the server must pass the realm host as `Host`, or
set `X-Forwarded-Host` and be listed in `TRUST_PROXY`. A proxy that sends its
upstream's name instead (`proxy_set_header Host auth-server`) makes every
request a `421`. See [Reverse proxy](/operate/reverse-proxy/).

### The KEK

The key store wraps every stored key with a key-encryption key (KEK). The
default provider, `KEK_PROVIDER=local`, reads it from `KEK` or `KEK_PATH`.

**Make one.** The KEK is the base64 of 32 random bytes:

```bash
mkdir -p -m 700 ~/qauth-secrets
(umask 077 && openssl rand -base64 32 > ~/qauth-secrets/qauth-kek)
```

`umask 077` keeps the file its owner's alone from the start. Keep it in a
directory of its own, outside any git checkout and apart from the database
backups. [Keys](/operate/keys/#the-kek) says how a container reads it.

Set `KEK_PATH` to the file, or `KEK` to its content. `KEK_PATH` wins when both
are set, and the server warns when group or others can read the file. Give it
to every process that holds the `signer` role: every process, while
`SERVICE_ROLES` is `all`. A process without that role refuses to boot with a
KEK.

**Keep it apart from the database.** The database holds the stored keys,
wrapped. Whoever holds a database backup and the KEK holds every key. So never
put the KEK in the database backup, and back it up on its own, for example in
your secret manager and once more offline. A restored backup needs the KEK it
was taken under.

**Losing it loses every stored key.** Nothing opens a stored key without the
KEK that wrapped it. The signing keys, the cookie key, the data-at-rest key
and the realm secrets it protects, such as the mail password, are lost with
it: the server can no longer sign a token or a cookie, and `/ready` fails its
`kek` check.

Outside production the server falls back to a published development KEK and
warns. It refuses to import a key variable under it, in every environment.
`NODE_ENV=production` refuses to start without a KEK, and refuses the
development KEK. A key management service can hold the KEK instead, through
an adapter package; choose the provider before the first boot, as
[Keys](/operate/keys/#the-kek) describes.

### The key import and its boot warnings

The first boot of a process that holds the `signer` role imports the key
variables into the default realm's key store, under an advisory lock, so nodes
that start together import once:

| Variable                                | Becomes                                                      |
| --------------------------------------- | ------------------------------------------------------------ |
| `JWT_PRIVATE_KEY` / `_PATH`             | The Ed25519 token signing key                                |
| `JWT_RS256_PRIVATE_KEY` / `_PATH`       | The RS256 token signing key, which then signs ID tokens      |
| `JWT_MLDSA_PRIVATE_KEY` / `_PATH`       | The ML-DSA-65 key of the hybrid pair, with hybrid signing on |
| `SESSION_COOKIE_SECRET`                 | The cookie key                                               |
| `OID4VP_VERIFIER_SIGNING_KEY` / `_PATH` | The wallet verifier's request-signing key                    |

The keys themselves do not change, so the tokens 0.1 signed still verify. The
boot then creates the keys the realm lacks: the event-signing and data-at-rest
keys, and the cookie key when `SESSION_COOKIE_SECRET` is unset. A realm that
imports no signing key gets an Ed25519 and an RS256 one. A realm that imports
only `JWT_PRIVATE_KEY` gets no RS256 key, and keeps signing ID tokens with
EdDSA: add one with
[`auth-server:keys:create`](/operate/keys/#adding-a-key-auth-serverkeyscreate).

Every boot logs one info line, `realm keys ready`, that names each key it
imported or created, by purpose, algorithm and `kid`. Then it warns once for
each key variable still set, for example:

```text
JWT_PRIVATE_KEY is in the realm's key store, which signs the tokens: the variable is read only at boot, where a new key in it replaces the stored key and unpublishes the old one at once. Remove it unless you may roll back to a release that signs with it.
```

The warnings are expected after the upgrade. They stop when you remove the
variables. A variable that holds a **new** key at a later boot replaces the
stored key, and the old key leaves the JWKS at once
([Replacing a signing key](/operate/keys/#replacing-a-signing-key)): do not
change a key variable during the upgrade.

The boot stops, naming the variable, when no KEK is set, when a public key
variable is not the half of its private key, when an RS256 key is shorter than
2048 bits, or when a variable's `kid` already names another stored key.

### Check the upgrade

```bash
ISSUER=https://auth.example.com   # your JWT_ISSUER

curl -fsS "$ISSUER/ready"
curl -fsS "$ISSUER/.well-known/openid-configuration" | grep -o '"issuer":"[^"]*"'
curl -fsS "$ISSUER/.well-known/jwks.json"
```

- `/ready` answers `200`, with every check `ok`.
- Discovery names `JWT_ISSUER`, without a trailing slash.
- The JWKS lists the `token_signing` keys of the `realm keys ready` line, each
  with its `kid`. The line's other keys, such as `cookie_hmac` and
  `data_at_rest`, are never in the JWKS.
  An imported key's `kid` is `JWT_RS256_KID` or `JWT_MLDSA_KID` when set, and
  otherwise the RFC 7638 thumbprint of its public key.
- An access token issued before the upgrade still introspects `active: true`,
  and a refresh token issued before it still rotates. With a slashed
  `JWT_ISSUER`, only the refresh token does
  ([The issuer becomes permanent](#the-issuer-becomes-permanent)).
- Each endpoint host answers. With Compose, from the portal's container:

  ```bash
  docker compose exec developer-portal node -e \
    "fetch('http://auth-server:3000/.well-known/openid-configuration').then((r) => console.log(r.status))"
  ```

  `200` means the host is an endpoint host; `421` means it is missing from
  `DEFAULT_REALM_ENDPOINT_HOSTS`.

### Remove the key variables

Remove the private key variables once all three hold:

- every node runs 0.2;
- the first boot logged `realm keys ready` with each key imported;
- you will not go back to 0.1, which signs with them. A rollback restores the
  backup and needs them again, so keep a copy with the KEK until then.

That is `JWT_PRIVATE_KEY`, `JWT_RS256_PRIVATE_KEY`, `JWT_MLDSA_PRIVATE_KEY`,
`SESSION_COOKIE_SECRET`, `OID4VP_VERIFIER_SIGNING_KEY` and their `_PATH`
forms, with `JWT_RS256_PUBLIC_KEY`, `JWT_RS256_KID` and `JWT_MLDSA_KID`. Keep
the OID4VP certificate chain variables: they are public and name the stored
key.

One public key stays a little longer. An access token issued by 0.1 names no
key (`kid`), and the server verifies such a token only with the Ed25519 key
that `JWT_PRIVATE_KEY` or `JWT_PUBLIC_KEY` holds. So, when you remove
`JWT_PRIVATE_KEY`, keep `JWT_PUBLIC_KEY` set to its public half
(`openssl pkey -in jwt-private.pem -pubout`) until the longest access token
lifetime has passed since the last 0.1 node stopped: `ACCESS_TOKEN_LIFESPAN`,
15 minutes by default, or `DEV_ACCESS_TOKEN_LIFESPAN` for development clients,
8 hours by default. Then remove it too. The next release refuses every token
without a `kid`.

Remove `OID4VP_RESPONSE_KEY_SECRET` 15 minutes after the last 0.1 node stopped,
and `SMTP_PASSWORD` and `RESEND_API_KEY` once every node runs 0.2
([Mail secrets move into the realm](#mail-secrets-move-into-the-realm)).

### Health, readiness and metrics

- **`/health` is liveness.** It answers `200` while the process serves, with
  its service roles, and checks nothing. 0.1 checked Postgres and Redis there
  and answered `503` when one was down.
- **`/ready` is readiness.** It runs the checks of the process's roles
  (`database`, `redis`, `kek`, `outbox`) and answers `200`, or `503` with a
  problem document that names the failing check.
- **The metrics are on the internal listener.** `GET /internal/metrics` on
  `INTERNAL_HOST:INTERNAL_PORT` (`127.0.0.1` and `3443` by default). The public port
  answers `404` to `/metrics`. A single process without the internal TLS files
  serves them in plain HTTP on loopback only; a scraper on another machine
  needs mutual TLS, with its certificate's SAN mapped to `metrics` in
  `INTERNAL_PEER_ROLES`.

Both probes answer on every host and carry no realm data. The Compose file's
health check calls `/ready`; the image's own `HEALTHCHECK` stays on `/health`.
See [Health and readiness](/operate/observability/#health-and-readiness) and
[Who can read the metrics](/operate/observability/#who-can-read-the-metrics).

### The private-address switches are gone

0.2 sends every outbound call through one egress client, which never connects
to a private, loopback or link-local address on its own
([ADR-019 Decision 8](/reference/records/adr/019-deployment-topology-and-trust-boundaries/)).
`CIMD_ALLOW_PRIVATE_ADDRESSES` and `ID_JAG_ALLOW_PRIVATE_ADDRESSES` are
removed. A value that is not blank stops the boot with a message that names the
replacement:

- **`CIMD_ALLOW_PRIVATE_ADDRESSES`** has nothing to replace it. A client's
  metadata document and its `jwks_uri` come from the client, and never reach a
  private address now. A test reaches a local server through the test-only
  `createTestEgressClient`.
- **`ID_JAG_ALLOW_PRIVATE_ADDRESSES`** is replaced by the egress allowlist. A
  trusted issuer's discovery URL on a private address is listed, for the realms
  that trust it, in the JSON file `EGRESS_ALLOWLIST_PATH` names. The `jwks_uri`
  its discovery document names never reaches a private address.

```json
{
  "entries": [
    { "host": "idp.corp.example", "realms": ["master"] },
    { "cidr": "10.20.0.0/16", "realms": ["master"], "note": "partner VPN" }
  ]
}
```

See [Outbound calls and the egress allowlist](/operate/docker/#outbound-calls-and-the-egress-allowlist)
for the file's rules.

### Service roles are optional

`SERVICE_ROLES` defaults to `all`: one process runs every role, as 0.1 did.
Nothing changes until you split the roles. [Service roles](/operate/service-roles/)
says which splits work in this release, and [Topology](/operate/topology/#service-roles-and-mutual-tls)
how they fit together.

### The operator realm

In simple mode, one realm on one host, the default realm is also the
**operator realm**
([ADR-019 Decision 1](/reference/records/adr/019-deployment-topology-and-trust-boundaries/)).
The first boot of 0.2 marks it so. Its admins are the operator's admins, and
the admin console will be a client of it. A one-host deployment needs no
second realm, host or issuer for administration.

Adding a second realm splits the two, in a step called the operator-realm
split:

- The default realm keeps its host and its issuer, which are permanent. Its
  clients, users, tokens and passkeys are untouched.
- The operator realm becomes a realm of its own, on a host of its own, with its
  own DNS name and certificate. Operator admins and service accounts sign in
  there, and the admin console moves to that host.

The split comes before any other realm: while the operator realm is the
deployment's only realm, the admin API refuses `realms.create` with `409`.
It is one security operation of the admin API, `realms.operator.split`
([Admin API](/reference/admin-api/#the-realm-lifecycle)), which the operator
CLI runs as `qauth realm split`. To split:

1. **Choose the operator realm's host and issuer**, such as
   `https://admin.example.com`, on a host no realm has. Point its DNS name at
   the deployment and serve TLS for it at the reverse proxy
   ([Topology](/operate/topology/#dns-and-tls-per-realm)). The host is
   permanent once the split has run.
2. **Run the split** with a service account of the operator realm that holds
   `security-admin` on every realm, against a process that holds the `admin`
   and `signer` roles, since the new realm gets its keys from the signer
   ([Service roles](/operate/service-roles/)):

   ```console
   pnpm nx run auth-server:service-accounts -- create \
     --name split --client-id split \
     --jwks /etc/qauth/split.jwks.json --grant security-admin@*
   qauth realm split --realm <the default realm's id> --name operator \
     --new-issuer https://admin.example.com --wait \
     --reason "Split the operator realm, ticket OPS-123"
   ```

   It is a security operation: a human admin approves it on the page the CLI
   prints. Run it from a terminal, which shows the enrolment URL once
   ([Realm files](/operate/realm-file/#split-the-operator-realm)).

3. **Enrol the operator realm's first admin.** The split's answer carries a
   one-time enrolment URL, on the new host, for an account with the
   `security-admin` role on every realm. Open it in that admin's browser
   before it expires, 60 minutes by default (`--expires-in`), to register
   the account's passkey. The account approves requests seven days after it
   registers the passkey, under the two-admin rule. Enrol a second admin, and
   any later one, with the break-glass CLI on the host:

   ```console
   pnpm exec tsx src/break-glass.ts enrol-admin --realm operator \
     --role security-admin --every-realm
   ```

   A URL that was lost or expired is replaced the same way
   ([Break-glass](/operate/break-glass/)).

4. **Create the service accounts again.** A service account lives in the
   operator realm, so those of the default realm, the one that ran the split
   among them, are refused from the split on; the split lists them. Create
   each again in the new operator realm with
   [`service-accounts create`](/operate/service-accounts/), which follows the
   operator flag, with a key of its own, and point its CI's `QAUTH_ISSUER` at
   the new issuer. A CI job that exchanges a workload token needs the
   operator realm's `admin.workloadIssuers` policy set again on the new realm
   ([CI token exchange](/operate/ci-token-exchange/)): the split takes the
   two-admin set with it, and no other policy. Review the new operator
   realm's other policies, such as its sign-in and session settings, which
   start from the deployment's seeds.
5. **Add realms.** `realms.create` works from then on.

What the split changes for the default realm: its host, issuer, users,
clients, keys, tokens and passkeys stay as they are, and its sign-in pages
answer as before. Its admins keep their grants on the default realm itself
and administer it alone; their grants on every realm are revoked, since they
no longer grant anything. The split runs once: with a realm next to the
operator realm, it answers `409`, and `realms.delete` keeps one realm beside
the operator realm, so the split is never undone.

If the enrolment URL is lost, or expires before the host answers, the
operator realm has no admin that can sign in yet: enrol one with the
break-glass CLI on the host, as in step 3.

### Users sign in once more after the upgrade to v0.2

From v0.2 the auth server keeps browser sessions in Postgres, with Redis as a
cache in front of them
([ADR-019 Decision 3](/reference/records/adr/019-deployment-topology-and-trust-boundaries/)).
The upgrade does not move the sessions an earlier version kept in Redis. A user
who was signed in to the hosted pages (`/ui/login`, the consent screen, wallet
sign-in) is asked to sign in once more. A consent screen open during the
upgrade is refused when it is submitted and shown again after that sign-in.

Nothing else is lost. Access tokens, refresh tokens and stored consents are
untouched, so an application that already holds tokens keeps working without
the user. The old Redis session keys (`session:<id>`, and the per-user lists
`user-browser-sessions:<user id>` that logout read) are no longer read and
expire on their own within `SESSION_COOKIE_TTL`; there is nothing to delete.

The session cookie changes too: v0.2 signs it with the realm's cookie key from
the key store, and the cookie names that key
([#493](https://github.com/qauth-labs/qauth/issues/493)). A cookie an earlier
version signed with `SESSION_COOKIE_SECRET` does not verify, and the new version
clears it. `SESSION_COOKIE_SECRET` becomes optional: at the first boot the key
store imports it as the realm's cookie key, and later a different value in it
replaces that key. See [the key store](/operate/keys/#the-key-store).

During a rolling upgrade the two cookie formats do not mix. A node of the old
version refuses the new cookie, and when the user signs in there it sets a
cookie of the old format, which a node of the new version clears. A browser
whose requests go to old and new nodes in turn is asked to sign in again at
each switch, not once, until the last old node is gone. Send the browser
traffic (`/ui/*`, `/oauth/authorize`, the consent screen) to the new nodes only
as soon as the first one is up, or route each browser to one node for the
duration of the roll (sticky sessions); a single-node deployment, or one
upgraded stop-start, is unaffected.

### The developer portal's token moves to the developer API's audience

The developer portal's token moves to the developer API's audience,
`urn:qauth:aud:developer:v1-rc.0`. ADR-018 §5 would take that in two releases,
expand then contract
([API conventions](/reference/api-conventions/#issuing-a-family-audience)),
but v0.2 carries both steps at once:

- **Accepted** ([#509](https://github.com/qauth-labs/qauth/issues/509)).
  `/api/clients`, `/api/consents`, `/auth/logout` and userinfo accept a
  system-client token whose `aud` is the developer audience.
- **Minted, and the old token retired**
  ([#524](https://github.com/qauth-labs/qauth/issues/524)). As each node of v0.2
  boots, it gives the system client of every realm the developer audience, so
  `POST /auth/login` mints the new token from then on, on every node, since
  each one reads the client's row. The deprecated `/api/clients` and
  `/api/consents` accept only the new token. `/auth/logout` still accepts a
  live old one, whose `aud` is the system client's id, for this release only,
  so a developer whose portal session began before the upgrade can still sign
  out: the call ends their sessions, refresh tokens and codes, and grants
  nothing. An expired old token is refused, and the next release removes the
  grace. The Bearer path of `/oauth/authorize` is
  gone: an `Authorization` header there signs no one in, and a request without
  a browser session goes to the login page.

What an operator sees when v0.2 rolls out:

- **Developers sign in to the portal again.** A portal token minted before the
  first node of v0.2 booted carries the system client's id as its `aud`, and
  every v0.2 node refuses it, except to sign out (a token lives
  `ACCESS_TOKEN_LIFESPAN`, 15 minutes by default). The portal answers the
  refusal by sending the developer to its login page.
- **During a rolling upgrade from v0.1.x, more than once.** A v0.1.x node
  does not accept the new token: it refuses userinfo to it, so a developer
  whose request reaches an old node is signed out of the portal, and a token an
  old node minted is refused by the new ones. Until the roll ends, a developer
  is signed out whenever a request reaches a node of the other version than the
  one that signed them in; a portal session lasts `PORTAL_SESSION_TTL`
  (15 minutes by default). A single-node deployment, or one upgraded
  stop-start, is unaffected.
- **A caller of `/oauth/authorize` with a Bearer token stops getting codes.** No
  shipped component used that path; anything that did must send the user through
  the browser flow, as every other client does.
- There is no migration and nothing to run: the boot step changes one row per
  realm and logs `Gave the system client the developer API audience` when it does.

### The developer and account APIs need their scopes

From this release an operation of the developer API (`/developer/v1-rc.0`) or
the account API (`/account/v1-rc.1`) needs, beside the family's audience, the
family's scope of its class: `qauth:developer:read` or `qauth:developer:write`,
`qauth:account:read` or `qauth:account:write`
([#933](https://github.com/qauth-labs/qauth/issues/933)). A token without it is
refused with 403 `forbidden`. The deprecated `/api/clients` and `/api/consents`
routes need the same scopes as the operations they alias, and attributing a
dynamic registration to a developer (`POST /oauth/register` with the
developer's token) needs `qauth:developer:write`. The developer portal's token
carries both developer scopes, so the portal needs nothing. For this release
only, a portal token that names no scope, which a node of the previous release
mints, counts as carrying both, so a developer whose portal session began
before the upgrade, or on a node not yet upgraded, keeps working during and
after the rolling upgrade. The next release refuses such a token; by then
every one has expired. A client you gave a family
audience in its `audience` (the seed manifest's `clients[].audience`) also
needs the scopes it will use in its `scopes`, and asks for them in `scope`; the
token endpoint issues them only to a client that lists the family's audience,
for a token that names a user. There is no migration and nothing to run.

### Refresh tokens pause while migration 0038 runs

Migration 0038 ([#552](https://github.com/qauth-labs/qauth/issues/552)) records
when each refresh-token family started. It fills the new column for every row
of `refresh_tokens` in one statement, inside the runner's transaction. Before
anything else it locks `authorization_codes` and then `refresh_tokens`, the
order a code redemption takes them in, and holds both until that transaction
commits. While the runner works, every request that reads or writes a refresh
token or an authorization code waits: a code exchange, a refresh,
`POST /auth/login`, minting a code at `/oauth/authorize` or on the consent
screen, and the purge job. Nothing fails; those requests finish once the runner
does, unless your proxy or client gives up first. A database that ran 0038 from
`main` before its locks moved to the start is unaffected: the change only
reorders its locks, and the runner never runs a migration twice.

The pause grows with the number of rows in `refresh_tokens`, rotated and
revoked tokens included. Measured on a 12-vCPU AMD EPYC virtual machine with
47 GB of memory, against a `postgres:18-alpine` container on its default
settings (`shared_buffers` 128 MB, `max_wal_size` 1 GB), with five tokens per
family:

| Rows in `refresh_tokens` | Table size | Whole migration | A token insert waited |
| ------------------------ | ---------- | --------------- | --------------------- |
| 100,000                  | 58 MB      | 5.7 s           | 4.7 s                 |
| 1,000,000                | 588 MB     | 100 s           | 99.8 s                |

Almost all of it is the `UPDATE` (5.5 s and 98.4 s). Taking the locks first
adds no work, so these figures, measured before the locks moved, still hold;
minting a code now waits as long as a token insert. These were default
settings; more `shared_buffers` and a larger `max_wal_size` may shorten the
pause, which we have not measured. To estimate your own, count first:

```sql
SELECT count(*) FROM refresh_tokens;
```

With many rows, run the migration at a quiet hour, and keep the proxy's and
the clients' timeouts above the expected pause.

Migrations 0038 and 0041 both take their locks in a redemption's order: a
redemption spends its code in `authorization_codes`, then stores the refresh
token it buys. So a redemption in flight during the upgrade, on a node of either
version, waits for the runner instead of deadlocking with it.

### Migration 0041 reads `refresh_tokens` once more

Migration 0041 ([#627](https://github.com/qauth-labs/qauth/issues/627)) links
each refresh-token family to the authorization code that started it. It adds a
column that starts empty, so it rewrites no row, but its foreign key and index
each read the whole table while the runner holds the lock 0038 described. It
first locks `authorization_codes` against writes, then `refresh_tokens`, in the
order a redemption takes them, so it cannot deadlock with one. So minting a
code at `/oauth/authorize` or on the consent screen, redeeming one at
`/oauth/token` and a logout wait until the runner commits, on nodes of either
version. On the same virtual machine, against a `postgres:18-alpine` container
with 1,000,000 rows in `refresh_tokens` (531 MB), it took 1.3 s, and a token
insert waited for it. Upgrading from a release before 0038 runs 0038 and 0041
in the one transaction, so the two pauses add up.

The same release records each access token it issues from a code or a refresh
family in Redis, so that a replay can deny-list them. It sets those records'
lifetimes with `EXPIRE` and its `NX` and `GT` options, which need **Redis 7.0
or later**. The bundled Compose file runs Redis 7; check the version of a Redis
you run yourself.

### Migration 0042 holds sign-ins while it reads `authorization_codes`

Migration 0042 ([#549](https://github.com/qauth-labs/qauth/issues/549)) records
the browser session behind each authorization code. It adds a column that
starts empty, so it rewrites no row, but its foreign key and index each read
the whole of `authorization_codes`. It first locks `sessions` against writes,
then `authorization_codes`, in the order a code's mint and a session's
revocation take them, so it cannot deadlock with either. So a sign-in, a
sign-out, minting a code and redeeming one wait until the runner commits, on
nodes of either version. Codes live five minutes and the purge job deletes
expired ones, so the table is usually small and the pause short.

### Admin scopes and the admin audience need an admin grant

From this release the token endpoint issues a `qauth:admin:*` scope only to an
account that holds an admin grant reaching that scope's class, through a client
that lists the admin API's audience, and the admin audience only to an account
that holds an admin grant ([#510](https://github.com/qauth-labs/qauth/issues/510)).
A `client_credentials` token gets neither, and neither do the ID-JAG grants or a
delegated token from token exchange. Migration 0043 adds the empty
`admin_grants` and `admin_roles` tables. Their foreign keys briefly lock
`realms` and then `users` against writes (reads go on), so a realm or account
change waits for the runner's commit. No admin route ships in this release,
so nothing that works today stops working; before you use the admin API, give
each account that will use it a grant. During a rolling upgrade a node of the
previous release still issues those scopes without the check, which reaches no
route either.

### Disabled accounts get the time of migration 0044

Migration 0044 ([#748](https://github.com/qauth-labs/qauth/issues/748)) records
when each account was last disabled, so that enabling it again brings back none
of the sessions and tokens it held. An account that is disabled when the
migration runs gets the time of the migration; every other account starts with
none. Only disabled rows are written, but finding them reads the whole `users`
table while the runner holds the lock the new column takes, so on a large table
sign-ins wait for the runner's commit. Run it when no long transaction holds
`users`: the migration sets no `lock_timeout`, so its `ALTER TABLE` queues
behind any open transaction that read the table, and every sign-in and token
request that reads `users` waits behind it while it queues. During a rolling
upgrade a node of the previous release still accepts the old sessions and
access tokens of an account enabled again, and can start new refresh families
from its old sessions: enable an account that was disabled for a takeover only
after every node runs this release ([Accounts](/operate/accounts/)).

An account that was disabled and enabled again before the upgrade gets no
time, and keeps every session and token the previous release brought back
when it was enabled. For each account you enabled again after a takeover,
once every node runs this release, run `db:disable-user` and then
`db:disable-user --enable`: that records the time now and ends everything the
account holds ([Accounts from before the upgrade](/operate/accounts/#accounts-from-before-the-upgrade)).

### Realm policies move onto the realm row

From this release a realm's policies live on its row in Postgres, and the
environment only seeds a new realm
([ADR-019 Decision 10](/reference/records/adr/019-deployment-topology-and-trust-boundaries/),
[#516](https://github.com/qauth-labs/qauth/issues/516)): the token lifetimes,
the verified-account requirement, the password and brute-force policy, client
registration, the mail sender and the environment ceiling, the fields of
[Realm policies](/reference/realm-policies/). Migration 0046 adds three columns
to `realms` and writes no row, so every realm starts the upgrade with no
policies.

**The first boot fills them.** The default realm's boot step gives every realm
that has no policies the values of the environment the server runs with: each
key whose role is `realm-seed` on [Configuration](/operate/configuration/), or
the field's default where the key is unset. Two settings the row already held
are kept, because the server read them from the row before: the environment
ceiling (`max_environment_laxity`), and the dynamic registration allowlist when
it holds a scope (an empty one gets `DEFAULT_DYNAMIC_REGISTRATION_SCOPES`, as
`/oauth/register` used it). The token lifetime columns were never read, so they
take `ACCESS_TOKEN_LIFESPAN` and `REFRESH_TOKEN_LIFESPAN`. The fill is an
`UPDATE ... WHERE policies_version = 0` per realm: of nodes that start
together, the first one writes and the others find the realm filled. So give
every node the same environment for the first boot after the upgrade; the
first node to boot decides the stored values. The log says
`realm policies filled from the environment` for each realm it filled, and
warns for each value a realm's row kept that differs from the environment's
seed (`... kept its posture.maxEnvironmentLaxity from its row ...`), so a
ceiling or an allowlist that does not follow the environment is named once.

**Later changes of the environment change no realm.** Once a realm has its
policies, its row owns them: a seed key only seeds a realm created later. The
flows move to the stored values one area at a time. In this release these
come from the row:

- The token lifetimes
  ([#527](https://github.com/qauth-labs/qauth/issues/527)):
  `ACCESS_TOKEN_LIFESPAN`, `DEV_ACCESS_TOKEN_LIFESPAN` and
  `REFRESH_TOKEN_LIFESPAN` set the lifetimes of a realm only while it has no
  policies (one a node of the previous release created during a rolling
  upgrade, until a node of this release boots again).
- The verified-account gate, the lowest password score and the failed sign-in
  lockout ([#528](https://github.com/qauth-labs/qauth/issues/528)):
  `REQUIRE_VERIFIED_ACCOUNT`, `PASSWORD_MIN_SCORE` and the
  `FAILED_LOGIN_*` keys apply to a realm only while it has no policies, and
  each realm's own `accounts` and `password` policies apply once it has them
  (the `bruteForce` policies rule the
  [failure ladder](#the-realms-brute-force-settings-rule-the-failure-ladder) now). In particular, on a deployment that already ran this release,
  setting `REQUIRE_VERIFIED_ACCOUNT=false` no longer lets unverified accounts
  of the existing realms sign in; change the realm's stored policy instead.
- The mail transport and sender
  ([#529](https://github.com/qauth-labs/qauth/issues/529), see
  [Mail secrets move into the realm](#mail-secrets-move-into-the-realm)).
- Client registration
  ([#534](https://github.com/qauth-labs/qauth/issues/534)). `/oauth/register`
  and the clients API no longer write `DEFAULT_DYNAMIC_REGISTRATION_SCOPES`
  into a realm's list. A realm that has its policies is held to its own list,
  even an empty one; a realm with none yet, to the list its fill will hold,
  which the first boot stores. Whether a realm accepts an HTTPS URL as a
  `client_id`, its trust policy and its trusted domains are the realm's
  `registration.cimd` policy, which the authorization, consent and token
  endpoints and the realm's discovery documents read. `CIMD_ENABLED`,
  `CIMD_TRUST_POLICY` and `CIMD_TRUSTED_DOMAINS` seed a new realm only; the
  document cache, size and fetch timeout keys stay the deployment's.
- The environment ceiling, which the server read from the row before.

The verification link's lifetime and resend rule still read the environment.
Until an area has moved, the server still applies its keys to every realm, so
keep them set. At every boot the server names each seed key that is still set,
once:

- for a key whose policy the server reads from the row, a warning such as
  `DEFAULT_DYNAMIC_REGISTRATION_SCOPES only seeds new realms and is ignored`;
- for any other key, an info line that the stored policies ignore it, that
  the server still applies it to every realm until it reads that policy from
  the row, and that the stored value applies from then on.

For a key whose policy the server reads from the row, a second warning says
when the key is stricter than the stored value (`... is stricter than the
stored ...`), or, for a policy with no order such as `SMTP_HOST`, when it holds
another value (`... differs from the stored ...`): the stored value applies, so
store the key's value through the realm's policies if the realm should have it.
Nothing more is logged when they agree.

**A key changed after this upgrade never reaches the stored policies.** The
first boot stored the value each key had then. Change a key whose area has not
moved yet, and the server applies the new value while it reads the area from
the environment; the release that moves the area to the row applies the
stored value instead, whatever the key says by then. A key tightened in the
meantime, such as a lower `EMAIL_VERIFICATION_TOKEN_EXPIRY`, would loosen again
at that upgrade. So change the stored policy along with the key, not the key
alone. The token lifetimes, the sign-in policy and CIMD moved in the same
release as the policies themselves: a deployment that upgrades from 0.1 stores
those keys as they are at its first boot, and applies the stored values from
then on.

A realm's stored policies are changed with the admin API's realm policy
update, `realms.policies.update`
([#517](https://github.com/qauth-labs/qauth/issues/517)), on a process that
runs the admin listener. On a deployment without it, see
[Changing a realm's CIMD policy](/operate/docker/#changing-a-realms-cimd-policy).

**A value the policy schema refuses stops the boot.** The schema is stricter
than some keys were, so the server refuses to start, naming the key and never
its value, when a seed key holds one it refuses: a `CIMD_TRUSTED_DOMAINS` entry
that is a single label (`localhost`) or an IP address, an `EMAIL_FROM_NAME`
longer than 100 characters, a `DEFAULT_DYNAMIC_REGISTRATION_SCOPES` entry with a
character a scope cannot have. Correct the value and start the server again. A
value the fill keeps from a realm's row that the schema refuses, such as a
scope written into the allowlist by hand, stops the first boot too, naming the
realm and the field; a scope listed twice is kept once.

`SMTP_PASSWORD` and `RESEND_API_KEY` are never written to the row: they go to
the realm's secret store (see the next section). During a rolling upgrade a node of the
previous release reads none of the new columns and runs on the environment as
before. A realm such a node creates during the roll has no policies (counter 0)
until a node of this release boots again, since only the boot fills them, so
restart one node of this release once the roll is complete.

### Mail secrets move into the realm

From this release each realm sends its mail through its own transport and from
its own sender: `mail.provider`, `mail.fromAddress`, `mail.fromName` and
`mail.smtp.*` of its policies, read again for every mail
([#529](https://github.com/qauth-labs/qauth/issues/529)). The SMTP password and
the Resend API key are secrets: migration 0049 adds the `realm_secrets` table,
which holds each value encrypted with the realm's data-at-rest key and never
in the clear, and no response, log line, audit record or realm file shows one.
The realm's representation says only whether each is set (`passwordSet`,
`apiKeySet`).

**The first boot stores the environment's secret, once.** After the key boot
step, a node that holds the signer stores `SMTP_PASSWORD` (or
`RESEND_API_KEY`) of the environment in the default realm's secret store, and
records a key the environment does not set as unset, unless the realm's stored
transport needs it (`SMTP_PASSWORD` for `smtp`): that one stays unrecorded,
and the first boot whose environment sets it stores it. The log says
`realm secret seeded from the environment` at `info`. From then on the stored
value is used, and no later boot reads the key for that realm: each boot warns
`SMTP_PASSWORD only seeds the first realm's mail.smtp.password at its first
boot, and is ignored` while the key is still set. Remove both keys from the
environment once every node runs this release; until then a realm that a node
of the previous release created during the roll still sends with them.

**Other realms get the environment's secret where it is theirs.** The first
boot after the upgrade fills every realm's policies from the environment, the
mail transport included. Each realm whose stored transport is the
environment's and needs a secret it has no row for gets the environment's
value at that boot, or at the first later boot that can encrypt it (a realm
with no data-at-rest key yet is logged and tried again). Nothing is recorded
for a realm whose transport needs nothing.

**`SMTP_PASSWORD` goes only to its own server.** No realm whose stored
`mail.smtp.host`, `port` or `user` differs from `SMTP_HOST`, `SMTP_PORT` and
`SMTP_USER` is given `SMTP_PASSWORD`: the boot logs
`SMTP_PASSWORD is not stored in the realm "..."` as an error instead. Point the
environment at the realm's server, or set the realm's password through a policy
update. For the same reason a policy update that selects `smtp`, or changes
`mail.smtp.host`, `port` or `secure`, must give `mail.smtp.password` again.

**A mail transport that lacks a setting no longer stops the boot.**
`EMAIL_PROVIDER=smtp` without `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER` or
`SMTP_PASSWORD`, or `resend` without `RESEND_API_KEY`, used to refuse to start.
Now the realm's policy update refuses such a transport (422
`unprocessable_content`, with one JSON Pointer per refused field), the boot warns
for each setting or secret the default realm's stored transport lacks
(`the realm "master" cannot send mail: its mail.smtp.host is required ...`), and
a mail through it fails, logging the missing path.

**SMTP needs TLS and a public host (breaking).** A realm's smtp transport now
requires STARTTLS when `mail.smtp.secure` is off, checks the server certificate
against the host name, and connects only to a public address its host resolves
to: never `localhost`, a private, loopback, link-local or unique-local address,
or a cloud metadata address. A policy update that names `localhost` or such an
IP address as `mail.smtp.host` is refused. Only the operator can relax this,
for every realm, with two keys no realm policy can change:

- `SMTP_ALLOW_PLAINTEXT=true` lets a transport send without STARTTLS;
- `SMTP_ALLOWED_HOSTS` lists the hosts (names or IP addresses, comma-separated)
  a realm may name and reach although they are not public. A cloud metadata
  address stays refused.

A deployment that sends through a local plaintext relay, such as Mailpit on
`localhost:1025` or a relay container on a private Docker network, sets both
before it upgrades, for example `SMTP_ALLOW_PLAINTEXT=true` and
`SMTP_ALLOWED_HOSTS=localhost`; otherwise its mail fails, and the log names the
refused host. The boot logs an error for every realm whose stored SMTP host is
`localhost`, a non-public IP address not in `SMTP_ALLOWED_HOSTS` or a cloud
metadata address, or a listed relay that starts in the clear
(`mail.smtp.secure` false) while `SMTP_ALLOW_PLAINTEXT` is off
(`the realm "master" cannot send mail: its mail.smtp.host localhost is
localhost or a non-public address, which needs localhost in SMTP_ALLOWED_HOSTS
...`), and serves on. It resolves no host name: a name that resolves to a
private address is named when a mail connects to it.

**The `From` header carries the sender name.** Mail is now sent from
`EMAIL_FROM_NAME <EMAIL_FROM_ADDRESS>` as the realm stores them (`QAuth
<no-reply@example.com>` by default), where it used to carry the address alone.

The admin API's realm policy update, `realms.policies.update`
([#517](https://github.com/qauth-labs/qauth/issues/517)), changes a realm's mail
transport, sender and password; the environment keys no longer do. It takes
the password only sealed with `secrets.seal`, and with an approval. On a
deployment that runs no admin listener, replace a leaked or rotated
`SMTP_PASSWORD` or `RESEND_API_KEY` of the default realm by setting the new
value in the environment, deleting the realm's row for it, and restarting
every node:

```sql
DELETE FROM realm_secrets
 WHERE name = 'mail.smtp.password' -- or 'mail.resend.apiKey'
   AND realm_id = (SELECT id FROM realms WHERE name = 'master'); -- DEFAULT_REALM_NAME
```

The next boot of a node that holds the signer stores the new value, as at the
first boot. Restart every node, not one: a running node keeps the transport it
built for the realm until the realm's policies change, and deleting the row
changes none of them.

### Redirect URIs the consent screen cannot show

From this release the consent screen always says where the authorization code
goes, by the host of the redirect URI, "this device" for a loopback address,
or the app's own scheme
([#593](https://github.com/qauth-labs/qauth/issues/593)). Every registration
path refuses a redirect URI it cannot show: a host that is not a DNS name of
valid labels (an underscore, an empty label, a label with a hyphen at either
end), an IPv6 address that is not loopback, or a scheme longer than 64
characters. A client stored before the upgrade with such a URI breaks:

- **A CIMD client** whose document lists one no longer resolves once the
  server fetches its document again: the consent screen refuses it, and so does
  the token endpoint, where its next refresh answers `invalid_client`. Its
  owner changes the document; nothing on the server side fixes it.
- **A seed manifest** that names one is refused whole, so running
  `db:seed-oauth-clients` again changes no client until the URI is fixed or
  removed from the manifest.
- **A client registered dynamically, through `/api/clients` or by the
  manifest** keeps working for a user whose stored consent covers the
  request, but the consent screen answers a new user, or one whose request
  needs the screen, with `invalid_request` (400).

Before you upgrade, list the clients that break with the new release's
listing command ([#914](https://github.com/qauth-labs/qauth/issues/914)). It
applies the rule the consent screen applies, so it finds every such URI, and it
reads no column newer than migration 0023, so it runs against the 0.1 database
before the migration runner does. Run it from a checkout of the new release:

```bash
DATABASE_URL=postgresql://qauth:pw@db:5432/qauth \
  pnpm nx run infra-db:db:list-unshowable-redirect-uris
```

It lists the clients per realm (`-- --realm=<realm name>` for one realm), each
with the URIs the screen cannot show, why, and who can replace them. It exits
`0` when there are none and `1` when it lists any; Nx reports every other
failure as `1` too, so a script that must tell them apart runs
`pnpm --dir libs/infra/db exec tsx src/scripts/list-unshowable-redirect-uris.ts`,
which exits `2` on a usage error and `3` when it could not run. After the
upgrade, every boot of a node that serves the consent screen (the `web` role)
also names such clients in a `warn` line (`the client "…" of the realm "…"
has a redirect URI the consent screen cannot show …`), up to 20 of them, and
says when there are more.

Replace each URI with one the client can receive its code on, through the
client's own registration path, the seed manifest or, for a CIMD client, its
document, as the listing says for each client.

### Redirect URIs whose query carries a response parameter

From this release every registration path also refuses a redirect URI whose
query carries a parameter of the authorization response: `code`, `state`,
`iss`, `error`, `error_description` or `error_uri`
([#929](https://github.com/qauth-labs/qauth/issues/929)). OAuth 2.1 forbids
it: the server adds those parameters to the redirect URI's query, so the
response would carry one twice, or a registered `error` beside its `code`, and
the client could read either. Dynamic registration and `/api/clients` answer
such a URI with `invalid_redirect_uri`, and the admin API refuses it too. The
rule is a redirect URI's only: a post-logout redirect URI may still carry such
a parameter. A client stored before the upgrade with such a redirect URI:

- **A CIMD client** whose document lists one no longer resolves once the
  server fetches its document again, as for a URI the consent screen cannot
  show. Its owner changes the document.
- **A seed manifest** that names one is refused whole, and so is a
  `SYSTEM_CLIENT_REDIRECT_URI` that carries one.
- **Any other client** keeps working, its response as ambiguous as before.

The listing command of the previous section lists these clients too, each URI
with the reason `its query carries a parameter of the authorization response`,
and the boot names them in a `warn` line (`the client "…" of the realm "…" has
a redirect URI whose query carries an authorization response parameter …`).
Run it before you upgrade, and replace each URI as it says for its client. A
client that kept a fixed value in its redirect URI's query, such as
`?state=…`, keeps it on its own side instead: it sends a new `state` with each
authorization request and gets it back in the response.

### Migration 0047 can meet a client registration in a deadlock

Migration 0047 ([#593](https://github.com/qauth-labs/qauth/issues/593)) adds
`oauth_clients.verified_domain`. The runner applies every pending migration in
one transaction, so when 0046 is in the same run it already holds `realms`
(0046 changes that table) when 0047 locks `oauth_clients`. A node of the
previous release that stores a new client at that moment (dynamic
registration, a CIMD client resolved for the first time, `/api/clients`, the
seeder) takes the two tables in the other order: `oauth_clients` for its
insert, then `realms` for the foreign key check. Postgres then aborts one of
the two with `deadlock detected`. If it aborts the client's request, that one
request fails and the client registers again. If it aborts the runner, the
whole run rolls back, nothing is half-applied, and the runner exits with an
error: run it again. A lock taken at the start of 0047 would not change the
order, since `realms` is held by then. To avoid the retry, run the migration
runner when no client is being registered, such as before the first node of
the new release starts and with open registration quiet.

### The operator provisions the system client

From this release the auth server no longer creates the developer portal's
system client as a secret-based client
([#631](https://github.com/qauth-labs/qauth/issues/631),
[ADR-017](/reference/records/adr/017-first-party-login/) phase F0). The operator
provisions it: a `private_key_jwt` client with the portal's public keys, the
first-party profile `web_redirect` and the portal's callback. Give the
migration runner `SYSTEM_CLIENT_REDIRECT_URI` and one of
`SYSTEM_CLIENT_JWKS_URI` and `SYSTEM_CLIENT_JWKS`, with the auth server's
`SYSTEM_CLIENT_ID` and `DEFAULT_REALM_NAME`, and the run that applies the
migrations provisions it too (see
[The system client](/operate/docker/#the-system-client)). The seed manifest's
`system_client` section does the same. The profile also waives the consent
screen
([#633](https://github.com/qauth-labs/qauth/issues/633), ADR-017 Decision 9):
once provisioned, the system client is issued codes at `/oauth/authorize`
without it, unless a request asks for a dangerous scope or `prompt=consent`,
and each such code is recorded as a
[`consent.administrative`](/reference/events/#consentadministrative-v1-rc0)
event.

Nothing breaks if you do not, yet. An existing system client row is kept as
it is, except that a row without the developer API's audience is given it
(see [the developer portal's token](#the-developer-portals-token-moves-to-the-developer-apis-audience)),
and the portal's sign-in keeps working through it; a realm that has none gets a
placeholder that holds no secret and no key, with that audience. The portal's
move to the redirect flow needs the provisioned row.

Migration 0048 adds `oauth_clients.first_party_profile`,
`first_party_policy` and `first_party_reason`, nullable with no default, and
six CHECKs that every existing row passes. The previous release keeps
creating and updating clients on the new schema.

Remove a client's first-party profile only after every node runs this
release. The removal revokes the client's refresh tokens under a lock that a
token write of this release waits for; a node of the previous release does not
take it, so a refresh token it commits while the profile is removed survives
the removal.

### The delivery role reads `realms.issuer`

From this release the [SSF transmitter](/operate/ssf-transmitter/) names a user
in its SETs under the realm's issuer, so the delivery role reads
`realms.issuer` ([#540](https://github.com/qauth-labs/qauth/issues/540)). A
deployment whose delivery role connects as the server's own database user needs
nothing, nor does one whose migration runner grants the roles' users
([below](#each-role-can-connect-as-a-database-user-of-its-own)). One that runs
it as a database user of its own, with the grants of
`eventDeliveryGrantStatements` from `@qauth-labs/infra-db` applied by hand,
gives that user the new column before the new version starts, by applying those
statements again or with the one statement they add:

```sql
GRANT SELECT ("issuer") ON TABLE "realms" TO <delivery_role>;
```

Nothing checks the grants at boot. Without this one, every SSF delivery
attempt fails with `permission denied for table realms` and is retried until
its attempts run out; the delivery role logs `a delivery route threw`.

### Each role can connect as a database user of its own

A split deployment can now give each service role a Postgres user with only
the grants it needs
([#498](https://github.com/qauth-labs/qauth/issues/498); ADR-019 Decisions 8
and 9). Nothing changes until you name the users: with no `DB_USER_*` variable
set, every role connects as the one user, which owns the tables, as before. To
split them, create the users, name them to the migration runner and give each
role's processes their own `DATABASE_URL`, as
[Topology](/operate/topology/#one-user-per-role) shows. Every runner run then
applies the grants after its migrations, so a later release that adds a table
needs no step of yours.

Migration 0055 adds `ssf_subject_events_pending`, a `SECURITY DEFINER` function
the SSF subject sweep calls instead of reading `events`, so the `api` role's
user holds no `SELECT` on the event store. `EXECUTE` on it is revoked from
`PUBLIC`; the grants give it to `api`. The previous release keeps running on
the new schema: it does not call the function.

A process whose only role is `delivery` no longer runs the default realm's boot
step, which creates and updates the realm row; its user may not write
`realms`. A process of any other role runs it, as before.

### Keep a relying party's `client_credentials` to the scopes it needs

A `client_credentials` token names no user, and until this release the grant
issued any scope of a client's `scopes`. So a relying party given the grant to
manage its [SSF stream](/operate/ssf-transmitter/#register-a-receiver) could
also get a token without a user for each scope its users grant it
([#891](https://github.com/qauth-labs/qauth/issues/891)). Migration 0051 adds
`oauth_clients.client_credentials_scopes`, nullable with no default and a CHECK
every existing row passes: the scopes that grant may issue, out of `scopes`.
NULL, every existing client's value, keeps the grant as it was, and the
previous release keeps creating and updating clients on the new schema.
From 0.2.3, a CIMD client is the exception
([#956](https://github.com/qauth-labs/qauth/issues/956)): without a list, the
grant issues it no token, and its `cimd_clients` entry in the seed manifest
sets the list
([Tokens a CIMD client gets as itself](/operate/docker/#tokens-a-cimd-client-gets-as-itself)).

After the upgrade, give every client that signs users in and holds
`client_credentials` the list, an SSF receiver's `["ssf:stream"]`, in its seed
manifest entry, and set it on the stored row (the seeder writes an existing
client only with `--rotate`, which also issues a new secret). A later
`--rotate` refuses an entry without the list for a client that has one, so the
manifest and the row stay in step.

The list takes effect on a node once that node runs this release. Until every
node does, a node of the previous release, which does not read the column,
still issues every scope of `scopes` on `client_credentials`. Setting the list
during the roll does no harm: such a node's writes to the client, a `--rotate`
of its seeder included, do not name the column and leave the list as it is.

Rolling back to an earlier release without restoring the backup lifts every
list, because its token endpoint ignores the column. The column and its values
are kept, and the lists apply again once the nodes run this release again;
restoring the backup from before the upgrade removes them with the column.

### New passwords meet one password policy

From this release `POST /auth/register` checks a new password against the
realm's password policy
([#634](https://github.com/qauth-labs/qauth/issues/634), ADR-017 Decision 8):
at least `password.minLength` characters after NFC normalisation, 15 by
default; not a common word or password, nor the address or the service's or
realm's name, as a whole; and a zxcvbn score of at least `password.minScore`.
A refused password answers `422` `weak_password` with its `reasons`. Existing
passwords keep working and are not checked again.

`password.minLength` is a new field of the realm policies. The first node of
this release to boot gives every realm that lacks it the seed
`PASSWORD_MIN_LENGTH` (15 when unset), as for any field a release adds. A
value below 8 refuses the boot; a value below 15 boots with a warning naming
`PASSWORD_MIN_LENGTH`, since NIST SP 800-63B-4 allows a shorter minimum only
for a password used within multi-factor authentication.

A password set from this release is hashed in Unicode NFC, and its credential
records `password_normalization: "nfc"` in `credential_data`. During a rolling
upgrade a node of the previous release ignores that member: it verifies the
password as typed. For a password typed already in NFC, which is what keyboards
and input methods produce for nearly all text, that is the same password. A
user whose new password contains a character typed in a decomposed form (an
`e` followed by a combining accent, for example) may be refused by a node of
the previous release until every node runs this release, and after a rollback.
A node of the previous release also still registers passwords under the old
rule (the score floor only) while it runs.

### Passwords on a breach list

From this release a realm can check passwords against a breach list
([#635](https://github.com/qauth-labs/qauth/issues/635), ADR-020 §3). The new
realm policy `password.breachListSource` is `off` in every realm after the
upgrade (the first node of this release gives every realm the seed
`PASSWORD_BREACH_LIST_SOURCE`, `off` when unset), so nothing changes until an
operator turns it on. Set `BREACHED_PASSWORD_LIST_PATH` (a file of SHA-1
digests, 40 hex characters a line, with an optional `:count`, at most
5,000,000 of them) for `local`, or
`BREACHED_PASSWORD_RANGE_URL` (an `https` URL whose path ends with `/`, such
as `https://api.pwnedpasswords.com/range/`) for `k_anonymity`; a private
mirror needs an `EGRESS_ALLOWLIST_PATH` entry naming the realms that use it.
Each node loads the local list at boot and again within 30 seconds of the file
changing (a new modification time, size or inode, so a file renamed into place
counts); a reload that fails keeps the list it had. A longer list does not load:
keep a corpus's most common passwords, not the whole corpus, and give each node
about 20 bytes a digest of memory, three times that while a reload builds the
next list. A realm that names a source the
deployment did not set up gets a failed check on every password, which lets
the sign-in through and is counted and recorded: watch
`qauth_breached_password_checks_total{result="failed"}` after turning a
source on.

Once a realm checks, `POST /auth/register` refuses a password on the list.
At sign-in the list is checked, and a new password asked for, only in the
Interaction API: a user whose password is on the list is asked for a new one at
their next sign-in, after a code mailed to their address (or their second
factor). `POST /auth/login` checks neither the list nor a pending update. Before
0.4.0 a sign-in ran in the Interaction API only with `INTERACTION_UI_ENABLED`
on ([below](#the-ceremony-app-is-the-only-sign-in-and-the-auth-server-serves-nothing-under-ui)).

Migration 0059 adds the `user_required_actions` table, which holds the
`update_password` action the admin API and the account's "this wasn't me" will
ask for (no route writes it yet). During a rolling upgrade a node of the
previous release neither checks the list nor reads that table, and cannot read
a sign-in that a node of this release has marked for a password update: that
sign-in starts again on the older node and completes as before.

A deployment whose migration runner grants the roles' database users
([above](#each-role-can-connect-as-a-database-user-of-its-own)), or whose roles
connect as the one user that owns the tables, needs nothing. One that applies
the grants of each role's user by hand gives them the new table before the new
version starts, by applying the statements of `databaseUserGrantStatements`
from `@qauth-labs/infra-db` again or with the ones they add:

```sql
GRANT SELECT, INSERT, DELETE ON TABLE "user_required_actions" TO <web_role>;
GRANT SELECT, INSERT ON TABLE "user_required_actions" TO <api_role>, <admin_role>;
```

Nothing checks the grants at boot. Without the `web` one, every password
sign-in through the Interaction API is refused as unavailable, with
`permission denied for table user_required_actions` in the log.

### Password reset and the session epoch

The Interaction API's password step offers
the owner's password reset
([#642](https://github.com/qauth-labs/qauth/issues/642)). Migration 0062 adds
the `user_session_epochs` table: one row per user, written by the reset in the
transaction that replaces the password. Every browser session created before a
user's last reset, or within a second after it (the margin for the clocks of
two nodes), is ended at its next use. The auth server caches each user's
epoch in Redis for up to 60 seconds; Postgres stays the source of truth, and a
reset overwrites the cached value at once. The migration adds one table and
changes no row of another, so a node of the previous release keeps working on
the new schema during a rolling upgrade: it neither reads nor writes the table,
and so does not end a session a reset made older until it reaches a node of
this release.

A deployment whose migration runner grants the roles' database users, or whose
roles connect as the one user that owns the tables, needs nothing. One that
applies the grants by hand gives the `web` role's user the new table before the
new version starts:

```sql
GRANT SELECT, INSERT, UPDATE ON TABLE "user_session_epochs" TO <web_role>;
```

Without it, every request that reads a browser session (the authorization
endpoint among them) and every Interaction API sign-in fails, with
`permission denied for table user_session_epochs` in the log.

### Tokens record how the user signed in

From this release the ID token and the access token of a browser sign-in carry
`amr` and `auth_time`, and every refresh keeps both
([#662](https://github.com/qauth-labs/qauth/issues/662)). Migration 0065 adds
three empty columns for them: `authorization_codes.amr`,
`refresh_tokens.auth_time` and `refresh_tokens.amr`. It rewrites no row and
reads neither table: its CHECKs are added `NOT VALID`, because every existing
row is empty in the new columns. It first locks `authorization_codes` and then
`refresh_tokens`, in a redemption's order, so minting a code, redeeming one and
a refresh wait until the runner commits, which takes moments. The migration
sets no `lock_timeout`: run it when no long transaction holds either table.

Tokens issued from what existed before the upgrade carry less, until the user
signs in again:

- A browser session from before the upgrade gives its codes `auth_time` but no
  `amr`.
- A refresh family from before the upgrade, and one a node of the previous
  release refreshes during a rolling upgrade, gives its access tokens neither
  claim.

Both fail closed: a resource server that asks for a recent sign-in, or for a
given method, sends the user to sign in again.

### The account API reads sign-in methods and changes passwords

The account API serves `GET /account/v1-rc.1/sign-in-methods` and
`POST /account/v1-rc.1/password/change`
([#1107](https://github.com/qauth-labs/qauth/issues/1107)) on the `api` role.
The read counts the account's unused recovery codes, and the change clears the
account's `update_password` action, as the account API's change does,
so the `api` role's database user gets two grants more. A deployment whose
migration runner grants the roles' database users
([above](#each-role-can-connect-as-a-database-user-of-its-own)), or whose roles
connect as the one user that owns the tables, needs nothing. One that applies
the grants by hand applies the statements of `databaseUserGrantStatements`
from `@qauth-labs/infra-db` again, or these, before the new version starts:

```sql
GRANT SELECT ON TABLE "user_recovery_codes" TO <api_role>;
GRANT DELETE ON TABLE "user_required_actions" TO <api_role>;
```

Nothing checks the grants at boot. Without the first the read answers `500`,
and without the second the change does, with `permission denied` for the table
in the log; the change then writes nothing.

A password set from 0.2.4 on records when it was set, in its credential's
`password_set_at`, which the read answers as `changedAt`. For a password set
before, the time was never recorded, and the read answers `null` until the
password is next set. During a rolling upgrade a node of the previous release
that changes or resets a password set on a node of 0.2.4 leaves that
time behind, so `changedAt` names the earlier time until the password is set
again.

### The account API manages passkeys

The account API serves the passkeys of an account (list, read, rename and
remove, [#1108](https://github.com/qauth-labs/qauth/issues/1108)) on the `api`
role. A removal deletes the passkey's credential, and the removal of one still
new also deletes the account's recovery codes, as the account API's
removal does on `web`. Neither role's database user could delete a credential
until now, so the hosted page's removals and the account API's upstream unlink
failed under per-role database users too. A deployment whose migration runner
grants the roles' database users
([above](#each-role-can-connect-as-a-database-user-of-its-own)), or whose roles
connect as the one user that owns the tables, needs nothing. One that applies
the grants by hand applies the statements of `databaseUserGrantStatements`
from `@qauth-labs/infra-db` again, or these, before the new version starts:

```sql
GRANT DELETE ON TABLE "user_credentials" TO <api_role>;
GRANT DELETE ON TABLE "user_credentials" TO <web_role>;
GRANT DELETE ON TABLE "user_recovery_codes" TO <api_role>;
```

Nothing checks the grants at boot. Without them a removal answers `500`, with
`permission denied` for the table in the log, and changes nothing.

### The account API manages the authenticator app and the recovery codes

The account API enrols and removes an account's authenticator app and reads
and regenerates its recovery codes
([#1109](https://github.com/qauth-labs/qauth/issues/1109)) on the `api` role.
A regeneration, and the first set an enrolment issues, write a new set and
mark it confirmed, so the `api` role's database user now needs `INSERT` and
`UPDATE` on `user_recovery_codes` beside the `SELECT` and `DELETE` it had. A
deployment whose migration runner grants the roles' database users
([above](#each-role-can-connect-as-a-database-user-of-its-own)), or whose roles
connect as the one user that owns the tables, needs nothing. One that applies
the grants by hand applies the statements of `databaseUserGrantStatements`
from `@qauth-labs/infra-db` again, or this, before the new version starts:

```sql
GRANT INSERT, UPDATE ON TABLE "user_recovery_codes" TO <api_role>;
```

Nothing checks the grant at boot. Without it a regeneration, or an enrolment's
first set, answers `500` or binds the app without a set, with
`permission denied` for the table in the log.

### Credential changes call migration 0074's function

A realm can now make a second admin's approval mandatory
([#521](https://github.com/qauth-labs/qauth/issues/521)). The rule refuses an
approver whose credentials, identifier or contact address changed in the 7
days before the request, so every such change, on any account, calls
`admin_grants_record_security_change`, the function migration 0074 adds, in
the change's own transaction: a password changed or reset, a credential added
or removed, new recovery codes, an upstream account linked or unlinked, a
wallet linked. The function moves the time on the account's admin grants, and
nothing for an account that administers nothing.

`EXECUTE` on it is revoked from `PUBLIC`; the grants give it to `web`, `api`
and `admin`. A deployment whose migration runner grants the roles' database
users ([above](#each-role-can-connect-as-a-database-user-of-its-own)), or
whose roles connect as the one user that owns the tables, needs nothing. One
that applies the grants by hand applies the statements of
`databaseUserGrantStatements` from `@qauth-labs/infra-db` again, or these,
before the new version starts:

```sql
GRANT EXECUTE ON FUNCTION "admin_grants_record_security_change"(uuid, uuid) TO <web_role>;
GRANT EXECUTE ON FUNCTION "admin_grants_record_security_change"(uuid, uuid) TO <api_role>;
GRANT EXECUTE ON FUNCTION "admin_grants_record_security_change"(uuid, uuid) TO <admin_role>;
```

Nothing checks the grant at boot. Without it each of those changes fails,
with `permission denied` for the function in the log, and writes nothing.
During a rolling upgrade, a change that a node of the previous release makes
moves no grant's time.

### Keys rotate on a schedule

The `key-rotation` job
([#542](https://github.com/qauth-labs/qauth/issues/542)) runs every hour on
the nodes of the `signer` role, from the first start of 0.2.5 on. It rotates
each realm's token signing, event signing, cookie, data-at-rest, OID4VP
response and agent wrapping keys on the windows
[Keys](/operate/keys/#the-scheduled-rotation) describes: by default it
publishes the `next` key once the active key has served 83 days, and switches
to it on day 90. A key that has already served 83 days gets its `next` key at
the first run, and the switch follows the whole window later. A relying party
that reads the realm's JWKS by `kid` follows the switch; one that pinned a key
stops verifying the new tokens. A key variable such as `JWT_PRIVATE_KEY` that
still holds a key the job has retired changes nothing, and each boot warns
about it; remove the key variables once the store holds the keys.

The job writes the events of its steps (`key.next_created`, `key.rotated`),
so the `signer` role's database user gets grants on the event store. A
deployment whose runner grants the users, or whose roles share the owner,
needs nothing. One that applies the grants by hand applies, before the new
version starts:

```sql
GRANT INSERT ON TABLE "events" TO <signer_role>;
GRANT EXECUTE ON FUNCTION "events_admin_chain_head"(uuid), "events_own_row"(uuid), "events_oldest_unread_time"() TO <signer_role>;
```

Without them each step fails and is logged, the next run retries it, and the
keys do not rotate.

### The ceremony app's error page fills once from `CEREMONY_APP_ERROR_PAGE`

0.2.4 added the realm policy `ceremonyApp.errorPage` with no environment key,
so every realm it booted stores `null`. 0.2.5 adds the key
`CEREMONY_APP_ERROR_PAGE` ([#1118](https://github.com/qauth-labs/qauth/issues/1118))
and steps the realm policy schema version to `1-rc.2`. The first boot of 0.2.5
stores every realm's policies under `1-rc.2`, and a realm whose error page is
`null` takes the key's value when the key is set, once; a stored path is kept.
From then on the realm row owns the policy, as every other one, and a later
change of the key changes no realm.

- **A deliberate `null` is filled too.** A realm whose `null` an admin set
  through the admin API takes the key's value like any other. If that realm
  should keep the auth server's own pages, leave the key unset for the first
  boot, or set the policy back to `null` afterwards.
- **Give every node the same value for the first boot.** Of nodes that start
  together, the first to boot writes the realm; the others find it done.
- **During a rolling upgrade**, a 0.2.4 node reads the filled page, as it
  reads any document of a later schema version, and refuses to write the
  policies, so a policy update it serves fails until the node is replaced. A
  realm a 0.2.4 node creates stores `null` under `1-rc.1`: 0.2.5 nodes read it
  as the key's page, and the next 0.2.5 boot stores it so.

### Sign-up and reset sessions need migration 0075's table

A sign-up or a password reset that finishes an authorization request now
leaves a logout-only session, so the app's ID token carries a `sid` that
back-channel logout can name
([#1144](https://github.com/qauth-labs/qauth/issues/1144)). Migration 0075
adds `sessions.kind` (`browser` by default, its CHECK added `NOT VALID`) and
the `session_refresh_families` table, which links such a session to the refresh
families its code started. It rewrites no row and reads no table; it locks
`sessions` for a catalog change only, which takes moments. A node of the
previous release keeps writing sessions during a rolling upgrade: they get the
`browser` default.

A deployment whose migration runner grants the roles' database users
([above](#each-role-can-connect-as-a-database-user-of-its-own)), or whose roles
connect as the one user that owns the tables, needs nothing. One that applies
the grants by hand applies the statements of `databaseUserGrantStatements`
from `@qauth-labs/infra-db` again, or these, before the new version starts:

```sql
GRANT SELECT, INSERT ON TABLE "session_refresh_families" TO <api_role>;
GRANT SELECT ON TABLE "session_refresh_families" TO <web_role>;
```

Without them every authorization-code exchange fails on the `api` role, with
`permission denied for table session_refresh_families` in the log: the
exchange that starts a refresh family writes its link in the same statement,
whatever the session's kind.

### The kid denylist needs migration 0076's table

Emergency key retirement keeps a per-realm denylist of retired key ids that
every node reads ([#551](https://github.com/qauth-labs/qauth/issues/551)).
Migration 0076 adds its table, `realm_key_denylist`, empty; it rewrites and
locks no existing table.

A deployment whose migration runner grants the roles' database users, or whose
roles connect as the one user that owns the tables, needs nothing. One that
applies the grants by hand gives every role's user the new table before the new
version starts:

```sql
GRANT SELECT ON TABLE "realm_key_denylist" TO <web_role>, <api_role>, <admin_role>, <delivery_role>;
GRANT SELECT, INSERT ON TABLE "realm_key_denylist" TO <signer_role>;
```

Without them a node cannot read the denylist, and it fails closed: it refuses
every token it verifies, at once after it boots (its copy was never read), or
30 seconds after its last good read. The deployment stops accepting tokens.

### Every node registers in the node list

From this release on, a node compares its deployment-wide settings with every
running node's at boot ([#499](https://github.com/qauth-labs/qauth/issues/499)):
[Settings every node shares](/operate/service-roles/#settings-every-node-shares)
says which keys and how. Give every node of the new release the same value of
those keys: a node whose values differ from a running node of its release
refuses to boot and names the keys. Nodes of the previous release write no
row, so during the rolling upgrade the new nodes compare only with each other.

Migration 0077 adds the `deployment_nodes` table and four `SECURITY DEFINER`
functions that read and write it; no role's database user holds a grant on
the table. `EXECUTE` on the functions is revoked from `PUBLIC`; the grants give
it to every role. A deployment whose migration runner grants the roles'
database users
([above](#each-role-can-connect-as-a-database-user-of-its-own)), or whose
roles connect as the one user that owns the tables, needs nothing. One that
applies the grants by hand applies, for each role's user, before the new
version starts:

```sql
GRANT EXECUTE ON FUNCTION "deployment_nodes_live"(bigint), "deployment_nodes_register"(uuid, text[], text, text, jsonb, bigint), "deployment_nodes_heartbeat"(uuid, text[], text, text, jsonb, bigint), "deployment_nodes_remove"(uuid) TO <role>;
```

Without them a node of the new release does not start: its boot fails with
`permission denied` for the function.

### Service accounts, and the admin audience needs `private_key_jwt`

This release adds service accounts for the admin API
([#522](https://github.com/qauth-labs/qauth/issues/522),
[Service accounts](/operate/service-accounts/)) and, with them, one rule for
every client: **the admin API's audience, and an admin scope, are issued only
to a client that authenticates with `private_key_jwt`**, on every grant.

- **A client that gets admin tokens with a secret or as a public client stops
  getting them.** Its token request for the admin audience answers
  `invalid_target`, with the event reason
  `admin_audience_requires_private_key_jwt`; its admin scopes are withheld;
  the authorization endpoint refuses the admin audience as a `resource`.
  Before you upgrade, give such a client `token_endpoint_auth_method:
  private_key_jwt` and its public keys (`jwks` or `jwks_uri`) in the seed
  manifest, and switch the application to sign client assertions. The seed
  manifest now refuses a `clients` entry that lists the admin audience with
  another method, and a `--rotate` entry for a service account's client.
- **A static developer API key of a client that lists the admin audience
  stops authenticating.** None is minted for such a client any more.
- **Migration 0078 adds the empty `service_accounts` table and the column
  `users.is_service_account`.** The column's constant default rewrites no
  row, but adding it takes a brief exclusive lock on `users`, and the new
  foreign keys briefly lock `realms`, `users` and `oauth_clients` against
  writes, so a sign-in, a sign-up or a client registration waits for the
  runner's commit. A trigger keeps the column as it was written, and
  `service_accounts_end_tokens(uuid, uuid)` ends a service account's tokens
  when the admin API suspends its client. A client a service account binds can
  no longer be deleted.
- **`web`, `api` and `admin` read the table.** The token endpoint reads it for
  every `client_credentials` request, the admin API for every call. A
  deployment whose migration runner grants the roles' database users
  ([above](#each-role-can-connect-as-a-database-user-of-its-own)), or whose
  roles connect as the one user that owns the tables, needs nothing. One that
  applies the grants by hand applies, before the new version starts:

  ```sql
  GRANT SELECT ON TABLE "service_accounts" TO <web_role>, <api_role>, <admin_role>;
  GRANT EXECUTE ON FUNCTION "service_accounts_end_tokens"(uuid, uuid) TO <admin_role>;
  ```

  Without them every `client_credentials` request and every admin call fails
  with `permission denied`, and so does every suspension of a client through
  the admin API's `clients.disable`.

- **During a rolling upgrade**, a node of the previous release still issues
  the admin audience to a client with a secret, and knows no service account:
  it issues a service account's client no admin token, and an admin node of
  that release would take a service account's token as a person's. Replace
  the `admin` nodes before you create the first service account.

### The break-glass CLI and migration 0079

This release adds the break-glass CLI
([#602](https://github.com/qauth-labs/qauth/issues/602),
[Break-glass](/operate/break-glass/)), which enrols an admin and retires a
key in an emergency from the host that holds the database credentials and
the KEK.

- **Migration 0079 adds the empty `admin_enrolments` table**, which holds the
  hash of each enrolment token. Its foreign keys briefly lock `realms` and
  `users` against writes, so a sign-up waits for the runner's commit. No
  service role holds a grant on it: only the CLI writes it, as the table
  owner. A deployment that applies the grants by hand applies nothing for it.
- **Run the CLI once every node runs this release.** A node of the previous
  release does not know the new `admin.break_glass_used` event, which every
  run writes.
- **SSF receivers see a new event type.** The transmitter's configuration
  lists `urn:qauth:secevent:break-glass-used:v1-rc.0` in `events_supported`,
  before `key-emergency-retired`.

### An admin deletes accounts through migration 0080's functions

The admin API's `users.delete`
([#681](https://github.com/qauth-labs/qauth/issues/681),
[Accounts](/operate/accounts/#delete-an-account)) deletes an account at once
and ends its sessions first. Migration 0080 only creates two functions,
`users_lock_for_deletion` and `users_delete_account`: it rewrites no row and
takes no lock a request waits for. No role deletes an account through a table
grant; `admin` locks and deletes one through these functions alone, and ends
its sessions as every session revocation does, so it now reads and revokes
`sessions`, deletes `session_clients` and spends `authorization_codes`.

`EXECUTE` on the functions is revoked from `PUBLIC`. A deployment whose
migration runner grants the roles' database users
([above](#each-role-can-connect-as-a-database-user-of-its-own)), or whose
roles connect as the one user that owns the tables, needs nothing. One that
applies the grants by hand applies, before the new version starts:

```sql
GRANT SELECT, UPDATE ON TABLE "sessions" TO <admin_role>;
GRANT SELECT, DELETE ON TABLE "session_clients" TO <admin_role>;
GRANT SELECT, UPDATE ON TABLE "authorization_codes" TO <admin_role>;
GRANT EXECUTE ON FUNCTION "users_lock_for_deletion"(uuid, uuid) TO <admin_role>;
GRANT EXECUTE ON FUNCTION "users_delete_account"(uuid, uuid) TO <admin_role>;
```

Nothing checks the grants at boot. Without them every `users.delete` fails
with `permission denied` and deletes nothing; no other call needs them. During
a rolling upgrade, an `admin` node of the previous release has no
`users.delete`.

### Protected resources and migration 0081

A realm can now register a protected resource's scopes
([#1087](https://github.com/qauth-labs/qauth/issues/1087),
[Docker](/operate/docker/#registering-a-protected-resources-scopes)).

- **Migration 0081 adds the empty `protected_resources` table.** Its foreign
  key briefly locks `realms` against writes, so a request that writes a realm
  waits for the runner's commit.
- **`web` and `api` read the table, and `admin` writes it.** Every
  authorization request, consent step, code exchange and refresh reads the
  realm's registered resources, even when the realm has none. A deployment
  whose migration runner grants the roles' database users
  ([above](#each-role-can-connect-as-a-database-user-of-its-own)), or whose
  roles connect as the one user that owns the tables, needs nothing. One that
  applies the grants by hand applies, before the new version starts:

  ```sql
  GRANT SELECT ON TABLE "protected_resources" TO <web_role>, <api_role>;
  GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE "protected_resources" TO <admin_role>;
  ```

  Without them every authorization request, code exchange and refresh fails
  with `permission denied`, so no user signs in to an app.

- **Register a resource only once every node runs this release.** A node of
  the previous release grants a scope by the client's own list alone.

### The `account-closer` role

A relying party's service account can now delete the accounts it closed with
no approval, through the new built-in admin role `account-closer`
([#1090](https://github.com/qauth-labs/qauth/issues/1090),
[Account closing at a relying party](/operate/account-closing/)). There is no
migration and no grant to apply: the role lives in the code, and the grant is
an `admin_grants` row like any other.

- **Grant the role only once every `admin` node runs this release.** A node
  of the previous release reads `account-closer` as a role with no
  permission, so it refuses the service account's `users.delete` with `403`,
  and it knows no deletion without an approval. The refusal changes nothing,
  and a retry on a node of this release deletes the account.

### The admin enrolment step and the `web` grant on `admin_enrolments`

An admin that `enrol-admin` created now registers its first passkey with the
URL it printed, through the Interaction API's `admin_enrolment` step
([#621](https://github.com/qauth-labs/qauth/issues/621),
[Break-glass](/operate/break-glass/)). There is no migration.

- **The `web` role's database user gets `SELECT` and `UPDATE` on
  `admin_enrolments`**, where 0.2.8 gave no role anything on it. The
  migration runner applies the grant after its migrations. A deployment that
  applies the grants by hand applies it too
  (`GRANT SELECT, UPDATE ON TABLE "admin_enrolments" TO <web user>;`): without
  it, every `POST /auth/admin-enrolment` fails with `500`. The trigger of
  migration 0079 still lets an update do nothing but redeem an unused,
  unexpired token, once.
- **Hand out enrolment URLs once every `web` node runs this release.** A
  node of the previous release answers `POST /auth/admin-enrolment` with
  `404`, and knows neither the `admin_enrolment` step nor the new
  `admin.enrolment_completed` event, so an enrolment it receives the answer
  of fails and stores nothing. The URL stays usable until it expires.
- **Passkey sign-in must be on** (`WEBAUTHN_ENABLED=true`). While it is off,
  every enrolment URL is refused, and stays usable until it expires.

### Workload issuers name their audience, subject and service account

The realm policy `admin.workloadIssuers` lists the CI platforms whose
workload tokens the operator realm exchanges for a service account's admin
token ([CI token exchange](/operate/ci-token-exchange/),
[#526](https://github.com/qauth-labs/qauth/issues/526)). Each entry is now an
object naming the issuer, the audience, the subject and the service account,
and the realm policy schema version steps to `1-rc.3`. The first boot of the
new release stores every realm's policies under `1-rc.3`, and removes an
entry that is an issuer URL alone: such an entry names no service account,
nothing read the list before, and fewer entries trust fewer tokens. Add the
entries again in their new shape once every node runs the new release.

- **During a rolling upgrade**, a node of the previous release reads a
  `1-rc.3` document with its own schema. While the list is empty it reads
  the realm as before; once an entry is added, it refuses the realm's
  policies, and the requests of that realm it serves fail. It refuses to
  write a `1-rc.3` document, as any document of a later schema version, so
  a policy update it serves fails, with or without entries, until the node
  is replaced. Add the first entry after the last old node is gone.

### Hybrid signing checks the post-quantum half of the server's own tokens

This note applies to a deployment that runs with hybrid signing on. In 0.2.10,
the release it came with, hybrid signing was off by default. Since 0.2.11 it
is on by default, and only setting `HYBRID_SIGNING_ENABLED` to false turns it off
([Hybrid signing is on by default](#hybrid-signing-is-on-by-default)). With it
off, nothing here changes.

With hybrid signing on, the server now requires the ML-DSA-65 half of its own
access tokens wherever it checks one
([#1187](https://github.com/qauth-labs/qauth/issues/1187),
[ADR-005](/reference/records/adr/005-pqc-hybrid-signing/)). That covers
introspection, revocation, `/auth/logout`, token exchange, userinfo, the admin
API and every other API the server guards. It reads the signature it stored in
Redis under the token's `jti`. A token without a valid stored signature is
refused: introspection reports it `active: false`, revocation leaves it as it
is, token exchange answers `400 invalid_request`, and the other routes answer
`401`. There is no migration and no setting.

- **Tokens signed with Ed25519 alone are refused.** That covers every access
  token issued while hybrid signing was off. Turn hybrid signing on for a
  running deployment, and its live access tokens stop working at once. A
  client with a refresh token gets a new one. Access tokens live minutes, so
  the window is one access-token lifetime.
- **Switch every node at once.** While some nodes run with hybrid signing
  off, they issue Ed25519-only tokens that the nodes with it on refuse, and
  they take Ed25519-only tokens that the nodes with it on would refuse. A
  forged token gets through on any node that is still off.
- **Hybrid tokens of the previous release are refused too.** A token signed
  before this release has no `pqc_ver` header member, and the check refuses
  it as it refuses any token without one. During a rolling upgrade, a token
  that an old node issued fails at a new node until the client refreshes it.
  The old nodes check no post-quantum half, so they take the tokens of the new
  nodes.
- **`/auth/logout` refuses an expired access token** with `401`. Without hybrid
  signing it still accepts one. The stored signature lives exactly as long as
  the token, so the post-quantum half of an expired token cannot be checked. A
  client that signs out with an expired token gets a new one first, or drops
  its tokens.
- **Losing the stored signatures refuses the tokens.** A Redis that loses its
  data, through a `FLUSHDB` or a restart without persistence, takes the
  signatures of every live access token with it. Clients then refresh.
- **A Redis outage fails closed.** When the signature store cannot be read, no
  token is checked under Ed25519 alone. Introspection answers `active: false`,
  and every other route that checks the server's own tokens answers `503` with
  `Retry-After`. Each refused check writes an error-level log line with
  `event: pqc_signature_store_unavailable`. Where a route records a failure
  event (introspection, logout, userinfo), the event carries the reason
  `pqc_signature_unavailable`. Alert on that log line: while it lasts, the
  server refuses all of its own tokens.

ID tokens, logout tokens and Security Event Tokens stayed classical in this
step; [Every token is hybrid](#every-token-is-hybrid-rs256-and-event-keys-included)
makes them hybrid.

### Suspended clients get the time of migration 0085

Migration 0085 ([#1111](https://github.com/qauth-labs/qauth/issues/1111))
records when each client was last suspended, so that lifting the suspension
brings back none of the refresh tokens, codes and access tokens the client
held, however it was suspended ([Clients and realms](/operate/accounts/#clients-and-realms)).
A client that is suspended when the migration runs gets the time of the
migration; every other client starts with none. Only suspended rows are
written, while the runner holds the lock the new column takes on
`oauth_clients`, so token requests wait for the runner's commit. Run it when
no long transaction holds `oauth_clients`: the migration sets no
`lock_timeout`, so its `ALTER TABLE` queues behind any open transaction that
read the table, and every request that reads a client waits behind it while it
queues. During a rolling upgrade a node of the previous release does not
check the time: it still accepts a suspended client's access tokens, during
the suspension and after it lifts, and the refresh tokens a suspension by hand
left. Lift a suspension only after every node runs this release.

A client whose suspension was lifted before the upgrade gets no time, and
keeps what the previous release left it: its access tokens, and after a
suspension and a lift by hand its refresh tokens too. For each such client
you mean to cut off, once every node runs this release, run
`db:suspend-oauth-client` and then `db:suspend-oauth-client --lift`: that
records the time now and ends everything the client holds.

### Migrations 0086 and 0087: a resource's access-token algorithm

Migration 0086 ([#1177](https://github.com/qauth-labs/qauth/issues/1177))
adds `protected_resources.access_token_signing_alg`, the algorithm a
registered resource's access tokens are signed with: empty for the realm's own
algorithm, or `RS256` for a resource that verifies RSA only
([Keys](/operate/keys/#access-tokens-for-a-resource-that-verifies-rsa-only)).
Migration 0087 ([#1241](https://github.com/qauth-labs/qauth/issues/1241))
widens its `CHECK` to `ML-DSA-44`, `ML-DSA-65` and `ML-DSA-87` as well, for a
resource that asks for plain ML-DSA access tokens. Every resource reads empty
after the upgrade and keeps the tokens it got. The column is nullable with no
default, so neither migration rewrites a row, but each validates its `CHECK`
by reading `protected_resources` under the table's lock: a few rows per realm.
No grant changes: `web` and `api` read the table and `admin` writes it, as
before.

During a rolling upgrade a node of the previous release does not read the
column: it signs a resource's access tokens with the realm's own key whatever
the resource registered, and its admin API, seed manifest and realm file do
not take the algorithm. Register an algorithm for a resource once every node
runs this release.

### The post-quantum signature store moves to the token's digest

`PQC_TOKEN_DELIVERY` is removed
([#1232](https://github.com/qauth-labs/qauth/issues/1232),
[ADR-022](/reference/records/adr/022-pqc-signature-delivery/)). Its only value
was `reference`. Set to any value that is not blank, `reference` included, it
stops the boot with a message naming the ways a verifier gets the signature.
Unset it. `docker-compose.yml` forwards it blank, which is unset.

The rest of this note applies only to a deployment that sets
`HYBRID_SIGNING_ENABLED=true`. With hybrid signing off, nothing else changes.

- **The store key.** The server keeps each hybrid access token's ML-DSA-65
  signature under `pqc-signature:<digest>`, the base64url SHA-256 of the
  token's JWS Signing Input, for the token's lifetime. The previous release
  kept it under `pqc-signature:<jti>`. Introspection and the server's check of
  its own tokens still read such an entry when none is kept under the digest,
  so the tokens live at the upgrade keep working until they expire. Each entry
  also names its realm and the token's `exp`, about 70 bytes more per live
  token.
- **The reference endpoint.** `GET /pqc/signature?digest=<d>` serves the
  signature with no credentials
  ([API reference](/integrate/api-reference/#get-pqcsignature)). It reads only
  entries kept under a digest: for a token signed before the upgrade it
  answers `404` until the token expires, one access-token lifetime, while
  introspection still returns the signature. It needs no route of its own at
  a proxy that forwards every path to the server, as the reference deployment
  does.
- **During a rolling upgrade**, a node of the previous release looks for the
  signature under the `jti` alone. It does not find the signature of a token a
  new node issued, and refuses that token as it refuses any token whose
  signature is missing: introspection reports it `active: false`, and the
  other routes that check it answer `401`. Replace every node at once, or
  keep the rollout short and expect those refusals until the last old node is
  gone. The new nodes take the tokens the old ones issued.
- **When the signature store cannot be read**, the reference endpoint answers
  `503` with `Retry-After`, never `404`, and writes the same error-level log
  line as the server's check of its own tokens,
  `event: pqc_signature_store_unavailable`. Introspection is unchanged: it
  answers `200` with `active: false` and no `Retry-After`, so a resource server
  cannot tell that answer from an inactive token. Alert on the log line.

### A host KEK rotation writes the `key.kek_rotated` event

`auth-server:keys:rewrap`
([#1137](https://github.com/qauth-labs/qauth/issues/1137),
[Keys](/operate/keys/#rotating-the-kek-auth-serverkeysrewrap)) now announces
each run, before any key moves, as a critical `key.kek_rotated` event in
every realm that holds a key, in the transaction that writes its admin audit
rows. No migration comes with it.

- **Run it once every node runs this release.** A node of the previous
  release does not know the new event type, which every run writes.
- **Its database user writes the event log now.** Run it as a user that may
  write the keys, the event log and the audit log: in a deployment that
  splits the roles, the owner, as for `keys:retire`. A user that cannot write
  the event log stops the run with nothing moved and exit code `1`.
- **SSF receivers see a new event type.** The transmitter's configuration
  lists `urn:qauth:secevent:kek-rotated:v1-rc.0` in `events_supported`,
  between `break-glass-used` and `key-emergency-retired`.

### The delivery role reads `oauth_clients.id_token_signed_response_alg`

A client's [back-channel logout](/integrate/oauth-flow/#back-channel-logout)
tokens are signed in the algorithm it registered for its ID tokens
([#1241](https://github.com/qauth-labs/qauth/issues/1241)), so the delivery
role reads `oauth_clients.id_token_signed_response_alg`, the column migration
0087 adds. A deployment whose delivery role connects as the server's own
database user needs nothing, nor does one whose migration runner grants the
roles' users
([above](#each-role-can-connect-as-a-database-user-of-its-own)). One that runs
it as a database user of its own, with the grants of
`eventDeliveryGrantStatements` from `@qauth-labs/infra-db` applied by hand,
gives that user the new column before the new version starts, by applying
those statements again or with the one statement they add:

```sql
GRANT SELECT ("id_token_signed_response_alg") ON TABLE "oauth_clients" TO <delivery_role>;
```

Nothing checks the grants at boot. Without this one, every back-channel
logout delivery fails with `permission denied for table oauth_clients` and is
retried until its attempts run out; the delivery role logs
`a delivery route threw`.

### Registration refuses an ID token algorithm the realm does not sign with

A client may now register `id_token_signed_response_alg`
([#1241](https://github.com/qauth-labs/qauth/issues/1241)) through dynamic
registration, the admin API (`idTokenSignedResponseAlg`) and the realm file:
`RS256`, `ES384`, `EdDSA`, `ML-DSA-44`, `ML-DSA-65` or `ML-DSA-87`. The
previous release ignored the member. This release refuses a value the realm
does not sign ID tokens with, at dynamic registration with
`invalid_client_metadata`: a client library that sends its default, such as
`RS256` to a realm without an RS256 key, registered before and is now refused.
Such a client registers without the member, or with an algorithm the realm
signs ID tokens with now: that of one of its active `token_signing` keys, or
an ML-DSA set it holds an active key of. The realm's discovery document lists
each of these in `id_token_signing_alg_values_supported`, but it also lists
the algorithm of a retired key that still verifies, such as `EdDSA` while a
realm that moved to P-384 still publishes its Ed25519 key, and registration
refuses that one.
A client registered before the upgrade holds no value and gets the ID tokens
it got before. During a rolling upgrade, a node of the previous release still
registers such a client and ignores the member.

### The realm lifecycle runs through migration 0088's functions

The admin API's realm lifecycle operations
([#694](https://github.com/qauth-labs/qauth/issues/694),
[Admin API](/reference/admin-api/#the-realm-lifecycle)) delete a realm, remove
an endpoint host and split the operator realm. Migration 0088 only creates
three functions, `realms_delete`, `realm_hosts_remove_endpoint` and
`realms_split_operator`, and one trigger on `realms`,
`realms_operator_flag_kept`: it rewrites no row and takes no lock a request
waits for. No role deletes a realm or a realm host, or writes an account, an
enrolment or an admin grant, through a table grant; `admin` does each of these
through the functions alone, and each refuses what its operation never does:
the operator realm's deletion or that of the only realm beside it, an issuer
host's removal, and a split anywhere but from the deployment's only realm onto
a new realm that holds no account. The trigger keeps every role but the one
that owns the tables from clearing the operator flag through its own `UPDATE`
grant: the flag leaves the operator realm only through the split. It also
pins the search path of `realm_hosts_primary_permanent`, migration 0025's
trigger function, which a realm's deletion runs.

`EXECUTE` on the functions is revoked from `PUBLIC`. A deployment whose
migration runner grants the roles' database users
([above](#each-role-can-connect-as-a-database-user-of-its-own)), or whose
roles connect as the one user that owns the tables, needs nothing. One that
applies the grants by hand applies, before the new version starts:

```sql
GRANT EXECUTE ON FUNCTION "realms_delete"(uuid) TO <admin_role>;
GRANT EXECUTE ON FUNCTION "realm_hosts_remove_endpoint"(uuid, text) TO <admin_role>;
GRANT EXECUTE ON FUNCTION "realms_split_operator"(uuid, uuid, uuid, bytea, bigint, bigint, uuid) TO <admin_role>;
```

Nothing checks the grants at boot. Without them `realms.delete`,
`realms.hosts.remove` and `realms.operator.split` fail with
`permission denied` and change nothing; no other call needs them. During a
rolling upgrade, an `admin` node of the previous release has none of the
realm lifecycle operations.

### An agent's code from before migration 0089 gets no refresh token

Migration 0089 ([#916](https://github.com/qauth-labs/qauth/issues/916)) adds
two columns to `authorization_codes`: `remembered`, whether the approval
behind a code was remembered (**Remember this decision** ticked, or an AI
agent's consent page that showed a covering stored consent in place of the
box), and `agent_client`, whether the client was an agent when it was
approved. `/oauth/token` issues a code approved for an agent, or whose client
is an agent now, a refresh token only when the code is remembered. Both
columns are `NOT NULL` with the constant default `false`, so the migration
rewrites no row: it changes the catalog only. Its lock on
`authorization_codes` is held until the migration run commits, since the
runner applies every pending migration in one transaction, so no code is
minted or redeemed until the whole run is done. The previous release, which
names neither column, keeps inserting codes during a rolling upgrade.

Every code those inserts write, and every code already stored when the
migration runs, reads `false`. An agent that redeems such a code on the new
version gets its access token and ID token but no refresh token, and comes
back through `/oauth/authorize` when the access token expires. A code lives
five minutes, so this lasts as long as the previous release still answers the
consent page, plus five minutes. Clients that are not agents are not affected.

The other way round, the previous release's `/oauth/token` reads neither
column: an agent's code approved on the new version with the box unticked and
redeemed on a node of the previous release still gets a refresh token under a
consent stored before, as it did before this release. The rule holds once no
node of the previous release serves `/oauth/token`.

### Migration 0090 copies each key's set to the published keys

Migration 0090 ([#1248](https://github.com/qauth-labs/qauth/issues/1248))
adds `realm_public_keys.pair_id`, the hybrid set a published key belongs to.
The server's check of its own hybrid tokens requires every signature of the
set that signed a token, and every role but the signer reads the published
keys, never `realm_keys`, so the published row carries a copy of its key's
set. The migration fills it for every key that has a set, a few rows per realm,
and a trigger copies it on every insert from then on: a node of the previous
release, which never names the column, publishes its keys with their set
during a rolling upgrade. No grant changes.

The new column takes a lock on `realm_public_keys` that is held until the
migration run commits, since the runner applies every pending migration in one
transaction: no key is published or read from the table until then, so a
request that reads the realm's keys from the database, such as a JWKS
request, waits for the run.

### Hybrid signing is on by default

This release turns hybrid signing on for every deployment that does not set
`HYBRID_SIGNING_ENABLED`
([#1195](https://github.com/qauth-labs/qauth/issues/1195),
[ADR-005](/reference/records/adr/005-pqc-hybrid-signing/),
[ADR-022](/reference/records/adr/022-pqc-signature-delivery/)). A realm's
token keys become a set of three under one `pair_id`: a P-384 key, an
ML-DSA-87 key and an SLH-DSA-SHA2-128f key. Its access tokens are ES384 JWSs
with `pqc_ver` `urn:qauth:jws:parallel-hybrid:v1-rc.1`, and their two
post-quantum signatures travel beside them. `SIGNING_ALGORITHM_MODE`, unset,
follows the switch: `ecdsa-p384+ml-dsa-87+slh-dsa-sha2-128f` while hybrid
signing is on, `ecdsa-p384` with it off. Every node of a deployment needs the
same values: the node list refuses one whose configuration differs.

**Before you upgrade the server**, update every resource server:

- Update `@qauth-labs/resource-guard`, and every verifier of your own, to a
  release that verifies ES384, ML-DSA-87 and SLH-DSA-SHA2-128f. The first boot
  publishes the new keys, and a guard of an earlier release then finds an
  ML-DSA key in the JWKS and requires a post-quantum signature from every
  token, which the classical tokens of the wait below do not carry.
- A host that sets `allowedAlgorithms` adds `ES384`.
- Test each classical-only verifier against a JWKS with `AKP` keys. Most JOSE
  libraries skip a key type they do not know, but some refuse the whole JWKS,
  and from the first boot every realm JWKS holds the set's ML-DSA and SLH-DSA
  keys.
- A guard set to `pqc: 'required'` refuses the classical tokens of the wait.
  Leave `pqc` unset until every realm it trusts has switched, then set
  `'required'`, the target. Unset, the guard reads the key that verified the
  token: it requires no post-quantum signature for a key that belongs to no
  set, and every signature of its set for a key that does.
- Give each verifier a way to get the signatures: the
  [PQC verifier guide](/operate/pqc-verifier-guide/) says how. The guard needs
  no credentials: it takes the ML-DSA signature from the `PQC-Signature`
  request header, and fetches what it lacks from the reference endpoint
  `GET /pqc/signature`.

**What the first boot does.** A realm whose token key is not the mode's set,
an Ed25519 key alone or an Ed25519 + ML-DSA-65 pair, moves to a new set once.
The key boot step plans it for the default realm, and the hourly key rotation
for every realm:

1. The new set is written as `next` and published at once. The boot logs a
   warning that names its keys and the time it signs from: the end of
   `KEY_PREPUBLISH_DAYS`, 7 days by default.
2. Until then a realm on an Ed25519 key alone signs classical access tokens
   with it, EdDSA, with no post-quantum signature. The server accepts them,
   because their key belongs to no set; its JWKS marks that key with
   `"pqc_algs": []`, and the guard of this release requires nothing more of
   its tokens. A realm on an Ed25519 + ML-DSA-65 pair keeps signing hybrid
   `v1-rc.0` tokens with it until the switch.
3. Once the wait has run, the scheduled rotation switches the realm to the
   new set. The old keys retire like rotated keys, and the tokens they
   signed keep verifying. An old key outside any set stays in the JWKS only
   as long as the tokens it signed live, a day, not for the 14-day
   retention: its tokens carry no post-quantum signature, and whoever holds
   the key could mint them for as long as it is published.

No new key is ever paired with a key that exists. A later boot plans nothing
more. To end the wait at once, retire the old key through the admin API
(`keys.retire`): the new set signs from that moment.

**A key variable stops the boot.** The key store holds the key of
`JWT_PRIVATE_KEY` since 0.2, and QAuth never moves a key a variable holds.
With hybrid signing on, a `JWT_PRIVATE_KEY` that holds the realm's lone
Ed25519 or P-384 key stops the boot:

```text
JWT_PRIVATE_KEY holds the realm's EdDSA token key, which has no ML-DSA partner, and hybrid signing is on (HYBRID_SIGNING_ENABLED, on by default since 0.2.11). ...
```

Remove the variable, with `JWT_PUBLIC_KEY`, and the realm moves to a set it
generates, as above; or set `HYBRID_SIGNING_ENABLED=false`. A deployment that
upgrades from 0.1 holds its key in the variable alone: the message then says
so. Boot once with `HYBRID_SIGNING_ENABLED=false`, which imports the key, then
remove the variable and boot with the defaults. Removing it first would start
the realm on new keys, and every token the old key signed would stop
verifying at once. A pair imported
through `JWT_PRIVATE_KEY` and `JWT_MLDSA_PRIVATE_KEY` is kept as it is, with a
warning at every boot, until you remove both.

**The values of before.** `SIGNING_ALGORITHM_MODE=ed25519` and
`ed25519+ml-dsa-65` are accepted with a warning, and read as `ecdsa-p384` and
the default hybrid mode: QAuth keeps no realm on Ed25519. With
`HYBRID_SIGNING_ENABLED` unset, `SIGNING_ALGORITHM_MODE=ed25519` stops the
boot, as any mode that names no ML-DSA set does while hybrid signing is on.
Remove the mode to take the default, or set `HYBRID_SIGNING_ENABLED=false`. A
hybrid mode without `+slh-dsa-sha2-128f` is accepted with a warning: its
tokens carry no hash-based signature.

**The native ML-DSA binding.** Every process that signs, the `signer` role
or a node without roles, now signs ML-DSA by default, and refuses to start
without the native binding, which the published image ships. A build from
source, or a platform the binding is not built for, sets
`ML_DSA_BACKEND=typescript`, the weaker backend, or turns hybrid signing off.
Building the image from source now builds the binding too
([#1196](https://github.com/qauth-labs/qauth/issues/1196)): its builder stage
installs the pinned Rust toolchain and fetches the crate's locked
dependencies, which adds minutes to a cold build. At boot the server compares
the binding with its SHA-256 sidecar before it loads it, and a binding that
does not match or does not load stops the boot
([Published images](/operate/images/#the-native-ml-dsa-65-binding)).

**The signing pool.** The SLH-DSA-SHA2-128f signature of each hybrid token is
made on a pool of worker threads of the `signer` role, sized by
`PQC_HBS_SIGNING_THREADS`: by default the available parallelism minus one, at
least 1 ([#1248](https://github.com/qauth-labs/qauth/issues/1248)). Each
realm queues at most 32 signatures per thread. With its queue full, or after a
signature has waited 1 s for a thread, a token request is answered `503` with
`Retry-After` and no token, and the signer logs `pqc_hbs_signing_queue_full`.
Size the pool for your peak as
[A set with an SLH-DSA key](/operate/pqc-runbook/#a-set-with-an-slh-dsa-key)
says.

**Token responses.** Every response that hands out a hybrid access token
carries its ML-DSA signature beside it, as `access_token_pqc_signature`
([#1233](https://github.com/qauth-labs/qauth/issues/1233)): about 6.2 KB
more with the default ML-DSA-87 key. A client that does not know the member
ignores it.

**Wallet federation.** With `WALLET_FEDERATION_ENABLED` on, the boot check of
the `oid4vp-1.0-base` verifier profile counts an Ed25519 token key of the
default realm as its signing capability, and not a P-384 one
([Keys](/operate/keys/#es384-p-384)). Once the default realm has switched to
its P-384 set, with hybrid signing on or off, a boot without the verifier's
certificate chain and its ES256 key (`OID4VP_VERIFIER_CERTIFICATE_CHAIN`,
`OID4VP_VERIFIER_TRUST_ANCHORS` and `OID4VP_VERIFIER_SIGNING_KEY`) stops.
Provide them before the switch.

**Redis.** Every live hybrid access token keeps its signatures in Redis: about
29 KB with an SLH-DSA key, 278 MiB for 10 000 live tokens and 2.7 GiB for
100 000, against about 4.5 KB with an ML-DSA pair. The
[PQC operator runbook](/operate/pqc-runbook/#sizing) has the numbers.

**To keep classical tokens**, set `HYBRID_SIGNING_ENABLED=false` on every
node. A realm on Ed25519 then moves to a P-384 key alone, the same way, and its
tokens are ES384. A realm that already holds a hybrid set, active or still
waiting for its switch, keeps it, and its JWKS keeps naming the set, so a guard
with `pqc` unset refuses the classical tokens that follow: turn it off as
[Turning it off](/operate/pqc-runbook/#turning-it-off) says, resource servers
first.

**ID tokens** of a realm without an active RS256 key follow its classical
key: ES384 once the realm has switched. A client that registered `id_token_signed_response_alg=EdDSA` while
its realm waited gets `server_error` from the token endpoint after the switch;
register `ES384`.

### Every token is hybrid, RS256 and event keys included

With hybrid signing on, every token and every Security Event Token the server
signs is hybrid
([#1235](https://github.com/qauth-labs/qauth/issues/1235),
[ADR-022](/reference/records/adr/022-pqc-signature-delivery/) §5): ID tokens,
RS256 ones included, back-channel logout tokens, ID-JAG assertions and SETs,
beside the access tokens. With it off nothing changes.

**Migration 0091** replaces the index that kept one active key per realm,
purpose and algorithm: the ML-DSA and SLH-DSA keys of a set now count per
set, since a realm's P-384 and RS256 token sets each hold an active ML-DSA
key. It runs in the migration run's transaction and holds `realm_keys` for
the moment it takes to build two indexes on a few rows per realm. It refuses
nothing the old index let in.

**What the first boot does.** A realm whose RS256 token key or event key has
no set gets a new set for it, once, the way #1195 moved the token key: the
set is written as `next`, published at once (the event set in
`/ssf/jwks.json`), and switched to by the scheduled rotation after
`KEY_PREPUBLISH_DAYS`. The old key retires like a rotated one. The event key
moves to the mode's classical algorithm, P-384, with its set. Until the
switch, the old keys sign classical tokens. Their keys carry
`"pqc_algs": []`, so a verifier that reads the member, as
`@qauth-labs/resource-guard` does, requires no post-quantum signature of them. An RS256 key that `JWT_RS256_PRIVATE_KEY` holds is never moved: it
keeps signing classical ID tokens, with a warning at every boot. Remove the
variable, and the realm moves to a set it generates.

**Before you upgrade**, check every relying party and SSF receiver:

- A relying party's ID tokens and logout tokens carry `pqc_ver`, `pqc_alg`
  and `pqc_kid`. A verifier that refuses a JWS whose header has members it
  does not know refuses them: none of the members is marked critical.
- The token response grows by the ID token's signatures,
  `id_token_pqc_signature` and `id_token_pqc_hbs_signature`: about 29 KB
  with the default set. The back-channel logout request grows by the same,
  as `logout_token_pqc_signature` and `logout_token_pqc_hbs_signature`. Give
  the receiving servers room for that body.
- A receiver that verifies SETs against `/ssf/jwks.json` meets `AKP` keys
  there. A JOSE library that refuses an unknown key type refuses the whole
  key set.
- A resource registered for RS256 access tokens (#1177) gets them hybrid
  once the RS256 key has its set, with `access_token_pqc_signature` beside
  them. A guard that reads `pqc_algs`, as `@qauth-labs/resource-guard` does,
  requires their post-quantum signatures from then on: give it a way to get
  them, as for the realm's other access tokens.

**Upgrade the signer nodes first.** In a deployment that runs the `signer`
role on nodes of its own, a signer of the previous release refuses the
`purpose` and `algorithm` fields that this release's `api` and `delivery`
nodes send with a hybrid signature request: ID tokens, logout tokens and
SETs then fail until the signer is upgraded. A signer of this release serves
nodes of the previous release as before.

**`id_token_hint` at logout.** While hybrid signing is on, a hint is held
to the signatures of the set of its own key, as an access token is. A hint
signed by a key outside any set, RS256 included, needs only its classical
signature, expired or not: a realm signs its ID tokens with such a key
until it moves to its key set. A hint of a key set needs its post-quantum
signatures, which the server keeps until the hint's `exp`. Once the hint
has expired they are gone, and it still ends the browser's own live session
its `sid` names (OpenID Connect RP-Initiated Logout 1.0 §2), but no
logout-only session, and it picks no account. A hint of a key set that
passes the classical check alone before its `exp` (signed while hybrid
signing was off, or forged) only names its client, as `client_id` would: the
return URI must be one that client registered, the person confirms, and
the hint ends no session by itself. In 0.2.11 an expired hint and a hint of
a key outside any set asked the person to confirm as well; they no longer
do.

**Tokens QAuth consumes.** An ID-JAG from a trusted issuer (ADR-011), and an
upstream provider's ID token, now need valid post-quantum signatures once the
issuer's JWKS publishes an ML-DSA key. The ID-JAG's signatures are fetched
from the issuer's `pqc_signature_endpoint`, else `<issuer>/pqc/signature`;
an upstream provider's are read from `id_token_pqc_signature` in its token
response, else fetched the same way. An issuer that publishes ML-DSA keys
but cannot serve the signatures has its tokens refused.

**Redis.** Every hybrid token keeps its signatures: an ID token for as long
as the access token of its sign-in, a logout token until its `exp`, a SET's
delivery attempt for 24 hours. A sign-in keeps twice what it kept before
([Sizing](/operate/pqc-runbook/#sizing)).

### Each resource server has its own introspection budget: migration 0092

`POST /oauth/introspect` allowed 30 requests a minute per realm and client
address, so the resource servers behind one address shared one bucket
([#750](https://github.com/qauth-labs/qauth/issues/750),
[The introspection budget](/operate/token-checks/#the-introspection-budget)).
This release authenticates the client first and counts each request against
that client's own budget:

- **`INTROSPECT_CLIENT_RATE_LIMIT`**, new: 600 requests per
  `INTROSPECT_RATE_WINDOW` by default, for every client.
- **A client's own `introspectionRateLimit`**, which an admin sets through the
  admin API's client operations; raising it is a security change. Migration
  0092 adds its column, `oauth_clients.introspection_rate_limit`, empty for
  every client, so each takes the deployment's budget.
- **`INTROSPECT_RATE_LIMIT`**, 30 by default, now counts per address only the
  introspection requests whose client authentication fails. Past it, the
  address is refused with `429` before any secret is checked. It still bounds
  every revocation request per address too, so lowering it also slows
  `/oauth/revoke`.

A deployment that raised `INTROSPECT_RATE_LIMIT` for its resource servers
moves that value to `INTROSPECT_CLIENT_RATE_LIMIT`, or to each client's
`introspectionRateLimit`: past the new budget, a resource server is refused
with `429`.

The migration adds a nullable column with no default and a `CHECK` it adds
`NOT VALID`, so it rewrites and scans nothing. No grant changes. During a
rolling upgrade a node of the previous release counts introspection per
address, as before, until every node runs this release.

`@qauth-labs/resource-guard` of this release keeps each introspection answer
for at most 60 seconds (`introspectionCacheTtlMs`), never past the token's
`exp`. A guard in `introspection` mode therefore sees a revocation within 60
seconds, not at once. `introspectionCacheTtlMs: 0` keeps nothing.

### The approval page decides approvals through migration 0093's functions

The approval page ([#617](https://github.com/qauth-labs/qauth/issues/617),
[API conventions](/reference/api-conventions/#approvals)) is served by the
`web` role, which holds no grant on `admin_approvals`, `admin_audit_log` or
`admin_audit_log_checkpoints`. Migration 0093 only creates four functions:
`admin_approval_for_approver` reads an approval without the request it binds
or its nonce; `admin_approval_add_approval` and `admin_approval_deny` record an
approver's decision by the same conditional updates the admin listener makes,
and the first also checks, from the rows, that the approver is an account of
its realm that the requester and two-admin rules let give that approval;
`admin_audit_append_approval_decision` appends the decision's audit row, which
must match what the approval holds, after the chain head that migration
0082's `admin_audit_act_chain_head` reads. It rewrites no row and takes no lock
a request waits for. The database cannot verify a passkey assertion or work
out the approve permission, so for those it takes the word of the `web`
process, which verifies the approval factor: where the roles run on separate
nodes, a `web` node holds that trust.

`EXECUTE` on the functions is revoked from `PUBLIC`. A deployment whose
migration runner grants the roles' database users
([above](#each-role-can-connect-as-a-database-user-of-its-own)), or whose
roles connect as the one user that owns the tables, needs nothing. One that
applies the grants by hand applies, before the new version starts:

```sql
GRANT EXECUTE ON FUNCTION "admin_audit_act_chain_head"(uuid) TO <web_role>;
GRANT EXECUTE ON FUNCTION "admin_approval_for_approver"(uuid, uuid) TO <web_role>;
GRANT EXECUTE ON FUNCTION "admin_approval_add_approval"(uuid, uuid, integer, uuid, uuid, text, text, bigint, uuid, bigint) TO <web_role>;
GRANT EXECUTE ON FUNCTION "admin_approval_deny"(uuid, uuid, integer, bigint) TO <web_role>;
GRANT EXECUTE ON FUNCTION "admin_audit_append_approval_decision"(uuid, uuid, bigint, bytea, bytea, text, uuid, text, text, jsonb, jsonb, text, bigint) TO <web_role>;
```

Nothing checks the grants at boot. Without them every approval link a
signed-in admin opens fails with `500` and logs `permission denied`, and
nothing is decided; no other route needs them. A server with passkeys off
(`WEBAUTHN_ENABLED=false`) has no approval factor, and refuses every approval
link anyway.

### Webhook delivery needs migration 0094's grants

The `delivery` role now sends webhooks
([#538](https://github.com/qauth-labs/qauth/issues/538),
[Receiving webhooks](/integrate/webhooks/)). Migration 0094 adds
`event_delivery_attempts`, the delivery history, and three functions:
`webhook_subscriptions_record_delivery` counts a subscription's finished
events and disables it after `WEBHOOK_DISABLE_AFTER_FAILURES` failed ones in a
row, `events_append_webhook_subscription_disabled` writes the
`webhook.subscription_disabled` event of a subscription the same transaction
disabled, and `event_deliveries_redeliver` puts a finished delivery back in
the queue for an admin. The `delivery` role reads a subscription's delivery
columns, never its secret's reference; `admin` reads the history. `delivery`
gets no `UPDATE` on `webhook_subscriptions` and no `INSERT` on `events`, and
`admin` no `UPDATE` on `event_deliveries`: they change those through the
functions alone.

A deployment whose migration runner grants the roles' database users
([above](#each-role-can-connect-as-a-database-user-of-its-own)), or whose
roles connect as the one user that owns the tables, needs nothing. One that
applies the grants by hand applies, before the new version starts:

```sql
GRANT INSERT ON "event_delivery_attempts" TO <delivery_role>;
GRANT SELECT ON "event_delivery_attempts" TO <admin_role>;
GRANT SELECT ("id", "realm_id", "url", "event_types", "categories", "enabled") ON "webhook_subscriptions" TO <delivery_role>;
GRANT EXECUTE ON FUNCTION "events_admin_chain_head"(uuid) TO <delivery_role>;
GRANT EXECUTE ON FUNCTION "events_own_row"(uuid) TO <delivery_role>;
GRANT EXECUTE ON FUNCTION "webhook_subscriptions_record_delivery"(uuid, uuid, boolean, bigint, integer) TO <delivery_role>;
GRANT EXECUTE ON FUNCTION "events_append_webhook_subscription_disabled"(uuid, uuid, varchar, varchar, bigint, varchar, varchar, jsonb, varchar, varchar, varchar, varchar, varchar, varchar, jsonb, smallint, bytea, bytea) TO <delivery_role>;
GRANT EXECUTE ON FUNCTION "event_deliveries_redeliver"(uuid, uuid, uuid, bigint) TO <admin_role>;
```

Nothing checks the grants at boot. Without them the `delivery` role logs
`permission denied` and sends no webhook, and the delivery history and a
redelivery fail with `500`; no other route needs them.

### A first-party client's refresh family follows its session: migration 0095

**Breaking** for an operator's first-party client whose users remembered a
consent for it ([#958](https://github.com/qauth-labs/qauth/issues/958),
[A first-party client](/integrate/hosted-ui/#a-first-party-client)). Such a
client skips the consent screen by the operator's administrative consent,
which the previous release never stored: its code got the access token alone,
or a refresh token under a consent the user had once remembered for the
client, which then lived as long as that consent.

This release records what authorized each code, and starts a refresh family
for a code that the administrative consent let through: for a client whose
`grant_types` list `refresh_token`, only while its first-party profile still
resolves, none of its scopes is dangerous or a reserved `qauth:admin:*` scope,
and the browser session behind the code is live. The family ends no later
than that session, even in a realm without `sso_max_lifespan`: its next
refresh once the session has ended, or once the profile no longer resolves,
fails with `invalid_grant` and revokes it (`token.request_failed` with
`refresh_family_session_ended` or `administrative_consent_lapsed`). A consent
the user remembered no longer stands in for it, so a family started after the
upgrade lasts no longer than the sign-in it came from. Families started
before the upgrade keep their behaviour.

**Migration 0095** adds `authorization_codes.consent_basis` and
`refresh_tokens.consent_basis`, `user` or `administrative`, and an index of
`session_refresh_families` by family. Every code and family stored before
reads `user`. Each column comes with a constant default, so no row is
rewritten, but the migration locks `authorization_codes` and `refresh_tokens`
and then builds the index, and the runner holds those locks until the
migration run commits: until then no code is minted or redeemed, no refresh
token is used, and no session's family link is written or purged. No grant
changes: the trigger the migration adds runs with the rights of the `web` and
`api` roles, which read both tables.

**During a rolling upgrade**, or after a rollback that leaves the migration in
place, a node of the previous release still starts and rotates a family under
a user's consent, as the trigger fills the column for it. Two of its writes
fail with a server error instead, since it checks none of an administrative
family's bounds:

- starting a family from a code the administrative consent let through. The
  code stays unspent, and a node of this release can still redeem it;
- refreshing an administrative family. The client then signs the user in
  again.

Keep the rollout of the nodes that serve `/oauth/token` short.

### Administering admins needs migration 0096's grants

The admin API now creates and deletes admin accounts, grants and removes
admin roles, changes an admin's credentials, and manages custom admin roles
and service accounts
([#1320](https://github.com/qauth-labs/qauth/issues/1320),
[Admin API](/reference/admin-api/#admins-admin-roles-and-service-accounts)).
Migration 0096 adds the eleven `SECURITY DEFINER` functions those operations
write through. The `admin` role keeps `SELECT` alone on `users`,
`admin_grants`, `admin_roles` and `service_accounts`, and nothing on
`admin_enrolments` or `user_credentials`. Each function keeps a call to the
realm it names and, where the operation acts on one kind of account (a
person's or a service account's), to that kind; the realm rule of a grant
stays with the triggers of migration 0043. The
host's `break-glass enrol-admin` and `service-accounts` commands write
through the same functions, as the tables' owner. The migration adds no
column and takes no lock a request waits for.

A deployment whose migration runner grants the roles' database users
([above](#each-role-can-connect-as-a-database-user-of-its-own)), or whose
roles connect as the one user that owns the tables, needs nothing. One that
applies the grants by hand applies, before the new version starts:

```sql
GRANT EXECUTE ON FUNCTION "admin_enrolments_issue"(uuid, uuid, bytea, bigint, bigint) TO <admin_role>;
GRANT EXECUTE ON FUNCTION "admin_enrolments_reissue"(uuid, uuid, bytea, bigint, bigint) TO <admin_role>;
GRANT EXECUTE ON FUNCTION "admin_credentials_remove"(uuid, uuid, uuid) TO <admin_role>;
GRANT EXECUTE ON FUNCTION "admin_grants_insert"(uuid, uuid, text, uuid, uuid, uuid) TO <admin_role>;
GRANT EXECUTE ON FUNCTION "admin_grants_revoke"(uuid, uuid) TO <admin_role>;
GRANT EXECUTE ON FUNCTION "admin_roles_create"(uuid, text, jsonb) TO <admin_role>;
GRANT EXECUTE ON FUNCTION "admin_roles_update"(uuid, uuid, jsonb, boolean, jsonb, boolean) TO <admin_role>;
GRANT EXECUTE ON FUNCTION "admin_roles_delete"(uuid, uuid) TO <admin_role>;
GRANT EXECUTE ON FUNCTION "service_accounts_bind"(uuid, text, uuid, uuid) TO <admin_role>;
GRANT EXECUTE ON FUNCTION "service_accounts_set_enabled"(uuid, uuid, boolean) TO <admin_role>;
GRANT EXECUTE ON FUNCTION "service_accounts_delete"(uuid, uuid) TO <admin_role>;
```

Nothing checks the grants at boot. Without them each of these operations
fails with `500` and logs `permission denied`, and changes nothing; no other
route needs them.

### Migration 0097 locks `sessions` while it builds two indexes

Migration 0097 ([#913](https://github.com/qauth-labs/qauth/issues/913)) adds
the end reason `account_disabled` to `sessions.revoked_reason`, and two
partial indexes on `sessions`: the live sessions by id, which the
lapsed-session sweep reads every five minutes, and the ended sessions by the
time they ended, which the purge reads. Both read the whole table on every run
before. The migration rewrites no row, but it changes the table's CHECK first,
which locks `sessions` against reads and writes, and then builds each index
from the whole table while the runner holds that lock until the migration run
commits. So a sign-in, a sign-out and every other request that reads or writes
a session in Postgres waits for the runner. We have not measured the pause; to
estimate it, count the table first:

```sql
SELECT count(*) FROM sessions;
```

An ended session stays for `SESSION_RETENTION_DAYS` (30 by default) before the
purge deletes it, so the table holds more rows than there are live sessions.
With many rows, run the migration at a quiet hour.

From this release the auth server records `account_disabled`, not `admin`, for
a session it ends because its account is disabled or gone, and
`db:disable-user` records it for each session it ends; the `reason` of the
`user.client_session_ended` event behind a client's back-channel logout
carries the same value. During a rolling upgrade a node of the previous
release still records `admin` for them. A session ended before the upgrade
keeps `admin`.

### Managing accounts needs migration 0098's grants, and locks `users` writes

The admin API now lists, reads, invites, edits, disables and enables a
realm's accounts
([#1322](https://github.com/qauth-labs/qauth/issues/1322),
[Accounts](/operate/accounts/#manage-accounts-through-the-admin-api)).
Migration 0098 adds the `user_invitations` table, which keeps an invitation's
address and the hash of its set-up token, never the token; the four
`SECURITY DEFINER` functions those operations write `users` through; and an
index of `users` by realm, creation time and id, which the list pages by. The
`admin` role keeps `SELECT` alone on `users`. It now reads `user_invitations`,
`user_attributes`, `user_roles` and `roles`, and of `user_credentials` only
the columns that hold no secret: never `credential_data`.

The migration rewrites no row, but it builds the index from the whole `users`
table, and the runner holds that lock until the migration run commits: reads
go on, but no account is created, signed in to (its last sign-in time is
written) or changed until then. We have not measured the pause; to estimate
it, count the table first:

```sql
SELECT count(*) FROM users;
```

With many rows, run the migration at a quiet hour.

A deployment whose migration runner grants the roles' database users
([above](#each-role-can-connect-as-a-database-user-of-its-own)), or whose
roles connect as the one user that owns the tables, needs nothing. One that
applies the grants by hand applies, before the new version starts:

```sql
GRANT SELECT ON roles, user_attributes, user_invitations, user_roles TO <admin_role>;
GRANT SELECT (id, user_id, realm_id, provider_type, external_sub, is_primary, disabled_at, created_at)
  ON user_credentials TO <admin_role>;
GRANT EXECUTE ON FUNCTION "users_invite"(uuid, varchar, varchar, varchar, bytea, bigint, bigint) TO <admin_role>;
GRANT EXECUTE ON FUNCTION "users_update_profile"(uuid, uuid, varchar, varchar, bigint) TO <admin_role>;
GRANT EXECUTE ON FUNCTION "users_lock_for_change"(uuid, uuid) TO <admin_role>;
GRANT EXECUTE ON FUNCTION "users_set_enabled"(uuid, uuid, boolean) TO <admin_role>;
```

Nothing checks the grants at boot. Without them the account operations fail
with `500` and log `permission denied`, and change nothing; no other route
needs them. The `admin` nodes now also load the mail transport, to send an
invitation. An `admin` node whose roles are split from `api` cannot open a
realm's mail secret, since the `admin` role decrypts no stored secret, and
refuses an invitation with an address with `409`.

### Roles and groups need migration 0099's grants, and lock `oauth_clients` briefly

The admin API now manages a realm's roles and flat groups, and the realm file
holds them ([#1324](https://github.com/qauth-labs/qauth/issues/1324),
[Admin API](/reference/admin-api/#roles-and-groups)). Migration 0099 adds the
`groups`, `group_members` and `group_roles` tables, a `version` column on
`roles`, and two triggers: one refuses a role given to an account of another
realm, and one adds every account created, a service account's aside, to its
realm's default groups. A
role's name is now unique within its realm (a realm role) or its client (a
client role), and a client role is deleted with its client, where its client
used to be set to `NULL`.

The migration adds a unique constraint on `oauth_clients (id, realm_id)`, which
builds an index from the whole table, under a lock that also holds back reads
of `oauth_clients` until the migration run commits: a token or authorization
request that reads a client waits until then. We have not measured the pause;
to estimate it, count the table first:

```sql
SELECT count(*) FROM oauth_clients;
```

With many rows, run the migration at a quiet hour. A realm with two roles of one
name, which the new unique indexes refuse, fails the migration and changes
nothing: rename one first.

A deployment whose migration runner grants the roles' database users
([above](#each-role-can-connect-as-a-database-user-of-its-own)), or whose roles
connect as the one user that owns the tables, needs nothing. One that applies
the grants by hand applies, before the new version starts:

```sql
GRANT SELECT, INSERT, UPDATE, DELETE ON roles, groups TO <admin_role>;
GRANT SELECT, INSERT, DELETE ON user_roles, group_members, group_roles TO <admin_role>;
```

Nothing checks the grants at boot. Without them the role and group operations
fail with `500` and log `permission denied`, and change nothing.

### Changing a user's sign-in needs migration 0100's grants

The admin API now sends and copies a set-up or reset link, changes an
account's address and removes its passkeys, authenticator app, recovery codes
and linked accounts ([#1323](https://github.com/qauth-labs/qauth/issues/1323),
[Accounts](/operate/accounts/#manage-accounts-through-the-admin-api)).
Migration 0100 lets `user_invitations` keep a link with no address (a copied
link's) and adds its `delivery` column; the `admin` role writes none of the
tables it changes, and does it through five `SECURITY DEFINER` functions. It
also reads, of `user_recovery_codes`, only the columns that hold no code.

The migration rewrites no row: the new column's default is a constant, and the
check that names its two values reads `user_invitations` alone, a table of one
row per account with a live link.

A deployment whose migration runner grants the roles' database users
([above](#each-role-can-connect-as-a-database-user-of-its-own)), or whose
roles connect as the one user that owns the tables, needs nothing. One that
applies the grants by hand applies, before the new version starts:

```sql
GRANT SELECT (realm_id, user_id, created_at, used_at) ON user_recovery_codes TO <admin_role>;
GRANT EXECUTE ON FUNCTION "users_issue_setup_link"(uuid, uuid, varchar, varchar, bytea, bigint, bigint) TO <admin_role>;
GRANT EXECUTE ON FUNCTION "user_credentials_for_removal"(uuid, uuid) TO <admin_role>;
GRANT EXECUTE ON FUNCTION "users_remove_credential"(uuid, uuid, uuid) TO <admin_role>;
GRANT EXECUTE ON FUNCTION "users_delete_recovery_codes"(uuid, uuid) TO <admin_role>;
GRANT EXECUTE ON FUNCTION "users_change_password_identifier"(uuid, uuid, varchar) TO <admin_role>;
```

Nothing checks the grants at boot. Without them these operations fail with
`500` and log `permission denied`, and change nothing; reading an account
fails the same way, since it now shows the account's recovery codes.

### The account API moves to `v1-rc.1`

The account security log gains a kind, `setup_link_issued`: an admin issued a
one-time link that sets up or resets how the account signs in
([#1323](https://github.com/qauth-labs/qauth/issues/1323)). The kinds are a
closed set that a console may branch on, so adding one is a breaking change of
the account API, and before 1.0.0 a breaking change raises the release
candidate ([API conventions](/reference/api-conventions/)). The account API is
now served at `/account/v1-rc.1`, to tokens whose audience is
`urn:qauth:aud:account:v1-rc.1`, and nothing is served at `/account/v1-rc.0`
any more.

- **An account console's backend** calls `/account/v1-rc.1` and asks for the
  resource `urn:qauth:aud:account:v1-rc.1`. A backend built on the typed client
  regenerates it from `/account/v1-rc.1/openapi.json`.
- **Its client** lists `urn:qauth:aud:account:v1-rc.1` in its `audience` in
  place of `urn:qauth:aud:account:v1-rc.0`, through the admin API or the seed
  manifest. No migration rewrites a client's `audience`: until the operator
  changes it, the client gets no token for the new audience, and the account
  API refuses a token for the old one with `401`.
- **An admin's act-chain token** for the account API carries the new audience;
  there is nothing to change.

### Opening a set-up link needs migration 0101's grants

The set-up link an admin's invitation mails, and the links an admin sends or
copies, now open a page where the person sets a password or a passkey, or,
for an account that holds a password, chooses a new one
([#1388](https://github.com/qauth-labs/qauth/issues/1388),
[Accounts](/operate/accounts/#manage-accounts-through-the-admin-api)).
Migration 0101 adds three `SECURITY DEFINER` functions through which the `web`
role reads whether a link may still be used and spends it, once; no role but
`admin` holds a grant on `user_invitations`. The migration rewrites no row.

A deployment whose migration runner grants the roles' database users
([above](#each-role-can-connect-as-a-database-user-of-its-own)), or whose
roles connect as the one user that owns the tables, needs nothing. One that
applies the grants by hand applies, before the new version starts:

```sql
GRANT EXECUTE ON FUNCTION "user_invitations_find_redeemable"(uuid, bytea, bigint) TO <web_role>;
GRANT EXECUTE ON FUNCTION "user_invitations_redeem"(uuid, uuid, uuid, bigint, uuid) TO <web_role>;
GRANT EXECUTE ON FUNCTION "user_invitations_redeem_reset"(uuid, uuid, uuid, bigint, uuid) TO <web_role>;
```

Nothing checks the grants at boot. Without them a set-up link fails with
`500` and logs `permission denied`, and spends nothing.

### Client secrets need migration 0102's grants

A confidential client now holds one or two secrets, so it can move to a new
one before the old one is retired
([#606](https://github.com/qauth-labs/qauth/issues/606)). Migration 0102 adds
the `oauth_client_secrets` table and copies into it the secret of every client
that authenticates with one (`client_secret_basic` or `client_secret_post`);
a client of another method gets no row. The token, introspection and
revocation endpoints read a client's secrets from that table from this
release. `oauth_clients.client_secret_hash` stays for now, and a trigger on
`oauth_clients` keeps the table in step with it, so a node of the previous
release authenticates a client as before during a rolling upgrade, and a
secret it replaces replaces the client's secrets here.

The migration reads `oauth_clients` once for the copy. The trigger and the
table's foreign keys take a lock that holds back writes to `oauth_clients`,
and to `realms`, until the migration run commits; reads go on. We have not
measured the pause.

A deployment whose migration runner grants the roles' database users
([above](#each-role-can-connect-as-a-database-user-of-its-own)), or whose
roles connect as the one user that owns the tables, needs nothing. One that
applies the grants by hand applies, before the new version starts:

```sql
GRANT SELECT, INSERT, UPDATE, DELETE ON oauth_client_secrets TO <api_role>;
GRANT SELECT, INSERT, UPDATE, DELETE ON oauth_client_secrets TO <admin_role>;
```

Nothing checks the grants at boot. Without them the `api` role cannot read a
client's secrets: every request that authenticates a client with its secret,
at the token, introspection and revocation endpoints, fails and logs
`permission denied`, and so do the secret operations of the developer and
admin APIs. The trigger runs as the table's owner and needs no grant.

### CIMD clients are read by draft `-03`

QAuth now reads a client's metadata document by draft `-03` of the Client ID
Metadata Document specification
([#1178](https://github.com/qauth-labs/qauth/issues/1178),
[Client ID Metadata Documents](/operate/docker/#client-id-metadata-documents-cimd));
the citation stays at `-00`, which MCP names. Ask the owners of the CIMD
clients your realms trust to check their documents against these rules before
you upgrade:

- **Client authentication.** It comes from
  `token_endpoint_auth_methods_supported`, else `token_endpoint_auth_method`,
  else `none`, and QAuth picks `private_key_jwt` when the document offers it;
  the document must then publish `jwks`, or a `jwks_uri` that is an absolute
  `https` URL. A document that declares `private_key_jwt` with neither `jwks`
  nor an `https` `jwks_uri`, offers only methods QAuth does not
  support (such as `client_secret_basic`), or names a
  `token_endpoint_auth_method` its `token_endpoint_auth_methods_supported`
  does not list, is refused with `invalid_client`; the previous release made
  it a public client. A client already stored is read again at its next
  request: a public client whose document offers `private_key_jwt` with keys
  becomes a `private_key_jwt` client, and its requests without an assertion, a
  public refresh included, get `invalid_client`.
- **Answers.** `/oauth/authorize` answers a refused document `invalid_client`
  (HTTP `400`) instead of `invalid_request`, and a document it cannot fetch
  `503` with `Retry-After`; neither redirects to the client. A fetch that
  fails for a reason that may pass (a timeout, a network error, a `429`, a
  `5xx`) no longer refuses the client: the last valid copy of its document is
  served for up to `CIMD_CACHE_MAX_TTL` past its own cache lifetime, and
  without one the token endpoint answers `503`.
- **The `client_id`.** One that is not already in the form QAuth fetches (an
  upper-case host, the default port `:443`, a dot segment, an empty userinfo,
  a trailing `#`) is no longer a CIMD client, and the seed manifest's
  `cimd_clients` refuses it. One equal to the realm's issuer, to a trusted
  ID-JAG issuer while ID-JAG is on, or to a protected resource of the realm is
  refused before any fetch.
- **Refresh tokens.** When a client's document comes back naming another
  `client_id`, the refresh tokens stored under its URL are revoked
  (`cimd_client_id_mismatch`). A transient fetch failure revokes nothing.
- **Client assertions.** For every client, CIMD or not, an assertion whose
  `typ` names another kind of JWT (`at+jwt`, a DPoP proof, a logout token) is
  refused; `JWT`, `client-authentication+jwt` and no `typ` are accepted.

### A secret with a client assertion is refused at revocation and introspection

`/oauth/revoke` and `/oauth/introspect` take `private_key_jwt` from this
release ([#626](https://github.com/qauth-labs/qauth/issues/626)), by the
token endpoint's rules: a request carries one authentication method, and a
client uses only the method it registered. A client that authenticates with
its secret and also sends `client_assertion` or `client_assertion_type` is
now refused with `invalid_client`; the previous release ignored them. Discovery
adds `private_key_jwt` to both endpoints' authentication methods. During a
rolling upgrade a node of the previous release does not take an assertion at
either endpoint: a `private_key_jwt` client revokes and introspects with one
once every node runs this release.

### Several accounts in one browser

A browser now keeps a session for each of up to five accounts of a realm
([#548](https://github.com/qauth-labs/qauth/issues/548)). A relying party
sees:

- **`/oauth/authorize`** picks the account a `login_hint` or a verified
  `id_token_hint` issued to the client names, among the browser's accounts.
  `prompt=none` with several accounts signed in and no hint is answered
  `account_selection_required`, and a hint that names no signed-in account
  `login_required`. `prompt=select_account` shows the account chooser
  ([#657](https://github.com/qauth-labs/qauth/issues/657)) and discovery
  lists it. In v0.3.1 the chooser also needed the switch `ACCOUNT_CHOOSER_ENABLED`,
  which is gone since
  ([below](#the-account-chooser-needs-no-switch-account_chooser_enabled-is-gone)).
- **A sign-out ends only the sessions it names.** RP-initiated logout with a
  valid `id_token_hint` ends the one session the hint names by its `sid`; the
  account's sessions in other browsers stay signed in. The hosted account
  page and "Not you?" each end one session too.
  `POST /auth/logout` ends every hosted session of the account, in every
  browser, and revokes its refresh tokens. The browser's other accounts stay
  signed in, and the session cookie is cleared only when no account is left
  on it.
- **A sign-in asked for again** (`prompt=login`, a `max_age` or a dangerous
  scope) to an account the browser holds ends its older session as `reset`,
  which sends a back-channel logout to each app that session signed in to.

During a rolling upgrade a node of the previous release acts on the account
the browser acts as alone. A sign-in there writes a cookie that names its one
session, and a sign-out there clears the cookie: the browser's other accounts
drop out of it, and their users sign in again. Their sessions are not ended
by it.

### Import plans made before the upgrade are made again

Each change of an import plan now carries `selected`, and the
`environmentBound` mark of a redirect URI change is precise
([#555](https://github.com/qauth-labs/qauth/issues/555),
[Promotion](/operate/sandbox-realm/#promotion)), so the digest of a plan
differs from the one the previous release gave for the same file. A dry run
made before the upgrade answers `409 plan_changed` at its apply: run it again.
An import approval filed before the upgrade cannot be used: file it again.

### `token.introspected` is recorded once per token and client

`/oauth/introspect` records `token.introspected` for a resource server's first
introspection of a token, and nothing for a repeat while the token lives
([#1225](https://github.com/qauth-labs/qauth/issues/1225)); another client
introspecting the same token records its own. A subscriber, an export or a
dashboard that counts the event counts introspected tokens per resource server
from now on, not calls. `token.introspection_failed` is unchanged. The server
keeps a marker in Redis for each token and client, for the token's remaining
lifetime; when Redis does not answer, the event is recorded as before. During
a rolling upgrade, nodes of the previous release record every call.

### Tokens name the upstream provider of a sign-in

From this release the ID token and the access token of a sign-in completed
through an upstream provider carry the provider's type in `qauth_upstream`,
and every refresh keeps it
([#1176](https://github.com/qauth-labs/qauth/issues/1176)). Migration 0103
adds three empty columns for it: `sessions.upstream`,
`authorization_codes.upstream` and `refresh_tokens.upstream`. It rewrites no
row and reads none of the tables: its CHECKs are added `NOT VALID`, because
every existing row is empty in the new columns. It first locks `sessions`,
then `authorization_codes`, then `refresh_tokens`, in a code mint's order, so
sign-ins, session reads that miss the cache, codes and refreshes wait until the
runner commits, which takes moments. The migration sets no `lock_timeout`: run
it when no long transaction holds any of the three tables. A code exchange
takes the tables in another order, so one that runs at the same moment can
deadlock with the migration: Postgres then ends one of the two
(`deadlock detected`, SQLSTATE `40P01`). If it ends the runner, nothing was
applied; run it again.

The session cache's entries change layout. An entry the previous release wrote
is read as a miss once, and the session comes from Postgres; during a rolling
upgrade the two releases miss each other's entries the same way.

Tokens issued from what existed before the upgrade name no provider, until the
user signs in again: a browser session from before the upgrade, a session or a
code a node of the previous release makes, and a refresh family from before
the upgrade or one such a node refreshes. A relying party that requires a
provider by the claim sends that user to sign in again.

### Boot warnings for RSA keys shorter than 3072 bits

Every RSA key QAuth generates now has 3072 bits
([#1251](https://github.com/qauth-labs/qauth/issues/1251)): a new realm's
RS256 token key, and the RS256 event, federation, trust anchor and upstream
keys it makes. A configured or imported RSA key still needs 2048 bits. At
every boot the signer logs a warning for each published RSA key under 3072
bits that is `active` or `next`, in every realm, with its realm, purpose,
`kid` and length, and its variable when a key variable set it. The first 20
such keys get a line each, and one more line counts the rest, so a
deployment with more than 20 does not see every `kid` in the log. Nothing needs
doing for the upgrade. To clear a warning, rotate the key, which makes a
3072-bit one, or configure or import a key of at least 3072 bits; the
`token_signing` keys rotate on their own.

### Admin tokens need a passkey sign-in, and approvals use the passkey factor

From this release a person's token gets an admin scope (`qauth:admin:*`) or
the admin API's audience only when the sign-in that started it used a passkey
that verified the user: the code or the refresh family records `pop` in its
`amr` ([#623](https://github.com/qauth-labs/qauth/issues/623), ADR-019
Decision 7). A refresh asks for no new passkey, and the refresh family still
ends with the session. A sign-in with a password, alone or with a one-time
code, gets the token without the admin scopes; a request left with nothing
but admin scopes, or one for the admin audience, is refused (`invalid_scope`
or `invalid_target`, recorded as `admin_without_passkey`, or as
`admin_account_without_passkey` for an account with no passkey). An account that
holds no passkey of its realm is told so, and pointed to its one-time admin
enrolment (`enrol-admin`, the break-glass command), where an admin registers
one. Service accounts sign in with no person and keep their own rule.

Before the upgrade, make sure each person who uses the admin API holds a
passkey of their realm, and signs in to the admin console with it.
Passkeys need `WEBAUTHN_ENABLED=true`; with passkeys off, no new sign-in
gets an admin token, but a refresh family that a passkey sign-in started
still refreshes with its admin scopes until it ends with its session or
expires. To take the admin API from those, end the sessions or revoke the
admin grants. Tokens and refresh families issued before the upgrade keep
their scopes until they expire: a family a password sign-in started gets no
admin scope at its next refresh.

The approval page now verifies approvals with the passkey factor while
passkeys are on: the approver answers with a passkey of its own account in
its own realm, the user verified. An admin with no passkey cannot approve,
and `approvals.list` shows it as `no_passkey`. The approval and its audit row
name the passkey's credential id. The image no longer carries `src/testing`,
the test support, the test-only approval factor among it.

### Unclaimed accounts end at the first mailbox proof

From this release, an [unclaimed account](/operate/accounts/#unclaimed-accounts)
does not keep its address: a password account whose address nobody ever
proved, and that no operator verified
([#641](https://github.com/qauth-labs/qauth/issues/641), ADR-017 Decision 8).
The first person who proves the address's mailbox on the hosted pages, with the
code of a registration or of a password reset, ends the account and gets a new
one with a new `sub`. The end deletes the account with everything it holds,
the clients and API keys it owns as a developer included, and sends a
back-channel logout for its `sub` to every app it signed in to.

Before the upgrade, ask the owners of unverified accounts to sign in and
confirm their address, developers first: an unclaimed developer account loses
its clients and API keys at the first reset or registration of its address.
While the realm requires verified accounts (`accounts.requireVerifiedAccount`,
on by default), a sign-in on the hosted pages mails the code that confirms it.
In a realm that does not, a sign-in confirms nothing, and a password reset
replaces the account: there an operator
[verifies](/operate/accounts/#verify-an-account) the accounts to keep, which
claims them. The query under [Unclaimed accounts](/operate/accounts/#unclaimed-accounts)
lists them, with the clients each one owns. Until its address is proved, an
unclaimed account binds no passkey or authenticator app.

Migration 0104 drops the foreign key from `audit_logs.user_id` to `users`, so
an audit row keeps its account's id after the account is deleted, by the end
of an unclaimed account or by an admin; before, the id was cleared. Dropping
the key locks `audit_logs` and `users` for a moment: writes to them wait
until the runner commits. The migration adds the functions
`users_lock_unclaimed` and `users_end_unclaimed`, which run as their owner
and which only the `web` role executes, so the hosted pages end an account
without the right to delete from `users`.

A deployment whose migration runner grants the roles' database users
([above](#each-role-can-connect-as-a-database-user-of-its-own)), or whose
roles connect as the one user that owns the tables, needs nothing. One that
applies the grants by hand applies, before the new version starts:

```sql
GRANT EXECUTE ON FUNCTION "users_lock_unclaimed"(uuid, uuid, varchar) TO <web_role>;
GRANT EXECUTE ON FUNCTION "users_end_unclaimed"(uuid, uuid, varchar) TO <web_role>;
```

Without them, a registration or a reset of an unclaimed account's address
fails once its new password passes: the page says the service is unavailable,
the log says `permission denied`, and nothing changes.

### Linking an enterprise subject needs migration 0105's grants

The admin API now links an enterprise ID-JAG subject to an account, removes
the link, and imports many links at once
([#432](https://github.com/qauth-labs/qauth/issues/432),
[Linking enterprise subjects to accounts](/operate/docker/#linking-enterprise-subjects-to-accounts)).
Migration 0105 adds two functions, `users_link_id_jag_subject` and
`users_unlink_id_jag_subject`, which run as their owner and which only the
`admin` role executes: the role still writes nothing of `user_credentials`
itself. The migration rewrites no row.

A link written by hand before the upgrade, as the only way to make the
jwt-bearer grant succeed until now, keeps working, and the admin API removes
it like any other.

A deployment whose migration runner grants the roles' database users
([above](#each-role-can-connect-as-a-database-user-of-its-own)), or whose
roles connect as the one user that owns the tables, needs nothing. One that
applies the grants by hand applies, before the new version starts:

```sql
GRANT EXECUTE ON FUNCTION "users_link_id_jag_subject"(uuid, uuid, text, text) TO <admin_role>;
GRANT EXECUTE ON FUNCTION "users_unlink_id_jag_subject"(uuid, uuid, uuid) TO <admin_role>;
```

Without them these operations fail with `500` and log `permission denied`, and
change nothing.

### The admin role reads consents and refresh-family links

Two grants of the `admin` role come with 0.3.1 and with no migration. The
admin API lists an account's consents, revokes one, and exports them with the
account's data ([#699](https://github.com/qauth-labs/qauth/issues/699)). It
also ends one session of an account (#699) and one client's part of a session
([#625](https://github.com/qauth-labs/qauth/issues/625)), and each revokes the
refresh families that session's sign-in opened. To find them it reads
`session_refresh_families`, which links the families of a session that is not a
browser's, and those an admin's consent started. A browser session's other
families have no row there: they are found by the sign-in's `auth_time`.

A deployment whose migration runner grants the roles' database users
([above](#each-role-can-connect-as-a-database-user-of-its-own)), or whose
roles connect as the one user that owns the tables, needs nothing. One that
applies the grants by hand applies, before the new version starts:

```sql
GRANT SELECT, UPDATE ON TABLE "oauth_consents" TO <admin_role>;
GRANT SELECT ON TABLE "session_refresh_families" TO <admin_role>;
```

Nothing checks the grants at boot. Without the first, the list of an
account's consents (`users.consents.list`), the revocation of one
(`users.consents.delete`) and the export of an account (`users.export`) fail
with `500` and log `permission denied`. Without the second, ending one session
of an account (`users.sessions.delete`) or of a client
(`clients.sessions.delete`) fails the same way, and changes nothing. Listing
sessions, and revoking all of an account's or a client's, need neither grant.

### Required actions for an account or a group: migration 0106

An admin now requires an action of an account at its next sign-in, alone or
for every member of a group
([#700](https://github.com/qauth-labs/qauth/issues/700)). Migration 0106 adds
the table `required_action_jobs`, one row per request for a group, and two
nullable columns to `user_required_actions` that say who asked. It rewrites no
row, and a node of the previous release works on the new schema.

**Run it at a quiet hour.** It locks three tables until the runner commits, on
nodes of either version. Reads and writes of `user_required_actions` wait, and
so does a sign-in that reads the account's required actions. Writes to `realms`
and `groups` wait; reads of them go on.

A deployment whose migration runner grants the roles' database users
([above](#each-role-can-connect-as-a-database-user-of-its-own)), or whose
roles connect as the one user that owns the tables, needs nothing. One that
applies the grants by hand applies, before the new version starts:

```sql
GRANT SELECT, INSERT, UPDATE ON TABLE "required_action_jobs" TO <admin_role>;
GRANT DELETE ON TABLE "user_required_actions" TO <admin_role>;
```

Without the first, requiring an action of a group's members
(`groups.requiredActionJobs.create`) and reading that job fail with `500` and
log `permission denied`. Without the second, clearing an account's required
action fails the same way. Neither changes anything then.

### Scripts move to an operator-listed CLI client

`POST /auth/login` is gone in this release
([below](#the-password-routes-under-auth-are-gone),
[ADR-017 Decision 12](/reference/records/adr/017-first-party-login/)). A
script that got its developer token from it moves with the upgrade: list a public client
with `management_api_access` in the seed manifest
([A client for scripts' management tokens](/operate/docker/#a-client-for-scripts-management-tokens-management_api_access))
and sign the script in through it
([Tokens for scripts and CI](/integrate/api-reference/#tokens-for-scripts-and-ci),
[#656](https://github.com/qauth-labs/qauth/issues/656)).

Migration 0107 adds the nullable `management_api_access` column to
`oauth_clients`, which no client sets until the seed lists one, and the CHECK
`oauth_clients_management_api_access_operator_only`, which keeps it off
dynamic, CIMD, agent and developer-owned clients. It rewrites no row. Adding
the CHECK reads `oauth_clients` once, and queries of the table wait until the
runner commits.

During a rolling upgrade, a node of the old version refuses the CLI client's
tokens at `/api/clients`, and a dynamic registration
that carries one (`401`), and a new node no longer answers `/auth/login`. List
the client right after the migration, and expect a script to fail until the
last old node is gone.

### The authorization challenge endpoint runs the sign-in engine on `api`

The experimental `POST /oauth/authorize-challenge`
([First-party login](/integrate/first-party-login/)) now signs users in, round
by round ([#665](https://github.com/qauth-labs/qauth/issues/665)). It is served
by the `api` role, which now loads the sign-in engine's plugins and
repositories, and a password reset there advances the user's session epoch, as
one on the hosted pages does. A registration or a reset there that proves the
mailbox of an unclaimed account ends that account through migration 0104's
functions, as the hosted pages do. No migration comes with it. A deployment
whose migration runner grants the roles' database users, or whose roles
connect as the one user that owns the tables, needs nothing. One that applies
the grants by hand adds these before it turns `FIRST_PARTY_LOGIN_ENABLED` on:

```sql
GRANT SELECT, INSERT, UPDATE ON TABLE "user_session_epochs" TO <api_role>;
GRANT EXECUTE ON FUNCTION "users_lock_unclaimed"(uuid, uuid, varchar) TO <api_role>;
GRANT EXECUTE ON FUNCTION "users_end_unclaimed"(uuid, uuid, varchar) TO <api_role>;
```

Without them, a password reset at the endpoint, or a registration or a reset
of an unclaimed account's address, fails with `permission denied` in the log,
and the endpoint answers `503`.

### A realm's brand logos: migration 0112

An admin uploads a realm's logos, one for the light and one for the dark
scheme ([#695](https://github.com/qauth-labs/qauth/issues/695),
[The brand logo](/reference/admin-api/#the-brand-logo)), and the sign-in pages
and the realm's mail show them. Migration 0112 adds the table
`realm_brand_logos` and rewrites no row. Its foreign key makes writes to
`realms` wait until the runner commits; reads go on.

A deployment whose migration runner grants the roles' database users
([above](#each-role-can-connect-as-a-database-user-of-its-own)), or whose
roles connect as the one user that owns the tables, needs nothing. One that
applies the grants by hand applies, before the new version starts:

```sql
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE "realm_brand_logos" TO <admin_role>;
GRANT SELECT ON TABLE "realm_brand_logos" TO <web_role>, <api_role>;
```

**Without the `web` role's grant nobody signs in on the hosted pages:** every
step of a sign-in reads the realm's logos, uploaded or not, so each fails with
`500` and logs `permission denied for table realm_brand_logos`. Without the
`admin` role's, the logo operations fail the same way. Without the `api` role's,
the mail that role sends goes out without the logo, with a warning.

### Profile values: migration 0113

A realm's user profile schema names the fields its accounts have
([#697](https://github.com/qauth-labs/qauth/issues/697)). Migration 0113 adds
the function `user_attributes_set_profile_value`, which writes one field's
value as the table's owner. The `admin` role runs it when an admin edits an
account's profile, and the `web` role when a person fills in the `profile` step
of a sign-in or a registration. It changes no table and locks none.

A deployment whose migration runner grants the roles' database users
([above](#each-role-can-connect-as-a-database-user-of-its-own)), or whose
roles connect as the one user that owns the tables, needs nothing. One that
applies the grants by hand applies, before the new version starts:

```sql
GRANT EXECUTE ON FUNCTION "user_attributes_set_profile_value"(uuid, uuid, text, text, text, bigint) TO <admin_role>, <web_role>;
```

Without it an edited profile is not saved: the request fails and logs
`permission denied`. The `api` role needs the same grant for a person's own
edits ([below](#the-account-console-edits-the-persons-profile-upgrade-the-auth-server-first)).

### Each realm's scope catalog: migration 0114

Each realm now holds a scope catalog: its scopes, their consent texts by
locale, whether each is sensitive, and the clients each is open to
([#702](https://github.com/qauth-labs/qauth/issues/702),
[Admin API](/reference/admin-api/#scope-catalog)). Migration 0114 adds the
`realm_scopes` table, gives every realm the system scopes (`openid`,
`profile`, `email`, `offline_access`, `agent:readonly`, `agent:admin` and
`agent:exec`), and adds a trigger that gives every realm created later
the same. The first four keep the consent texts QAuth showed before; the
agent scopes, which the consent page showed by their value alone, now show a
text of their own. The trigger's function runs as its owner. The migration
rewrites no other row.

No client gets more or less after the upgrade: the system scopes are open to
every client, so each client gets what its own `scopes` list, or a
registered resource server, gave it before, and discovery's
`scopes_supported` lists the same scopes. A scope an admin adds to the
catalog later narrows who gets it: only the clients it is open to, among
those it would be granted to without the catalog.

A deployment whose migration runner grants the roles' database users
([above](#each-role-can-connect-as-a-database-user-of-its-own)), or whose
roles connect as the one user that owns the tables, needs nothing. One that
applies the grants by hand applies, before the new version starts:

```sql
GRANT SELECT ON TABLE "realm_scopes" TO <web_role>, <api_role>;
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE "realm_scopes" TO <admin_role>;
```

Nothing checks the grants at boot. Without them an authorization or token
request, discovery and the consent page fail with `500` and log
`permission denied`, as do the scope catalog operations and an import of a
realm file.

### The event viewers: migration 0115

The admin console shows a realm's user events and admin events, and the admin
API's `events.list` filters by four more members
([#706](https://github.com/qauth-labs/qauth/issues/706),
[Events](/reference/admin-api/#events)). Migration 0115 adds the function
`events_oldest_kept` and a second `events_read_page`, with thirteen arguments.
The one with nine arguments stays for the nodes of the previous release. It
changes no table and locks none.

A deployment whose migration runner grants the roles' database users
([above](#each-role-can-connect-as-a-database-user-of-its-own)), or whose
roles connect as the one user that owns the tables, needs nothing. One that
applies the grants by hand applies, before the new version starts:

```sql
GRANT EXECUTE ON FUNCTION "events_read_page"(uuid, xid8, bigint, integer, text[], text, text, text, bigint, text, text, text, bigint) TO <admin_role>;
GRANT EXECUTE ON FUNCTION "events_oldest_kept"(uuid) TO <admin_role>;
```

Without the first, **every** `events.list` request fails with `500` and logs
`permission denied`, with a new filter or without one: a consumer that reads the
event API stops. Its cursor stays good, so it reads on once the grant is there.
Without the second, `eventRetention.get` fails the same way.

### Resource servers a developer registers: migration 0116

A developer now registers resource servers through the developer API and the portal
([#605](https://github.com/qauth-labs/qauth/issues/605)). Migration 0116 adds three columns to
`protected_resources`: `name`, `owner_user_id` (the developer, `NULL` for an operator's resource,
set to `NULL` when the account is deleted) and `status`, whose default is `approved`. It rewrites
no row, so every resource registered before stays in force, and the realm file, the seed and the
admin API go on registering resources that are in force at once.

The new realm policy `resourceServers.approvalRequired` is on in every realm: a resource server a
developer registers is `pending` and binds no scope until an admin approves it. An admin turns it off per realm (a loosening, `security` change).

The `api` role now writes `protected_resources`, as the developer API registers, changes and
deletes a developer's resource servers. A deployment whose migration runner grants the roles'
database users ([above](#each-role-can-connect-as-a-database-user-of-its-own)), or whose roles
connect as the one user that owns the tables, needs nothing. One that applies the grants by hand
applies, before the new version starts:

```sql
GRANT INSERT, UPDATE, DELETE ON TABLE "protected_resources" TO <api_role>;
```

Without it a registration fails with `500` and logs `permission denied`.

During a rolling upgrade, a node of the previous release reads every resource as in force: it
grants the scopes of a resource server that is pending, rejected or disabled. Finish the rollout
before developers register resource servers, or keep the portal's new pages from them until it is
done.

### Token mappers: migration 0117

A realm turns an account's attributes, roles and groups into claims of its
tokens with mappers
([#703](https://github.com/qauth-labs/qauth/issues/703),
[Token mappers](/reference/admin-api/#token-mappers)). No realm has one after
the upgrade, so no token changes. Migration 0117 adds the table `token_mappers`
and a unique constraint to `realm_scopes`, and rewrites no row. Its foreign keys
make writes to `realms` and `oauth_clients`, such as a client registration, wait
until the runner commits; reads go on.

A deployment whose migration runner grants the roles' database users
([above](#each-role-can-connect-as-a-database-user-of-its-own)), or whose
roles connect as the one user that owns the tables, needs nothing. One that
applies the grants by hand applies, before the new version starts:

```sql
GRANT SELECT ON TABLE "token_mappers" TO <web_role>, <api_role>;
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE "token_mappers" TO <admin_role>;
GRANT SELECT ON TABLE "roles", "user_roles", "groups", "group_members", "group_roles" TO <api_role>;
```

**Without the first, no user gets a token:** the token endpoint looks for
mappers at every grant that names an account, whether the realm has one or not,
and fails with `500` and `permission denied for table token_mappers` in the log.
The userinfo endpoint and the consent page fail too. Without the second, the
mapper operations and the export of a realm file fail. Without the third, these
fail: a token with a role or group mapper, every `client_credentials` token,
which reads the roles of the client's service account, and a person's profile in
the account API, which lists their groups.

### The security log and device recognition: migration 0118

The account console's security log, device recognition and "This wasn't me" ship
([#689](https://github.com/qauth-labs/qauth/issues/689)). Migration 0118 adds a new, empty table,
`user_devices`: one row per account and browser, keyed by a SHA-256 of the random device id the signed
`__Host-qauth_device` cookie holds, bound to the account, never the id itself. It also adds three `SECURITY
DEFINER` functions that read one account's own events for the account API, as the `api` role may
not read the event store: `events_security_log_page`, `events_security_log_entry` and
`events_security_log_reported`. It rewrites no row.

The `web` role writes `user_devices` at every browser sign-in, and the `api` role runs the three
functions. A deployment whose migration runner grants the roles' database users
([above](#each-role-can-connect-as-a-database-user-of-its-own)), or whose roles connect as the one
user that owns the tables, needs nothing. One that applies the grants by hand applies, before the
new version starts:

```sql
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE "user_devices" TO <web_role>;
GRANT EXECUTE ON FUNCTION "events_security_log_page"(uuid, text, jsonb, bigint, bigint, uuid, integer) TO <api_role>;
GRANT EXECUTE ON FUNCTION "events_security_log_entry"(uuid, text, uuid) TO <api_role>;
GRANT EXECUTE ON FUNCTION "events_security_log_reported"(uuid, text, text, text[]) TO <api_role>;
```

Without the first, a sign-in still succeeds, but its browser is not recognised and the server logs
`device recognition failed; the sign-in stands`; without the others, the security log answers
`500` and logs `permission denied`.

The log reaches as far back as the realm keeps its user events (`user_event_retention_days`, 90
days by default). Every browser is a new device at its first sign-in after the upgrade, as no
browser holds a device cookie yet. A rolling upgrade is safe: a node of the previous release signs
in without recognising the browser, and its sign-ins carry no session id, so the log lists them
and does not offer "This wasn't me" on them.

### The old consent routes are gone

The account console lists a person's connected apps and disconnects one
through the account API's `/account/v1-rc.1/consents`
([#691](https://github.com/qauth-labs/qauth/issues/691),
[#1497](https://github.com/qauth-labs/qauth/issues/1497)). Four routes that
v0.2 deprecated answer `404` from this release:

| Gone                        | Use instead                                    |
| --------------------------- | ---------------------------------------------- |
| `GET /api/consents`         | `GET /account/v1-rc.1/consents`                |
| `DELETE /api/consents/{id}` | `DELETE /account/v1-rc.1/consents/{consentId}` |
| `GET /consents`             | `GET /account/v1-rc.1/consents`                |
| `DELETE /consents/{id}`     | `DELETE /account/v1-rc.1/consents/{consentId}` |

The developer API's own copy of the list, `/developer/v1-rc.0/consents`, is
gone too ([below](#the-developer-api-moves-to-v1-rc1)), so a script that still
calls `/api/consents` needs a token for the account API: its client lists
`urn:qauth:aud:account:v1-rc.1` in its `audience` and `qauth:account:read` in
its `scopes`, and it asks for that resource with that scope. It
reads the list from `items` instead of `consents`, with `client_id` and
`client_name` for `clientId` and `clientName`, `grantedAt` as an RFC 3339
time, and further pages under `nextCursor`.

To disconnect an app, a person uses the account console. A program can do it
with `qauth:account:write`, but that scope is far wider than the routes it
replaces: it reaches every write of the person's account, ending their
sessions and, soon after a sign-in, deleting the account among them. Do not
add it to a command-line client on developers' machines; give it to a
confidential client of its own, or to none. The CSRF token that
`GET /consents` carried has no use left: the one route that still took it is
gone too ([below](#wallet-linkings-json-api-is-gone)). There is no migration.

### Wallet linking's JSON API is gone

`POST /auth/link/wallet` and `GET /auth/link/wallet/{handle}` answer `404` from
this release ([#1497](https://github.com/qauth-labs/qauth/issues/1497)). They
were experimental and served only with `WALLET_FEDERATION_ENABLED` on. The
account console and the hosted pages never called them, so only an app of your
own that did is affected:

- **Any app** links to `/interaction/v1-rc.0/wallet/link` on the realm's host.
  It signs the person in again first when their sign-in is older than five
  minutes, says how the link ended, and does not come back to the app.
- **An app of your own that manages people's accounts**, as the account console
  does, sends the browser to `/oauth/authorize` with
  [`qauth_action=link_wallet`](/integrate/oauth-flow/#linking-a-wallet-qauth_actionlink_wallet)
  and gets it back. **The code comes back whether or not a wallet was linked**,
  so the app reads `GET /account/v1-rc.1/wallets` to learn what happened. The
  request needs a client whose audience is the account API, which can change how
  a person signs in: do not give an app that audience only for this link.

Both run on the hosted pages, so a deployment that links wallets needs the
ceremony app. Neither needs a CSRF token from the app: each step of the hosted
pages carries its own. A link that the JSON API started and the upgrade
interrupted, six minutes at most, ends on the refusal page and links nothing;
the person starts again. If your reverse proxy routes `/consents` or
`/auth/link/wallet` by name, take those rules out.

### A person changes their own address: migration 0119

A person changes the address they sign in with, or their contact address, in
the account console ([#690](https://github.com/qauth-labs/qauth/issues/690)).
**It is on in every realm after the upgrade.** To keep changes of the sign-in
address for an admin, set the realm policy `accounts.allowIdentifierChange` to
`false`; the contact address stays the person's to change.

Migration 0119 adds three functions that run as their owner,
`users_change_own_password_identifier`, `users_own_contact_address` and
`users_change_own_contact_address`. It changes no table and locks none.

A deployment whose migration runner grants the roles' database users
([above](#each-role-can-connect-as-a-database-user-of-its-own)), or whose
roles connect as the one user that owns the tables, needs nothing. One that
applies the grants by hand applies, before the new version starts:

```sql
GRANT EXECUTE ON FUNCTION "users_change_own_password_identifier"(uuid, uuid, varchar, varchar) TO <api_role>;
GRANT EXECUTE ON FUNCTION "users_own_contact_address"(uuid, uuid) TO <api_role>, <web_role>;
GRANT EXECUTE ON FUNCTION "users_change_own_contact_address"(uuid, uuid, varchar, varchar) TO <api_role>;
```

Without them the console's address page and the change fail with `500` and log
`permission denied`. Without the second, a person cannot delete their own
account either, and the
[security notices](#security-notices-and-mail-in-the-realms-brand) are not sent.

### A person can delete their own account: migration 0120

A person can delete their own account, in the account console and through the account API
([#692](https://github.com/qauth-labs/qauth/issues/692),
[When a person deletes their own account](/operate/accounts/#when-a-person-deletes-their-own-account)).
**It is on in every realm after the upgrade.** To keep deletions for an admin, set the realm policy
`accounts.allowSelfDeletion` to `false`: a realm whose relying party owns account closing needs that
([Account closing at a relying party](/operate/account-closing/#keep-account-closing-at-the-relying-party)).

Migration 0120 adds two functions that run as their owner, `users_self_deletion_allowed` and
`users_delete_own_account`, and rewrites no row. The `api` role runs them, and
`users_lock_for_deletion`, which only the `admin` role ran before; it still deletes no `users` row
itself. A deployment whose migration runner grants the roles' database users
([above](#each-role-can-connect-as-a-database-user-of-its-own)), or whose roles connect as the one
user that owns the tables, needs nothing. One that applies the grants by hand applies, before the
new version starts:

```sql
GRANT EXECUTE ON FUNCTION "users_lock_for_deletion"(uuid, uuid) TO <api_role>;
GRANT EXECUTE ON FUNCTION "users_self_deletion_allowed"(uuid, uuid) TO <api_role>;
GRANT EXECUTE ON FUNCTION "users_delete_own_account"(uuid, uuid) TO <api_role>;
```

Without them the console's deletion page and the two operations answer `500` and log
`permission denied`, and nothing is deleted.

### The account chooser needs no switch: `ACCOUNT_CHOOSER_ENABLED` is gone

The bundled ceremony app shows the account chooser
([#658](https://github.com/qauth-labs/qauth/issues/658)), so the experimental switch v0.3.1 had for
it is gone. `prompt=select_account` shows the chooser and discovery's `prompt_values_supported` lists
`select_account`.

- **Remove `ACCOUNT_CHOOSER_ENABLED`** from the environment, whatever its value. The server does not
  start while it is set, and names it.
- **Deploy the ceremony app of this release once every auth server node runs it.** A v0.3.1 node
  does not know the sign-out the new chooser sends, and would take it for a choice of that account.
  Until the new ceremony app runs, the older one has no screen for the `select_account` step and
  shows its "cannot be shown" page for it.
- **A ceremony app of your own** must show the
  [`select_account` step](/reference/interaction-api/#select_account). Its answer also takes
  `decision`: `sign_out` ends the session of the account it names in this browser and brings the
  chooser back with the others. Without `decision` the answer chooses the account, as before.
- **An app that sent `prompt=select_account` to get a fresh sign-in** must send `prompt=login` or
  `max_age` for that. Without the switch the prompt started a new sign-in; now a person who chooses
  a listed account goes on with no password.

There is no migration.

### The ceremony app is the only sign-in, and the auth server serves nothing under `/ui/`

Every browser sign-in and consent runs as an interaction on the ceremony app's page
`/ui/interaction/{id}` ([#709](https://github.com/qauth-labs/qauth/issues/709),
[Hosted UI](/integrate/hosted-ui/)). The auth server's own sign-in, consent and account pages are
gone, and every path under `/ui/` answers `404` there. **A deployment without a ceremony app cannot
sign anyone in with a browser after this upgrade.**

Before the upgrade:

- **Run a ceremony app behind every realm's origin.** The reverse proxy sends `/ui/*` to it and every
  other path to the auth server ([Reverse proxy](/operate/reverse-proxy/)). The bundled app is the
  `ceremony-app` service of `docker-compose.yml`. Deploy the app of this release: it has the screens
  the auth server's pages had.
- **With this repository's `docker-compose.yml`, port `3000` of the host is now a proxy**, the
  [`realm-origin` service](/operate/docker/#realm-origin), which sends `/ui/*` to the ceremony app
  and every other path to the auth server. The auth server publishes no port. A stack on
  `http://localhost:3000` needs nothing more. If a proxy of your own forwards to port `3000`, let
  it take that service's place, as that section says; with a `JWT_ISSUER` whose host is not
  `localhost`, also set `CEREMONY_INTERACTION_API_URL` to the realm's public origin. `TRUST_PROXY`
  now defaults to the service's address there: a list of your own must name every proxy in use.
- **Remove `INTERACTION_UI_ENABLED` and `CEREMONY_APP_DEPLOYED`** from the environment, whatever
  their value, `false` included. The server does not start while either is set, and names it.
- **Send `/interaction/v1-rc.0/*` to the nodes that hold `web`**, if your proxy splits the auth
  server's roles by path. It now has the start of an upstream provider
  (`/interaction/v1-rc.0/upstream/{type}/start`) and the page a sign-in no app asked for ends on
  (`/interaction/v1-rc.0/account/status`).

During the upgrade:

- **A sign-in under way starts again.** A login or consent page of the previous release is on a
  path that is gone: reloading or submitting it answers `404`, and the person starts again from the
  app. A node of that release does not finish what a new one started. In a rolling
  upgrade, send the browser traffic to the new nodes only as soon as the first one is up. Sessions,
  consents and tokens are untouched.
- **An emailed verification link stops working**, and so does a page opened from one before the
  upgrade ([The password routes under `/auth/` are gone](#the-password-routes-under-auth-are-gone)).

A deployment that had `INTERACTION_UI_ENABLED` off, the default until now, meets these for the first
time:

- a client whose operator-set `hosted_flows` name `register` offers "Create account" where the realm
  allows sign-up, and every password sign-in offers a password reset;
- where the realm requires verified accounts (`accounts.requireVerifiedAccount`, on by default), an
  unverified account that gives its right password is verified in the browser with a mailed code,
  instead of being refused. It is still refused where no mail can reach it. With the policy off it
  signs in unverified, as before;
- an AI agent's consent always shows "Remember this decision", ticked. An approval with it unticked
  gives the agent no refresh token, even when a stored consent covers the request; until now the page
  hid the box then and counted the approval as remembered
  ([An AI agent client](/integrate/hosted-ui/#an-ai-agent-client));
- the realm's `bruteForce` policy starts no lockout of its own any more. A browser sign-in counts
  failures on the per-account failure ladder, which the policy rules
  ([below](#the-realms-brute-force-settings-rule-the-failure-ladder));
- the realm's MFA policy, required actions and breach list apply to every browser sign-in, and a
  passkey or an authenticator app is asked for;
- the 100th wrong password in a row disables the password, where the deployment can mail its owner
  ([the failure ladder](/operate/observability/#per-account-failure-ladder));
- `prompt=select_account` shows the account chooser, and a request with `qauth_link` or
  `qauth_action=setup_passkey` is served.

`/ui/account` and every page under it are gone. What replaces each part:

| It did                                                                     | Use instead                                                                                                                                           |
| -------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------- |
| Change the password; passkeys, authenticator app, recovery codes; sessions | The account console, or the [account API](/integrate/api-reference/#account-api-account-family-v1-rc1) behind it                                      |
| Add a passkey                                                              | The account console, which sends the person through [`qauth_action=setup_passkey`](/integrate/oauth-flow/#adding-a-passkey-qauth_actionsetup_passkey) |
| Link an upstream account                                                   | The account console, which sends the person through [`qauth_link=<type>`](/integrate/oauth-flow/#linking-an-upstream-account)                         |
| List and unlink upstream accounts                                          | The account console, or `GET` and `DELETE` on [`/account/v1-rc.1/linked-accounts`](/integrate/api-reference/#get-accountv1-rc1linked-accounts)        |

A wallet is linked in the account console, or as before at `/interaction/v1-rc.0/wallet/link`. The
environment policy's `t3SecurityEnforced` is gone with the consent page it
relaxed: no client changes a page's security headers. There is no migration.

### The password routes under `/auth/` are gone

Sign-in, sign-up and email verification happen on the realm's hosted pages only
([#711](https://github.com/qauth-labs/qauth/issues/711),
[ADR-017 Decision 12](/reference/records/adr/017-first-party-login/)). The JSON routes that did them
answer `404`:

| Gone                             | Use instead                                                                                                                                                                                                                                                                                                         |
| -------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `POST /auth/login`               | For a person, `GET /oauth/authorize` with PKCE and the code at `POST /oauth/token` ([OAuth flow](/integrate/oauth-flow/)). For a script, the [CLI client](#scripts-move-to-an-operator-listed-cli-client), or a service account for the admin API                                                                   |
| `POST /auth/register`            | `GET /oauth/authorize` with [`prompt=create`](/integrate/oauth-flow/#registration-promptcreate), or "Create account" on the hosted sign-in                                                                                                                                                                          |
| `POST /auth/verify`              | Nothing to call: the hosted sign-up and sign-in ask for an 8-digit code mailed to the address                                                                                                                                                                                                                       |
| `GET /auth/verify`               | The same mailed code. No mail carries a verification link any more                                                                                                                                                                                                                                                  |
| `POST /ui/verify`                | The same mailed code. It was the form of `GET /auth/verify`; a build of `main` between v0.3.1 and this release served it at `POST /auth/verify/form`, which is gone too                                                                                                                                             |
| `POST /auth/resend-verification` | "Send a new code" on the hosted page                                                                                                                                                                                                                                                                                |
| `POST /auth/logout`              | To sign a browser out, [`/oauth/end-session`](/integrate/oauth-flow/#rp-initiated-logout). To end every session, "sign out everywhere" in the account console or [`POST /account/v1-rc.1/sessions/end-all`](/integrate/api-reference/#post-accountv1-rc1sessionsend-all). To revoke one token, `POST /oauth/revoke` |

`POST /auth/link/wallet` is gone as well
([its replacements](#wallet-linkings-json-api-is-gone)).

Before the upgrade:

- **Unset nine environment keys.** The server does not start while one is set, whatever its value,
  and names it: `VERIFICATION_RATE_LIMIT`, `VERIFICATION_RATE_WINDOW`,
  `RESEND_VERIFICATION_RATE_LIMIT`, `RESEND_VERIFICATION_RATE_WINDOW`,
  `RESEND_VERIFICATION_EMAIL_LIMIT`, `RESEND_VERIFICATION_EMAIL_WINDOW`,
  `RESEND_VERIFICATION_MIN_INTERVAL`, `LOGOUT_RATE_LIMIT` and `LOGOUT_RATE_WINDOW`. Look in `.env`,
  which has them if it was copied from `.env.example`, and in the `environment:` of a
  `docker-compose.yml` you copied: the one of v0.3.1 sets all nine even when `.env` does not. The
  answers with a mailed code now count under `LOGIN_RATE_LIMIT` and `LOGIN_RATE_WINDOW`, and the
  caps on mailed codes are fixed ([Send caps](/operate/observability/#per-address-send-caps)).
- **Move scripts off `/auth/login`** to
  [the CLI client](#scripts-move-to-an-operator-listed-cli-client).
- **Replace alerts and dashboards on `qauth_login_attempts_total`.** The metric is gone, with the
  `authEvent` log lines (`user.login.failure` and the like) and the `password` value of
  `grant_type` on `qauth_tokens_issued_total`. No metric counts sign-ins: alert on the
  `urn:qauth:event:user.sign_in_failed:v1-rc.0` event and on two log lines
  ([Alerting](/operate/observability/#alerting-optional)).
- **A proxy that splits the auth server's roles sends everything under `/auth/` to the `web`
  nodes.**
- **In a split deployment, the `web` role mails the codes**, so its database user reads the realm's
  encrypted mail secret. A deployment whose migration runner grants the roles' database users
  ([above](#each-role-can-connect-as-a-database-user-of-its-own)), or whose roles connect as the
  one user that owns the tables, needs nothing. One that applies the grants by hand adds this one
  before the new version starts. Without it no code is sent, and nobody can sign up or reset a
  password:

  ```sql
  GRANT SELECT ON TABLE "realm_secrets" TO <web_role>;
  ```

During the upgrade:

- **A verification link mailed before the upgrade answers `404`.** Its owner signs in with their
  address and password, and the hosted page mails them a code that verifies the account.
- In a rolling upgrade, the nodes of the previous release still answer these routes until they are
  replaced, so a call may succeed on one node and answer `404` on the next.

After the upgrade:

- **To offer sign-up, turn it on.** `POST /auth/register` needed only the realm's
  `accounts.allowSignUp`. The hosted sign-up needs that and `hosted_flows: ["register"]` on the
  client that starts it
  ([Clients that may start a registration](/operate/docker/#clients-that-may-start-a-registration-hosted_flows)).
- **The developer portal's own client gets that flow from the migration runner**, when it provisions
  the system client ([The system client](/operate/docker/#the-system-client)).
  Run this release's runner with the same `SYSTEM_CLIENT_*` variables as before. A runner without
  `SYSTEM_CLIENT_REDIRECT_URI` leaves the row alone: provision the client through the seed
  manifest's `system_client` then. Until the row has the flow, the portal's "Create account" ends
  in `unauthorized_client`. The portal has no registration or verification page of its own any more:
  `/register` leads to the hosted sign-up, and `/verify` is gone.
- **These realm policies have no effect any more:** `mail.verificationTokenExpirySeconds` and
  `mail.invalidateExistingTokensOnResend`, with the environment keys that seed them. They configured
  the removed routes alone, and may stay set: the server names each key that is set in a warning at
  boot. The `bruteForce` policies configured them too, and rule the
  [failure ladder](#the-realms-brute-force-settings-rule-the-failure-ladder) now.

### The realm's brute-force settings rule the failure ladder

Two of the four `bruteForce` policies now set how strict the realm's
[per-account failure ladder](/operate/observability/#a-stricter-ladder-for-a-realm) is, for every
password a person types ([#1603](https://github.com/qauth-labs/qauth/issues/1603)). The other two are
gone, because the ladder is never off and counts wrong passwords in a row, not in a window. There is
no migration.

| Until now                   | Now                                                                        |
| --------------------------- | -------------------------------------------------------------------------- |
| `bruteForce.maxAttempts`    | The wrong passwords in a row from which each further attempt waits: 1 to 5 |
| `bruteForce.lockoutSeconds` | The longest wait in seconds: 900 to 86400                                  |
| `bruteForce.enabled`        | Removed                                                                    |
| `bruteForce.windowSeconds`  | Removed                                                                    |

Before the upgrade:

- **Unset `FAILED_LOGIN_TRACKING_ENABLED` and `FAILED_LOGIN_WINDOW`**, whatever their value. The server
  does not start while one is set. Look in `.env`, which has them if it was copied from
  `.env.example`.
- **Check `FAILED_LOGIN_MAX_ATTEMPTS` and `FAILED_LOGIN_LOCKOUT_DURATION`.** They seed new realms, and
  the server does not start with more than 5 of the first or less than 900 of the second.
- **Look at what each realm has saved.** A realm keeps its values, and they start to work: one with
  `maxAttempts` 3 makes an address wait after 3 wrong passwords, no longer 5. A value looser than the
  range reads as its end, 5 or 900, which is how every sign-in on the hosted pages behaved already.
- **What the environment seeded is saved too**, though nobody opened the console: a realm created or
  first booted with `FAILED_LOGIN_MAX_ATTEMPTS=3` or `FAILED_LOGIN_LOCKOUT_DURATION=86400` holds those
  values, and they start to work. With the second, anyone who knows an address can make its password
  sign-in wait up to a day, no longer 15 minutes. A realm with the defaults behaves as before.
- **Stop the nodes of the previous release before the new one boots.** They keep the ladder of 5
  failures and 15 minutes, so a stricter realm is not stricter on them.

After it:

- **Take the two removed policies out of realm files and scripts.** An import and the admin API refuse
  a document that names one, and one with a value out of the range, with the name of the setting. A
  file that an earlier `qauth migrate keycloak` wrote names both: run the command again, or delete the
  two lines.
- **`GET` of a realm's policies answers without them**, so a program that reads them must not expect
  them.

### First-party native backends use DPoP by default

With `DPOP_ENABLED=true`, the authorization challenge endpoint now takes a `DPoP`
proof and binds the sign-in, the code and the access tokens to its key
([#716](https://github.com/qauth-labs/qauth/issues/716),
[DPoP, the default](/integrate/first-party-login/#dpop-the-default)). Until now it
refused the header. With `DPOP_ENABLED` off, nothing changes but a boot warning
that names every `native_backend` client, since none of them is DPoP-bound.

- **A client already stored keeps its setting.** No migration changes a row, so a
  `native_backend` client that holds `dpop_bound_access_tokens: false` keeps its
  Bearer tokens, and each boot names it. Switch DPoP on for it once its backend
  sends proofs.
- **A manifest or a realm file that does not name `dpop_bound_access_tokens` now
  means `true` for a `native_backend` client.** The next `--sync`, `--rotate` or
  import of such a file switches DPoP on for the client, and with `DPOP_ENABLED`
  on its token requests without a proof are then refused. Write
  `"dpop_bound_access_tokens": false` in the file before that, for a backend that
  sends none yet.
- **A `native_backend` client that already sends proofs to `/oauth/token`** needs a
  nonce in them from this release. It gets `400 use_dpop_nonce` with the nonce in
  `DPoP-Nonce`, and must retry with a new proof and a new client assertion.
- **Upgrade every node before a backend sends proofs.** A node of the previous
  release refuses a `DPoP` header at the endpoint. When the signer runs as a
  process of its own, upgrade it first: it derives the key of the nonces, and a
  signer of the previous release refuses to.

There is no migration.

### Provider plugins ship a manifest

_Only for a deployment that lists packages in `AUTH_METHOD_PLUGINS`._

The admin API no longer runs a plugin's code. It reads the plugin's manifest, `qauth-plugin.json`,
which the package ships beside its code
([#950](https://github.com/qauth-labs/qauth/issues/950)). So the plugin contract is
`qauth-auth-method/1-rc.1`, and a plugin built for `1-rc.0` stops the boot of every `web` and `admin`
process: "it ships no qauth-plugin.json", with the contract version to install a plugin for.

- **Install the plugin version built for this release** in your image before you upgrade, for each
  package you list ([Published images](/operate/images/#add-a-plugin-to-the-image)). Where none is out
  yet, wait with the upgrade, or take the package out of `AUTH_METHOD_PLUGINS`: nobody signs in
  through it meanwhile, and each realm keeps its state of it. For
  [QAuth's own provider plugins](/operate/images/#qauths-provider-plugins), that version is `0.2.0`.
- **A realm keeps its configuration and its secrets** as long as the plugin's `id`, package and `type`
  stay the same. A plugin whose client signs with an imported key is configured again only when its
  new version takes the client id or the assertion issuer from another member: sign-in through it then
  fails, and the log says to configure it. So test a sign-in after the upgrade.
- **A configure can accept a config the plugin then refuses.** It is checked against the JSON Schema
  in the manifest ([what it refuses](/extend/auth-method-contract/#what-a-configure-refuses)). A rule the plugin has only in its code is applied at sign-in, which fails until the
  config is right, so test a sign-in after each configure.
- **A configure may ask for a stored secret again where it did not before**: when it writes out a
  member that decides where the secret goes and was left to its default, or sets a secret the plugin
  routes by, even to the value it had.
- **An `api` process that holds `admin` and not `web`** no longer loads the plugins, so it refuses
  with `403`, as an `api` process on its own does, to register an agent client for an account whose
  primary identity came from a plugin. Its account API names such an identity by its type, and does
  not count it as a way to sign in when a person removes another. Give `web` to a process that must
  know the plugins there.

If you write a plugin, see [The manifest](/extend/auth-method-contract/#the-manifest):
`secretDestinationMembers` replaces the `secretDestination()` hook, and a preset whose client signs
with the signer's key adds `clientAssertions`.

### Identity-provider mappers: migration 0121

A realm copies claims an upstream identity provider sends into the attributes of
the accounts that sign in through it
([#713](https://github.com/qauth-labs/qauth/issues/713),
[Identity-provider mappers](/reference/admin-api/#identity-provider-mappers)).
Migration 0121 adds the table `upstream_provider_mappers` and rewrites no row.
Its foreign keys make writes to `realms`, `realm_upstream_providers` and
`realm_auth_method_plugins` wait until the runner commits; reads go on.

A deployment whose migration runner grants the roles' database users
([above](#each-role-can-connect-as-a-database-user-of-its-own)), or whose
roles connect as the one user that owns the tables, needs nothing. One that
applies the grants by hand applies, before the new version starts:

```sql
GRANT SELECT ON TABLE "upstream_provider_mappers" TO <web_role>;
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE "upstream_provider_mappers" TO <admin_role>;
```

Without the first, a sign-in through a provider goes on, but copies no claim, and
logs `the claim mappers of an upstream provider could not run`. Without the
second, the mapper operations and the export of a realm file fail with `500` and log
`permission denied`.

### A weaker password hash is replaced at sign-in: migration 0122

A sign-in with the right password now replaces a stored hash weaker than the
server's own ([#1342](https://github.com/qauth-labs/qauth/issues/1342),
[Importing users](/operate/importing-users/#the-first-sign-in-replaces-a-weaker-hash)).

- **If you ever raised `PASSWORD_MEMORY_COST`, `PASSWORD_TIME_COST` or
  `PASSWORD_PARALLELISM`**, or imported lighter Argon2id hashes, those accounts
  move to today's cost at their next sign-in. That sign-in computes one more
  hash, and the event store gets one `user.password_rehashed` event for it.
  Lowering a setting replaces nothing.
- **Import PBKDF2 hashes only once every node runs this release.** A node of the
  previous one cannot check such a hash, so it does not sign these people in.
- **Migration 0122** adds `user_credentials_imported_hash_formats`, a
  `SECURITY DEFINER` function that tells the admin API which accounts still hold
  an imported PBKDF2 hash, without giving the `admin` role's user the hashes.
  `EXECUTE` on it is revoked from `PUBLIC`. In a deployment with one
  [user per role](/operate/topology/#one-user-per-role), the migration runner
  grants it to `admin` after its migrations. One that applies the grants by hand
  adds the one below: without it, the admin API's list of accounts and its read
  of one answer `500` and log `permission denied`. The migration changes no
  table.

```sql
GRANT EXECUTE ON FUNCTION "user_credentials_imported_hash_formats"(uuid, uuid[]) TO <admin_role>;
```

### The account console manages linked sign-ins: upgrade the auth server first

The account console lists, links and removes upstream accounts and wallets
([#1507](https://github.com/qauth-labs/qauth/issues/1507)).

- **Upgrade every auth server node that serves the account API before the
  console.** The console reads two new members of `GET /sign-in-methods`,
  `linkedAccounts.providers` and `wallets`. With an older node its **Sign-in and
  security** pages show an error.
- **With service roles and wallet sign-in on**, give the process that serves the
  account API the wallet settings `web` has, or the console shows nothing about
  wallets ([Wallet sign-in](/integrate/wallet-login/#account-linking-238)).
- **A wallet link needs a sign-in at most five minutes old.**
  `/interaction/v1-rc.0/wallet/link` signs a person with an older one in again
  first. The account's owner is told by email when a wallet is linked or
  removed.
- **With a database user per role**, the `api` role's user now reads which
  upstream providers a realm has, never their configs. A deployment whose
  migration runner grants the users
  ([above](#each-role-can-connect-as-a-database-user-of-its-own)) runs it
  before the new version starts, and needs nothing else. One that applies the
  grants by hand adds the one below: without it, `GET /sign-in-methods` answers
  `500`, with `permission denied for table realm_upstream_providers` in the log.
- **With service roles**, a process with the `api` role alone names and offers
  the realm's OpenID Connect providers only. Those an AuthMethod plugin brings
  are missing from the console's list to link, because plugins load on `web`
  and `admin`.
- An upstream account linked before this release, or brought by an import of
  users, shows the provider and the date alone: the server does not hold what
  identifies it there. Removing and linking it again adds that.
- There is no migration.

```sql
GRANT SELECT ("realm_id", "type", "display_name", "display_order", "hidden", "enabled", "marks_verified")
  ON TABLE "realm_upstream_providers" TO <api_role>;
```

### An import brings more than a password: migration 0123

A record of `db:import-users` may now hold an authenticator app, upstream
identities, required actions, roles, groups and attributes
([#1343](https://github.com/qauth-labs/qauth/issues/1343),
[Importing users](/operate/importing-users/#more-than-a-password)).

- **Import such a file only once every node runs this release.** A node of the
  previous one neither shows an imported attribute nor puts it in a token.
- **`imported` is a source of attributes now,** beside `self_reported` and
  `admin_reported`. An authentication method plugin cannot have that name.
- **The command exits `1` when something of a record was left out,** also when
  every account was made. A file of an earlier release has none of the new
  members, so nothing of it is.
- **Migration 0123** replaces the function that writes an edited profile value, so
  that the edit replaces an imported value too. It changes no table, and a node of
  the previous release calls the function as before.

### Identity providers are managed through the admin API: migration 0124

The admin API and the admin console now add, change, test and delete a realm's upstream identity
providers ([#714](https://github.com/qauth-labs/qauth/issues/714),
[Identity providers](/reference/admin-api/#identity-providers)). A provider whose row was written by
hand until now keeps working, and the admin API manages it like any other.

Migration 0124 adds the table `upstream_provider_icons`, columns to `realm_upstream_providers` and
`realm_auth_method_plugins`, and the function `upstream_provider_end_links`, which runs as its owner
and which only the `admin` role executes. It rewrites no row. A deployment whose migration runner
grants the roles' database users
([above](#each-role-can-connect-as-a-database-user-of-its-own)), or whose roles connect as the one
user that owns the tables, needs nothing. One that applies the grants by hand applies, before the
new version starts:

```sql
GRANT SELECT ON "upstream_provider_icons" TO <web_role>;
GRANT SELECT, INSERT, UPDATE, DELETE ON "upstream_provider_icons" TO <admin_role>;
GRANT DELETE ON "realm_auth_method_plugins" TO <admin_role>;
GRANT EXECUTE ON FUNCTION "upstream_provider_end_links"(uuid, text) TO <admin_role>;
```

Without them deleting a provider, a change that ends its links and an uploaded icon answer `500`,
log `permission denied` and change nothing.

### The webhook delivery history names each event's type: migration 0125

A webhook subscription's delivery history now shows the type of each event, and is filtered by
result and by type ([#1509](https://github.com/qauth-labs/qauth/issues/1509),
[The delivery history](/integrate/webhooks/#the-delivery-history-and-redelivery)). Migration 0125
adds the function `event_deliveries_read_history`, which reads the type as the tables' owner: the
`admin` role still holds no `SELECT` on `events`. It changes no table and rewrites no row.

A deployment whose migration runner grants the roles' database users
([above](#each-role-can-connect-as-a-database-user-of-its-own)), or whose roles connect as the one
user that owns the tables, needs nothing. One that applies the grants by hand applies, before the
new version starts:

```sql
GRANT EXECUTE ON FUNCTION "event_deliveries_read_history"(uuid, uuid, bigint, uuid, integer, text, text[]) TO <admin_role>;
```

Without it the delivery history answers `500` and logs `permission denied`; no other route needs it.
Upgrade the auth server before the admin console: the console's webhook pages read the members the
new release adds.

### The account console edits the person's profile: upgrade the auth server first

The account API reads and changes a person's own profile, and the account console shows it
([#698](https://github.com/qauth-labs/qauth/issues/698),
[Account API](/integrate/api-reference/#get-accountv1-rc1profile)).

- **Upgrade every auth server node that serves the account API before the console.** The console's
  **Profile** page reads the new operation: with an older node it shows an error.
- **With a database user per role**, the `api` role's user now writes a person's own profile values,
  through the function the `web` role's user calls already. A deployment whose migration runner
  grants the users ([above](#each-role-can-connect-as-a-database-user-of-its-own)) runs it before
  the new version starts, and needs nothing else. One that applies the grants by hand adds the one
  below: without it a change of the profile answers `500` and logs `permission denied`.
- There is no migration.

```sql
GRANT EXECUTE ON FUNCTION "user_attributes_set_profile_value"(uuid, uuid, text, text, text, bigint) TO <api_role>;
```

### A client has a logo, roles and a sign-in policy of its own: migration 0126

The admin API and the admin console now set a client's
[own sign-in policy](/operate/clients/#a-clients-own-sign-in-policy), its
[logo](/operate/clients/#a-clients-logo) and the roles its service account holds
([#1511](https://github.com/qauth-labs/qauth/issues/1511)). A client that sets none of them works as
before.

Migration 0126 adds the tables `oauth_client_logos` and `oauth_client_roles` and the nullable column
`oauth_clients.sign_in_policy`. It rewrites no row. A deployment whose migration runner grants the
roles' database users ([above](#each-role-can-connect-as-a-database-user-of-its-own)), or whose roles
connect as the one user that owns the tables, needs nothing. One that applies the grants by hand
applies, before the new version starts:

```sql
GRANT SELECT ON "oauth_client_logos" TO <web_role>;
GRANT SELECT, INSERT, UPDATE, DELETE ON "oauth_client_logos" TO <admin_role>;
GRANT SELECT ON "oauth_client_roles" TO <api_role>;
GRANT SELECT, INSERT, DELETE ON "oauth_client_roles" TO <admin_role>;
```

Without the third, **every `client_credentials` token request answers `500`** and logs
`permission denied`, whether the client holds a role or not. Without the others, a logo and the
roles of a client's service account cannot be read or changed, and no realm file is exported.

Set a client's own sign-in policy once every node runs the new release: during a rolling upgrade, a
node of the previous one applies the realm's policy alone.

### Keys and realm-wide sign-out in the admin API: migration 0127

The admin API and the admin console now show a realm's keys, start a rotation and an emergency
retirement, list a realm's sessions and sign the whole realm out
([#1510](https://github.com/qauth-labs/qauth/issues/1510),
[Keys](/operate/keys/#keys-in-the-admin-api-and-the-console),
[Realm sessions](/reference/admin-api/#realm-sessions)).

- **Sign a realm out only once every node runs this release.** An `api` node of the previous one
  still gives tokens to a device that was approved in a session the sign-out ended.
- **The built-in admin roles gain permissions.** `viewer`, `editor` and `security-admin` read the
  keys and the sessions (`keys.read`, `realms.sessions.read`); `security-admin` also rotates and
  retires a key and signs the realm out (`keys.security`, `realms.sessions.security`), each under an
  approval. A custom role gains nothing until you add them to it.
- **A realm that already lists `keys.rotate`, `users.sessions.revokeAll` or
  `clients.sessions.revokeAll`** in `admin.twoAdminMandatoryOperations` needs two admins for the
  new operations that do as much and more: a retirement with any of the three, and the realm-wide
  sign-out with either of the last two.
- **With service roles**, a rotation and a retirement run on a process with both `admin` and
  `signer`. An `admin` process alone answers `503`; the host commands stay as they were.

Migration 0127 adds the table `realm_session_revocations`, two indexes on `sessions` and the
functions `realm_keys_metadata` and `session_logout_deliveries`, which run as their owner and which
only the `admin` role executes. It rewrites no row. While it builds the indexes it locks `sessions`
against writes, so a sign-in and a sign-out wait until the runner commits, on nodes of either
version; the build reads the whole table once. A deployment whose migration runner grants the roles'
database users ([above](#each-role-can-connect-as-a-database-user-of-its-own)), or whose roles
connect as the one user that owns the tables, needs nothing. One that applies the grants by hand
applies, before the new version starts:

```sql
GRANT SELECT, INSERT, UPDATE ON TABLE "realm_session_revocations" TO <admin_role>;
GRANT SELECT ON TABLE "realm_session_revocations" TO <api_role>;
GRANT EXECUTE ON FUNCTION "realm_keys_metadata"(uuid) TO <admin_role>;
GRANT EXECUTE ON FUNCTION "session_logout_deliveries"(uuid, uuid[]) TO <admin_role>;
```

Without the second, `/oauth/token` answers `500` for every approved device code and logs
`permission denied for table realm_session_revocations`; without the others, the new pages answer
`500`.

### The developer API moves to `v1-rc.1`

A person's consents belong to their account, so the developer API no longer
lists or revokes them ([#1512](https://github.com/qauth-labs/qauth/issues/1512)):
`GET /developer/v1-rc.0/consents` and
`DELETE /developer/v1-rc.0/consents/{consentId}` are gone, and with them the
developer portal's `/consents` page. A developer finds the same list in the
account console's connected apps, and a program calls the account API's
`/account/v1-rc.1/consents`
([The old consent routes are gone](#the-old-consent-routes-are-gone)).

Removing an operation is a breaking change, and before 1.0.0 a breaking change
raises the release candidate
([API conventions](/reference/api-conventions/#release-candidates)). The
developer API is now served at `/developer/v1-rc.1`, to tokens whose audience
is `urn:qauth:aud:developer:v1-rc.1`, and nothing is served at
`/developer/v1-rc.0` any more. Its other operations are the same.

- **A script or a CLI** calls `/developer/v1-rc.1` and asks for the resource
  `urn:qauth:aud:developer:v1-rc.1`, in a new sign-in. This holds for the
  deprecated `/api/clients` routes too, and for a dynamic registration
  (`POST /oauth/register`) that names its developer with a token: they keep
  their path, and take only a token for the new audience.
- **Its client** lists `urn:qauth:aud:developer:v1-rc.1` in its `audience`,
  through the admin API or the seed manifest. No migration rewrites a client's
  `audience`: until the operator adds the value, the client gets no token for
  the new audience, and the developer API refuses a token for the old one with
  `401`. Add it beside `urn:qauth:aud:developer:v1-rc.0` before the upgrade, so
  the old nodes and the new ones both serve the client, and take the old value
  out afterwards. A token still carries one of them, the one the script names as
  its `resource`. From this release the seed script refuses a manifest whose
  `management_api_access` client does not list the new audience.
- **The developer portal** needs nothing from the operator but the same
  release, and its sign-in fails while the auth server is between the two. The
  portal's client, `system`, gets the new audience from this release's
  migration runner, when the runner provisions that client
  (`SYSTEM_CLIENT_REDIRECT_URI`), and from each auth server node with the `api`
  role as it starts. A node of the previous release refuses the portal's new
  tokens from then on, so run the runner and replace the auth server nodes back
  to back, then upgrade the portal. A portal session begun before the upgrade
  holds an access token for the old audience, which the new auth server refuses,
  so a developer signs in again; the portal's next refresh of the token
  (`ACCESS_TOKEN_LIFESPAN`, 15 minutes by default) gets one for the new audience
  too.
- **A rolling upgrade:** a node of either version refuses the other's tokens and
  serves only its own path. A node of the previous release also gives `system`
  the old audience back when it starts, and at a request with a token that it
  serves on `/api/clients` or `/oauth/register`. If the portal returns a
  developer to its sign-in page after every sign-in once the last old node has
  stopped, that node wrote the old audience last: restart one auth server node
  of this release that has the `api` role, which writes the new one.

There is no migration.

### The images are built on Debian, not Alpine

QAuth's images move from Alpine, whose C library is musl, to Debian 13 with
glibc ([#1550](https://github.com/qauth-labs/qauth/issues/1550),
[What the images are built on](/operate/images/#what-the-images-are-built-on)).
A deployment on the repository's own Compose files needs nothing. For any
other, check these before you upgrade:

- **The user stays uid 1001, and its group changes.** The process ran with the
  group 65533 (`nogroup`), and runs with 1001 (`nodejs`) now. A file or a
  mounted directory that belongs to uid 1001 is read as before. One that only
  the group 65533 may read is not. Give a key file to uid 1001, readable by its
  owner alone (`chown 1001`, `chmod 600`).
- **`wget` and the rest of BusyBox are gone from every image**, and none has
  `curl`. A healthcheck, an exec probe or a script of your own that calls
  `wget`, `nc`, `nslookup` or `ps` in a container stops working, on the auth
  server too. Call `node` instead, as the repository's Compose files do:
  `["CMD", "node", "-e", "fetch('http://127.0.0.1:3000/ready').then((r) => process.exit(r.ok ? 0 : 1), () => process.exit(1))"]`.
- **Five images have no shell**: the migration runner, the ceremony app, the
  account console, the admin console and the developer portal. There, a
  `CMD-SHELL` healthcheck and an `sh -c` command stop working as well. The
  auth server's image keeps `sh`.
- **The four web apps start with `node` as their entrypoint.** A Compose
  `command:` of your own drops it, `["server/index.mjs"]`. One that replaces the
  entrypoint too, as `command` does on Kubernetes, keeps it. The migration
  runner's `command:` is its arguments, as before.
- **Three paths move.**
  - In the five images without a shell, node is `/nodejs/bin/node`, and was
    `/usr/local/bin/node`. `node` alone finds it.
  - The system's CA certificates are at `/etc/ssl/certs/ca-certificates.crt`, as
    before, and no longer at `/etc/ssl/cert.pem` too. Check a `sslrootcert` in
    `DATABASE_URL`, and `SSL_CERT_FILE`.
  - In the auth server's image, the native ML-DSA binding is
    `qauth-crypto-native.linux-x64-gnu.node` (`linux-arm64-gnu` on arm64), and
    was `…-musl.node`. So is the attested artifact of the `crypto-native`
    workflow you compare it with
    ([The native ML-DSA-65 binding](/operate/images/#the-native-ml-dsa-65-binding)).
- **An image of your own on top of `auth-server`** uses `apt-get` where it used
  `apk`. Build every native addon in it again on `node:26-trixie-slim`: one
  compiled or installed on Alpine does not load. That holds for the
  [PKCS#11 adapter](https://github.com/qauth-labs/qauth/blob/main/libs/keys/pkcs11/README.md#installing)'s
  binding, and for a
  [plugin](/operate/images/#add-a-plugin-to-the-image) with a native
  dependency. A signer that was built on Debian by hand to load an HSM vendor's
  glibc library no longer needs that change.

The images of Postgres, Redis and nginx that the Compose files run stay on
Alpine. Do not move an existing Postgres volume to a Debian image: the two C
libraries sort text differently, and the indexes on text columns would be wrong
until you rebuild them.

There is no migration.

### Closed approvals are deleted after 90 days: migration 0128

An approval for a security operation used to stay in `admin_approvals` for good. Now the hourly
`approval-purge` job of the `admin` role deletes a closed one 90 days after it expired
([#903](https://github.com/qauth-labs/qauth/issues/903)). It leaves the admin console's
**Approvals** page and `approvals.list` then, and its id answers `404`.

:::caution[Copy what you must keep before the upgrade]
The job's first run deletes every closed approval already past the 90 days, within an hour of the
upgrade and for good. The admin audit log keeps what was filed, decided and run. It does not hold
what the approver was shown (`display`), which for a request that was denied, withdrawn or left to
expire is the only record of the values its body asked for
([Approval retention](/operate/observability/#approval-retention)). If you need those, copy the
table first.
:::

Migration 0128 adds two indexes on `admin_approvals`, one for the job and one for the deletion of a
realm. It rewrites no row. While it builds them it locks the table against writes, so filing,
approving and using an approval wait until the runner commits. A deployment whose migration runner
grants the roles' database users
([above](#each-role-can-connect-as-a-database-user-of-its-own)), or whose roles connect as the one
user that owns the tables, needs nothing. One that applies the grants by hand applies, before the
new version starts:

```sql
GRANT DELETE ON "admin_approvals" TO <admin_role>;
```

Without it the job fails every hour, logs `permission denied for table admin_approvals` and deletes
nothing; no route needs the grant.

### What ends a sign-in ends more: migrations 0132 and 0133

A sign-out everywhere, a new password, a person's own change of sign-in address or a withdrawn consent now also ends a
device a person approved and the device has not collected yet, and an account's unused set-up or
reset link ends as [accounts](/operate/accounts/#manage-accounts-through-the-admin-api) says. An
operation of the account API that asks for a fresh sign-in needs the token's session to be live
([Fresh authentication](/integrate/account-api-backend/#fresh-authentication)): **a backend that
makes such a call with a refreshed token gets the step-up challenge**, and makes it with the token
of a new code exchange instead. A code or a device approval that holds a scope taken off its client
since is refused with `invalid_scope`, as a refresh is.

Migration 0132 adds the value `device_authorization` to `authorization_code_issued_via` and widens
two CHECKs of `authorization_codes`. Migration 0133 adds the function `user_invitations_end` and
replaces the bodies of three functions of migration 0101. Neither rewrites a row. A deployment whose
migration runner grants the roles' database users
([above](#each-role-can-connect-as-a-database-user-of-its-own)), or whose roles connect as the one
user that owns the tables, needs nothing. One that applies the grants by hand applies, before the
new version starts:

```sql
GRANT EXECUTE ON FUNCTION "user_invitations_end"(uuid, uuid) TO <web_role>, <api_role>;
```

Without it a password change and a password reset fail with
`permission denied for function user_invitations_end`, and the old password stays.

A device approved on the previous version and not collected before the upgrade keeps waiting until
its code expires (`DEVICE_CODE_LIFETIME`): the person starts again on the device.

### A malformed authorization request goes back to the client

A request to `/oauth/authorize` with a parameter missing, repeated, malformed or
over its bound used to leave the browser on a JSON page, `400` with
`invalid_request`. When its `client_id` and `redirect_uri` check out, the
browser now follows a redirect to the client with `error=invalid_request`,
`error_description`, `state` and `iss`, as OAuth 2.1 asks
([#1402](https://github.com/qauth-labs/qauth/issues/1402)). For a client the
operator did not provision, the browser gets QAuth's "Sign-in not completed"
page instead, with a link that carries the same error. This holds in every
realm, with or without a ceremony error page.

A client that handles the errors of the authorization endpoint at its redirect
URI needs nothing. A test or a monitor that sends such a request and expects
`400` expects a `302` now. A request whose `client_id` or `redirect_uri` is
missing, unknown or not registered is answered as before and never redirected,
as is one over the rate limit. Each error that goes back is recorded as
`authorization.failed` with the reason `request_malformed`. There is no
migration.

### A new realm asks people for their name: realm policy schema 1-rc.6

The user profile schema of a **new** realm starts with a field, `name`: the person's display name,
optional, which apps receive as the [`name` claim](/integrate/oauth-flow/#the-name-claim)
([#1094](https://github.com/qauth-labs/qauth/issues/1094),
[The display name](/integrate/hosted-ui/#the-display-name)). There is no migration.

- **A realm you have keeps the schema it has.** The first boot writes down that a realm which stored
  none has no field, under the policy schema `1-rc.6`. Its sign-ups ask nothing new, and its
  people's `name` stays the first and last name you gave them. To ask for names there, add the field.
  A realm that has no stored policies at all, last booted by a release before 0.2, counts as new.
- **A field you had already named `name` is the claim now**, before the first and last name, for the
  clients that were granted `profile`. Rename it, or remove it, if that is not what it holds.
- **A realm file that leaves out `policies.userProfile` gets the field**, as every member a file
  leaves out takes its default. The plan of an import shows it. To keep a realm without it, write
  `"userProfile": { "fields": [] }`.
- **A sign-up in a new realm has one more step**, `urn:qauth:ia:profile:v1-rc.0`, after the
  password. A script that signs people up through the Interaction API answers it, with no `values`
  for no name.
- `user.profile_changed` is now also recorded when a person gives profile details at a sign-up or a
  sign-in.
- During a rolling upgrade, a node of the previous release releases `name` as it did, from the first
  and last name alone.

### The auth-server image runs a bundle

The image no longer holds QAuth's sources or `tsx`. It holds Node and one program for each thing it
runs, in `/app` ([#1549](https://github.com/qauth-labs/qauth/issues/1549)). A deployment that only
starts the image changes nothing. Three others do:

- **Operator commands have new names.** Where a script or a runbook runs
  `tsx src/<command>.ts` in the image, run `node <command>.js`, with the same options:
  `break-glass`, `import-users`, `keys-create`, `keys-retire`, `keys-rewrap`, `seed-oauth-clients`
  and `service-accounts`. In a checkout they run as before.
- **A KEK adapter is built before it is installed.** Node runs no TypeScript under `node_modules`, so
  an adapter copied there from source stops the boot. An image that adds `@qauth-labs/keys-aws-kms`,
  `@qauth-labs/keys-vault` or `@qauth-labs/keys-pkcs11` takes the package's build output instead; the
  "Installing" section of its README has the new steps. Rebuild that image with this release before
  you upgrade a node that holds the signer.
- **An image with its own entrypoint** starts `node /app/main.js`: `/app/docker-entrypoint.sh` is
  gone. The native ML-DSA binding and its checksum now lie in `/app` itself.

An AuthMethod plugin installs as before, at `/app/node_modules/<package name>`.

### Time limits on the server's database work

The server now has Postgres end a statement after 30 seconds, a wait for a lock
after 10 and a transaction left idle after 60, and the migration runner has
longer limits of its own
([#1548](https://github.com/qauth-labs/qauth/issues/1548),
[Database time limits](/operate/database-limits/)). Before, nothing did, unless
the database set a limit itself. Check two things before you upgrade:

- **A connection pooler** between QAuth and Postgres may refuse the new settings,
  and then neither the runner nor the server connects. Follow
  [Behind a connection pooler](/operate/database-limits/#behind-a-connection-pooler)
  first.
- **Limits you set on the database or its user** no longer apply to the server's
  connections, which bring their own; nor do those in the `options` parameter of
  `DATABASE_URL`. To keep yours, set `DB_STATEMENT_TIMEOUT`,
  `DB_LOCK_TIMEOUT` and `DB_IDLE_IN_TRANSACTION_SESSION_TIMEOUT` to `0`, or to the
  same values.

There is no migration.

### Compose passes every setting on

Only a deployment that runs the repository's `docker-compose.yml` is concerned.
That file passes the auth server a fixed list of settings, and until now it left
out many of them, such as `SMTP_HOST`, `WEBAUTHN_ENABLED`, `SERVICE_ROLES`, the
`INTERNAL_*` settings and most of the rate limits. One of those in `.env` did
nothing, with no word about it
([#1601](https://github.com/qauth-labs/qauth/issues/1601)). It takes effect now,
and an invalid value stops the server from starting, with a message that names
the setting.

To see what changes, run the first command in the old checkout and the second in
the new one, with the same `.env`, and compare the two files. They hold your
secrets, so delete them afterwards:

```bash
(umask 077 && docker compose config auth-server > ../auth-server-old.yml)
(umask 077 && docker compose config auth-server > ../auth-server-new.yml)
```

A name with `null` is not set, and the server keeps its default. A name with
`""` is set to an empty value, which is `0` for many numbers: a blank
`SECURITY_HSTS_MAX_AGE=` tells browsers to forget HSTS. Look first at the
settings that can lower security: `SECURITY_HSTS_ENABLED`,
`SECURITY_HSTS_MAX_AGE`, `INTERNAL_TLS_ALLOW_X25519_DOWNGRADE`,
`PLUGIN_API_ENABLED`, `ENABLE_SWAGGER`, `DEFAULT_DYNAMIC_REGISTRATION_SCOPES`
and `DYNAMIC_CLIENT_BADGE_DAYS`. Remove from `.env` what you do not want. An override file of yours that added a setting to
the list still works, and is no longer needed for that.

There is no migration.

### Migrations 0129 and 0130 hold writes to clients and consents

Migration 0129 builds an index on `oauth_clients`: registering or changing a
client waits until the migration run commits. Migration 0130 locks
`oauth_consents` until the run commits, and adds a limit of 1 MiB on the resources
one consent remembers: sign-ins that read a consent, approvals and revocations
wait. A consent already past that limit keeps its scopes and forgets its
resources, so the person is asked again. From this version a consent remembers at
most 100 resources, and about 64 KiB of them.

Run the migrations at a quiet time.

### This release's migrations can meet running nodes in a deadlock

The runner applies every pending migration in one transaction, and holds each
table it changed until the end. Migration 0132 locks `authorization_codes` and
0134 then asks for `sessions`; a node of the previous release that issues a code
takes the two in the opposite order. From 0.3.1, migrations 0107, 0109 and 0110
meet a sign-in or a code exchange the same way. Postgres then ends one side with
`deadlock detected`: either that one sign-in or exchange fails, and the person or
the app tries again, or the migration run fails with nothing applied. **If the
run fails so, run it again.** To avoid it, stop the nodes of the previous release
before the run.

The run also holds `oauth_clients` from migration 0107 to its end. While it does,
every request that reads a client waits, token requests included, and migration
0138 reads the whole event log in that time.

### Sign-ins with a wallet or an upstream provider may ask for one more step

A sign-in with a wallet now follows the realm's MFA policy (`signIn.mfa`). A
person whose realm asks for a second factor proves a passkey or an authenticator
app's code after the credential, or sets one up. Nothing changes in a realm whose
policy is `off`.

With wallet federation on, take the servers of the previous release out of
service soon after the first new one starts: the new wallet pages and steps
apply only to a sign-in or a link that a new server finishes.

Where a request needs a new sign-in (`prompt=login`, `max_age`, `qauth_action`, a
scope the step-up guards, or the sign-in that links an account), an upstream
provider must show that the person signed in there just then: QAuth sends
`prompt=login` and `max_age=0`, asks for `auth_time` with the `claims` parameter,
and reads it in the ID token. **Before the upgrade,** check that each provider your apps use with such
requests answers with a new sign-in and an `auth_time`; some need it turned on in
the app's registration. With one that does
not, the person is asked for a passkey or an authenticator app of the account
beside it, and an account that has neither cannot finish such a request through
that provider. Every other sign-in through it works as before.

Migration 0134 adds the nullable column `silent_sign_in` to `sessions`. It is
quick, and the previous release keeps running on the new schema. A session that
an upstream provider alone signed in before the upgrade does not count as a
recent sign-in: a request that needs one asks for it again. While old and new
servers run side by side, a sign-in one started and the other continues may have
to start over.

Migration 0142 adds the same nullable column to `authorization_codes` and
`refresh_tokens`, as quickly. The tokens of a sign-in in which an upstream
provider did not show when the person signed in there now carry no `auth_time`,
also in families from before the upgrade. An app or a resource server that
requires a recent sign-in, the admin and account APIs included, sends such a
person to sign in again. No role needs a new grant.

### The `delivery` and `api` roles need new grants for SSF subjects

Migration 0131 adds the column `ended_at` to `ssf_stream_subjects` and the
function `ssf_subject_fan_out_pending`. The hourly sweep of the
[SSF transmitter](/operate/ssf-transmitter/) marks with it a user a receiver is
no longer related to, and the delivery role queues nothing new about that user.
Both changes are quick, and the previous release keeps running on the new
schema.

A deployment whose roles connect as one database user needs nothing, nor does
one whose migration runner grants the roles' users (`DB_USER_*`). One that
applies the grants by hand does so after the migration and before the new
version starts, by running `db:grants` or with the statements it adds:

```sql
GRANT SELECT ("ended_at") ON TABLE "ssf_stream_subjects" TO <delivery_role>;
GRANT UPDATE ON TABLE "ssf_stream_subjects" TO <api_role>;
GRANT EXECUTE ON FUNCTION "ssf_subject_fan_out_pending"(uuid, text) TO <api_role>;
```

Nothing checks the grants at boot. Without the first, a delivery node with the
SSF transmitter on queues no event of any kind, webhooks and back-channel logout
included. Without the other two, adding a subject to a stream and the sweep fail
with `permission denied`.

A receiver that adds a user while nodes of both releases run may be answered by
the previous one, which does not lift the mark. Have it add the user again once
every node runs the new version.

### A stream without delivery is a poll stream

From 0.4.1 the [SSF transmitter](/operate/ssf-transmitter/) delivers a stream by
push or by poll (RFC 8936). It matters only where `SSF_TRANSMITTER_ENABLED` is on, except the
grants at the end of this section: the `api` role needs its own with the transmitter off too.

- A `POST /ssf/stream` or a `PUT /ssf/stream` without `delivery` was refused with
  `400`. Now it means poll, as SSF 1.0 §8.1.1.1 says. **Before the upgrade,** check that a
  receiver that wants push names it in both: a `PUT` that leaves `delivery` out turns its push
  stream into a poll stream, and nothing is pushed to it any more. A `PATCH` without `delivery`
  changes nothing, as before.
- Push streams go on as they are.
- Create a poll stream only once every node runs the new release: an older node cannot deliver to
  one, and its events end as failed. For the same reason, change a poll stream to push, or delete
  it, before you go back to an older release.
- A receiver may keep a poll open for 20 seconds. A proxy in front of QAuth must let a request stay
  idle for longer ([Timeouts in front of QAuth](/operate/ssf-transmitter/#timeouts-in-front-of-qauth)).
- A retired event signing key stays in `/ssf/jwks.json` for at least eight days instead of one, since a SET may
  wait for a poll for seven. It shows where `KEY_RETIRED_RETENTION_DAYS` is below eight (the
  default is 14), and for the old event key of a realm that moves to a hybrid key set.
- Migration 0143 adds the table `ssf_poll_sets` and three functions, and lets
  `ssf_streams.endpoint_url` be empty for a poll stream. It also replaces the function
  `ssf_subject_events_pending`, which counts a SET that waits as well.

A deployment whose roles connect as one database user needs no new grant, nor does one whose
migration runner grants the roles' users (`DB_USER_*`). One that applies the grants by hand
applies these after the migration and before the new version starts:

```sql
GRANT SELECT, DELETE ON TABLE "ssf_poll_sets" TO <api_role>;
GRANT EXECUTE ON FUNCTION "ssf_poll_sets_fail"(uuid, uuid[], text[], bigint) TO <api_role>;
GRANT EXECUTE ON FUNCTION "ssf_poll_sets_requeue"(uuid, bigint) TO <api_role>;
GRANT SELECT ("stream_id", "expires_at") ON TABLE "ssf_poll_sets" TO <delivery_role>;
GRANT EXECUTE ON FUNCTION "ssf_poll_sets_store"(uuid, uuid, text, jsonb, bigint, bigint) TO <delivery_role>;
```

Nothing checks the grants at boot. Without those of `api`, its hourly `ssf-poll-set-expiry` job
fails with `permission denied`, also where the transmitter is off. Where it is on, every poll
fails, and so do reading the status of any stream, a push stream included, and pausing or disabling
one. Without those of `delivery`, no event reaches a poll stream: each delivery to one is retried,
and ends as failed.

### The agent token ledger

Migration 0148 adds the empty table `agent_token_ledger`, which records every token
minted in an [Authority Tree](/operate/clients/#agent-clients-and-the-authority-tree)
([#1672](https://github.com/qauth-labs/qauth/issues/1672),
[#1686](https://github.com/qauth-labs/qauth/issues/1686)), and two nullable columns to
`refresh_tokens`, `tree_id` and `granted_aud`. The table and the two columns are
filled only with `AUTHORITY_TREE_ENABLED` on. The previous release keeps running on the new schema.
It does not copy the two columns, so turn the switch on only once every node runs this release.

The migration builds an index on `refresh_tokens`, which reads the table once. Until the
migration run commits, every request that reads or writes a refresh token waits: code exchanges,
refreshes, sign-outs. Run it at a quiet time where that table is large.

An hourly job of the `api` role, `agent-ledger-purge`, deletes the ledger's rows
`AGENT_LEDGER_RETENTION_DAYS` (90 by default) after their tokens expired. It runs with
`AUTHORITY_TREE_ENABLED` off too, so the role needs its grant in every deployment. A deployment whose
roles connect as one database user needs nothing, nor does one whose migration runner grants the
roles' users (`DB_USER_*`). One that applies the grants by hand does so after the migration and before
the new version starts, by running `db:grants` or with this statement:

```sql
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE "agent_token_ledger" TO <api_role>;
```

Nothing checks the grant at boot. Without it the job fails with `permission denied` every hour, and,
with `AUTHORITY_TREE_ENABLED` on, every request for a token of a tree, and every
introspection of one, is answered `500 server_error`. Nothing else fails.

### What an agent asks to do

Migration 0150 adds three nullable columns for what an agent type asks to do
([#1695](https://github.com/qauth-labs/qauth/issues/1695),
[the parameter](/integrate/agent-authorization/#say-what-the-agent-is-going-to-do)):
`authorization_details` and `session_ref` to `authorization_codes`, and
`authorization_details` to `refresh_tokens`. It reads no row, so it is done at once. The previous
release keeps running on the new schema, and no role needs a new grant. The columns are filled only
with `AUTHORITY_TREE_ENABLED` on.

- **Turn the switch on only once every node runs this release.** A node of the previous one ignores
  `authorization_details`: a person who approves an agent there does not see what it asks for. And a
  grant that such a node refreshes loses it for good.
- **A consent page of your own** shows the new member `agent.tree` of the consent step, as text and
  in full. It comes only with the switch on
  ([Interaction API](/reference/interaction-api/)).

### What a person sees of an agent's tree

With `AUTHORITY_TREE_ENABLED` on, the consent screen shows the whole tree an agent's
approval starts ([#1714](https://github.com/qauth-labs/qauth/issues/1714),
[what it shows](/integrate/agent-authorization/#what-the-person-sees-of-your-agent)).
There is no migration, and with the switch off, its default, nothing changes.

- **Run this release of the ceremony app before you turn the switch on.** An older one
  draws none of the new members of `agent.tree`, so the person would allow more than
  they read. The same holds for a ceremony app of your own: show every member
  ([Interaction API](/reference/interaction-api/)).
- An agent's request with scopes or an audience that the consent screen cannot show
  whole is refused at the client's `redirect_uri` before the person signs in, or on a
  page of QAuth for a client that no operator provisioned. With the
  switch off it is refused on a page of QAuth after the sign-in, as any client's is.

### What an agent type may ever hold

An operator says the most an agent type may ever hold, in the new member
`registered_rights` of a realm file's client
([#1701](https://github.com/qauth-labs/qauth/issues/1701),
[what it does](/operate/clients/#what-an-agent-type-may-ever-hold)). Migration 0151
adds the column to `oauth_clients`, `{}` for every client, which gives no right at
all. The previous release keeps running on the new schema, and no role needs a new
grant. The column is read only with `AUTHORITY_TREE_ENABLED` on.

- **Write `registered_rights` before an agent sends `authorization_details`.** For an
  agent type the realm holds already, run the seed command with `--sync`: without a flag
  it skips that client. Until you do, every such request that asks for a right is refused with
  `invalid_authorization_details`, and no person sees it. An agent that sends no
  `authorization_details` needs nothing.
- **Run this release on every node first.** A node of an earlier release does not
  read the column and holds no request to it.

### The notice of a new agent grant

With `AUTHORITY_TREE_ENABLED` on, a person is told by mail of each AI agent they approve
([#1688](https://github.com/qauth-labs/qauth/issues/1688),
[the notice](/operate/security-notices/#a-new-agent-grant)). There is no migration, and with the
switch off, its default, nothing is sent.

- **Every realm sends it.** To send none, set the realm policy `notices.newAgentGrant` to `false`.
- A proxy that lists the paths of the `web` role adds `/auth/agents`, where the mail's link leads
  (the reference proxy's `realms.conf` has it).
- An account console of your own shows an agent's approval as `consent_granted`, as before. The new
  member `newAgentGrant` of the entry says that it is an agent's.

### The tables of a realm's agents

Migration 0152 adds the empty tables `agents`, `agent_avatars`, `agent_bindings` and
`agent_handles_retired` ([#1654](https://github.com/qauth-labs/qauth/issues/1654)). They hold
the agents a person owns, each one's picture, the identity it acts as on another platform, and the
handles no agent of a realm gets again. With `AUTHORITY_TREE_ENABLED` on, a person creates and
changes their agents through the
[account API](/integrate/api-reference/#get-accountv1-rc1agents)
([#1664](https://github.com/qauth-labs/qauth/issues/1664)); nothing writes the pictures and the
identities yet, and the handles are those of agents that went
[with their owner's account](#an-account-is-deleted-with-its-agents). The previous release keeps running on the new schema. The migration also replaces the function `realms_delete`, which now
deletes a realm's agents before its accounts. It rewrites no row. Its foreign keys make writes to
`realms` and `users` wait until the migration runner commits; reads go on.

A deployment whose roles connect as one database user needs nothing, nor does one whose migration
runner grants the roles' users (`DB_USER_*`). One that applies the grants by hand does so after the
migration and before the new version starts, by running `db:grants` or with these statements:

```sql
GRANT SELECT ON TABLE "agents", "agent_avatars" TO <web_role>;
GRANT SELECT, INSERT, UPDATE ON TABLE "agents" TO <api_role>;
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE "agent_avatars" TO <api_role>;
GRANT SELECT, INSERT, DELETE ON TABLE "agent_bindings" TO <api_role>;
GRANT SELECT ON TABLE "agents" TO <admin_role>;
```

Nothing checks the grants at boot, and `api` and `admin` need theirs with the switch off too: each
deletion of an account looks for the agents it owns. Without the grant of
`api`, no person can delete their own account. Without that of `admin`, `users.delete` and removing
an admin with their account fail. Each fails with `permission denied` in the log, and nothing is
deleted. No role gets a grant on `agent_handles_retired`: a trigger reads it as the tables' owner.

During a rolling upgrade, a node of a release before 0.4.4 does not look for an agent. A person's
deletion is answered `500` there in place of `409` while an agent of theirs is active, and any
other deletion takes the agents along with no event for them.

With `AUTHORITY_TREE_ENABLED` on, the account API, the developer API and the admin API now refuse
an access token that carries `tree_id`, whatever scopes it holds. Look for an agent that calls one
of them: it is answered `401` from this release on.

### The agent a grant is for

With `AUTHORITY_TREE_ENABLED` on, an agent type may name an agent of the person's own in
its authorization request, in `agent_id`
([#1696](https://github.com/qauth-labs/qauth/issues/1696),
[how](/integrate/agent-authorization/#name-the-persons-own-agent)). Migration 0161 adds
the nullable column `agent_id` to `authorization_codes` and to `refresh_tokens`. It
reads no row, so it is done at once. The previous release keeps running on the new
schema, and no role needs a new grant beside those of
[the tables of a realm's agents](#the-tables-of-a-realms-agents): `web` reads the agent
and its picture, `api` locks the agent. With the switch off, its default, the parameter
is ignored and nothing changes.

- **Run this release on every node, the ceremony app among them, before an agent type
  sends `agent_id`.** An authorization endpoint of an earlier release ignores it, and the
  person is not shown which agent it is for. A token endpoint of an earlier release that
  redeems such a code does not check the agent and leaves it out of the ledger, and a
  refresh there loses it for good.
- **The agent's root ceiling bounds the rights such a request asks for** in
  `authorization_details`, beside the `registered_rights` of its agent type
  ([#1705](https://github.com/qauth-labs/qauth/issues/1705)). An agent whose ceiling has no
  rights can be given none.
- **A consent page of your own** shows the new member `agent.tree.principal`: the agent's
  name, its handle and its picture ([Interaction API](/reference/interaction-api/)). Say
  that the person owns it.
- **A proxy that lists the paths of the `web` role** needs nothing new where it passes
  on all of `/interaction/`, as the reference proxy does.

### The agents an agent may start

An operator may say which agent types an agent type starts, in the new member
`spawn_allowlist` of a realm file's client
([#1687](https://github.com/qauth-labs/qauth/issues/1687),
[what it does](/operate/clients/#which-agents-an-agent-type-may-start)). Migration
0149 adds the column to `oauth_clients`, with an empty list for every client, and one
to `authorization_codes` for the agents a consent screen listed. The previous release
keeps running on the new schema. Nothing changes until you write a list and have
`AUTHORITY_TREE_ENABLED` on.

Before you write the first list:

- **Run this release on every node.** A node of an earlier release reads no list. Its
  consent screen shows no agents, and an approval given there gives none.
- **Look at what your agent does with its token.** Once its type has a list, a
  resource server that introspects the token the agent got from its approval, or by
  a refresh, is answered `{ "active": false }`. The agent exchanges it for one that names the
  resource alone
  ([how](/integrate/agent-authorization/#the-agents-an-agent-may-start)).
- **A ceremony app of your own** shows the consent step's `audience` also when
  `resources` is not empty. Until now it was absent then, so a page that shows one
  or the other leaves the agents out.

### Agents that start agents

With `AUTHORITY_TREE_ENABLED` on, an agent starts another under a DPoP key of that
one's own ([#1694](https://github.com/qauth-labs/qauth/issues/1694),
[how](/integrate/agent-authorization/#start-another-agent)). There is no migration, and
with the switch off, its default, nothing changes: `spawn_assertion` is ignored as
before.

- **Run this release on every node before your agents start others.** A node of an
  earlier release refuses each start with `invalid_request`, and holds no tree to the
  two limits below.
- **A tree has at most 200 live nodes**, or what `AGENT_TREE_MAX_LIVE_NODES` says, from
  1 to 1000, and is at most four agents deep. An agent without a mode that sends no
  DPoP proof uses one place for each token it exchanges, until that token expires. Look
  at how often yours exchange one before you turn the switch on.
- **A DPoP key belongs to one client of a tree, and to the children of one agent.** An
  exchange under a key that another client of the tree proved got a token before, and is
  `invalid_request` now. So is one from another agent's token under a key that has a
  place in the tree already, and each token got without a proof counts as an agent of
  its own. An agent that exchanges such tokens makes a new key for each.
- A client of the token endpoint may see the new error `actor_unauthorized`.

### A tree's access tokens live at most five minutes

With `AUTHORITY_TREE_ENABLED` on, every access token that carries `tree_id` lives at
most 300 seconds, or 900 for a `development` client
([#1703](https://github.com/qauth-labs/qauth/issues/1703),
[why](/operate/token-checks/#the-window-of-an-agents-token)). Until now it lived as long
as any other client's, 15 minutes by default and 8 hours in `development`. There is no
migration, and with the switch off, its default, nothing changes.

- **Look at how your agents renew.** One that reads `expires_in` needs nothing. One that
  counts on 15 minutes gets `401` from the resources after five. An agent whose approval
  was not remembered has no refresh token, and now stops after five minutes.
- **To promise a resource less**, list it in `AGENT_RESOURCE_REVOCATION_WINDOWS`, with the
  same value on every node. An agent whose own token names that resource renews it that
  often.
- A node of an earlier release gives the longer lifetime until you upgrade it.

### The actors of an agent's tokens

With `AUTHORITY_TREE_ENABLED` on, `act` names the agents a token came through from the
one the person approved ([#1700](https://github.com/qauth-labs/qauth/issues/1700),
[the shape](/integrate/agent-authorization/#the-act-claim-shape)). There is no migration,
and with the switch off, its default, every token is as it was.

- **Run this release on every node before you turn the switch on.** A node of an earlier
  release takes an agent's new actor for an admin who acts for the person, so its events
  name a user as the actor. Where the switch is on already, that goes on after the
  rollout for tokens an earlier node exchanged meanwhile: it copies an actor without the
  member that says it is an agent. So wait for the longest lifetime of an agent's access
  token after the last earlier node has stopped, 15 minutes by default, before you rely
  on the actor of an event.
- **The token of an approval has `act` now**, and so has each refresh of it. What refuses a
  token with `act` refuses these too, such as a resource server with
  `allowDelegation: false` in
  [`@qauth-labs/resource-guard`](/sdks/resource-guard/#delegated-tokens). The account,
  developer and admin APIs refuse every token of a tree
  [by its `tree_id`](#the-tables-of-a-realms-agents).
- **A chain of five different types no longer fits.** The approved agent is the first of
  the four actors now, where it was none. Starting the fifth is `invalid_request`, with the
  reason `delegation_too_deep`. Agents of one type count once, and may still go four deep.
  A token that an earlier release issued to the approved agent has no `act`, so the
  chain of what is made of it starts at the next agent until that token expires.
- **An exchange by the same agent adds no actor.** A consumer that counted exchanges by
  the length of `act`, or of `delegationChain` in an event, counts agents now. Each
  token is an entry of `qauth_delegation.chain`
  ([Token checks](/operate/token-checks/#what-the-answer-says-of-an-agents-token)).
- **Three more requests are refused that were not**, all with a reason in the event
  `token.request_failed`: the ninth narrow in a row (`narrowed_too_often`), an
  `actor_token` with an `act` of its own (`actor_token_delegated`), and the audience of an
  agent type that is not on the list of the agent that asks
  (`audience_outside_spawn_allowlist`).
- **A started agent's `aud` no longer names every type its starter's did.** When an agent
  two levels down is refused with `invalid_request` and the reason
  `subject_token_audience_mismatch`, put its type on the
  [list](/operate/clients/#which-agents-an-agent-type-may-start) of each type above it.

### What an exchange passes on of an agent's rights

With `AUTHORITY_TREE_ENABLED` on, a token exchange takes `authorization_details`: an
agent names what a narrower token of its own, or an agent it starts, may do
([#1710](https://github.com/qauth-labs/qauth/issues/1710),
[how](/integrate/agent-authorization/#name-what-each-new-token-may-do)). There is no
migration, and with the switch off, its default, nothing changes.

- **An exchange that names nothing still gives a token with no `authorization_details`.**
  The token has its scopes all the same. Have each agent name what it needs, before a
  resource server of yours refuses a token without the member.
- **Run this release on every node before your agents name any.** A node of an earlier
  release refuses an exchange with the parameter, or with the claim in the assertion, with
  `invalid_request`.
- A client of the token endpoint may see the new error `invalid_authorization_details`.

### Ending an agent with everything it started

With `AUTHORITY_TREE_ENABLED` on, revoking an access token that carries `tree_id` ends
more than that token: its node, every node below it, and with the root's node the whole
tree and its refresh token
([#1702](https://github.com/qauth-labs/qauth/issues/1702),
[what ends](/integrate/agent-authorization/#end-an-agent-and-everything-it-started)).
With the switch off, its default, `/oauth/revoke` answers and revokes as before.

- **An agent that revokes the tokens it narrowed ends itself.** They are tokens of its
  own node. Look for such a clean-up in your agents before you run this release with the
  switch on, and let those tokens expire instead.
- **Run this release on every node.** A node of an earlier release still revokes the one
  token alone.

Migration 0153 adds the table `agent_tree_ends`, the function `agent_tree_end` and an
index on `agent_token_ledger`. Building the index reads that table once, and the mints of
a tree wait meanwhile. The previous release keeps running on the new schema.

The new job `agent-denylist-repair` runs every ten seconds on the `api` role, with the
switch off too, and reads one index. The hourly `agent-ledger-purge` now deletes old rows
of `agent_tree_ends` as well. A deployment whose roles connect as one database user needs
nothing, nor does one whose migration runner grants the roles' users (`DB_USER_*`). One
that applies the grants by hand does so after the migration and before the new version
starts, by running `db:grants` or with these statements:

```sql
GRANT SELECT, DELETE ON TABLE "agent_tree_ends" TO <api_role>;
GRANT EXECUTE ON FUNCTION "agent_tree_end"(uuid, uuid, uuid, uuid, text, text, bigint)
  TO <web_role>, <api_role>, <admin_role>;
```

Without them `agent-ledger-purge` fails with `permission denied` each hour once it comes
to that table, and, with the switch on, revoking a token of a tree is answered
`500 server_error` and ends nothing.

### A person's agent sessions in the account API

With `AUTHORITY_TREE_ENABLED` on, the account API lists the agent sessions that act for a
person and ends one, or a part of it
([#1713](https://github.com/qauth-labs/qauth/issues/1713),
[the operations](/integrate/api-reference/#get-accountv1-rc1agent-sessions)). With the
switch off, its default, the five paths do not exist. No role needs a new grant.

Migration 0154 adds three indexes to `agent_token_ledger` and drops
`idx_agent_token_ledger_tree_id`, which one of them replaces. Building them reads that table
three times, and the mints of a tree wait meanwhile. The previous release keeps running on
the new schema.

A new event, `user.agent_session_ended`, says that a person ended a session.

### Ending every agent of a person at once

With `AUTHORITY_TREE_ENABLED` on, a person ends everything their agents hold with one call
to the account API
([#1727](https://github.com/qauth-labs/qauth/issues/1727),
[the operation](/integrate/api-reference/#post-accountv1-rc1agent-sessionsrevoke-all)). With
the switch off, its default, the path does not exist. No role needs a new grant.

Migration 0157 adds the column `users.agent_sessions_revoked_at`, the time of the last such
call, empty for everyone. No row is rewritten, and the previous release keeps running on
the new schema. **Run this release on every node before you rely on it**: a node of an
earlier one does not know the time, so it still redeems an agent's code from before the
call and still exchanges an older token.

A new event, `user.agent_sessions_ended`, says that a person ended all of them.

### Every session of an agent ends at once

With `AUTHORITY_TREE_ENABLED` on, the owner of an agent ends all of its live sessions with one
call of the account API, and an admin of the realm does it with the security operation
`agents.revoke`
([#1704](https://github.com/qauth-labs/qauth/issues/1704),
[the owner's operation](/integrate/api-reference/#post-accountv1-rc1agentsagentidrevoke),
[the admin's](/reference/admin-api/#the-agents-of-a-realm)). With the switch off, its default, none of
the new paths exists and nothing changes.

- **Deactivating an agent now ends its sessions.** Until this release they went on and only a new one
  was refused. A reactivation brings none back: its owner approves the agent again.
- **Run this release on every node before you count on it.** A node of an earlier release that
  deactivates an agent leaves its sessions running, and one that issues a code for an agent does not
  wait for the end of its sessions.
- **An admin needs the new permission `agents.security`**, under `qauth:admin:security`, and an
  approval. Filing that approval, and the list of a user's agents, `users.agents.list`, need the new
  `agents.read`. The built-in role `security-admin` has both, and `viewer` and `editor` have
  `agents.read`. Add both to a custom role of yours whose admins are to stop an agent.

Migration 0162 adds four functions that a role calls, one that none does, and an index on
`agent_token_ledger`. Building the index reads that table once, and the mints of a tree wait
meanwhile. The previous release keeps running on the new schema. A deployment whose roles connect as
one database user needs nothing, nor does one whose migration runner grants the roles' users
(`DB_USER_*`). One that applies the grants by hand does so after the migration and before the new
version starts, by running `db:grants` or with these statements:

```sql
GRANT EXECUTE ON FUNCTION "agents_lock"(uuid, uuid)
  TO <web_role>, <api_role>, <admin_role>;
GRANT EXECUTE ON FUNCTION "agent_trees_end"(uuid, uuid, text, text, bigint)
  TO <api_role>, <admin_role>;
GRANT EXECUTE ON FUNCTION "agent_trees_count"(uuid, uuid[], bigint, bigint)
  TO <api_role>, <admin_role>;
GRANT EXECUTE ON FUNCTION "agent_tokens_revoked"(uuid, uuid, bigint, bigint, uuid, integer)
  TO <api_role>, <admin_role>;
```

Without them, and with the switch on, the account API's operations on agents are answered
`500` for a person who owns one, and so are the two of the admin API, the approval of an agent a
request names in `agent_id`, and the redemption of its code.

A new event, `user.agent_authority_ended`, says that every session of an agent ended, how many there
were and why: its owner, an admin, or its deactivation.

### An account is deleted with its agents

An account that owns an agent can be deleted
([#1715](https://github.com/qauth-labs/qauth/issues/1715),
[the rules](/operate/accounts/#when-a-person-deletes-their-own-account)). Its person deactivates
each agent first; an admin deletes it with its agents as they are, and the approval says how many go.
The handle of an agent that is gone stays taken in its realm.

- **An account console of your own** shows the two new members `agents` and `activeAgents` of
  `GET /account/v1-rc.1/deletion`, and takes the new code `active_agents` (`409`) of
  `POST /account/v1-rc.1/deletion`: the person deactivates their agents, which is no matter for an
  admin as `conflict` is.
- An approval of `users.delete` or `admins.delete` that was filed before the upgrade is good for
  nothing after it, since what it binds now has the number of agents. File it again.

Migration 0163 adds a function that no role calls, and replaces `users_delete_own_account` and
`users_delete_account`, which keep their grants. No role needs a new grant, but two of
those [above](#every-session-of-an-agent-ends-at-once) **are needed with the switch off too**:
`agents_lock` by `api` and `admin`, since every deletion of an account locks the agents it owns, and
`agent_trees_end` by `admin`, which ends the trees of the active ones. Where you apply the grants by
hand and one is missing, the deletion fails with `permission denied` in the log, and nothing is
deleted.

During a rolling upgrade, a node of the previous release still answers `409` for an account that
owns an agent.

A new event, `user.agent_deleted`, says that an agent went with its owner's account, by its id and
its handle. `user.agent_authority_ended` has the new reason `account_deleted`.

### The admin console shows a user's agents

With `AUTHORITY_TREE_ENABLED` on, an account's page in the admin console has an Agents tab, and each
agent a page with its live sessions, from which an admin with `agents.security` ends them all
([#1730](https://github.com/qauth-labs/qauth/issues/1730),
[the reads behind it](/reference/admin-api/#the-agents-of-a-realm)). With the switch off, its
default, the tab is not there. Every admin whose role has `agents.read` sees them, `viewer` among
them: what an agent is called, its picture and its public names on other platforms, also where its
owner keeps the profile private, and when its sessions began and end, but never what one holds or is
for.

Migration 0164 adds two functions and changes no table. A deployment whose roles connect as one
database user needs nothing, nor does one whose migration runner grants the roles' users
(`DB_USER_*`). One that applies the grants by hand does so after the migration and before the new
version starts, by running `db:grants` or with these statements:

```sql
GRANT EXECUTE ON FUNCTION "agent_live_sessions"(uuid, uuid, bigint, bigint, bigint, uuid, integer)
  TO <admin_role>;
GRANT EXECUTE ON FUNCTION "agent_live_totals"(uuid, uuid, bigint, bigint) TO <admin_role>;
GRANT SELECT ON "agent_avatars" TO <admin_role>;
GRANT SELECT ("agent_id", "realm_id", "platform", "external_login") ON "agent_bindings"
  TO <admin_role>;
```

Without them, and with the switch on, the admin API answers `500` to every read of an agent, to
`users.agents.list` too, and to filing an approval of `agents.revoke`.

### An agent's tree ends with its approval

An [Authority Tree](/operate/clients/#agent-clients-and-the-authority-tree) ends when the
refresh token of the agent the person approved does, whatever revoked it: a withdrawn
consent, a changed password, an admin's sign-out, a suspended client, a replay, or a
script of yours
([#1711](https://github.com/qauth-labs/qauth/issues/1711),
[what does](/integrate/agent-authorization/#when-the-approval-ends)). The access tokens of
every agent in it are inactive at once. A deployment that never turned
`AUTHORITY_TREE_ENABLED` on has no tree, and nothing changes.

- **Run this release on every node before you turn the switch on.** A node of 0.4.0 or
  earlier knows no tree and refreshes an agent's grant without its `tree_id`. That ends the
  tree, and the person approves the agent anew.
- **`/oauth/revoke` and `DELETE /account/v1-rc.1/consents/{consentId}` may answer `503`
  after they did their work**, when Redis takes no entry of the denylist. The client sends
  the revocation again until it is answered `200`. A consent is gone by then, and the same
  request again is `404`. The account console tells the person to reload and check.

Migration 0155 adds one function and one trigger on `refresh_tokens`, which a role needs
no grant for, and builds one index of that table again. That reads the table once, and
whatever reads or writes a refresh token waits until the migration commits. The previous
release keeps running on the new schema, and its revocations end trees as well.

Each connection of this release now sets `default_transaction_isolation` to
`read committed`, PostgreSQL's own default, whatever the server, the database or the role
says. A tree is not ended under a stricter level: a transaction of your own that revokes
its refresh tokens in one fails when it commits, and nothing is revoked. A node of the
previous release fails the same way where you set a stricter default, so remove that
default first.

### A client that is deleted, suspended or lowered loses its agents

Deleting or suspending a client, lowering its `max_agent_mode` or clearing its `is_agent`
now ends its nodes in every
[Authority Tree](/operate/clients/#agent-clients-and-the-authority-tree) at once, each with
everything it started, and deleting an account ends the trees of that person
([#1725](https://github.com/qauth-labs/qauth/issues/1725),
[what ends](/operate/clients/#what-ends-the-nodes-of-a-client)). It holds for a script of
yours and a statement by hand as well. A deployment that never turned
`AUTHORITY_TREE_ENABLED` on has no tree, and nothing ends.

- **Look at the number before you lower a mode.** `clients.preview` answers it as
  `endingAgentNodes`, the plan of an import and a dry run of the seed say it in a warning,
  and the admin console shows it in the review.
- **You need not suspend a client before you delete it** any more.
- A transaction of your own that deletes or suspends a client, lowers its mode or deletes an
  account runs in `READ COMMITTED`, or fails where a tree has to end.

Migration 0158 adds five functions, three triggers, on `oauth_clients` and on `users`, and
one index of `agent_token_ledger`. Building that reads the ledger once, and a token of a tree
waits until the migration commits. The previous release keeps running on the new schema, and
what it deletes or suspends ends the nodes too. On a node of that release such a write may
meet a refresh at the same moment and fail with a deadlock, which changes nothing: send it
again. And an exchange under way there may still give the client one token after the end.

A deployment whose roles connect as one database user needs nothing, nor does one whose
migration runner grants the roles' users (`DB_USER_*`). One that applies the grants by hand
does so after the migration and before the new version starts, by running `db:grants` or with
these statements:

```sql
GRANT EXECUTE ON FUNCTION "agent_nodes_ending"(uuid, text[], text[]) TO <admin_role>;
GRANT EXECUTE ON FUNCTION "users_lock_for_change"(uuid, uuid) TO <web_role>, <api_role>;
```

Without the first, the preview of a lower mode, and the plan of an import that deletes a
client or lowers one, fail with `permission denied`. Without the second, a person cannot
delete their own account, and a sign-up cannot replace an account nobody claimed: each now
locks the account's row before the tokens, as an admin's change of an account does.

### A person who signs out keeps their agents

With `AUTHORITY_TREE_ENABLED` on, a person's own sign-out no longer ends the agents they
allowed, whether they end one session or sign out everywhere
([#1726](https://github.com/qauth-labs/qauth/issues/1726),
[what still ends one](/integrate/agent-authorization/#when-the-approval-ends)). With the
switch off, its default, a sign-out revokes every refresh token as before. There is no
migration.

- **To end an agent, a person withdraws its consent** under Connected apps in the account
  console, or an app ends its
  [session](/integrate/api-reference/#post-accountv1-rc1agent-sessionstreeidrevoke), or
  [all of them](/integrate/api-reference/#post-accountv1-rc1agent-sessionsrevoke-all), for
  them. The console says so beside both sign-outs. If your own pages or help texts tell
  people to sign out everywhere to stop an agent, change them.
- **An admin's sign-out, a sign-out of the whole realm and "this wasn't me" still end the
  agents**, and so does an admin who signs a person out while acting for them.
- A node of an earlier release ends them at each sign-out. Run this release on every node
  before you tell people that their agents go on.

### An agent may repeat a refresh whose answer was lost

With `AUTHORITY_TREE_ENABLED` on, the agent a person approved may send a refresh token it
used at most a minute ago once more, under the same DPoP key, when no answer came
([#1729](https://github.com/qauth-labs/qauth/issues/1729),
[the rule](/integrate/agent-authorization/#when-the-answer-of-a-refresh-is-lost)). It gets a
new pair, where the whole tree ended before. With the switch off, its default, and for every
other client, nothing changes.

Migration 0156 adds the nullable column `access_token_jti` to `refresh_tokens`. It reads no
row, no role needs a new grant, and the previous release keeps running on the new schema.
While both run, a refresh that a node of the previous release answered cannot be repeated:
that ends the tree, as before. **Run this release on every node before your agents count on
it.**

A new event, `token.refresh_repeated`, records each repeat.

### An agent ends another by its name

With `AUTHORITY_TREE_ENABLED` on, the `api` role serves two new paths,
`/agent/v1-rc.0/tokens/{jti}/revoke` and `/agent/v1-rc.0/sessions/{tree_id}/revoke`
([#1712](https://github.com/qauth-labs/qauth/issues/1712),
[how](/integrate/agent-authorization/#end-an-agent-by-its-name)). There is no migration and
no new grant, and with the switch off, its default, both answer `404`.

- **A reverse proxy that sends paths to each role by a list needs `/agent/`** for the `api`
  role. One that sends every other path there, as the reference proxy does, needs nothing.
- A node of an earlier release answers `404`. Run this release on every node before your
  agents count on it.

### An agent that proves itself sees the keys above its token

With `AUTHORITY_TREE_ENABLED` on, `/oauth/introspect` tells an agent of a tree the key and
the scope of each token above one of that tree
([#1724](https://github.com/qauth-labs/qauth/issues/1724),
[how](/integrate/agent-authorization/#see-the-key-and-the-scopes-of-each-token-above-yours)).
There is no migration and no new grant, and with the switch off, its default, nothing
changes. Every other caller is answered as before.

- **An agent client that introspects and sends an `Authorization: DPoP` or a `DPoP` header
  is held to both now**, and answered `401` when they do not prove one of its own agents.
  Before, the two were ignored. That concerns a server whose client is an agent and which
  passes on the headers of the request it asks about: take the two out. A client that is no
  agent needs nothing.
- A node of an earlier release ignores the two headers and answers without the keys and the
  scopes.

### Receivers hear that an agent's session ended

Each end of an
[Authority Tree](/operate/clients/#agent-clients-and-the-authority-tree), or of a node of
one, is now an event, `agent.tree_revoked` or `agent.node_revoked`, which the
[SSF transmitter](/operate/ssf-transmitter/) sends as CAEP `session-revoked`
([#1736](https://github.com/qauth-labs/qauth/issues/1736),
[what a receiver does with it](/operate/token-checks/#signals-shorten-the-window)). A
deployment that never turned `AUTHORITY_TREE_ENABLED` on has no tree, and nothing is sent.

- **A receiver of `session-revoked` meets two new subjects.** In a `complex` one the
  `session` may now be the `tree_id` of an agent's tokens, and not only a `sid`. And there is
  `jwt_id`, which names one token. A receiver that reads the `user` of a `complex` subject
  alone ends more than it has to. Look at yours before you turn the switch on.
- **Trees that ended before this release are told of as well**, once, when the first node
  runs it: only a deployment that ran a build of `main` has any.

Migration 0159 adds one index to `agent_tree_ends`, and the previous release keeps running on
the new schema. The new job `agent-end-announcement` looks for such ends every second on the
`api` role, with the switch off too, and reads that index, which is empty most of the time. A
deployment whose roles connect as one database user needs nothing, nor does one whose
migration runner grants the roles' users (`DB_USER_*`). One that applies the grants by hand
does so after the migration and before the new version starts, by running `db:grants` or with
this statement:

```sql
GRANT UPDATE ON TABLE "agent_tree_ends" TO <api_role>;
```

Without it nobody is told, and the job fails with `permission denied` every second while there
is an end to tell of.

### What agents did, as others report it

Migration 0160 adds the empty table `agent_actions`, for what resource servers and agents
report of an agent's actions, and the nullable column `event_audiences` to `oauth_clients`,
for the resources a client may report about
([#1678](https://github.com/qauth-labs/qauth/issues/1678),
[who may](/operate/clients/#who-may-report-what-an-agent-did)). Nothing writes the table
yet, nothing decides by the column, which only a realm file's export and import read, and
nothing reads the new setting `AGENT_EVENT_WINDOW`. The previous release keeps running on
the new schema.

The hourly `agent-ledger-purge` of the `api` role deletes from the table too, with
`AUTHORITY_TREE_ENABLED` off as well, so the role needs its grant in every deployment. A
deployment whose roles connect as one database user needs nothing, nor does one whose
migration runner grants the roles' users (`DB_USER_*`). One that applies the grants by hand
does so after the migration and before the new version starts, by running `db:grants` or
with this statement:

```sql
GRANT SELECT, INSERT, DELETE ON TABLE "agent_actions" TO <api_role>;
```

Nothing checks the grant at boot. Without it `agent-ledger-purge` fails with
`permission denied` every hour and deletes nothing of the ledger either.

### The `admin` role needs two new grants for admin credentials

Migration 0137 adds the functions `admin_enrolments_withdraw` and
`admin_recovery_codes_delete`. The admin API's `admins.credentials.update` ends
an admin's unused enrolment link and recovery codes through them. It changes no
table, and the previous release keeps running on the new schema.

A deployment whose roles connect as one database user needs nothing, nor does
one whose migration runner grants the roles' users (`DB_USER_*`). One that
applies the grants by hand does so after the migration and before the new
version starts, by running `db:grants` or with the statements it adds:

```sql
GRANT EXECUTE ON FUNCTION "admin_enrolments_withdraw"(uuid, uuid) TO <admin_role>;
GRANT EXECUTE ON FUNCTION "admin_recovery_codes_delete"(uuid, uuid) TO <admin_role>;
```

Without them `admins.credentials.update` fails with `permission denied`, and
changes nothing. A node of the previous release still ends only the account's
sessions, so change an admin's credentials once every node runs the new version.
An approval filed before that no longer matches the account's state: file it
again.

### The api role reads whether a sign-in plugin is on

One grant of the `api` role comes with 0.4.1 and with no migration. Only a
verified account may own an agent. For an account that a sign-in plugin (an
AuthMethod plugin) created, QAuth now decides that from the realm's stored
settings of the plugin
([#1656](https://github.com/qauth-labs/qauth/issues/1656),
[An agent's owner](/integrate/agent-authorization/#an-agents-owner-is-a-verified-account)):
the plugin is on, and its "accounts count as verified" switch is on. Before, a
process that serves only the `api` role refused every such account.

A deployment whose migration runner grants the roles' database users
([above](#each-role-can-connect-as-a-database-user-of-its-own)), or whose roles
connect as the one user that owns the tables, needs nothing. One that applies
the grants by hand runs `db:grants`, or this, before the new version starts:

```sql
GRANT SELECT ("enabled") ON TABLE "realm_auth_method_plugins" TO <api_role>;
```

Without it, the registration of an agent client by such an account fails with
`500`, logs `permission denied for table realm_auth_method_plugins` and creates
no client.

**The accounts of a plugin that is no longer loaded count now.** Every process
refused them before. A removed plugin leaves its settings in each realm, and
they decide, as an admin last left them. The same holds for a plugin that
`PLUGIN_API_ENABLED=false` keeps out, and for one whose `id` another package
took over, which the admin API shows as off, with `mismatch`. If the accounts of
such a plugin must not count:

- Where the plugin or its successor under the same `id` is installed, turn the
  stored settings off with `plugins.disable`. Do so before you remove a plugin.
- The admin API does not reach a plugin that is already removed or kept out.
  **Before the upgrade,** list the settings that are on, as the owner of the
  tables:

  ```sql
  SELECT p.realm_id, r.name AS realm, p.plugin_id, p.plugin_package, p.plugin_type
    FROM realm_auth_method_plugins p JOIN realms r ON r.id = p.realm_id
   WHERE p.enabled AND p.marks_verified AND p.plugin_type IS NOT NULL;
  ```

  Then turn off each one you no longer trust, in its realm. Another realm may
  hold settings of the same `plugin_id`:

  ```sql
  UPDATE realm_auth_method_plugins SET enabled = false, version = version + 1
   WHERE realm_id = '<realm_id>' AND plugin_id = '<plugin_id>';
  ```

**When a plugin with another `id` takes over a `type`,** leave the old plugin on
as you remove it. Every plugin with settings for the type must be on with its
switch on, so an old one that is off keeps the accounts of its successor from
counting, and the admin API cannot turn it on again once it is removed. Turning
the successor off is enough to stop them all.

### An account keeps its claim when an admin changes its address

Migration 0138 adds the column `claimed_at` to `users` and replaces two
functions. When an admin changes a proved sign-in address, the account is no
longer an [unclaimed one](/operate/accounts/#unclaimed-accounts) until the new
address is proved: a proof of the new mailbox, in a registration or a password
reset, neither ends the account nor resets its password. The person signs in
with the password they have, or opens a reset link an admin copied. No grant
changes, and the previous release keeps running on the new schema.

Sign-ins wait while the migration reads the event log once. It also marks each
account whose address an admin changed before it
and that nobody proved since, from the `user.identifier_changed` events. Where
your event retention has removed some of them, look for accounts you changed
earlier with the query in
[Unclaimed accounts](/operate/accounts/#unclaimed-accounts), and
[verify](/operate/accounts/#verify-an-account) the ones to keep.

### Compose asks for the stores' passwords

Only a deployment that runs the repository's `docker-compose.yml` is concerned.
Do this before you start the new version:

1. **Set `DB_PASSWORD`.** The file no longer has a value of its own for it, and
   `docker compose` stops while it is unset. PostgreSQL keeps the password its
   volume was made with. If your `.env` set none, or still has the value of the
   example file, give the database a new one
   right before you stop the old version, then set the same one in `.env`:

   ```bash
   docker exec -it qauth-postgres psql -U qauth -d qauth -c '\password qauth'
   ```

   Keep it to letters and digits, such as the output of `openssl rand -hex 24`:
   it is part of a URL.

2. **Set `REDIS_PASSWORD`**, to another such value. Redis now starts with it, and
   `docker compose` stops while it is unset. Redis's data stays.
3. **Check who uses ports 5432 and 6379.** They are published on `127.0.0.1`
   alone. A program on another machine that used one needs a tunnel, such as
   SSH's, and one on this machine that uses Redis needs the password.
4. **Look at `REDIS_DB`.** A value other than `0` takes effect now: the server then starts with an empty Redis database.

An override file of yours that sets `REDIS_URL` for the auth server still wins
over these settings: put the password into it, or remove it. One that adds a
`ports:` entry to `postgres` or `redis` adds to the file's: write it with
`127.0.0.1:` in front.

There is no migration.

### A provider's verified switch decides at every read

`marksVerified` of an upstream provider now also decides whether QAuth asserts
an email address the provider verified before
([Admin API](/reference/admin-api/#identity-providers)). Where the switch is
off, the addresses stored while it was on leave the tokens, the userinfo
response and the profile, until it is on again. Deleting the provider while the
switch is off makes that final.

An address the person proved by a code QAuth sent there stays, whatever the
switch says. Migration `0135` marks the addresses proved before the upgrade. One
proved on a node of the previous release after the migration ran is not marked:
upgrade the remaining nodes soon after it.

A provider deleted before the upgrade has no switch left to read, so its
addresses stay asserted. If you once deleted a provider you no longer trusted,
look in `user_attributes` for verified `email` rows whose `source` names no
provider of the realm and whose `provenance` does not hold `addressProved`.

The `api` role reads the switch of a provider an AuthMethod plugin brings. A
deployment whose migration runner grants the roles' users (`DB_USER_*`), or
whose roles connect as one database user, needs nothing. One that applies the
grants by hand runs `db:grants`, or this, before the new version starts:

```sql
GRANT SELECT ("realm_id", "plugin_type", "marks_verified")
  ON TABLE "realm_auth_method_plugins" TO <api_role>;
```

Without it, the token and userinfo endpoints fail with `permission denied for
table realm_auth_method_plugins` for an account that has an address from such a
provider.

### Who vouched for a resource server: migration 0136

`protected_resources` gains `vouched`: whether an operator registered the
resource or an admin has approved it. A developer's registration that no admin
has ever approved now changes nothing for its URL: a request that names it is
answered as if no one had registered it, where it was refused before. To have
no token issued for such a URL, disable the resource server
([Admin API](/reference/admin-api/#resource-servers)). Migration 0136 marks
the registrations of developers that are `pending` or `rejected` as not
approved, one that was approved before and changed since among them: review
those after the upgrade. It also builds an index on the scopes of the table's
rows, which locks its writes for a moment.

The `api` role needs no new grant.

### The access tokens of a deleted client

A token whose client the realm no longer holds is refused from now on, at the
introspection, userinfo and token endpoints and by QAuth's own APIs. Before,
the access tokens of a deleted client went on until they expired. A resource
server that checks tokens by signature alone accepts one until it expires, as
after a sign-out.

### Native apps ask for consent at each sign-in

A public client that signs in with a loopback or private-use redirect URI, such
as a command-line tool or a desktop app, now shows the consent screen at every
authorization request, also when the person allowed it before, and
`prompt=none` answers `consent_required`. Its refresh tokens work as before. To
sign people in without the screen, use a claimed `https` redirect URI or a
client that authenticates.

### CIMD clients: a bound on new ones, and unused ones go

Under `accept-any-https` one registrable domain adds at most 50 new CIMD clients
to a realm in an hour. A platform that publishes more documents than that under
one domain belongs in the realm's `trustedDomains`, with the `allowlist` policy
([New clients of one domain](/operate/docker/#new-clients-of-one-domain)).

Migration 0139 adds `oauth_clients.unused_since` and an index on it, which
locks the table's writes for a moment. A CIMD client stored before the upgrade
that has no consent, code, refresh token or session, and no scopes from an
operator, has a day to obtain a token; then the hourly `purge-expired` job
deletes it. No role needs a new grant.

### An index for the account security log

Migration 0140 adds an index on `events` and replaces the function that reads a
page of the account security log, with the same answers. Building the index
reads `events` once and locks its writes until the migration commits, so on a
large table run the upgrade at a quiet hour. No role needs a new grant.

### A public client revokes its own tokens

`/oauth/revoke` takes a public client by its `client_id` alone, and the
revocation endpoint's methods in discovery list `none`. Revoking the last live
refresh token of a native app's sign-in now also ends its logout-only session,
so an app needs no RP-initiated logout after it; one that still sends it loses
nothing. Migration 0141 adds the nullable column
`user_credentials.disabled_notice_at`. No role needs a new grant.

### The size of a realm file import

An import through the admin API takes a file of at most 5,000 entries and makes
at most 5,000 changes, and an answer names the first 100 problems of a file.
Split a larger import into several files, each without `prune`. The seed on the
host has no such limit on entries.

### Sign-ins waiting for a password check

At most `PASSWORD_SIGN_IN_QUEUE_LIMIT` sign-ins (64 when unset) wait for a
password check in one process. Past it a sign-in is answered that the service is
busy (`503` with `Retry-After`), which counts as no failed attempt. Raise it for
a process with more hashing capacity (`UV_THREADPOOL_SIZE`).

### Clients: secrets, the client credentials grant and API keys

- A client moved onto a secret method, or off one, keeps none of its secrets,
  through every API and the realm file. After a move onto one, add a secret. A
  client that was moved back before the upgrade keeps what it holds: retire a
  secret you no longer use.
- A client's owner cannot add `client_credentials` to a client that holds a
  scope or an audience an administrator gave it. An administrator adds the
  grant, with the scopes it covers. A client that has the grant keeps it.
- A client holds at most 100 static API keys that work. One with more keeps them
  and mints no other until enough are revoked. `GET /api/clients/{id}/api-keys`
  answers at most 500 keys.
- A CIMD agent exchanges another client's token only when that client's
  configured audience lists the agent. In a chain that is the client the token
  was last issued to: where agent B hands on to CIMD agent C, B's audience lists
  C. List a URL in an audience only when its host may act as such an agent, or
  register it as a protected resource.

### The admin API: approvals, plugins, imports and service accounts

- `plugins.update` and `plugins.enable` need `If-Match` with the `ETag` of the
  plugin's last read: `428` without it, `412` once the plugin moved. The approver
  sees every member they set or turn on, so a configuration that does not fit
  the approval page (50 lines) is refused with `422`. **Before the upgrade,**
  add the header to your scripts.
- Filing an approval for an operation that shows the values it replaces also
  needs the read permission of its area, such as `realms.read`. `users.delete` needs
  none, since it shows the account masked. **Before the upgrade,** add the
  permission to a custom role that holds only a `.security` one, and request
  `qauth:admin:read` beside `qauth:admin:security`.
- An approval of an admin who was disabled since, or lost the grant it was given
  with, no longer runs the operation: file again. A caller whose grant ends while
  its request is still arriving is refused.
- A scope added to a first-party client needs `clients.security` and an
  approval.
- An import creates no client whose `client_id` is a protected resource's
  indicator, a name in `urn:qauth:` or an account's id (`422`). A client that
  exists under the indicator of a registered resource, and has no `audience`,
  gets no `client_credentials` token (`invalid_target`): **before the upgrade,**
  look for one, and list the resource in its `audience` in the seed manifest if
  it should have tokens for it.
- A realm file says which clients are suspended (`suspended`), and an import
  creates them suspended. A client that is switched off is exported so too. An
  earlier release refuses a file that holds the member. Clients created by an
  earlier import are as they were: check any whose original was suspended.
- An import takes at most 20,000 items in the lists inside its entries.
- `serviceAccounts.delete` answers `409` while an entry of the realm policy
  `admin.workloadIssuers` names the service account: remove the entry first.
  **After the upgrade,** look for an entry whose service account is gone, and
  remove it.
- An account's security log lists changes an admin made with the account id in
  upper case from the upgrade on; those recorded before stay under the id as it
  was typed.

### Keys, limits, logs and mail

- The `mock` mail provider no longer writes a mail's text to the log in
  production, or with `NODE_ENV` unset: it logs that a mail was not delivered. A
  production server also logs a warning at boot for each realm on `mock`.
  **Before the upgrade,** point a realm or a sandbox whose codes you read from
  the log at `smtp`, such as a local mail catcher.
- `HEAD` and `GET` of a route spend one count of its rate limit, and so do every
  method of `/oauth/authorize`, `/oauth/userinfo` and `/oauth/end-session`. A
  client that used both may reach the limit sooner: raise `USERINFO_RATE_LIMIT`
  or `AUTHORIZE_RATE_LIMIT` if so. During a rolling upgrade the two releases
  count apart.
- `keys.retire` in the admin API answers `429` past 12 emergency retirements of a
  realm in an hour. `auth-server:keys:retire` has no limit.
- The internal listener closes the longest-waiting connection once 128 from one
  address, or 256 in all, wait for their TLS handshake. Nodes behind one address
  that open more than that at once connect again.
- A person who starts more than 60 sign-ins a minute from other sites gets a page
  with a button to continue. A ceremony app of your own needs no change.
- The log line `pqc_hbs_signing_queue_full` names the service role in `caller`,
  and is written once per realm and role.

### The consoles, the portal and the consent page

- The realm policy document is now `1-rc.8`: `localization.overrides` no longer
  takes the texts that say what a confirmation in the account console does, such
  as `account.passkeys.remove.title`. A stored override of one is dropped as the
  realm is read, and a save that names one is refused. **Before the upgrade,**
  take them out of your realm files.
- The admin console takes the realm's logout notice at
  `/auth/backchannel-logout`. **After the upgrade,** set the
  **Back-channel logout URI** of the client `admin-console` to
  `https://<your admin console>/auth/backchannel-logout`. The auth server must reach that host
  at a public address. Without it the console works as before: signing out of the realm
  leaves its session open for up to eight hours, so sign out in the console too.
- A signed-in page of the admin console that another site or host opens shows a page with
  a link first. Bookmarks, typed addresses and links in a mail program open as
  before; a link in webmail or a chat in the browser takes one more click.
- A client that names itself by a metadata document has a `client_id` of URI
  characters alone (RFC 3986): one with a raw `\`, `^`, `|`, `` ` ``, `{` or `}` in
  its query is refused. Its developer writes the character percent-encoded.
- A change in the account console that asked for a new sign-in is made once the
  person confirms it on the page they come back to.
- A text of your own that quotes the consent page may say that "Allow" is
  available after a second. A ceremony app of your own needs no change; hold its
  "Allow" back the same way if it runs scripts.
- The developer portal sends a strict Content Security Policy. A proxy that adds
  scripts to its pages finds them refused.

### The Node SDK, the seed, the reference proxy and the CLI

- **`@qauth-labs/node`:** a sign-in that is under way while you deploy starts again
  once, since a pending login now names its issuer and client. When your store
  fails, you get a `LoginError` or a `SessionError` with the code
  `store_unavailable`, not the store's own error: log that one in the store's
  client. `sessions.create` can throw `session_ended`: send the person to sign in
  again. A session store of your own takes two new optional methods, `markEnded`
  and `endedAt`; add them so that a sign-out reaches a sign-in that is completing.
- **`pnpm nx run infra-db:db:seed-oauth-clients`** writes new secrets to a file
  that only you can read, and names it: a script that reads them from the output
  passes `--secrets-file=<path>` and reads that file. The command in the image,
  `node seed-oauth-clients.js`, prints them as before. **After the upgrade,**
  delete the directory `.nx/cache` in a checkout you seeded from, and rotate the
  secrets if others can read it: Nx keeps what a target printed there.
- **The reference proxy** logs the path of a request without its query and
  `Referer`, in a format of its own, and errors of a request only from the level
  `crit` on. Adapt a tool that reads the access log. **After the upgrade,** delete
  the old logs, or restrict who reads them. A proxy of your own should do
  [the same](/operate/reverse-proxy/).
- **The distributed reference deployment** publishes port 443 on IPv4 alone. If
  you set `QAUTH_HTTPS_PUBLISH` to a port such as 8443, put the address
  `0.0.0.0` and a colon before it.
- **The `qauth` CLI** treats a CI job as no terminal, also where the runner gives
  it one: a job that creates clients with a secret, or splits the operator realm,
  needs `--print-secrets`.
- **`qauth migrate`** gives `setup_mfa` to a person whose only second factor was
  recovery codes. If you converted an export before and have not imported it,
  convert it again.

### Another issuer's unknown post-quantum algorithms count

An issuer can name, in `pqc_algs` on its classical key, the post-quantum
algorithms that sign beside it. From 0.4.2, QAuth refuses a token of such an
issuer without an ML-DSA signature when the list names any algorithm, also one
that QAuth does not know, such as `["SLH-DSA-SHA2-256f"]`, and without the
hash-based signature when a name is an SLH-DSA one
([#1852](https://github.com/qauth-labs/qauth/issues/1852)). Until then it left
unknown names out, and accepted the token on its classical signature. It holds
for ID-JAG assertions and for the ID tokens of upstream providers. QAuth's own
tokens and `@qauth-labs/resource-guard` do not change.

**Before the upgrade,** look at the JWKS of each issuer in
`ID_JAG_TRUSTED_ISSUERS` and of each upstream provider. You have nothing to do
where no key has `pqc_algs`, a member of QAuth's own that other issuers rarely
have, or where the lists name only `ML-DSA-65`, `ML-DSA-87` and
`SLH-DSA-SHA2-128f`, the algorithms QAuth checks. Where a list names another
one, a token passes after the upgrade only with a valid ML-DSA-65 or ML-DSA-87
signature, and for an SLH-DSA name with a valid SLH-DSA-SHA2-128f one too. A
token without them is refused, and people cannot sign in with that issuer. Ask it
to sign with the algorithms QAuth checks, or to take the member off its key
([QAuth as a verifier](/operate/pqc-verifier-guide/#the-other-tokens-id-tokens-logout-tokens-id-jag-assertions-and-sets)).

### Plugin configurations are checked further when you save or enable them

_Only for a deployment that lists packages in `AUTH_METHOD_PLUGINS`._

From 0.4.2 on, the admin API refuses, with `400`, two faults of a sign-in plugin's configuration that
it stored before ([#1840](https://github.com/qauth-labs/qauth/issues/1840)). It sees both without the plugin's
code. `plugins.update`, `plugins.enable` and `upstreamProviders.enable` give the same answer:

- **A member the plugin's schema does not name**, such as a mistyped one: `(root): unrecognized_keys`,
  or the path of the object that holds it. A plugin ignores such a member, and QAuth stored, showed and
  audited it in the clear. A configure is refused before its approval is filed.
- **For an upstream provider preset, a plain member that contains the value of a secret one**, such as
  an address with the client secret in it. The answer names both members. Sign-in through such a
  provider failed already if the preset uses the member.

**A provider that is on stays on**, also with such a configuration, until somebody saves it, or turns
it off and on. No step is needed for the upgrade itself.

**After the upgrade,** read each plugin's `config` with `plugins.get` and look for a member the plugin
does not document. Configure the plugin again without it. If it held a secret, set a new one at the
provider: the old one is in the audit log and in the approval of that configure. If sign-in needs the
member, the plugin reads it without naming it in its schema: ask its author for a version that names
it, and leave the provider on until then.

**Some faults still show only at sign-in**, because only the plugin's code knows them: a rule it
checks in code, and, for a preset, an issuer or an endpoint that is not the provider's. Test a sign-in
after each configure. The log now gives the reason of a preset's checks, such as
`(root): the provider config names its issuer off the preset's origins`, where it said
`(root): custom`. For a rule of the plugin's own it still says `custom`, since that text may hold a
value.

### Every answer carries the security headers

From 0.4.2, the auth server also sets its
[security headers](/operate/browser-security/#response-security-headers-issue-113)
on the answers that had none, such as the `404` of an unknown path and the `421`
of an unknown host ([#1854](https://github.com/qauth-labs/qauth/issues/1854)). A
proxy that adds these headers to error answers itself now sends them twice,
unless it replaces them, as nginx does with `proxy_hide_header` beside its
`add_header`.

### The server takes a request id of at most 128 characters

From 0.4.2, a proxy or a client that sends a longer request id in
`REQUEST_ID_HEADER`, or one with a space, `"`, `<`, `>` or a character outside
printable ASCII, gets the server's own id back
([#1863](https://github.com/qauth-labs/qauth/issues/1863)). To follow a request
through both logs, send an id that
[the server takes](/operate/observability/#request-id-tracking), such as a UUID.

### Sign-in requests, first-party apps and wallets

- A person who links an upstream account sees which account at the provider it is,
  in a short form (`a…@gmail.com`), and the notice email names it too. A
  `qauth_link` request therefore shows the `upstream_link` step after the
  provider, with `create: false`, before the sign-in. A ceremony page of your own
  that already serves that step needs no change; to show the account, read
  `account` from the step's personal data.
- When a person signs in to another account than the one a request's
  `id_token_hint` names, the client gets `login_required` and no code. An app
  that lets people change accounts sends the request again without the hint.
- A request whose consent screen cannot be shown now ends on a page of QAuth with
  a link back to the client's `redirect_uri`, not on a redirect.
- `emailCodeAfterPassword: true` (`email_code_after_password` in a seed manifest)
  is refused: the check it names is not built yet. **Before the upgrade,** look
  for a first-party client that has it on, and set it to `false`. Until then the
  client is not treated as first-party.
- Linking a wallet asks for a sign-in with the account's strongest factor: a
  passkey, else the authenticator app, else the password. A person who signed in
  another way signs in once more. In a realm that turned the password off, an
  account that still holds one and nothing stronger links a wallet only with a
  recovery code.
- With wallet federation on, a status list whose token has no `exp` is refused
  once it is older than `OID4VP_STATUS_LIST_MAX_AGE` seconds, two days unless
  set, and the credential with it. **Before the upgrade,** ask an issuer whose
  lists have no `exp` how often it signs them, and set a longer age if needed.
- Certificate chains of credential issuers, status lists and key attestations,
  and the verifier's own chain at boot, are held to RFC 5280: a critical
  extension QAuth does not know, or a chain longer than a CA's `pathlen`, is
  refused. **Before the upgrade,** check your verifier certificate's chain; a
  server whose own chain fails does not start.
- A credential that discloses `key_storage`, or a part of it, selectively is
  refused. Record a grade only for an issuer that puts it in plain claims; see
  [wallet sign-in](/integrate/wallet-login/).

### The default realm is not deleted

From 0.4.2 on, `realms.delete` answers `409` for the realm that
`DEFAULT_REALM_NAME` names, and so does filing an approval for it
([#1836](https://github.com/qauth-labs/qauth/issues/1836)). Before, it could be
deleted once the operator realm was split from it, and the next start created it
again, empty and with new keys, or did not start when another realm had taken
its host.

The only realm beside the operator realm is not deleted either, whatever the
settings name. So where the deployment has no third realm, first create one with
`realms.create`. Then, to delete the former default realm:

1. Set `DEFAULT_REALM_NAME` to the name of another realm and `JWT_ISSUER` to that
   realm's issuer, on every node. The other settings of the default realm go with
   it, or the server does not start: take each host of
   `DEFAULT_REALM_ENDPOINT_HOSTS` (`auth-server` in the Compose file) off the
   former default realm with `realms.hosts.remove`, or out of the setting, and
   set or unset `WEBAUTHN_RP_ID` for the new realm's host. Unset the
   [key variables](#remove-the-key-variables) too, `SESSION_COOKIE_SECRET` among
   them: the start would import the former default realm's keys into the other
   realm, or refuse to.
2. Restart every node. While you do, the nodes' settings differ, so a node starts
   beside a running one only with `CONFIG_DIGEST_ROLLOUT=true`.
3. Once no node runs with the old settings, delete the former default realm.

An approval of its deletion that was filed before the upgrade no longer runs. A
deployment that keeps its default realm has nothing to do. There is no migration.

### Turning the Authority Tree on stops some agent types

Nothing changes while `AUTHORITY_TREE_ENABLED` is off, its default. **Turning it
on stops an agent type that uses a secret or `client_credentials`, or that sends
no DPoP proof.** An agent type is an agent client whose `max_agent_mode` an
operator set; an agent client without one authenticates and uses its grants as before.

With the switch on, an agent type:

- authenticates by a client assertion with `typ: client-authentication+jwt`, an
  `iat` and at most 60 seconds between `iat` and `exp`. A secret, no credential
  and any other assertion are `401 invalid_client`, at the token, revocation,
  introspection and device authorization endpoints;
- uses `authorization_code`, `refresh_token` and token exchange alone. Another
  grant is `400 unauthorized_client`, though its row lists it;
- gets no ID-JAG: `400 invalid_request`;
- sends a DPoP proof with each token request, and the proof carries a nonce of the
  server. No proof is `400 invalid_dpop_proof`, and no nonce `400 use_dpop_nonce`.
  Its tokens are bound to the key, so a resource server that refuses a bound token
  refuses them.

Two rules are for every agent client, with a mode or without. A token exchange
gives it only scopes it is registered for, and is `400 invalid_scope` otherwise
([Agent Authorization](/integrate/agent-authorization/#ask-for-less-than-the-subject-token-holds)).
And a refresh issues no audience that the person's approval did not
([what the switch does](/operate/clients/#agent-clients-and-the-authority-tree)).

Before you turn it on, per realm:

1. Run `qauth realm check-authority-tree --realm <realm id>`. It names each
   agent client the switch would stop, and
   [what to change](/operate/clients/#agent-clients-and-the-authority-tree).
2. Give each agent type a key set and `private_key_jwt`, take the other grants
   away, and have its program sign
   [the stricter assertion](/integrate/agent-authorization/#an-agent-type-while-the-authority-tree-is-on),
   which QAuth accepts with the switch off too. Have it send
   [a DPoP proof](/integrate/agent-authorization/#the-key-an-agent-types-tokens-are-bound-to)
   with each token request, and then set `dpopBoundAccessTokens` to `true` for it:
   with `DPOP_ENABLED=true` both work with the switch off too, when the server asks
   for no nonce. **Wait with both for an agent type that calls a resource which
   takes only `Bearer`** (step 4): its tokens are bound from the first proof on,
   and that resource refuses them until the switch is on. A program that has no
   person behind it cannot be an agent type: remove its `max_agent_mode`, and it keeps
   `client_credentials` without the `agent:*` scopes.
3. Compare the `scopes` of each agent that exchanges tokens with the scopes it
   delegates, which the command cannot see.
4. Look at each resource server that an agent type calls. One built on
   `@qauth-labs/resource-guard` takes a bound token once its `dpop` option is
   `accept` or `required`. One that can take only `Bearer` goes into
   `AGENT_BEARER_LEAF_RESOURCES`, with
   [what that gives up](/integrate/agent-authorization/#a-token-for-a-resource-that-takes-only-bearer).
   The list does nothing while the switch is off. So set it in the same restart
   that turns the switch on, and have the agent type's program send proofs, and
   exchange its own token for one for that resource alone, from that moment. What
   it gets for a code or a refresh stays bound.
5. Run the command again with `--exit-code`: it exits 0 once no client has a
   line. One that somebody you do not know registered may keep its
   `exchange-without-scopes`, and an agent type of step 4 its `agent-type-dpop`:
   set `dpopBoundAccessTokens` to `true` for that one once the switch is on.

Set the same value for the seed command, so that it refuses an entry the server
would refuse. The tree itself is still being built: leave the switch off until a
release says that it is there.

### The realm drift check counts what only the realm has

From 0.4.2 on, `qauth realm diff --exit-code` also exits 4 when the realm has an
item that the file leaves out, such as a client that somebody added by hand
([#1839](https://github.com/qauth-labs/qauth/issues/1839)). Before, it printed
that the file matches the realm and exited 0. **A scheduled check that is green
today turns red** when the realm holds such an item in a section that the file
has. It takes both the server and the CLI of 0.4.2: with an older server the CLI
says on standard error that the server does not report such items, and counts the
changes alone.

The output names each item
([What only the realm has](/operate/realm-file/#what-only-the-realm-has)). Find
out who added it and why, and **delete it from the realm if it does not belong
there.** For one that does, there are three ways out:

- put the item in the file; `qauth realm export` writes its entry;
- leave its whole section out of the file. The check then sees nothing of that
  section, neither a new item nor a changed value;
- pass `--partial`, when the file describes only a part of the realm on purpose.
  The items are still printed and no longer counted, so the check no longer fails
  for one that somebody adds by hand.

To see them **before the upgrade,** run `qauth realm diff --prune` with the same
file: every item it would delete is one of them. When the server refuses the file
instead, the refusal names what the file still uses of an item it leaves out.
`diff` applies nothing; `qauth realm import --prune` would delete them. There is
no migration.

### The consent screen also marks new apps known by their URL

From 0.4.2, a client of a Client ID Metadata Document (CIMD) that is new to the
realm gets the notice "New app", which only a client that registered itself had
before ([#1870](https://github.com/qauth-labs/qauth/issues/1870)). The notice is
on the consent screen and, for an app the person allowed, in the account and
admin consoles
([What the consent screen shows for a CIMD client](/operate/docker/#what-the-consent-screen-shows-for-a-cimd-client)).
So more consent screens have it after the upgrade, for `DYNAMIC_CLIENT_BADGE_DAYS`
days (30 by default) after the realm first stored the client. The days before the
upgrade count: a client stored longer ago than that is not marked.

Nobody is asked again because of the notice. To have none, set
`DYNAMIC_CLIENT_BADGE_DAYS=0`. As before, that also ends the repeated questions
about a client that registered itself: a stored consent then skips the screen for
it from the first day.

The notice now says that the service first saw the app a short while ago, and no
longer that the app registered itself, which a CIMD client does not do. If you
run sign-in or account pages of your own that show `newClient`, change their
text in the same way. There is no migration.

### The images' files belong to root, and Compose starts them read-only

From 0.4.2, the program below `/app` belongs to root in all six images, and the
user that runs it, uid 1001, can only read it. The repository's Compose files
also start every QAuth service with a read-only file system, `/tmp` in memory, no
Linux capability and no way to gain one
([#1844](https://github.com/qauth-labs/qauth/issues/1844),
[What a QAuth container can do](/operate/docker/#what-a-qauth-container-can-do)).
A deployment that starts the published images with a configuration of its own
changes nothing, unless something of yours writes below `/app`. **Before the
upgrade,** check these:

- **You build an image on top of one of ours.** What it writes below `/app` as
  the image's user now fails, whether a `RUN` step does it or the running
  container. Put `USER root` before such a step and `USER nodejs` after it. Have
  a running container write to `/tmp` or to a volume. A plugin or a KEK adapter
  copied with `--chown=nodejs:nodejs` still loads; leave the flag out, so that
  the server cannot change that code either.
- **You copied `docker-compose.yml`.** Your copy works as before. To get the four
  settings, take over the `x-qauth-least-privilege` block and the
  `<<: *qauth-least-privilege` line of each QAuth service, and read the next
  point.
- **You run the repository's file with an override file, or a script of yours
  uses its containers.** Look for three things. A secret or a config that a QAuth
  service gets from `environment:` or `content:` stops `docker compose up`: give
  it as a `file:` that uid 1001 alone can read. A path other than `/tmp` that
  something writes to needs a volume. `docker compose cp` into a QAuth container
  fails: send the file through `docker compose exec -T` instead.

To give one service its writable file system back, set `read_only: false` for it
in an override file. There is no migration.

### New recovery codes wait encrypted

From 0.4.2, the recovery codes of a new set wait in Redis encrypted, with the
realm's `data_at_rest` key, until the person sees them
([#1869](https://github.com/qauth-labs/qauth/issues/1869)). Until then they
waited there in clear, for the lifetime of the sign-in at most. There is no
setting and no migration, and a sign-in that waits at its codes during the
upgrade goes on: this release shows the codes that an earlier one stored.

**Upgrade the signer nodes first,** in a deployment that runs the `signer` role on
nodes of its own. A signer of the previous release refuses to encrypt the codes,
so a sign-in that has to show a new set fails until the signer is upgraded. A
signer of this release serves nodes of the previous release as before.

During a rolling upgrade, a node of the previous release cannot read a sign-in
whose codes a node of this release encrypted. The person sees that the sign-in
has ended. The next sign-in makes a new set and shows it.

### SSF events name the admin who acted on a person's account

From 0.4.2, a SET about a change an admin made to another person's account has
the `initiating_entity` `admin`. Until then these said `user`, though an admin
had acted ([#1842](https://github.com/qauth-labs/qauth/issues/1842)):

- `token-claims-change`, when an admin revoked a person's consent
  (`consent.revoked`);
- `credential-change` with the `change_type` `delete`, when an admin removed a
  person's passkey or authenticator app (`user.credential_removed`);
- `session-revoked`, when an admin who acts for a person with an act-chain token
  signed them out through the account API (`user.signed_out`).

A change the person made still says `user`, and one a service account made
through the admin API still names no `initiating_entity`. **Before the upgrade,** look at each
receiver that reads `initiating_entity` of these events: one that acts only on
`user` misses an admin's change afterwards. The stored events do not change, and
an event recorded before the upgrade and sent after it has the new value
([Common members](/reference/ssf-events/#common-members)).

### More admin events name their approvals

From 0.4.2, an admin event that an operation writes itself, in place of
`admin.change_applied`, says who approved the operation
([#1890](https://github.com/qauth-labs/qauth/issues/1890)). There is no
migration and no setting.

- **`data.approvals` is new** in `user.deleted`, `user.session_revoked`,
  `user.enabled`, `user.verified`, `key.next_created`, `key.emergency_retired`,
  `client.suspended`, `client.suspension_lifted`, `client.first_party_changed`
  and `client.verified_domain_changed`. It has the form it has in
  `admin.change_applied`: for each approval the approver, the passkey credential,
  who made the approver an admin, and the time.
- **It is absent when the change ran on no approval:** a change by the person, by
  a job or by a command on the server host, and an operation that needs none.
  Events stored before the upgrade do not have it either; the admin audit log
  holds their approvals.
- **Before the upgrade,** check a receiver that refuses members it does not know,
  such as one that expects `data` of `user.deleted` to be empty. The published
  JSON Schemas allow new members, so a copy you saved still accepts the events.
- **Who sees it.** The approvals go where the event goes: the admin API, webhooks
  and the telemetry export. A webhook's receiver then learns the account id and
  the passkey credential id of each approver. A Shared Signals receiver does not.

### The consoles and the portal tell browsers to use `https`

From 0.4.2, the account console, the admin console and the developer portal send
`Strict-Transport-Security: max-age=31536000`
([#1855](https://github.com/qauth-labs/qauth/issues/1855)). Each sends it when
its public URL (`ACCOUNT_CONSOLE_URL`, `ADMIN_CONSOLE_URL`, `PORTAL_URL`) is
`https` and names no loopback host. Each has a host of its own, and the auth
server's header covers only its own host and the hosts below it.

**Browsers remember it.** After the upgrade, a browser that opened one of them
over `https` does not open that host over plain `http` for a year, or for the
time you set, counted from its last visit. That holds for every port of the
host. While it holds, the browser also offers no way past a certificate that is
not valid. Before you upgrade:

- **Look for plain `http` on the same host name.** A program at
  `http://admin.example.com:9090`, beside the admin console, stops opening in
  those browsers. Give it `https` or another name. A redirect from port 80 to
  `https` is fine.
- **Start with a short time if you are not sure**, on that app alone, in an
  override file. Five minutes, for example:

  ```yaml
  services:
    admin-console:
      environment:
        SECURITY_HSTS_MAX_AGE: 300
  ```

  Do not put such a value in `.env`. The auth server reads the same settings, so
  with the repository's `docker-compose.yml` browsers would replace the year they
  keep for your sign-in host with five minutes too.

- **Look at what you set already.** With that file, a value in `.env` now holds
  for the three apps too. One that is not valid stops them, with a message that
  names the setting. A blank `SECURITY_HSTS_MAX_AGE=` is `0`, with which browsers
  forget the rule: take the line out. A `docker-compose.yml` you copied does not
  pass the settings on: add both names to the `environment` of the three
  services, or the apps send the default whatever `.env` says.
- **Look at your proxy.** When it adds the header for one of these hosts itself,
  the answer now carries two, and a browser reads only the first. That may be the
  app's, which is weaker than one with `includeSubDomains` or a longer time. Keep
  yours with `SECURITY_HSTS_ENABLED=false` on that app's service, or remove it.

To take the rule back, set `SECURITY_HSTS_MAX_AGE=0` on that app's service and
leave it there until people have come back: a browser forgets the rule at its next
visit over `https` with a valid certificate. So it does not help when the
certificate has expired: renew that. `SECURITY_HSTS_ENABLED=false` is not enough,
and neither is an older version. Both send no new rule, and a browser keeps the
one it has until its time is over. When the app's host is below the auth server's,
as `admin.example.com` is below `example.com`, the auth server's rule covers it as
well, whatever the app sends.

The two consoles now send `X-Frame-Options: DENY` as well. Their
Content-Security-Policy refused frames already.

There is no migration.

### resource-guard follows no redirect and warns about plain `http`

From 0.4.2, `@qauth-labs/resource-guard` sends its introspection call, which
carries the access token and the guard's client secret, only to the address you
set ([#1857](https://github.com/qauth-labs/qauth/issues/1857)). It followed a
redirect before. This concerns an API or an MCP server that uses the package, not
the auth server.

**A guard whose introspection address redirects stops working.** An address that
moves from `http` to `https`, or to another host, is enough. The Fastify plugin
answers every request that needs the call with `503`. Elsewhere the guard throws
an `IntrospectionError`. Its message is:

```text
introspection request failed with status 308
```

It concerns a guard with `introspectionClient`: in `introspection` mode every
token, in `jwt` mode the hybrid ones. The address is `introspectionEndpoint`,
or `<authorizationServer>/oauth/introspect` where that is not set. It also
concerns `IntrospectionValidator` used on its own, whose address is `endpoint`.
**Before you update the package,** ask it from the host the guard runs on:

```bash
curl -s -o /dev/null -w '%{http_code} %{redirect_url}\n' -X POST https://auth.example.com/oauth/introspect
```

`400` or `401` is right: the call has no credentials. For a `3xx`, the address it
redirects to is printed after it. Set `introspectionEndpoint` to that address
only if it is `https` and on a host of your own QAuth, because the guard sends its
client secret there; over plain `http`, anyone on the network can answer with an
address of their own. Then run the command on it again. Do not change
`authorizationServer` for this alone: it must stay the issuer that the tokens
name in `iss`.

**A `fetch` of your own** that you gave the guard must pass on the `redirect`
option. One that builds its request from the method, the headers and the body
alone still follows redirects.

**A guard on plain `http` works as before, and logs a warning.** When it is made,
it logs one for each of `authorizationServer`, `jwksUri`, `introspectionEndpoint`
and `securityEvents.jwksUri` that is neither `https` nor `http` on `localhost`,
`127.0.0.1` or `[::1]`. `JwtValidator` and `IntrospectionValidator` do so for
their own address. Whoever can listen between the two reads the tokens and the
client secret, and can replace the signing keys. Set the `https` address;
`authorizationServer` changes only together with the server's issuer. Where
`http` is intended, on a container network that only you can listen on, set
`dangerouslyAllowPlainHttp: true`, which turns the warning off. A later minor
release may refuse plain `http` without it.

A `pqc_signature_endpoint` in the server's metadata follows the same rule. QAuth
names `<issuer>/pqc/signature`, where the guard asks in any case, so this changes
nothing with QAuth's own server. With another server on plain `http` that names
an `http` address elsewhere, the guard refuses hybrid tokens until
`dangerouslyAllowPlainHttp` is set.

### Errors and authorization redirects carry `no-store`

From 0.4.2, the errors of the auth server and the redirects of
`/oauth/authorize` carry `Cache-Control: no-store`, and a session cookie that
does not decode signs the person out instead of answering `500`
([#1847](https://github.com/qauth-labs/qauth/issues/1847)). You have nothing to
do.

### The `delivery` role deletes only events whose retention has ended

From 0.4.2, the retention job deletes events through a function of the database
that applies the realm's retention itself
([#1866](https://github.com/qauth-labs/qauth/issues/1866),
[Event retention](/operate/observability/#event-retention)). Until then the
`delivery` role's database user could delete any event, and move the point from
which a realm's admin event chain is checked. Migration 0147 adds the function
`events_delete_expired`. It is quick, and changes no table. What the job deletes
stays the same.

A deployment whose roles connect as the one user that owns the tables needs
nothing, and sees no difference.

**One whose migration runner grants the roles' users** (`DB_USER_*`) needs
nothing either. The run takes the old rights away as it gives the new one, so
until a `delivery` node runs the new version, it can delete no event. Its
`event-retention` job then fails, once an hour, with `job run failed` and
`permission denied for table events`. No event is lost, and delivery goes on.
The first run on a new node deletes what has waited.

**One that applies the grants by hand** gives the new right after the migration
and before the new version starts:

```sql
GRANT EXECUTE ON FUNCTION "events_delete_expired"(uuid, text, bigint, xid8, bigint, integer, bigint[]) TO <delivery_role>;
```

Without it the job fails with `permission denied for function
events_delete_expired`, and events stay past their retention. Once every
`delivery` node runs the new version, take the old rights away:

```sql
REVOKE DELETE ON TABLE "events" FROM <delivery_role>;
REVOKE INSERT, UPDATE ON TABLE "event_chain_anchors" FROM <delivery_role>;
```

Nothing checks this at boot, and the job works without this step. But until you
run it, the role can still delete any event. `db:grants` does both steps at once. If a
role of its own runs the job, with the statements of
`eventRetentionGrantStatements`, apply those again: they give the function and take
the old rights away. Do not apply them to the `delivery` role's user, which would
lose the rights to its queue.

### Every change through the admin API writes an admin event

Until now most operations of the admin API wrote their change to the audit log and no
[admin event](/reference/events/#admin-events): a webhook, an event stream or a script that reads
`events.list` saw changes of token mappers, identity providers and the realm lifecycle, and few
others. Each change now writes one
([#1841](https://github.com/qauth-labs/qauth/issues/1841)). There is no migration, and no setting
turns it off.

- **Expect more events of the category `admin`.** A webhook subscription with that category, or
  with the type `admin.change_applied`, gets one for each change of a scope, role, group, client,
  resource server, webhook, plugin, admin role, admin, service account, account, logo or realm
  policy, and one for each realm-file import. **Before the upgrade,** check that your receiver
  takes them: tell them apart by `data.operation` and `data.target.type`, and pass over those you
  do not know.
- **The events you get today stay.** An operation that already wrote an admin event for its change,
  such as `user.disabled`, writes no second one. When its event told only a part of the change,
  `admin.change_applied` now stands beside it: a removed passkey, say, whose removal also ended a
  session. A patch of a token mapper or of an identity provider's mapper that changes nothing no
  longer writes an event with an empty diff, nor does an order of the providers that is the same.
- **`data.omittedChanges` is new.** A change of more than 1,024 fields writes the first 1,024 and
  this count of the rest. A reader that needs the whole change reads the admin audit log.
- **Personal data.** An event shows an account's name and address masked, as the audit log does.
  It is kept as long as the realm's other admin events (`retention.adminEventDays`, 365 days unless
  set), so the event store grows with your admin activity.

### The event API's cursor is sealed

_Only for a deployment whose events something reads through the admin API
(`events.list`, [Reading events](/integrate/reading-events/)), such as a SIEM._

The `nextCursor` of `events.list` was plain base64url text. Whoever decoded it
read two counters of the whole server, which grow with the activity of every
realm. From 0.4.2 on, the cursor is encrypted with the realm's `data_at_rest` key
([#1868](https://github.com/qauth-labs/qauth/issues/1868)). The order of the
events, the filters and what a cursor means stay the same. A cursor that a reader
stored before the upgrade still works, and the page it gets answers a new one.

Nothing authenticates an old cursor. A reader could make some up and find the two
counters by trial. So migration 0146 records the number of the transaction it runs
in, in the new table `event_plain_cursor_limits`, and an old cursor that names a
later transaction gets `400 invalid_cursor`. Every old cursor answered before the
migration ended is still read. The migration changes and locks no other table.
There is no setting, and the signer nodes and the others may be upgraded in any
order. Before the upgrade, look at four things:

- **The readers during a rolling upgrade.** Stop them before the migration runs,
  and start them again when every node that serves the admin API runs the new
  release: each then reads on from the cursor it has. Of a reader that goes on
  meanwhile, two cursors are refused with `400 invalid_cursor`:
  - an old one that a node of the previous release answered after the migration,
    once the reader had read everything from before it. No new node takes it, also
    later. The reader goes back to a cursor it stored before the migration, or
    starts from `earliest`. It then gets events that it has already read, and knows
    them by their `id`. One that starts from `latest` misses some;
  - a new one that it sends to a node of the previous release. It is good again
    once a new node gets it.

  After a return to the previous release a reader needs a cursor from before the
  upgrade, and what that release answers then is refused when you upgrade again.

- **A grant of the `admin` role.** A deployment whose migration runner grants the
  roles' database users
  ([above](#each-role-can-connect-as-a-database-user-of-its-own)), or whose roles
  connect as the one user that owns the tables, needs nothing. One that applies
  the grants by hand runs `db:grants`, or this, before the new version starts:

  ```sql
  GRANT SELECT ON TABLE "event_plain_cursor_limits" TO <admin_role>;
  ```

  Nothing checks the grants at boot. Without it a read from an old cursor fails
  with `500` and logs `permission denied`. The cursor stays good.

- **The room for a cursor.** A new one has about 240 characters, and never more
  than 512; an old one had 107 at most. A reader that keeps it in a shorter
  database column cannot store it.
- **The key of a realm made outside the admin API.** The default realm gets a
  `data_at_rest` key at start, and a realm that the admin API creates gets one with
  it. For a realm without one, `events.list` now answers `500`. This finds them:

  ```sql
  SELECT r.name FROM realms r
  WHERE NOT EXISTS (
    SELECT 1 FROM realm_keys k
    WHERE k.realm_id = r.id AND k.purpose = 'data_at_rest' AND k.status = 'active'
  );
  ```

  Create the key with
  [`auth-server:keys:create`](/operate/keys/#adding-a-key-auth-serverkeyscreate):
  `--realm=<realm> --purpose=data_at_rest --algorithm=A256GCM`.

Where the roles run as services of their own, a page of events now needs the
signer: while it does not answer, `events.list` answers `503` with `Retry-After`.

### The admin and developer APIs count before they read

From 0.4.2, two answers of these APIs change
([#1867](https://github.com/qauth-labs/qauth/issues/1867)). There is no
migration, and no setting turns this off.

**An object with too many members gets one error,** as a list did before. The
server counts the members before it reads them. Before, it read all of them
first, so a request with thousands of wrong members, such as the consent texts of
a scope, made one error for each. The status is the same, and `errors` names the
object, not its members. Some objects of the admin API had no limit and have one
now, above what any request needs:

| Object                                                                         | At most    |
| ------------------------------------------------------------------------------ | ---------- |
| `params`, and `query`, when an approval is filed                               | 32 members |
| `params` of `secrets.seal`                                                     | 32 members |
| `secrets` of a plugin's configuration                                          | 64 members |
| A key in `jwks`, of a client (in a realm-file import too) or a service account | 32 members |

The other limits are the ones from before. The OpenAPI documents and the realm
file's JSON Schema now also publish the limits on objects, as `maxProperties`.

**An address that sends very many refused DPoP tokens to the admin API gets `429`
for a while.** After 1,000 refused calls with a DPoP token in one minute, the admin
listener refuses every call with a DPoP token from that address, a valid one too,
until the minute is over. `Retry-After` says how long that is
([Limits](/reference/admin-api/#limits)). The admin console's users share one
address and stay far below this number.

**Before you upgrade, look at the proxy in front of the admin listener,** where
there is one, as in every deployment that serves the admin API over `https`. The
address is the one that connects to the listener, so all callers behind the proxy
share the count, and anyone who can reach the proxy can fill it and keep your
admins out. So [name the proxy](#the-admin-listener-counts-each-client-of-a-proxy-you-name),
let only your admins' network and the admin console reach it, and limit the
requests of each client there. With the Compose file of the consoles only the
admin console reaches the listener, so nothing changes there.

### The admin listener counts each client of a proxy you name

From 0.4.2, `ADMIN_API_TRUST_PROXY` names the proxies in front of the admin
listener ([#1931](https://github.com/qauth-labs/qauth/issues/1931)). It is off by
default, and then nothing changes: every caller behind a proxy has the proxy's
address, in the counts of the listener and in the admin events. There is no
migration.

Where a proxy is in front of the admin listener, do this with the upgrade:

1. Make sure that the proxy sets `X-Forwarded-For` to the address that connected
   to it, or appends that address, as nginx does with
   `proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;`. One that passes
   the client's header on as it came would let each client choose its address.
   The address goes there without a port: with one, as some load balancers write
   it, all clients share the counts as before.
2. Set `ADMIN_API_TRUST_PROXY` to the proxy's own address, such as `10.0.4.12`.
   Whoever connects from a listed address can choose the client's address, so
   list no range that others connect from. `true` and a hop count stop the start.
3. Give every node that holds `admin` the same value: a node whose value differs
   from a running one's does not start
   ([Settings every node shares](/operate/service-roles/#settings-every-node-shares)).
   To set it later, while nodes of 0.4.2 run, use `CONFIG_DIGEST_ROLLOUT=true`
   for the change.

Each client of the proxy then has counts of its own
([Limits](/reference/admin-api/#limits)), and an admin event records the client's
address. Events from before keep the proxy's. `TRUST_PROXY` does not count for this
listener: a proxy in front of both goes into both settings.

### A linked wallet follows its account's address

From 0.4.2, a change of the address an account signs in with, by the person or
by an admin, moves the wallet linked under the old address with it
([#1853](https://github.com/qauth-labs/qauth/issues/1853)). Until then the
wallet signed in only under the old address
([What gets written](/integrate/wallet-login/#what-gets-written)).

Migration 0144 replaces the two functions that change an address, which nodes
of the previous release call too, and moves the wallets that earlier changes
left behind. It reads `user_credentials` twice, also where no wallet was ever
linked, and locks its writes until the migration run commits: sign-ins that
write nothing there go on, and a change of a password, a passkey's use, a
registration and a link wait. No role needs a new grant.

After the run, a person who had changed their address signs in with the wallet
under their address of today, and no longer under the old one. Two kinds of
wallet stay under an old address, which keeps its next owner from linking one:

- one whose new address another wallet holds, such as the older of two where the
  person linked again after the change;
- one of an account whose address was changed while the migration ran: that
  change waited for the lock, and finished as the previous release does it.

This query lists both. Run it after the upgrade:

```sql
SELECT w.realm_id, w.user_id, w.id AS credential_id
FROM user_credentials w
JOIN user_credentials p ON p.user_id = w.user_id AND p.provider_type = 'password'
WHERE w.provider_type = 'wallet'
  AND w.external_sub <> p.external_sub
  AND w.external_sub NOT LIKE 'isc1:%';
```

The person removes such a wallet in the account console, or an admin does through
the [admin API](/operate/accounts/#manage-accounts-through-the-admin-api). The
person then links it again, unless the account has another at its address.

### Status lists go through the egress client

This is for you when `WALLET_FEDERATION_ENABLED` is on and
`OID4VP_STATUS_LIST_URI_ALLOWLIST` is set. Otherwise you have nothing to do.

From 0.4.2, the server fetches the status list of a wallet credential through the
egress client, and holds the list's signing certificate to one more rule
([#1860](https://github.com/qauth-labs/qauth/issues/1860)). **Both can refuse a
credential that was accepted before**, and with it the sign-in or the link. The
claims that such a credential left on an account lose their `verified` mark when
the person next signs in with another credential, and get it back only when the
person presents the first one again. Before the upgrade, check each prefix of `OID4VP_STATUS_LIST_URI_ALLOWLIST`:

- **Does its host resolve to a private address?** Then the list is not fetched any
  more. To keep it, name the host in the file `EGRESS_ALLOWLIST_PATH` points to,
  for every realm whose users present such a credential, and restart the server:

  ```json
  { "entries": [{ "host": "status.corp.example", "realms": ["master"] }] }
  ```

  [The egress allowlist](/operate/docker/#outbound-calls-and-the-egress-allowlist)
  has the format. The egress client asks DNS alone: a name that only `/etc/hosts`
  or Compose's `extra_hosts` knows is not found.

- **Is the list signed with a TLS certificate?** A certificate whose extended key
  usage names only TLS server authentication, TLS client authentication or both is
  refused. Look at the first certificate of the `x5c` header of the list's token:

  ```bash
  curl -s --compressed -H 'Accept: application/statuslist+jwt' \
    https://status.corp.example/lists/1 | node -e '
      const token = require("node:fs").readFileSync(0, "utf8");
      const { x5c } = JSON.parse(Buffer.from(token.split(".")[0], "base64url"));
      const { X509Certificate } = require("node:crypto");
      console.log(new X509Certificate(Buffer.from(x5c[0], "base64")).keyUsage);'
  ```

  `undefined`, or a list with anything but `1.3.6.1.5.5.7.3.1` and
  `1.3.6.1.5.5.7.3.2`, is accepted as before. For one with these alone, ask the
  status issuer for a certificate made to sign status lists. An anchor should issue
  no TLS certificates at all
  ([Wallet federation](/operate/docker/#wallet-federation-oid4vp-t4)).

After the upgrade, look in the log for `credential status check refused a
credential`. The `reason` `endpoint-unavailable` comes with a line of the egress
client with the `purpose` `status_list`, whose own `reason` says why: `address` is
the first case, and `network` a name that DNS does not know. After five of them in
a row the `reason` is `circuit-open` for 30 seconds. `token-unverifiable` can be
the second case.

Two things differ for a status host that many people's credentials name:

- A list that several realms use is fetched once for each of them, not once for
  the server, since the egress allowlist can differ between them.
- The egress client makes two calls at a time to the hosts of one domain and lets
  eight more wait, for each process. When more lists than that are fetched at the
  same moment, the credentials of the rest are refused, and so are those whose
  turn does not come within three seconds. The egress client then logs `busy` or
  `timeout`, and the person can try again. A list is kept for up to five minutes,
  so this takes many different lists on one slow host.

### The auth-server image runs in production mode

From 0.4.2, the `auth-server` image sets `NODE_ENV=production`, as the images of
the ceremony app, the consoles and the portal did already
([#1843](https://github.com/qauth-labs/qauth/issues/1843)). Until then it set
nothing, so a container that was started without the variable ran in development
mode. There, a server without a KEK wraps its keys with the development KEK that
QAuth's repository publishes. **A container that sets neither `NODE_ENV` nor a
KEK does not start with the new image**, unless its `SERVICE_ROLES` leave out the
signer, the one role that has a KEK. Its log says:

```text
KEK or KEK_PATH must be set when NODE_ENV=production; the development KEK is not allowed there.
```

A container that sets `NODE_ENV` changes nothing, and QAuth's Compose files set
it. A run from source stays in development mode, and the migration runner reads
no `NODE_ENV`. To see what yours does, **before the upgrade,** run
`docker exec <container> node -p process.env.NODE_ENV`: it prints `undefined`
where the variable is not set.

A container that never set it, with a KEK or without, also changes in this:

- With `CORS_ORIGIN` unset, no browser origin is allowed. Every origin was. List
  the origins of your browser apps there.
- The Swagger UI at `/docs` is off, unless `ENABLE_SWAGGER=true`.
- The server does not start with a `SESSION_COOKIE_SECRET` that QAuth's examples
  published. [Replacing the cookie key](/operate/keys/#replacing-the-cookie-key)
  says how to set a new one.
- Where the admin API runs, the server does not start with a plain `http`
  `ADMIN_API_BASE_URL`, unless it and `ADMIN_API_HOST` both name loopback.
- A realm whose `mail.provider` is `mock` counts as one that cannot send mail.
  The sign-in pages offer no password reset and refuse an account whose address
  is not verified, and an admin can mail no invitation and no sign-in link. Each
  boot warns about the realm. The log says that a mail was not delivered,
  without its link, as it did before without the variable.
- `LOG_PRETTY` has no effect.
- The operator's commands in the image, such as `node keys-create.js`, inherit
  the mode. One that opens or makes a key needs the server's KEK.

Nodes of one release compare `NODE_ENV` when they start, so give every node the
same value. During a rolling upgrade between two published releases a node only
warns. Images that you build yourself without `QAUTH_VERSION` all count as one
release: a new node refuses to start beside one in development mode. Set
`CONFIG_DIGEST_ROLLOUT=true` on the new nodes until the last old one is gone.

A server without a KEK has two ways on.

**A trial that holds no real accounts:** set `NODE_ENV=development`. The server
starts as before, on the same keys. One thing differs from a container without
the variable: the log shows each mail to a realm on `mock`, with its address and
the start of its text. Leave `LOG_PRETTY` unset: since 0.4.0 the image holds no
pretty printer, and in development mode the server does not start with it.

**A deployment that keeps its data:** give it a KEK of its own, as follows.

#### Move the keys away from the development KEK

Do not only set a new KEK: the server then starts and `/health` answers `ok`, but
it opens none of its stored keys, and `/ready` fails its `kek` check. Move the
keys first. The server is down from step 1 to step 4.

1. Stop every node of the auth server. Back up the database and run the
   migration runner of the new version, as in the
   [upgrade procedure](#upgrade-procedure).
2. [Make a KEK](/operate/keys/#the-kek), and keep a copy of it apart from the
   database backups.
3. Run `keys-rewrap.js` of the new image **once**, with the server's own
   environment, here in `qauth.env`. Production mode refuses the development KEK
   as `KEK_PREVIOUS` too, so this one run sets `NODE_ENV=development`:

   ```bash
   # sudo, since the KEK's file belongs to the image's user, uid 1001.
   export KEK="$(sudo cat ~/qauth-secrets/qauth-kek)"
   # The development KEK, as the repository publishes it.
   export KEK_PREVIOUS="$(printf 'qauth-dev-kek-never-in-prod-0001' | base64)"

   docker run --rm --network <network> --env-file qauth.env \
     -e NODE_ENV=development -e KEK -e KEK_PREVIOUS \
     --entrypoint node ghcr.io/qauth-labs/qauth/auth-server@sha256:<digest> \
     keys-rewrap.js --from 6267b2b0f65b5cf4
   ```

   `6267b2b0f65b5cf4` is the development KEK's reference, the same in every
   deployment. The command moves the keys of every realm, says that it is safe
   to remove `KEK_PREVIOUS`, and exits `0`. Do not go on until it has: a run that
   was cut off is run again
   ([Rotating the KEK](/operate/keys/#rotating-the-kek-auth-serverkeysrewrap)),
   and one that says that `6267b2b0f65b5cf4` is the published development KEK got
   no new KEK.
   Where the roles have database users of their own, it needs the tables'
   owner's.

4. Start the new version with the new KEK as `KEK` or `KEK_PATH`, and with
   neither `KEK_PREVIOUS` nor `NODE_ENV`. `/ready` answers `200`. The keys are the
   same, so tokens and sessions go on.

#### Replace the keys after the move

The move changes what wraps a key, not the key. Whoever could read the database
before the move, or reads a backup from before it, can open every key that the
store held then, whatever its state. Delete the backups you no longer need, and
guard the rest like the keys. Then give every realm new keys.

**If nobody else can have read them,** start a
[manual rotation](/operate/keys/#manual-rotation) of each purpose, the
token-signing keys first. It goes on without an interruption. Where a `next` key
waits already, the rotation makes no new one, and that key was in the store at
the move: rotate the purpose once more when it signs.

**If somebody else may have,** treat every key as leaked:

1. **The cookie key.** In the default realm, replace it
   [twice, with a restart after each](/operate/keys/#replacing-the-cookie-key):
   the second time drops the leaked key. In another realm only a manual rotation
   replaces it, and a cookie made with the leaked key is accepted until that
   key's retention ends, about three weeks later by default.
   [Sign that realm out](/reference/admin-api/#realm-sessions) then.
2. **The keys that sign tokens.** Write down every key that the realm's
   `/.well-known/jwks.json` lists, and its state from the console's
   [Keys page](/operate/keys/#keys-in-the-admin-api-and-the-console) or the table
   `realm_keys`. Retire each of them
   [at once](/operate/keys/#emergency-retirement), the `next` ones first, then the
   `active` and the `retired` ones, with `node keys-retire.js --kid <kid> --yes`,
   and `--realm <name>` for a realm other than the default one. A run takes a
   key's post-quantum partners with it, and new keys sign in place of the active
   ones. The tokens they signed are refused, and people sign in again. A `next`
   key that you leave signs later, and a `retired` one still verifies.
3. **The data-at-rest key, and what it seals.** Start a manual rotation. Once the
   new key is active, after 7 days by default, replace the secrets the old one
   sealed, where they come from: the mail password, the client secrets of upstream
   providers, the secrets of plugins and of event destinations. The secrets of
   authenticator apps are among them: remove each person's app
   (`users.totp.delete`), and have them set up a new one.
4. **The others.** Rotate the event-signing key, and the OID4VP response and agent
   wrapping keys where a realm has them, by a manual rotation. Replace each
   webhook's signing secret (`webhooks.rotateSecret`), and each key that a
   provider issued, such as Apple's
   ([Replacing the key](/operate/keys/#replacing-the-key)).

In steps 1, 3 and 4 too, a `next` key that waited at the move is a leaked key.
Where there was one, rotate the purpose once more when it signs, and count from
the key that was made after the move.

### The reference proxy limits the requests of one client

From 0.4.2, `deploy/reference/proxy/nginx.conf` answers `429` to a client that has
256 requests open already
([#1861](https://github.com/qauth-labs/qauth/issues/1861)). A client is an IPv4
address or the `/64` of an IPv6 address. **People behind one address share the
limit, so a request that is served today can be refused.** nginx also ends a
request whose header takes more than 20 seconds, or whose client pauses for 20
seconds in a body or while it reads an answer. It waited 60 seconds before.

It matters where you run that file: the `proxy` service of `docker-compose.yml`,
the distributed reference deployment, or a proxy that you built from it. A proxy
of your own does not change, but should have
[such a limit](/operate/reverse-proxy/#the-rules) (rule 15). **Before the upgrade:**

- **Look at the first field of the proxy's access log.** One address for people in
  different places means that all of them would share the 256 requests. Restore
  the client's address, or lift the limit
  ([When the address is not the client's](/operate/reverse-proxy/#when-the-address-is-not-the-clients)).
- **Think of who shares an address.** Raise the limit for a large office, or for a
  server that has many requests open at once, such as a host with many SSF
  receivers ([The limits of one client](/operate/reverse-proxy/#the-limits-of-one-client)).
- **Give the container more memory** if you start it with a Compose file of your
  own: a worker process may now have 4096 connections open instead of 1024. Allow
  300 MB for each CPU core. The repository's file lets the proxy use 1 GB instead
  of 128 MB, enough for three cores.

Your `site/` directory works as it is. After the upgrade, look for `429` in the
access log with `"-" "-"` where the upstream's address and status stand: the limit
refused these. `http://localhost:3000`, the local stack, runs the same file, and
sees every browser of the machine as one client. There is no migration.

### A resource that changes its algorithm ends its ML-DSA access tokens

_Only for a realm with a resource that asks for ML-DSA access tokens
(`accessTokenSigningAlg`)._

From 0.4.2 on, QAuth accepts a plain ML-DSA access token at its own endpoints
only when every audience of it is an approved resource that asks for exactly its
algorithm ([#1850](https://github.com/qauth-labs/qauth/issues/1850),
[Keys](/operate/keys/#keys-for-plain-ml-dsa-tokens)). Such a token has no
classical signature, and until now QAuth took one for any audience, its own APIs
included. QAuth issues these tokens by the same rule, so the upgrade itself needs
no step, no migration and no setting.

**What changes is a later change of the resource.** When you give it another
algorithm or none, disable it or delete it, its earlier ML-DSA access tokens
count as inactive at once: introspection answers `active: false`, and token
exchange refuses them. Before, they stayed active until they expired. The same
goes for a resource you changed less than one access-token lifetime before the
upgrade. So, to change the algorithm of a resource in use:

1. Have the resource server accept both algorithms, such as
   `allowedAlgorithms: ['ML-DSA-65', 'ML-DSA-87']` of
   `@qauth-labs/resource-guard`.
2. Change the resource. One that introspects refuses the earlier tokens from
   then on: its clients get new ones with their refresh token, or ask again.
3. A resource server that verifies tokens against the JWKS itself accepts the
   earlier ones until they expire. `/oauth/revoke` never reaches such a server,
   before the change or after it: to end them there at once, take the earlier
   algorithm out of what it accepts.

After the change, `/oauth/revoke` answers `200` for an earlier token and revokes
nothing. So one that has not expired is active again if the resource goes back to
its algorithm, or is approved again. A token that must not come back is revoked
before the change.

During a rolling upgrade, a node of the previous release still takes a plain
ML-DSA token for any audience.

### `auth-server:keys:create` records each key and needs the owner's database user

From 0.4.2, the command records each key it creates in the realm's events and in
its admin audit log, and stores no key when it cannot
([Adding a key](/operate/keys/#adding-a-key-auth-serverkeyscreate)). Where the
roles have database users of their own, the signer's user may not write the audit
log, so the command fails with it: run it with `DATABASE_URL` set to the tables'
owner, as `auth-server:keys:retire` and `auth-server:keys:rewrap` run. A
deployment with one database user changes nothing.

### A realm-file import is held to the limits of the single operations

From 0.4.2, an import through the admin API, by the `qauth` command line, the
admin console or a promotion from a sandbox, answers `422` to two things that it
applied before ([#1851](https://github.com/qauth-labs/qauth/issues/1851)). The
dry run refuses them too, so `qauth realm diff` exits 1:

- **a value that `clients.create` refuses**, on a client the import creates or in
  a member it changes: more than 50 scopes or redirect URIs, or a scope with a
  space in it, which no request could ever name. Shorten the list, or correct the
  scope;
- **a resource whose `access_token_signing_alg` the realm holds no active key
  of**, when the import registers it or changes its algorithm. The token endpoint
  answered `server_error` for each of its tokens. Create the key first; the
  refusal names the command.

What a realm holds already stays, and a file that leaves it as it is is applied
as before. To see what a file asks for **before the upgrade,** look for these two
in it: an older server's dry run does not name them. `db:seed-oauth-clients` on
the host does not change
([The limits an import is held to](/reference/realm-file/#the-limits-an-import-is-held-to)).
There is no migration.

### A client's list columns hold only lists

From 0.4.2, the database refuses any value but a JSON list in four columns of
`oauth_clients`: `redirect_uris`, `scopes`, `grant_types` and `response_types`
([#1865](https://github.com/qauth-labs/qauth/issues/1865)). QAuth itself writes
only lists there. This concerns you if somebody has changed a client in the
database by hand.

**A database with another value in one of them does not take the upgrade.**
Migration 0145 stops and names each client and column. The run changes nothing,
and the new version does not start until the rows are corrected:

```text
Migration 0145_client_list_columns_are_lists failed: migration 0145: these columns of oauth_clients hold no JSON list: scopes of client "notes" in realm "master". Set each to a list, then run the migrations again (P0001)
The run rolled back: no migration of this run was applied.
```

**Before the upgrade,** look for such rows. When this query finds none, you have
nothing to do:

```sql
SELECT r.name AS realm, c.client_id, list.column_name, list.value
FROM oauth_clients c
JOIN realms r ON r.id = c.realm_id
CROSS JOIN LATERAL (VALUES
  ('redirect_uris', c.redirect_uris),
  ('scopes', c.scopes),
  ('grant_types', c.grant_types),
  ('response_types', c.response_types)
) AS list (column_name, value)
WHERE jsonb_typeof(list.value) <> 'array'
ORDER BY realm, client_id, column_name;
```

`value` is what the column holds. Write what it was meant to allow as a list, with
one text for each entry. For a client whose `scopes` is `"openid email"`:

```sql
UPDATE oauth_clients
SET scopes = '["openid", "email"]'::jsonb
WHERE client_id = '<client_id>'
  AND realm_id = (SELECT id FROM realms WHERE name = '<realm>');
```

List only what the client needs. In a string, the server found every part of the
text, so the client may have been allowed more than was meant. With `[]` in
`scopes`, a client still gets the scopes that a
[registered resource](/operate/docker/#registering-a-protected-resources-scopes)
opens to it.

**Correct a `redirect_uris` that holds a string at once,** and do not wait for
the upgrade. The server took a part of that text for a registered address: for
`"https://app.example.com/cb"` also `https://app.example.co`, a host that
somebody else can own. A sign-in may have sent its code there. After the
correction, end everything the client holds: suspend it, then lift the
suspension. Its users sign in again.

```bash
pnpm nx run infra-db:db:suspend-oauth-client -- '--realm=<realm>' '--client-id=<client_id>'
pnpm nx run infra-db:db:suspend-oauth-client -- '--realm=<realm>' '--client-id=<client_id>' --lift
```

The migration locks `oauth_clients` while it checks every row, so a request that
reads a client waits until the run commits. If the run fails with
`deadlock detected`, a node of the previous release held the table: run it again.

## Upgrading within 1.x

:::caution[Back up first]
Take the backup of [step 1](#1-back-up-the-database) before every upgrade.
Downgrades are not supported, within 1.x or otherwise: restoring the backup is
the only way back.
:::

This section is a stub until 1.0 ships. From 1.0 on, ADR-018 §5 promises:

- An upgrade within 1.x is the three steps above and nothing else: back up, run
  the new version's migration runner, start the new version.
- No 1.x migration is destructive. None drops or renames a table or column,
  narrows a column's type or deletes rows. A change of shape adds the new form
  beside the old one, so the previous version keeps working on the new schema
  while a rolling upgrade replaces its nodes.
- CI tests an upgrade from every earlier 1.x minor release.

That test runs today, before 1.0, from each release listed in
`upgrade-baselines.json` at the repository root. It starts the release, writes
data through its HTTP API, runs this version's migration runner and nothing
else, and starts this version. Then it checks that tokens issued before the
upgrade still introspect, the refresh token rotates, consents and API keys are
still there, and passwords still sign in. It then starts the old release again
on the migrated database and runs the same smoke tests. Until the 1.0 release
candidate, a failure of that last check is reported but does not fail CI.

A second check holds every new migration to the promise. It refuses a
destructive statement or a manual-step precondition in a migration added since
the last release, and any change to a migration a release has shipped. Until
1.0, a destructive statement passes only when the exceptions file lists it with
a reason; the 1.0 release candidate freezes that list. The
[migration policy](/extend/migration-policy/) describes both.

### Security notices, and mail in the realm's brand

QAuth now emails a person about every change to how their account signs in, and
about a sign-in from a new browser
([#693](https://github.com/qauth-labs/qauth/issues/693),
[Security notices](/operate/security-notices/)). There is no migration. After the upgrade:

- **Every realm sends the new-device notice.** Where the release you come from
  did not recognise devices yet
  ([migration 0118](#the-security-log-and-device-recognition-migration-0118)),
  every browser is new, so each person gets one at their next sign-in. To send
  none, set the realm policy `notices.newDevice` to `false`.
- **An account with no password that has a proved contact address is now told
  too.** Until now these notices went to a password's address alone.
- **More changes are told.** A person now also gets a mail when an admin
  deletes their account or removes an admin's passkey or authenticator app,
  when a passkey is set through a set-up or enrolment link, and when a sign-in
  asked them for a new password. That last change records
  `user.password_changed` too, which it did not before.
- **Every mail takes the realm's brand**: its light logo and colours, and its
  English `name` and `footer`. A realm that set them for its sign-in pages sees
  them in its mail.
- **To link notices to the security log**, set `accounts.consoleUrl` to the
  account console's origin. Until then they carry no link to it.

The `web` role now reads an account's contact address, and the `web` and `api`
roles read the brand logos. A deployment whose migration runner grants the
roles' database users
([above](#each-role-can-connect-as-a-database-user-of-its-own)) runs it again; one
whose roles connect as the one user that owns the tables needs nothing. One that
applies the grants by hand applies, before the new version starts:

```sql
GRANT EXECUTE ON FUNCTION "users_own_contact_address"(uuid, uuid) TO <web_role>;
GRANT SELECT ON "realm_brand_logos" TO <web_role>, <api_role>;
```

Without the first, the notices the hosted pages raise are not sent; each is
logged as an error and counted as `failed` in `qauth_security_notices_total`.
Without the second, mail goes out without the logo, with a warning, and the
hosted sign-in pages fail
([migration 0112](#a-realms-brand-logos-migration-0112)).

A proxy that lists the paths of the `web` role adds `/auth/security-log`
(the reference proxy's `realms.conf` has it).

## History: the migration 0011 runbook (ADR-002)

This runbook predates the migration runner: where it says
`pnpm nx run infra-db:db:migrate` or `drizzle-kit migrate`, run the migration
runner of Step 2 above. A failed migration is reported the same way, by name,
and rolls back.

QAuth's history contains one **destructive** schema migration you must plan
around: migration **0011** (ADR-002, issue [#230]), which permanently drops
`users.email`, `users.email_normalized`, and `users.password_hash`. Skipping
its precondition doesn't just fail the migration — it can **silently** strip
`email`/`email_verified` claims from existing users, including users whose
email was verified, without an error anywhere.

This section restates the runbook from `CHANGELOG.md`'s `[Unreleased]` section
of the time as an ordered procedure. **`CHANGELOG.md` is the source of record** — if the two
disagree, trust the CHANGELOG and the migration files in
`libs/infra/db/drizzle/`, and file an issue against this page.

[#230]: https://github.com/qauth-labs/qauth/issues/230

> **⚠️ No rollback after migration 0011.** Migration 0011 **drops columns**.
> Dropped columns cannot be reconstructed — password hashes are unrecoverable
> by design, and once `users.email` is gone there is no way to get it back
> from inside the database. **A full database backup taken immediately before
> running the migration is the only undo.** Restoring it discards every write
> made after the backup. Take the backup before Step 4 below, not after
> something looks wrong.

### Which path applies to you

| Your current deployment                                                                                                    | Path                                                                                                                                            |
| -------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------- |
| Already running a release at or after the #228/#229 dual-write cutover, not yet past #230 (migration 0011 not yet applied) | **One-hop** — go to [Step 3](#step-3-run-the-backfill-verification)                                                                             |
| Running anything older (pre-#228), or unsure                                                                               | **Two-hop** — go to [Step 1](#step-1-the-two-hop-precondition-pre-229-deployments-only)                                                         |
| A fresh install with no existing users                                                                                     | Migrations apply cleanly with no data to guard; skip to [Step 4](#step-4-back-up-the-database) as a formality, or just run the migration runner |

If you don't know which release you're running, check whether
`pnpm nx run infra-db:db:backfill-identity` exists as a target in your
deployed checkout's `libs/infra/db/project.json`. If it does, you're on the
dual-write release — one-hop. If it doesn't (as on current `main`, see below),
and you haven't already applied migration 0011, you need the two-hop path.

### Step 1: the two-hop precondition (pre-#229 deployments only)

**The backfill tooling has been deleted from the tree.** `db:backfill-identity`
(the nx target, `libs/infra/db/src/scripts/backfill-identity.ts`, and its
implementation under `libs/infra/db/src/lib/backfill/`) was added in #226 and
**removed** in the same commit that added migration 0011
(`29abe4a`, closing #230) — the CHANGELOG entry for that removal reads "#226
backfill machinery retired (git history is the archive...)". Current `main`
has no `db:backfill-identity` target at all — verify with
`pnpm nx show project infra-db --json | grep backfill` against your checkout.

This is what actually **gates** the two-hop path: it is not a runtime guard,
it is that the tool you need has already been deleted from anything at or
after migration 0011. If you're upgrading from before the #228/#229 dual-write
cutover, you cannot get the backfill tool by deploying current `main` — you
must:

1. Deploy a build from the commit range that has the backfill target: at or
   after `62886c9` (#226, "add idempotent ADR-002 identity backfill") and
   before `29abe4a` (#230, "drop legacy users identity columns").

   **Build `00c23f04`** unless you have a reason not to. It is the immediate
   parent of `29abe4a` — the newest state of `main` that still carries the
   backfill tool and migration 0010's dual-write behaviour, and does not yet
   carry migration 0011. Verify what you checked out before deploying it:

   ```bash
   git show 00c23f04:libs/infra/db/project.json | grep backfill-identity   # must match
   git ls-tree 00c23f04 libs/infra/db/drizzle | grep 0011                  # must be EMPTY
   ```

   **No release tag names this commit** — giving the hop a pinnable tag is
   tracked in [#362](https://github.com/qauth-labs/qauth/issues/362). Until
   then a SHA is the only precise instrument available, which is why this page
   gives you one rather than a tag that would be wrong.

   :::danger[`v0.1.0-rc.0` is not a safe starting point]
   The repository's first tag, `v0.1.0-rc.0` (2026-07-25), **postdates**
   migration 0011 and already contains the destructive drop, as every later
   release does. Deploying it as
   the "previous release" of a two-hop upgrade applies 0011 to a database that
   was never backfilled — which is the failure this whole page exists to
   prevent. Confirm for yourself with
   `git ls-tree v0.1.0-rc.0 libs/infra/db/drizzle | grep 0011`.
   :::

2. Run the [Step 3](#step-3-run-the-backfill-verification) backfill against
   that deployment.
3. Only then continue upgrading, release by release, until you reach the
   target release containing migration 0011.

Skip this step entirely if you're already on a release at or after the
dual-write cutover (#228/#229) and haven't applied migration 0011 yet — go
straight to Step 3.

### Step 2: understand the dual-write window (context, no action)

The release between #228 and #230 **dual-writes**: it writes both the legacy
`users.email`/`password_hash` columns and the new `user_credentials` /
`user_attributes` tables in the same transactions, so the two stay in sync.
This is why the CHANGELOG notes that `--refresh` is safe on that release even
though the backfill tool's own `--help` text calls `--refresh`
"PRE-CUTOVER ONLY" — the warning is about running `--refresh` against an
**older**, non-dual-writing release, where it would overwrite already-correct
rows with stale legacy-column data. On the dual-write release itself, the two
sources are equal by construction, so refreshing is a no-op-safe reconciliation.

### Step 3: run the backfill verification

Run this against the dual-write release (#228/#229) — either the one you're
already on (one-hop), or the intermediate one you deployed in Step 1 (two-hop):

```bash
pnpm nx run infra-db:db:backfill-identity -- --refresh
pnpm nx run infra-db:db:backfill-identity -- --verify-only
```

**Both commands must exit `0`.** `--verify-only` confirms every user has a
`(self_reported, email)` `user_attributes` row (among the other identity
rows the backfill populates).

**If `--verify-only` exits non-zero:** do not proceed. Something did not
backfill cleanly — re-run `--refresh` and `--verify-only` again; if it still
fails, this is a data problem to resolve before touching schema, not something
migration 0011's guard will explain further (its guard message is deliberately
terser — see Step 5).

**Why this matters, concretely:** without a clean backfill, existing users —
**including users with a verified email** — silently lose their `email` and
`email_verified` claims on token, refresh, and userinfo responses once you're
past migration 0011. There is no error at request time; the claims are simply
absent, because claim resolution reads exclusively from `user_attributes`
after ADR-002, and nothing populates that table except this backfill (or
normal post-cutover writes). This is the reason this page exists — do not
skip this step because the app "seems to still work" after upgrading. It will
appear to work until a user's client asks for their email.

### Step 4: back up the database

Immediately before running the migration. This is your only undo (see the
warning at the top of this page).

```bash
# Adjust host/container/credentials to your deployment.
docker exec qauth-postgres pg_dump -U qauth -d qauth -F c -f /tmp/qauth-pre-0011.dump
docker cp qauth-postgres:/tmp/qauth-pre-0011.dump ./qauth-pre-0011.dump
```

Confirm the dump file is non-empty and, if you can afford the time, that it
restores cleanly to a scratch database before proceeding.

### Step 5: optional — preflight the migration's own guard

Migration 0011 opens with an in-SQL guard (`libs/infra/db/drizzle/0011_striped_brother_voodoo.sql`)
that runs **before any DDL** in the same file and **aborts the entire
migration atomically** — zero schema changes applied — if it finds:

- any user with a `password_hash` but no matching `user_credentials` row
  (`provider_type = 'password'`), or
- any user with an `email` but no `user_credentials` row at all.

You can run the same two checks yourself first, without touching schema:

```sql
SELECT count(*) FROM users u
WHERE u.password_hash IS NOT NULL
  AND NOT EXISTS (
    SELECT 1 FROM user_credentials uc
    WHERE uc.user_id = u.id AND uc.provider_type = 'password'
  );

SELECT count(*) FROM users u
WHERE u.email IS NOT NULL
  AND NOT EXISTS (
    SELECT 1 FROM user_credentials uc WHERE uc.user_id = u.id
  );
```

Both should return `0`. If either doesn't, **stop** — go back to Step 3; the
migration will abort with the same finding, but finding it here costs you
nothing (this is a read-only `SELECT`, not a migration attempt).

If the guard fires anyway when you run the real migration, the error message
names the count of affected users on each side and tells you to re-run the
Step 3 backfill runbook. **No data is modified when the guard fires** — the
whole file rolls back (drizzle-kit runs each migration file in a transaction),
so it's safe to fix the underlying data and simply retry.

### Step 6: apply migration 0011, before starting the new release

```bash
pnpm nx run infra-db:db:migrate
```

**Ordering matters and is asymmetric.** Apply this migration **before**
starting any instance of the release that expects it — the new binary writes
only the ADR-002 tables (`user_credentials` / `user_attributes`), not the
legacy columns, so an old-schema database fed new-binary traffic accumulates
writes the still-there legacy columns won't reflect. Unlike the direction
above (guarded by migration 0011's own precheck), **this direction has no
in-SQL guard** — nothing stops you from starting the new binary against an
unmigrated database. Sequence your rollout so the migration completes first.

**What you'll see on success:** the migration applies, in this order (reading
straight from `0011_striped_brother_voodoo.sql`):

- `email_verification_tokens` drops its `email_verification_tokens_user_id_users_id_fk`
  foreign-key constraint (the column it references is dropped last, below).
- Four indexes on the legacy columns are dropped:
  `idx_users_realm_email_normalized_unique`, `idx_users_email`,
  `idx_users_realm_email_enabled`, `idx_email_verification_tokens_user_id`.
- `email_verification_tokens.credential_id` is promoted to `NOT NULL`.
- `users.email` is dropped.
- `users.email_normalized` is dropped.
- `users.password_hash` is dropped.
- `email_verification_tokens.user_id` is dropped.

Plus a `NOTICE` if any in-flight email-verification tokens were deleted — see
[Step 7](#step-7-minor-operational-consequences-to-expect) below.

**What you'll see on the guard firing:** a `RAISE EXCEPTION` naming the two
counts above and telling you to deploy the backfill release and re-run
Step 3. `drizzle-kit migrate` reports this as a failed migration; nothing was
applied. Go fix Step 3, then re-run this step.

### Step 7: minor operational consequences to expect

Neither of these blocks the migration; both are one-time and self-healing:

- **In-flight email-verification tokens.** Migration 0011 first re-points any
  verification token minted without a `credential_id` at the user's password
  credential (an idempotent re-run of the #228 backfill), then deletes
  whatever remains unresolvable. An affected user's outstanding verification
  link stops working; they click "resend" once and get a new one. Nothing to
  action operationally — just don't be surprised by a small number of deleted
  rows in the migration's `NOTICE` output.
- **Normalized-case email in old UI strings.** For accounts created before
  #228, a few user-visible strings (the register response, the consent-screen
  address, log lines) switch from the original-case email to its normalized
  lowercase form, because the original-case string lived in the now-dropped
  `users.email` column and only the normalized form survives in
  `user_credentials`. Cosmetic only — sign-in and claim resolution are
  unaffected (email matching was always case-insensitive).

### Step 8: migration 0012 (no precondition, any time after 0011)

A later migration drops two more columns —
`users.email_verified` / `users.email_verified_at`
(`libs/infra/db/drizzle/0012_flat_morlocks.sql`) — but **needs no guard and no
special ordering**. They've had no writers since migration 0011 (verified
state has lived in `user_credentials.credential_data.email_verified` /
`user_attributes.verified` since then), and their one sanctioned reader was a
literal default value, not a real read. Apply it whenever you apply the rest
of that release's migrations — nothing to sequence around.

### Verify after applying 0011

- `pnpm nx run infra-db:db:migrate` exits 0 and the migration log shows 0011
  (and 0012, if applicable) applied.
- Log in as an existing user with a previously-verified email, through a
  client granted the `email` scope, and confirm `email`/`email_verified` are
  present in the ID token, the userinfo response and the access token — this is
  the concrete symptom of a skipped backfill, so check it explicitly rather than
  assuming Step 3 worked. Without the `email` scope all three omit the claims
  by design.
- Spot-check a user created before #228 for the normalized-email cosmetic
  change (Step 7) so it doesn't get reported as a bug later.

## See also

- [Migration policy](/extend/migration-policy/) — how a migration keeps the
  previous release working, and the CI check that refuses one that does not.
- [Docker](/operate/docker/) — the `migration-runner` service; its
  Troubleshooting section points back here for a migration 0011 failure.
- [Database time limits](/operate/database-limits/) — how long a migration may
  run and wait for a lock.
- [Configuration](/operate/configuration/) — `DB_MIGRATION_WAIT_MS`, the auth
  server's wait for missing migrations at boot.
- [Keys](/operate/keys/) — the key store and the KEK that the upgrade to 0.2
  moves the key variables into.
- [Topology](/operate/topology/) — the hosts, roles and proxy rules a 0.2
  deployment follows.
