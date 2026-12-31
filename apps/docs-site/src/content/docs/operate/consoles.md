---
title: Consoles
description: Turn on the admin API and passkeys, enrol the first admin, and sign in to the admin console and the account console, with Docker Compose.
sidebar:
  order: 2
lastVerified: '2026-12-31'
---

QAuth has two consoles, each a web app of its own that signs people in as a
client of a realm:

- the **admin console** administers the realms, through the
  [admin API](/reference/admin-api/). Its admins sign in at the
  [operator realm](/operate/topology/#the-operator-realm), with a passkey and
  nothing else;
- the **account console** is where a person manages their own account, through
  the [account API](/reference/account-api/).

Neither starts with `docker compose up`, and the admin API and passkeys are
off until you turn them on. This page does all of it: first
[on one machine](#set-both-up-on-one-machine), command by command, then what
differs [on a stack that already runs](#on-a-stack-that-already-runs) and
[in a deployment](#in-a-deployment).

## What has to be on

| Setting in `.env`    | Default | Why the consoles need it                                                                                                          |
| -------------------- | ------- | --------------------------------------------------------------------------------------------------------------------------------- |
| `ADMIN_API_ENABLED`  | `false` | The admin console reads and changes everything through the admin API.                                                             |
| `ADMIN_API_BASE_URL` | _none_  | The URL the admin API is called at. Every call proves it (DPoP), so the server refuses to start with the admin API on and no URL. |
| `DPOP_ENABLED`       | `false` | Admin tokens are bound to a key the console holds. The server refuses to start the admin API without it.                          |
| `WEBAUTHN_ENABLED`   | `false` | Admins sign in with a passkey. The first admin's enrolment link opens nothing while it is off.                                    |
| `COMPOSE_FILE`       | _none_  | Adds `docker-compose.consoles.yml`, which puts the consoles where they reach the admin API ([why](#where-the-admin-api-listens)). |
| `COMPOSE_PROFILES`   | _none_  | `consoles` starts both consoles with the rest of the stack.                                                                       |

## Set both up on one machine

You need a checkout of the repository, Docker with Docker Compose 2.24.4 or
newer, and OpenSSL. Run the commands in the repository's root, in order. Ports
3000 to 3004 must be free.

### 1. Write the settings

Copy the example file, readable by you alone, since it will hold keys:

```bash
(umask 077 && cp .env.docker.example .env)
```

Then add the database's and Redis's passwords, the key-encryption key, the switches and the
consoles' own settings. Where `.env` names a variable twice, the last line
counts:

```bash
cat >> .env <<EOF

# The consoles
DB_PASSWORD=$(openssl rand -hex 24)
REDIS_PASSWORD=$(openssl rand -hex 24)
KEK=$(openssl rand -base64 32)
COMPOSE_FILE=docker-compose.yml:docker-compose.consoles.yml
DPOP_ENABLED=true
WEBAUTHN_ENABLED=true
ADMIN_API_ENABLED=true
ADMIN_API_BASE_URL=http://127.0.0.1:3002
ADMIN_CONSOLE_ISSUER=http://localhost:3000
ADMIN_CONSOLE_URL=http://localhost:3004
ADMIN_CONSOLE_SESSION_SECRET=$(openssl rand -base64 48)
ACCOUNT_CONSOLE_ISSUER=http://localhost:3000
ACCOUNT_CONSOLE_URL=http://127.0.0.1:3003
ACCOUNT_CONSOLE_SESSION_SECRET=$(openssl rand -base64 48)
EOF
```

The two consoles are on different names of this machine on purpose. A browser
shares cookies between the ports of one host, so on `localhost` both, signing
in to one would sign you out of the other.

`docker-compose.yml` publishes Postgres and Redis on `127.0.0.1` alone, so only
programs on this machine reach them, with the passwords above.

### 2. Start the stack

```bash
docker compose up -d --wait
```

The first run builds the images from source, which takes some minutes. The
first boot creates the realm `master`, which is the operator realm too, and
its keys.

### 3. Register the consoles

Each console signs in with a key of its own instead of a client secret
(`private_key_jwt`). The script makes both keys inside the auth server's
container, so this machine needs no Node. It adds the private halves to `.env`
and writes a manifest with the public halves, from which the second command
registers the two clients:

```bash
docker compose exec -T auth-server node --input-type=module - \
  --admin-url http://localhost:3004 --account-url http://127.0.0.1:3003 \
  --manifest /tmp/console-clients.json < scripts/console-clients.mjs >> .env
docker compose exec -T auth-server node seed-oauth-clients.js \
  --manifest=/tmp/console-clients.json --sync
```

### 4. Start the consoles

The admin console also needs the id of the operator realm:

```bash
cat >> .env <<EOF
ADMIN_CONSOLE_REALM_ID=$(docker compose exec -T postgres psql -U qauth -d qauth -tAc 'SELECT id FROM realms WHERE is_operator')
COMPOSE_PROFILES=consoles
EOF
docker compose up -d --wait
```

### 5. Enrol the first admin

A new deployment has no admin, and only this command makes one:

```bash
docker compose exec auth-server node break-glass.js enrol-admin \
  --realm master --role security-admin --every-realm
```

It prints a link that works once, for an hour:
`http://localhost:3000/ui/admin-enrolment#token=…`. Open it in a browser that
can hold a passkey, continue, and create the passkey. The account has no
password, and nothing can give it one.
[Break-glass](/operate/break-glass/#the-first-admin) explains the command, its
flags and its records.

### 6. Sign in

Open `http://localhost:3004` and sign in with the passkey. The first sign-in
shows recovery codes: keep them. Then the realm asks whether the admin console
may act for you. Allow it, and the console opens on its overview, with the
realm's name, its issuer and its id.

The account console is at `http://127.0.0.1:3003`. It signs you in as the same
account, whose passkey, sessions and connected apps it shows.

An admin signs in with a passkey only, so give the account a second one, on
another device, in the account console. Enrol a second admin too: some
operations need another admin's approval, and
[an account approves nothing in its first 7 days](/operate/break-glass/#the-7-day-wait).

## Where the admin API listens

The admin API has a listener of its own, apart from the public port. It speaks
plain HTTP, and binds to loopback unless `ADMIN_API_HOST` says otherwise. An
admin's token must not cross a network in the clear, so the admin console calls
plain HTTP on loopback alone, and in production the auth server does not start
with a plain-HTTP `ADMIN_API_BASE_URL` unless both it and `ADMIN_API_HOST` are
loopback ([The admin listener](/operate/service-roles/#the-admin-listener)).

So `docker-compose.consoles.yml` runs both consoles in the auth server
container's network namespace. There, port 3002 on loopback is the admin API,
for the consoles and for nothing else:

- no `ports:` entry publishes it, so neither this machine nor its network
  reaches it. Port 3002 of the host is the ceremony app's;
- another container of the Compose network gets a refused connection.

The consoles' own ports, 3003 and 3004, are published on this machine's
loopback address alone.

## On a stack that already runs

Follow the same steps, with these differences:

- Keep your `.env`, and leave out the `cp` and the `KEK` and `DB_PASSWORD`
  lines; keep the `REDIS_PASSWORD` line if yours sets none. **A new KEK cannot open the keys the old one wrapped**, and the auth
  server would refuse to start; Postgres keeps the password its volume was made
  with.
- Make `.env` readable by you alone before it gets the consoles' keys:
  `chmod 600 .env`.
- `COMPOSE_FILE` replaces the list of files Compose finds by itself. If you have
  an override file, such as `docker-compose.override.yml`, name it there too, at
  the end, or its settings no longer apply.
- Consoles that ran without `docker-compose.consoles.yml` hold the ports the
  auth server now publishes. Remove their containers before step 1:
  `docker compose --profile consoles rm -sf account-console admin-console`.
- Take `ADMIN_CONSOLE_CLIENT_ID`, `ACCOUNT_CONSOLE_CLIENT_ID`,
  `ACCOUNT_CONSOLE_CLIENT_JWKS` and `ACCOUNT_CONSOLE_CLIENT_JWKS_URI` out of
  `.env`. Step 3 registers `admin-console` and `account-console` with new keys;
  with a key variable set, the migration runner puts the account console's old
  key back at the next `docker compose up`.
- `--realm master` is your operator realm: `DEFAULT_REALM_NAME`, unless the
  [operator-realm split](/operate/topology/#the-operator-realm) has run. Pass
  the same name to the script in step 3, with `--realm`.
- `ADMIN_CONSOLE_ISSUER` and `ACCOUNT_CONSOLE_ISSUER` are that realm's issuer:
  your `JWT_ISSUER`, exactly as you wrote it there, or after the split the
  operator realm's own. Step 3 registers both consoles at the operator realm, so
  after the split this account console serves the admins alone. For another
  realm's people, [the migration runner](/operate/docker/#the-account-consoles-client)
  registers an account console at their realm.
- `WEBAUTHN_ENABLED=true` also offers a passkey to people who sign in with a
  password, unless the realm turns that off (`passkeys.offerAfterSignIn`). The
  first passkey fixes the realm's passkey host, `WEBAUTHN_RP_ID`, for good.

## In a deployment

The same two Compose files serve a deployment. Give each console a host of its
own under `https`:

- `ADMIN_CONSOLE_URL=https://admin.example.com` and
  `ACCOUNT_CONSOLE_URL=https://account.example.com`, and the same origins as
  `--admin-url` and `--account-url` in step 3. Both issuers are the realm's
  public `https` issuer, which the auth server's container must reach, since
  the consoles share its network.
- Your reverse proxy terminates TLS for both hosts and sends everything on, to
  ports 3003 and 3004 of `auth-server`. Run it as a container of the Compose
  network with a fixed address, as
  [the realm's own proxy](/operate/docker/#realm-origin) does, and name that
  address in `ADMIN_CONSOLE_TRUST_PROXY` and `ACCOUNT_CONSOLE_TRUST_PROXY`, so
  each visitor counts apart in the sign-in limit; `172.30.80.20` is the `proxy`
  service's. A proxy on the machine itself reaches both consoles on its loopback
  address, but there every visitor comes from one address: together they get 20
  sign-ins a minute, so anyone can use up the admins' share.
- With an `https` URL, each console tells browsers to keep to `https` on its host
  for a year (`Strict-Transport-Security`), on every port. So give a console a
  host name on which no other program needs plain `http` (a redirect from port 80
  to `https` is fine), and keep its certificate valid: a browser that has the rule
  offers no way past a bad one. `SECURITY_HSTS_MAX_AGE` sets another time, in
  seconds, and `SECURITY_HSTS_ENABLED=false` sends no header. Set them on the
  console's service in your override file: in `.env` they change the auth server's
  header too
  ([Browser security](/operate/browser-security/#the-consoles-and-the-developer-portal)).
  On `http://localhost` and `http://127.0.0.1`, as in the steps above, a console
  sends none.
- With an `https` admin console, step 3 registers
  `<admin console>/auth/backchannel-logout`, where the realm says that a session
  has ended. The auth server must reach the console there at a public address, and
  your proxy must let the request through. A console on `http://localhost`
  registers none: sign out in it as well as in the realm.
- Each console reports its visitor's address to the realm. A proxy in front of
  the realm replaces it with the consoles' own, as the reference one does. The
  consoles' token requests then share one limit of 600 a minute, which they alone
  use, since each console proves its key.
- Take away the ports `docker-compose.yml` publishes for a local setup, in an
  override file that `COMPOSE_FILE` names last. Nothing outside the Compose
  network needs Postgres and Redis, which answer on this machine's loopback
  address, and `realm-origin` and `ceremony-app` speak plain HTTP, past your
  proxy:

  ```yaml
  services:
    postgres:
      ports: !reset []
    redis:
      ports: !reset []
    realm-origin:
      ports: !reset []
    ceremony-app:
      ports: !reset []
  ```

- `ADMIN_API_BASE_URL` stays as it is: the admin console is the only caller.
  For other callers of the admin API, such as a CI job with the
  [admin SDK](/sdks/admin/), or for a console on another machine, put a TLS
  proxy in front of the listener. Set `ADMIN_API_HOST` to an address the proxy
  reaches and `ADMIN_API_BASE_URL` to its `https` URL, which every caller then
  uses, the console among them. The listener itself still speaks plain HTTP on
  that address, so only the proxy may reach it, over a private network.
- Name that proxy's address in `ADMIN_API_TRUST_PROXY`. The listener counts
  refused calls by address, and until then all callers behind the proxy share
  one: anyone who can reach the proxy can keep your admins out. The proxy must
  set `X-Forwarded-For` to the address that connected to it, or append that
  address, without a port. List the proxy alone, since whoever connects from a listed address
  can choose the client's address. An admin event then records the client's
  address too, not the proxy's. Limit the requests of each client at the proxy
  all the same ([Limits](/reference/admin-api/#limits)). Without a proxy in front
  of the listener, as in the steps above, leave the setting out.

Each console's README lists all of its settings:
[admin console](https://github.com/qauth-labs/qauth/blob/main/apps/admin-console/README.md#settings),
[account console](https://github.com/qauth-labs/qauth/blob/main/apps/account-console/README.md#settings).
The migration runner can register the account console's client instead of the
script: see [Docker](/operate/docker/#the-account-consoles-client).

## When something does not work

- **Compose says `ADMIN_CONSOLE_CLIENT_KEY` or `ACCOUNT_CONSOLE_CLIENT_KEY` is
  not set.** `.env` has no such line yet: run step 3.
- **A console starts and stops.** `docker compose logs admin-console` names the
  setting that is missing or wrong. The sign-in settings go together, all or
  none.
- **Sign-in fails after you ran step 3 again.** Every run makes new keys, and a
  console keeps the one it started with:
  `docker compose up -d --force-recreate account-console admin-console`.
- **The enrolment link is no longer valid.** It was used, or its hour is over.
  Run step 5 again, which makes a new account and a new link.
- **A console is `unhealthy` after the auth server crashed.** Docker restarted
  the auth server in a new network namespace, and the consoles stayed in the
  old one: `docker compose restart account-console admin-console`.
- **The browser offers no passkey.** Use the issuer's own name, `localhost`,
  not `127.0.0.1`: a passkey belongs to a host name.
