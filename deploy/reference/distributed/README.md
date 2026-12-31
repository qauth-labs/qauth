# Reference distributed deployment

QAuth split into its service roles (ADR-019 Decisions 8 and 9), with Docker Compose. Each role is
a process of its own, with its own Postgres user and its own certificate, behind the
[reference proxy](../proxy/README.md):

| Service                                             | Role                                                                                                       |
| --------------------------------------------------- | ---------------------------------------------------------------------------------------------------------- |
| `signer`                                            | The KEK and every private key. Serves the other roles' signing calls over mutual TLS.                      |
| `web-1`, `web-2`                                    | The browser-session endpoints: authorize, the Interaction API, end-session. One shared session store.      |
| `api-1`, `api-2`                                    | Token, introspection, revocation, userinfo, registration, discovery, JWKS, the account and developer APIs. |
| `proxy`                                             | The reference nginx rules, unchanged, with this deployment's `proxy/site/`.                                |
| `ceremony-app`                                      | The reference ceremony app: the sign-in and consent pages, under `/ui/*`.                                  |
| `postgres`, `redis`, `db-users`, `migration-runner` | The store, the users per role, the migrations and the grants.                                              |

## What it shows

- **Keys stay on the signer.** Only `signer` gets the KEK (`secrets/kek`, a Compose secret mounted
  into it alone). `web` and `api` get no key variable, and refuse to boot with one.
- **One database user per role.** `scripts/create-db-users.sh` makes `qauth_web`, `qauth_api`,
  `qauth_admin`, `qauth_signer` and `qauth_delivery`; the migration runner grants each the
  tables of its role. Only `qauth_signer` reads `realm_keys`.
- **Mutual TLS between roles.** `web` and `api` call the signer at `https://signer:3443` with
  their role's certificate, and accept only a server whose certificate is
  `spiffe://qauth.internal/signer`. The signer grants each call by the certificate: `web` gets the
  cookie keys and signs no token; `api` signs tokens and gets no cookie key.
- **Shared state.** Every role uses one Postgres and one Redis, so a browser signed in at `web-1`
  is signed in at `web-2`, and a code issued by a web node is redeemed at an api node.
- **One issuer.** Every node serves the same realm, and checks at boot that its shared settings
  match the running nodes'.
- **The proxy's rules.** Browser-session paths go to the web nodes, every other path to the api
  nodes, `/ui/*` to the ceremony app; `/metrics` and `/internal/*` answer `404`, and an unknown
  host `421`.
- **Browser sign-in.** The ceremony app shows each step under `/ui/*` and its forms post to the web
  nodes, all on the realm origin, through the proxy. The app's server reads a step from a web node
  over `qauth-edge`, under the realm's host, which is a network alias of both web nodes. The auth
  server serves no `/ui/*` path itself. A web node's port stays unpublished: a node reached
  directly is outside the proxy's rules.
- **Nothing a process does not need.** Every service that runs a QAuth image has a read-only file
  system but for `/tmp`, no Linux capability and no way to gain one (`x-qauth-least-privilege` in
  `docker-compose.yml`).
- **Two networks.** The proxy and the ceremony app are on `qauth-edge` with the web and api nodes
  only. Postgres, Redis and the signer are on `qauth-internal`, which neither of them joins.

`apps/distributed-e2e` runs this file and proves each of these:
`pnpm nx run distributed-e2e:test-integration` (Docker, Docker Compose 2.24 or later, `openssl`; it builds
the three images from the checkout).

## What it leaves out

- **The `admin` and `delivery` roles.** They arrive in this deployment with the admin API's
  operations (#437) and the event delivery routes (#441). Until then their jobs do not run here:
  `approval-expiry` and `approval-purge` (admin) and `event-retention` (delivery), and no SSF
  stream, webhook or back-channel logout is sent. The migration runner still grants their users.
- **Production secrets handling.** The scripts make a test CA, test certificates and random
  passwords. Issue the role certificates from your own CA, mesh or SPIFFE agent, the realm
  host's from a public CA, and keep the KEK in a KMS adapter or a secret store
  ([Keys](https://docs.qauth.dev/operate/keys/)).
- **High availability of the store and the signer**, backups, a plain-HTTP listener, IPv6, and
  a Redis password.

## Start it

From this directory:

```bash
scripts/make-secrets.sh .        # .env: the database passwords; secrets/kek: the KEK
scripts/make-certs.sh certs      # the test CA, one certificate per role, the realm's
```

The auth-server image runs as uid 1001, which must be able to read `secrets/kek` and
`certs/*.key`: run both scripts as that user, or `sudo chown 1001 secrets/kek certs/*.key`.

Then add to `.env` the images to run, pinned by digest
([Published images](https://docs.qauth.dev/operate/images/)), and your mail relay:

```bash
QAUTH_AUTH_SERVER_IMAGE=ghcr.io/qauth-labs/qauth/auth-server@sha256:<digest>
QAUTH_MIGRATION_RUNNER_IMAGE=ghcr.io/qauth-labs/qauth/migration-runner@sha256:<digest>
QAUTH_CEREMONY_APP_IMAGE=ghcr.io/qauth-labs/qauth/ceremony-app@sha256:<digest>
SMTP_HOST=smtp.example.com
SMTP_USER=…
SMTP_PASSWORD=…
EMAIL_FROM_ADDRESS=no-reply@example.com
```

Take the three digests of one release, 0.4.0 or later, and verify each before you run it
([Published images](https://docs.qauth.dev/operate/images/#verify-before-you-run)). Each of those
releases starts this deployment from its own published digests and signs people in on it. Then start
it:

```bash
docker compose up -d
```

`auth.example.com` is an example realm host: replace it in `docker-compose.yml` (`JWT_ISSUER`,
`EMAIL_BASE_URL`, the web nodes' network alias and the ceremony app's `INTERACTION_API_URL`),
`proxy/site/realms.conf` and `QAUTH_REALM_HOST` for `make-certs.sh`.

The proxy publishes `0.0.0.0:443`, IPv4 alone. `QAUTH_HTTPS_PUBLISH` in `.env` names another
address and port, such as `0.0.0.0:8443`: write the address too. With a port alone Docker listens on
IPv6 as well, relays those clients from the network's gateway, and they all share one rate limit.

## The files

| File                         | What it holds                                                                      |
| ---------------------------- | ---------------------------------------------------------------------------------- |
| `docker-compose.yml`         | The services. The settings every node shares are one block, merged into each role. |
| `proxy/site/`                | The upstreams, and the browser-session paths that go to the web nodes.             |
| `scripts/make-certs.sh`      | A test CA and one certificate per role.                                            |
| `scripts/create-db-users.sh` | The role users; `--grant` also runs `db:grants` from a checkout.                   |
| `scripts/make-secrets.sh`    | The KEK and the database passwords.                                                |

[Service roles](https://docs.qauth.dev/operate/service-roles/) and
[Topology](https://docs.qauth.dev/operate/topology/) explain every setting it uses.
