---
title: Service roles
description: Run the auth server as one process, or split it into web, api, admin, signer and delivery processes with SERVICE_ROLES, and keep keys on the signer only.
sidebar:
  order: 12
lastVerified: '2026-12-31'
---

The auth server is one codebase that starts as one or more **service roles**
(ADR-019 Decision 8). `SERVICE_ROLES` picks them. The default, `all`, runs
every role in one process: a single deployment, which needs no change and is
one trust domain. A distributed deployment starts each role on its own nodes,
so that a node that faces browsers or API clients holds no KEK and no private
key.

## The roles

| Role       | What the process registers                                                                                                                                                                                                                                                                                                              | Jobs                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| ---------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `web`      | The browser-session endpoints: authorize, the sign-in, consent and wallet pages, wallet linking included.                                                                                                                                                                                                                               | `interaction-expiry`: audits sign-in interactions that expired; `session-expiry`: marks browser sessions past their end; `session-purge`: deletes ended sessions after `SESSION_RETENTION_DAYS`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           |
| `api`      | Token, introspection, revocation, userinfo, dynamic registration, discovery, JWKS, the OID4VP endpoints a wallet calls, the account and developer APIs, the API of an Authority Tree's agents (`/agent/`), and the SSF transmitter.                                                                                                     | `purge-expired`: expired codes, tokens and wallet state, and unused CIMD clients; `ssf-subject-sweep`: SSF user subjects whose relation ended; `ssf-poll-set-expiry`: events of SSF poll streams nobody acknowledged in seven days; `agent-ledger-purge`: the agent token ledger past its retention, and what was reported of the agents' actions; `agent-denylist-repair`: every ten seconds, the denylist of the ended tokens of an Authority Tree, from the ledger; `agent-end-announcement`: every second, the events of what ended in one; `account-approval-sweep`: every minute, the [approvals of account operations](/reference/api-conventions/#approvals-of-account-operations) that expired, and the old ones |
| `admin`    | The [admin listener](#the-admin-listener), the admin API's own, while `ADMIN_API_ENABLED` is on (off by default), on `ADMIN_API_HOST` and `ADMIN_API_PORT` (`127.0.0.1`, port `3002`, by default). It holds no key: a rotation, a retirement and a new realm need a process that runs `signer` too ([below](#keys-stay-on-the-signer)). | `approval-expiry`: marks approvals for security operations that expired unused, and overwrites their nonce; `approval-purge`: deletes closed approvals [90 days after they expired](/operate/observability/#approval-retention); `realm-sign-out`: every minute, takes over a [realm-wide sign-out](/reference/admin-api/#realm-sessions) whose process stopped                                                                                                                                                                                                                                                                                                                                                           |
| `signer`   | The KEK, every private key and the signer. It runs the default realm's key boot step. While the roles are split, it also runs the [internal listener](#the-internal-listener), with mutual TLS.                                                                                                                                         | `key-rotation`: rotates the realms' keys on schedule ([Keys](/operate/keys/#the-scheduled-rotation)); `webhook-secret-overlap`: ends a webhook secret rotation's overlap once its time has come                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           |
| `delivery` | The event delivery reader, which sends the SSF streams and signs the events of those that are polled.                                                                                                                                                                                                                                   | `event-retention`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         |

Every role answers `/health` (liveness) and `/ready` (the checks its roles
need) for its own process on the public port, and serves its metrics on the
internal listener ([Health and readiness](/operate/observability/#health-and-readiness)).
Write the roles as a comma-separated list, such as `SERVICE_ROLES=web` or
`SERVICE_ROLES=api,signer,delivery`; `all` stands alone.

A process registers only what its roles use:

- the routes of its roles, from the route manifest
  (`apps/auth-server/src/app/route-manifest.ts`);
- the plugins those routes and roles call;
- the database repositories they read and write, and no other: a process
  without the `api` or `web` role never builds the clients repository, nor
  the users repository unless it holds `admin`, whose listener finds the
  admin's account there;
- the jobs placed on its roles. Run every role on at least one node, or its
  jobs never run.

Each role can also connect as a database user of its own, which holds only what
the role's repositories, boot steps and jobs read and write
([#498](https://github.com/qauth-labs/qauth/issues/498)). The migration runner
grants them; [Topology](/operate/topology/#one-user-per-role) shows how. A
process whose only role is `delivery` then skips the default realm's boot step,
since its user may not write `realms`.

## Keys stay on the signer

Only a process whose `SERVICE_ROLES` names `signer`, or is `all`, may hold key
material. Any other process refuses to boot, and names the variable, when one
of these is set:

- `KEK`, `KEK_PATH`, `KEK_PREVIOUS`, `KEK_PREVIOUS_PATH`, any other `KEK_*`
  setting of a KEK provider adapter, or `KEK_PROVIDER` naming an adapter rather
  than `local`;
- any `JWT_*_PRIVATE_KEY*` variable: `JWT_PRIVATE_KEY`, `JWT_RS256_PRIVATE_KEY`,
  `JWT_MLDSA_PRIVATE_KEY` and their `_PATH` forms;
- `OID4VP_VERIFIER_SIGNING_KEY` or `OID4VP_VERIFIER_SIGNING_KEY_PATH`.

A process without the signer reaches the signer service over mutual TLS, so it
needs `SIGNER_URL` (an `https` URL) and the internal TLS files
`INTERNAL_TLS_CERT_PATH`, `INTERNAL_TLS_KEY_PATH` and `INTERNAL_TLS_CA_PATH`,
or it refuses to boot. It needs no public key variable: a process with the
`web` or `api` role verifies each realm's tokens with the keys the realm
publishes in its key store (`realm_public_keys`), public material it reads
without a KEK, so its JWKS and discovery are the signer's own. A process that
holds the signer ignores `SIGNER_URL` and warns.

The check is by variable name. It cannot see the credentials a KEK provider
adapter takes from its cloud SDK's own settings or from the machine's identity:
grant the KMS permission to the signer nodes only. The wallet sign-in holds no
key either: the signer signs its request objects with the realm's OID4VP
request key, which the key boot step imports from
`OID4VP_VERIFIER_SIGNING_KEY` once, and seals each per-request response key
with the realm's `data_at_rest` key (`web` seals, `api` opens). The certificate
chain and its anchors stay public configuration on `web` and `api`.
`OID4VP_RESPONSE_KEY_SECRET` is read only to open the response keys a release
before 0.2 stored with it, which expire within 15 minutes of the upgrade;
remove it once every node runs this release. `SESSION_COOKIE_SECRET` is no
longer a secret of those processes either: the browser cookies are signed with
the realm's cookie key from the signer (below).

## The internal listener

A further HTTP server of the process, the internal listener, serves what only
other parts of the deployment call (ADR-019 Decision 8): a process that holds
`signer` while the roles are split serves the other roles' calls to the signer
service there, and every process serves its metrics there to a scraper while
`METRICS_ENABLED` is on (`GET /internal/metrics`, see
[Observability](/operate/observability/#who-can-read-the-metrics)). It binds
to `INTERNAL_HOST` and `INTERNAL_PORT` (`127.0.0.1`, port `3443`, by default):
set `INTERNAL_HOST` to an address the other nodes and the scraper reach. A
single process (`SERVICE_ROLES=all`) signs in-process and serves the metrics
alone there; without the internal TLS files it serves them in plain HTTP, on a
loopback address only.

With the internal TLS files it serves mutual TLS only, TLS 1.3 and HTTP/1.1:

- `INTERNAL_TLS_CERT_PATH` and `INTERNAL_TLS_KEY_PATH` hold the certificate it
  serves, and `INTERNAL_TLS_CA_PATH` the CA certificates that issue every
  peer's. A client that presents no certificate, or one another CA issued,
  gets no HTTP answer. The CA file must hold only the CA that issues QAuth's
  peers: one that holds a public root CA, as a system bundle does, is refused,
  and one with no certificate marked `CA:TRUE` is warned of. Make the key file
  readable by the server's user only (such as a Kubernetes secret's
  `defaultMode: 0400`): the server warns when its group or others may read it.
- `INTERNAL_PEER_ROLES` maps a subject alternative name (SAN) of a peer's
  certificate to the role the peer calls as, as a JSON object, or to
  `metrics` for a metrics scraper, which may read the metrics and nothing
  else. A key with a `:` is a URI SAN, such as a SPIFFE ID, compared exactly;
  any other key is a DNS SAN, compared without regard to case. Wildcards, IP addresses and the
  `signer` role are refused: the signer serves the listener and never calls
  it. A peer whose certificate holds no mapped SAN, or SANs mapped to two
  roles, gets `403` on every path.
- `INTERNAL_TLS_DENIED_CERTIFICATES` lists certificates to refuse before they
  expire. A peer that presents one gets `403` on every path, whatever its SAN:
  see [A leaked certificate](#a-leaked-certificate).
- Each internal route admits only the peer roles its module names: a peer of
  another role gets `403` there.
- The listener reads its three files again every five seconds and serves new
  ones with no restart, once a rotation has written both the certificate and
  its key. A mesh's or a SPIFFE agent's certificates are files like any other,
  so either can issue them. When a file cannot be read three times in a row, the
  log says so once and names the setting: the listener then serves the old
  certificate until it expires
  ([Observability](/operate/observability/#internal-certificates)).
- The handshake checks a peer's certificate once per connection, so each
  request checks again: a request on a connection whose peer certificate has
  expired since, or that was made before the files were last reloaded (a CA
  replaced among them), gets `403`. Every `403` closes its connection, and the
  peer connects again under the files served then.
- It holds at most 1024 connections at once. At most 256 of them, and 128 from
  one address, may still be in their TLS handshake: past that, the one that has
  waited longest is closed.
- Its key exchange is the hybrid post-quantum X25519MLKEM768 alone, and so is
  that of the internal client every role calls the signer with: a peer that
  offers no X25519MLKEM768 fails the handshake, and the listener logs why. A
  scraper built without it, such as a Prometheus built with a Go older than
  1.24, needs `INTERNAL_TLS_ALLOW_X25519_DOWNGRADE=true` until it is upgraded;
  see [TLS key exchange](/operate/tls-key-exchange/#the-internal-listener).

A process whose roles are split refuses to start, naming each setting, when
the three files or `INTERNAL_PEER_ROLES` are missing: neither the signer nor
the metrics are served without mutual TLS there. Map a scraper's SAN to
`metrics`, or set `METRICS_ENABLED=false` on a process no scraper reads. `INTERNAL_PORT` must differ from `PORT`, and from `ADMIN_API_PORT` where
the admin API runs. Every internal route sits under `/internal/`, and the
public listener serves none of them. The listener is not routed by host: an
internal route takes the realm from the request, not from the `Host` header.

The admin API keeps [its own listener](#the-admin-listener) and its own rule:
a peer certificate grants nothing there.

The signer service is the first module the listener serves to the other
roles: [The signer service](#the-signer-service) says how they call it.

## The signer service

A process that holds `signer` while the roles are split serves the signer to
the others on its internal listener (ADR-019 Decision 9), one `POST` route per
operation under `/internal/signer/v1-rc.0/`: signing a JWS, a hybrid token, a
webhook message, a client assertion or an OID4VP request object, encrypting
and decrypting with the realm's `data_at_rest` key, the cookie keys, a key
derived from the cookie key, checking a cookie's MAC, and the realm's
verification keys and JWKS. Every other process calls it through its
remote signer, which has the in-process signer's interface, so the same code
signs either way. A single process (`SERVICE_ROLES=all`) signs in-process and
never calls it.

- **The certificate names the caller.** The signer takes the caller's role
  from the SAN of its client certificate, as `INTERNAL_PEER_ROLES` maps it,
  never from the request, and holds each call to that role's grant. `api`
  signs access tokens, ID tokens, ID-JAGs and client assertions; `web` gets
  the cookie keys, signs the wallet sign-in's request objects, and encrypts
  new recovery codes until the person sees them; both open
  what sign-in needs, an account's TOTP secret, an upstream provider's or a
  plugin's client secret and the realm's mail transport secret, and sign
  client assertions toward an upstream provider; `delivery`
  signs Security Event Tokens, logout tokens and webhook messages; `admin`
  reads public keys and seals the values of its own operations. The signer
  sets each token's `iss` and `kid` itself. A call the role may not make gets
  `403`, and each refusal is logged with the role and the operation and
  counted in `qauth_signer_refusals_total`
  ([Observability](/operate/observability/#metrics-get-internalmetrics)).
- **A grant holds in every realm.** Every process serves every realm, so a
  role's grant is the same in each: the signer does not narrow a peer to some
  realms. A stolen certificate and its key can make that role's calls for
  every realm, `web`'s the cookie keys among them: keep each role's key as
  you keep the signer's. A new certificate alone does not end one that may have
  leaked: see [A leaked certificate](#a-leaked-certificate).
- **One role per process.** A process calls as the one role its certificate
  maps to, so one that holds two roles without the signer, such as `web,api`,
  warns at boot: the signer refuses the calls of the other role, and those
  requests answer `503`. Give each role its own process and certificate.
- **The signer's name is pinned.** The caller sends a call only to a server
  whose certificate holds `SIGNER_SAN`, a DNS name or a URI such as
  `spiffe://example.org/qauth/signer`, or `SIGNER_URL`'s host name when it is
  unset. A `SIGNER_URL` that names an IP address needs `SIGNER_SAN`, or the
  process refuses to boot.
- **The cookie key stays with `web`.** Whoever holds a realm's cookie key can
  make a session cookie, so only `web` gets it. `api` gets, without it, the keys
  the failure ladder and the emailed code's digests are made with, which the
  signer derives from the cookie key with HKDF for one use each and which make
  no cookie. A process keeps the derived keys in memory and reads them again
  every minute, so a sign-in makes no signer call.
- **Bounded.** A call carries at most 64 KiB of JSON, or 2 MiB for one that
  carries claims, a message or data: the caller refuses a larger one before it
  sends it, and the signer answers `413`. Each peer certificate has 2,000
  tokens a second after a burst of 4,000, a call costing one token and one
  more per 16 KiB of its body, and at most 128 calls in flight (`429` with
  `Retry-After`); the internal listener holds at most 256 connections per peer
  certificate. A role refused for its grant is refused before its body is
  read. Processes that share a certificate share these caps. Every answer is
  `Cache-Control: no-store`, and the warnings of a refused peer are logged at
  most once a minute per peer and operation.
- **Nothing secret in an error.** An error answer and its log line name the
  operation, the role and the error's class, never a claim value, a plaintext
  or key material; a body that is not JSON is refused without being quoted.

The caller gives each attempt 2 seconds. A call that changes nothing on the
signer (a read, a decryption) is tried once more after an outage; a signature
or an encryption is not. After 5 outages in a row, calls answer at once for 5
seconds, then one call at a time tests the signer, and the first answer opens
the way again: a restarted signer is used again with no restart of its
callers. A call that fails answers `503` with `temporarily_unavailable`, so
while the signer is down a request that needs a signature, an encryption or a
cookie key answers `503`: token issuance, an ID-JAG assertion, a browser page
that sets a signed cookie, a page of the
[event API](/integrate/reading-events/), whose cursor is sealed. An event
delivery waits meanwhile: the `delivery` role holds it without spending an
attempt and offers it again every 30 seconds.

What reads public keys keeps working through an outage. A process without the
signer reads each realm's verification keys and JWKS from the keys the realm
publishes (`realm_public_keys`), at most once a minute, not from the signer:
token verification, the realm JWKS, `/userinfo` and introspection answer as
before, and `/ssf/jwks.json` and discovery need no signer either. A `web`
process keeps the cookie keys in memory and reads them again every minute,
or as soon as a cookie names a key it does not know yet. The internal TLS
files are read again every five seconds, as the listener reads them, and a
rotated certificate is used for the next calls.

Hybrid signing (`HYBRID_SIGNING_ENABLED`, on by default since 0.2.11) describes
what the signer issues, so every process of a deployment holds the same value:
a process without the signer verifies hybrid tokens with the realm's published
post-quantum keys.

A deployment with every role apart:

```bash
# The signer nodes: the KEK and the private keys live here only, in the key
# store, whose first boot generates each realm's key set (#1195). Their
# certificate holds the SAN spiffe://example.org/qauth/signer.
SERVICE_ROLES=signer
KEK_PATH=/run/secrets/qauth-kek
INTERNAL_HOST=0.0.0.0
INTERNAL_TLS_CERT_PATH=/run/secrets/signer.crt
INTERNAL_TLS_KEY_PATH=/run/secrets/signer.key
INTERNAL_TLS_CA_PATH=/run/secrets/internal-ca.crt
INTERNAL_PEER_ROLES={"spiffe://example.org/qauth/web":"web","spiffe://example.org/qauth/api":"api","spiffe://example.org/qauth/delivery":"delivery","spiffe://example.org/qauth/admin":"admin","spiffe://example.org/prometheus":"metrics"}

# The api nodes: no KEK, no private key, no SESSION_COOKIE_SECRET. Their
# certificate holds spiffe://example.org/qauth/api. The web, delivery and
# admin nodes are alike, each with its role's certificate.
SERVICE_ROLES=api
SIGNER_URL=https://signer.internal:3443
SIGNER_SAN=spiffe://example.org/qauth/signer
INTERNAL_HOST=0.0.0.0
INTERNAL_TLS_CERT_PATH=/run/secrets/api.crt
INTERNAL_TLS_KEY_PATH=/run/secrets/api.key
INTERNAL_TLS_CA_PATH=/run/secrets/internal-ca.crt
INTERNAL_PEER_ROLES={"spiffe://example.org/prometheus":"metrics"}
```

Route browser paths (`/oauth/authorize`, `/ui/*`, the Interaction API, and
everything under `/auth/`) to the `web` nodes and every other
path to the others at the reverse proxy. The pages' stylesheet and fonts, under
`/assets/ui/`, are `api`'s too, like the discovery documents: they are not
browser paths, and the pages on the `web` nodes link them.

### Settings of a process without the signer

`SESSION_COOKIE_SECRET` is optional on every process: only the key boot step,
on a process that holds the signer, reads it, to import it into the default
realm's key store or to replace the stored cookie key with it.
`NODE_ENV=production` refuses every value QAuth's examples published, on every
process.

With `ENABLE_SWAGGER` on, only a process holding `api` serves the Swagger UI
and its spec under `/docs`.

## A leaked certificate

A new certificate does not end the old one. The CA issued both, so the old one
keeps its role until it expires. To end it now, list it in
`INTERNAL_TLS_DENIED_CERTIFICATES`.

When the private key of an internal certificate may have leaked:

1. **Note the old certificate's fingerprint** before anything overwrites the file
   ([below](#the-fingerprint-of-a-certificate)). The list holds certificates, not
   keys: note every one with that key that has not expired, if an earlier renewal
   kept the key.
2. **Replace the certificate.** Issue one with a new key and the same SAN, and
   write both files on every process that uses the old one. Each process takes
   the new files within seconds, with no restart. Its log says
   `Reloaded the internal TLS files`, and
   `Reloaded the signer client's internal TLS files` where it calls the signer.
3. **Deny the old one.** Add its fingerprint to
   `INTERNAL_TLS_DENIED_CERTIFICATES` on every process, and restart each one.
   The setting is read at start, and the restart also closes the connections that
   the old certificate still holds. For a role's certificate, restart the signer
   first. For the signer's own, start with the processes that call it.
4. **Remove the entry** once the certificate has expired.

If somebody uses the certificate now, do step 3 before step 2. Until step 2 is done, the
processes that still present it are refused too. With a role's certificate, what
that role signs answers `503`. With the signer's own, that holds for every
process that calls the signer, and each fails its `/ready`: a load balancer then
sends it nothing, not even requests for the JWKS.

### The fingerprint of a certificate

This prints it:

```bash
openssl x509 -in old.crt -noout -fingerprint -sha256
```

Write it with or without colons, in upper or lower case, and separate several
with commas. The `sha256:…` with which a log line names a peer works too. A value
that is not a list of SHA-256 fingerprints stops the boot, and the error names the
entry.

```bash
INTERNAL_TLS_DENIED_CERTIFICATES=3F:9A:…:C2,b07d…11
```

- **On the internal listener** a listed certificate has no role: every request
  gets `403`. The log names its fingerprint, and
  `qauth_internal_peer_refusals_total` counts it with the reason `denied`.
- **On a process that calls the signer** no call goes to a signer that presents a
  listed certificate. What needs a signature answers `503`, and `/ready` fails
  its check `signer_certificate`.
- **Only the peer's own certificate is compared**, and a copy of it with a
  rewritten CA signature, which whoever holds it can make, is refused too. From a
  CA that signs with DSA, not ECDSA, every certificate is refused while the list
  is set. The fingerprint of a CA refuses nothing. When the CA's key may have leaked, make a new CA, issue every
  certificate again, and replace `INTERNAL_TLS_CA_PATH` everywhere: that ends
  every certificate of the old CA.

## Settings every node shares

Every node of a deployment must serve the same discovery documents and behave
the same way, so the deployment-wide settings must be equal on every node: the
issuer, the default realm, the signing mode, the trust proxy list, the feature
switches and the other keys the
[configuration page](/operate/configuration/#settings-every-node-shares)
lists. At boot, each node takes a digest of those keys (SHA-256, per key and
over all of them, never the values) and compares it with every node seen in
the node list during the last two minutes (the `deployment_nodes` table).

- A node of the same release whose digest differs refuses to boot. The error
  names the keys that differ and the nodes it differs from, never a value:
  give every node the same value of those keys.
- A node of another release, as during a rolling upgrade, is only warned of.
- `CONFIG_DIGEST_ROLLOUT=true` turns the refusal into a warning, for the window
  of a planned change of one of those keys: set it on the nodes that start
  with the new value, and remove it once every node runs the new value.
- A key that only some roles read is compared only between nodes that hold
  one of them: `KEK_PROVIDER` and the rotation windows
  (`KEY_ROTATION_PERIOD_DAYS`, `KEY_PREPUBLISH_DAYS`,
  `KEY_RETIRED_RETENTION_DAYS`) between nodes holding `signer`, the
  `EVENT_DELIVERY_*` retry keys between nodes holding `delivery`,
  `ADMIN_API_ENABLED`, `ADMIN_API_BASE_URL` and `ADMIN_API_TRUST_PROXY` between
  nodes holding `admin`,
  `AUTH_METHOD_PLUGINS` and `PLUGIN_API_ENABLED` between nodes holding `web`,
  which loads the plugins, or `admin`, which reads their manifests, and a route's own rate limits between nodes
  holding `web`, `api` or `admin`, which serve the routes.
- Each node's own settings, such as `SERVICE_ROLES`, `PORT`, its TLS files and
  its pool sizes, may differ, and so may a secret or a key that seeds a realm,
  whose row owns its policies. One seed the server still reads at run time,
  beside the realm's policy, is compared: `REDIRECT_URI_CUSTOM_SCHEMES`.

The node compares read-only before any other boot step writes to the database,
and again when it joins the list, once every boot step succeeded, under a lock
that makes two nodes booting at once compare with each other. It marks itself
seen every 30 seconds and leaves the list when it shuts down cleanly, or when
a listener fails to bind after it joined; a node that stops without shutting down stops counting two minutes after it was last
seen. The readiness check `config_digest` fails while the node is not in the
list ([Observability](/operate/observability/#health-and-readiness)). When a
node's row was removed while it ran, as after two minutes without the
database, its next mark as seen writes the row back and compares once more:
if a node of its release whose settings differ joined meanwhile, the node
logs an error naming the keys, and `config_digest` fails until it restarts
with the same values. It writes the row back under the list's lock, as a
booting node registers, so whichever of the two comes second compares with
the other; until its comparison succeeds, `config_digest` fails.

No role's database user reads or writes the `deployment_nodes` table: every
role calls the four `SECURITY DEFINER` functions of migration 0077, which take
the times from the database's clock, and a row is marked seen or removed only
by the database user that registered it. A setting held in a
file, such as `EGRESS_ALLOWLIST_PATH`, is compared by its path's class, not
its contents: the path may differ by node, and the file is not read.

## The admin listener

A process holding `admin` runs the admin API on a second listener, beside the
public one, while `ADMIN_API_ENABLED` is on. It is off by default. The listener
binds to loopback by default.
Every admin call carries a DPoP-bound admin token and a proof for
`ADMIN_API_BASE_URL` followed by the call's path (#520), so where the listener
runs, the boot requires `ADMIN_API_BASE_URL`, the URL clients address the admin
API at, and `DPOP_ENABLED=true`; a process that runs the token endpoint needs
`DPOP_ENABLED=true` too, to issue admin tokens. The listener may then sit on
any address, behind a load balancer that terminates TLS and forwards to
`ADMIN_API_HOST` and `ADMIN_API_PORT`: a proof binds an admin call to its
method and URL, not to its body, so in production `ADMIN_API_BASE_URL` must be
`https`, unless both it and `ADMIN_API_HOST` name loopback, for a listener
reached from the machine alone. Name the load balancer's address in
`ADMIN_API_TRUST_PROXY`, and have it write each client's address, without a
port, to `X-Forwarded-For`, or all its clients share the listener's counts of
refused calls ([Limits](/reference/admin-api/#limits)). The listener grants nothing for a caller's network position: every
admin call needs a DPoP-bound admin token, except
`GET /admin/v1-rc.0/openapi.json`
([API conventions](/reference/api-conventions/#the-admin-listener)). The public
listener never serves the admin API. `ADMIN_API_PORT` must differ from `PORT`.
[Consoles](/operate/consoles/) turns the listener on with Docker Compose, for
the admin console to call.

## See also

- [Configuration](/operate/configuration/): every key, `SERVICE_ROLES` among
  the stable ones.
- [Keys](/operate/keys/): the key store and the KEK.
- [Reverse proxy](/operate/reverse-proxy/).
- `deploy/reference/distributed/` in the repository: the roles apart in one
  Compose deployment, with the certificates, the database users and the
  settings of each role.
