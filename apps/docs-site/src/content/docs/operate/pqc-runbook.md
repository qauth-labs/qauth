---
title: PQC Operator Runbook
description: How an operator turns hybrid post-quantum signing on and off — the two settings, the keys each realm needs, the resource servers' policy, the Redis, JWKS and introspection sizes to plan for, rotation and emergency retirement of a hybrid pair, the TLS terminator, and the logs and events to watch.
sidebar:
  order: 6
lastVerified: '2026-12-06'
---

This page takes a deployment from classical signing to hybrid post-quantum
signing and back. It is for the operator of the QAuth server. The people who
run resource servers have the [PQC Verifier Guide](/operate/pqc-verifier-guide/);
this page says where they have to act, and when.

Hybrid signing is off by default in this release. Turning it on by default is
planned, in [#1195](https://github.com/qauth-labs/qauth/issues/1195). From that
release on, new pairs are an ECDSA P-384 key with an ML-DSA-87 key, as the
2026-12-05 amendment to
[ADR-005](/reference/records/adr/005-pqc-hybrid-signing/) decides, and every
hybrid token also carries a hash-based SLH-DSA signature, as the amendment of
the same day to [ADR-022](/reference/records/adr/022-pqc-signature-delivery/)
decides. This page describes the Ed25519 and ML-DSA-65 pair this release signs
with by default; [A set with an SLH-DSA key](#a-set-with-an-slh-dsa-key) covers
the modes that add the hash-based signature, which this release builds and
leaves off.

## What hybrid signing changes

- **Each realm's token key becomes a pair**: an Ed25519 key and an ML-DSA-65
  key ([FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)). Every access
  token is signed with both. The token stays an ordinary `EdDSA` JWS of about
  1 KB. Its signed header names the construction (`pqc_ver`), the algorithm
  (`pqc_alg`) and the ML-DSA-65 key (`pqc_kid`). The ML-DSA-65 signature,
  3309 bytes, travels apart from the token.
- **The server keeps that signature in Redis** for as long as the token lives,
  and hands it out by introspection and by the reference endpoint
  `GET /pqc/signature`.
- **The server checks both halves of its own access tokens** wherever it checks
  one: introspection, revocation, logout, token exchange, userinfo, the admin
  API and every other API it guards. A token with no valid stored signature is
  refused. That includes every token issued before the switch.
- **The realm JWKS publishes the ML-DSA-65 public key** as an `AKP` entry beside
  the Ed25519 key.
- **ID tokens, logout tokens, Security Event Tokens and ID-JAG assertions stay
  classical.** [ADR-022](/reference/records/adr/022-pqc-signature-delivery/)
  makes them hybrid; that is planned, in
  [#1235](https://github.com/qauth-labs/qauth/issues/1235).

A hybrid signature protects a token only where the verifier checks the
post-quantum half. A verifier that ignores `pqc_alg` checks the Ed25519
signature alone, and gets Ed25519 security only: whoever can forge Ed25519 can
forge the token for it. And it protects a token only as far as the verifier's
copy of the ML-DSA-65 key can be trusted: a key fetched over TLS with a
classical certificate can be swapped by whoever breaks that certificate
([What verifiers must do](#what-verifiers-must-do)).

## Before you turn it on

1. Redis has room for the signatures, and runs with
   `maxmemory-policy noeviction` ([Sizing](#sizing)).
2. Every resource server can check the post-quantum half, and the server can
   take the introspection calls that costs
   ([What verifiers must do](#what-verifiers-must-do),
   [Introspection load](#introspection-load)).
3. The TLS terminator in front of the public and admin listeners offers
   X25519MLKEM768 ([TLS](#tls-in-front-of-the-server)).
4. Every node that holds the `signer` role runs with the native ML-DSA-65
   binding, as the published image does: without it, such a node refuses to
   start ([The ML-DSA-65 backend](#the-ml-dsa-65-backend)). The boot log says
   which backend signs.
5. On a deployment that already has realms, every realm's active token key is
   a hybrid pair ([A deployment that already has realms](#a-deployment-that-already-has-realms)).

## Turning it on

### The two settings

```bash
SIGNING_ALGORITHM_MODE=ed25519+ml-dsa-65
HYBRID_SIGNING_ENABLED=true
```

- `SIGNING_ALGORITHM_MODE` names the signature algorithms the deployment may
  use: `ed25519`, the default, or `ed25519+ml-dsa-65`.
- `HYBRID_SIGNING_ENABLED` turns hybrid signing on. Its default is `false`.
  `HYBRID_SIGNING_ENABLED=true` with `SIGNING_ALGORITHM_MODE=ed25519` stops the
  boot.

Give both settings the same value on every node. Each is a
[setting every node shares](/operate/service-roles/#settings-every-node-shares):
a node of the same release whose value differs refuses to boot. Restart every
node at once with the new values. A rolling restart needs
`CONFIG_DIGEST_ROLLOUT=true` on the nodes that start with the new values,
removed once every node runs them. During such a rollout, a node with hybrid
signing on refuses the Ed25519-only tokens the other nodes still issue, and a
node with it still off checks every token, hybrid ones included, on its
Ed25519 signature alone: until the last node switches, the deployment has
Ed25519 security only. Keep the rollout short.

In a deployment that splits the [service roles](/operate/service-roles/),
start the `signer` nodes with the new values first. A signer with hybrid signing
off refuses every hybrid signature (`HYBRID_SIGNING_DISABLED`), and a signer
with it on still signs Ed25519 alone for a node that asks for that.

Turning hybrid signing on refuses every access token issued before the switch
at the server's own checks: introspection answers `active: false`, and userinfo
and the APIs answer `401`. A client with a refresh token gets a new token; a
machine client asks for a new one. Turn it on at a quiet hour.

### A fresh deployment

On a fresh deployment, set the two settings before the first boot and no key
variable. The [key boot step](/operate/keys/#the-key-boot-step) runs for the
default realm, on every process that holds the signer, and creates:

| Purpose         | Keys                                         | Published at             |
| --------------- | -------------------------------------------- | ------------------------ |
| `token_signing` | an Ed25519 and an ML-DSA-65 key, as one pair | `/.well-known/jwks.json` |
| `token_signing` | an RS256 key, which signs ID tokens          | `/.well-known/jwks.json` |
| `event_signing` | an Ed25519 key                               | `/ssf/jwks.json`         |
| `cookie_hmac`   | an HS256 key                                 | never                    |
| `data_at_rest`  | an A256GCM key                               | never                    |

It logs `realm keys ready`, naming each key by purpose, algorithm and `kid`.
Only `token_signing` has a post-quantum partner.

The boot step runs for the default realm only. Another realm gets its token
keys from [`auth-server:keys:create`](/operate/keys/#adding-a-key-auth-serverkeyscreate),
run with the server's environment. Under the two settings above, an `EdDSA`
key of `token_signing` comes with its ML-DSA-65 partner:

```bash
pnpm nx run auth-server:keys:create --realm=<realm> --purpose=token_signing
```

For an ML-DSA-87 partner instead
([#1198](https://github.com/qauth-labs/qauth/issues/1198)), add
`--companion=ML-DSA-87`. A realm that has a pair changes its partner by a new
one: create it with `--status=next` and the partner, and the scheduled
rotation switches to the whole pair
([An ML-DSA-87 partner](/operate/keys/#an-ml-dsa-87-partner)).

### Check it

From outside, with `curl`, `jq` and Node.js, against the realm's issuer
(`https://auth.example.com` here). Set `CLIENT_ID` and `CLIENT_SECRET` to a
machine client of the realm, `SCOPE` to a scope that client may ask for,
`RS_CLIENT_ID` and `RS_CLIENT_SECRET` to the resource server's introspection
client, and `RS_URL` to a route of the resource server that its guard protects
with `pqc: 'required'` ([What verifiers must do](#what-verifiers-must-do)).
Read the secrets with `read -rs`, so they stay out of the shell history. The
commands hand the secrets and the token to `curl` and `node` on their standard
input, through the shell's own `printf`, so other users of the host cannot
read them in the process list.

```bash
# The JWKS lists an AKP key with alg ML-DSA-65 (or ML-DSA-87) beside the OKP key.
curl -s https://auth.example.com/.well-known/jwks.json | jq '[.keys[] | {kty, alg, kid}]'

# A token from a machine client of the realm (client_secret_basic here).
TOKEN=$(printf 'user = "%s:%s"\n' "$CLIENT_ID" "$CLIENT_SECRET" \
  | curl -s -K - https://auth.example.com/oauth/token \
    -d grant_type=client_credentials -d scope="$SCOPE" \
  | jq -r .access_token)

# Its signed header: "alg": "EdDSA", with pqc_ver, pqc_alg and pqc_kid.
printf '%s' "$TOKEN" \
  | node -e 'const t = require("fs").readFileSync(0, "utf8");
      console.log(JSON.parse(Buffer.from(t.split(".")[0], "base64url")))'

# Introspected by the resource server's client: active, with the signature.
printf 'user = "%s:%s"\ndata = "token=%s"\n' "$RS_CLIENT_ID" "$RS_CLIENT_SECRET" "$TOKEN" \
  | curl -s -K - https://auth.example.com/oauth/introspect \
  | jq '{active, pqc_alg, signature_length: (.pqc_signature | length)}'

# Through the resource server, whose guard requires the post-quantum half: 200.
printf 'header = "Authorization: Bearer %s"\n' "$TOKEN" \
  | curl -s -o /dev/null -w '%{http_code}\n' -K - "$RS_URL"
```

The introspection call prints `"active": true`, `"pqc_alg": "ML-DSA-65"` and a
signature 4412 characters long, or `"pqc_alg": "ML-DSA-87"` and 6170
characters for a realm whose pair has that partner. The resource server's client must be one the
realm lets introspect the token, as for any introspection: its audience
includes the token's. The last call prints `200`: the guard verified both
signatures, and the route's handler sees `tokenClaims.pqcVerified` set to
`true` on the request. A `401` names the reason in its `WWW-Authenticate`
header ([A token's ML-DSA-65 half is refused](#a-tokens-ml-dsa-65-half-is-refused)).
The integration
suite `apps/auth-server/src/app/resource-guard-hybrid.integration.test.ts`
checks the same against a server booted this way: the realm JWKS lists the
`AKP` key, and a guard in `pqc: 'required'` mode accepts the token endpoint's
token, in both of its validation modes.

### A deployment that already has realms

A realm that got its keys while hybrid signing was off holds a lone Ed25519
token key. Turning hybrid signing on does not give it an ML-DSA-65 partner:
a new ML-DSA-65 key is never paired with an existing Ed25519 key.

- **The default realm refuses to boot** with `HYBRID_PAIR_INCOMPLETE`. The
  message says that the realm "holds an active classical (EdDSA or ES384) key
  without its ML-DSA key". It is also given, with the same wording, when the
  lone key is the ML-DSA one. Every process that holds the signer stops at boot.
- **Every other realm starts, and cannot issue a token.** Its token requests
  fail with `server_error`, and the server's `Error occurred` line names the
  realm's id and says `no complete hybrid pair`.

So give every realm a pair before you turn the switch on. Two ways exist.

**A pair published ahead, then the scheduled rotation (keeps the overlap).**
While hybrid signing is still off, create a `next` pair in each realm, with
the two settings set for this command alone:

```bash
SIGNING_ALGORITHM_MODE=ed25519+ml-dsa-65 HYBRID_SIGNING_ENABLED=true \
  pnpm nx run auth-server:keys:create --realm=<realm> --purpose=token_signing --status=next
```

The pair is published at once and signs nothing yet. The
[scheduled rotation](/operate/keys/#the-scheduled-rotation) makes it active once
the active key has served its period (`KEY_ROTATION_PERIOD_DAYS`, 90 days by
default) and the pair has been published for the pre-publication window
(`KEY_PREPUBLISH_DAYS`, 7 days). The event
`urn:qauth:event:key.rotated:v1-rc.0` records the switch, with both keys of the
pair under `activated`. The old Ed25519 key stays published and verifying for
the retention (`KEY_RETIRED_RETENTION_DAYS`, 14 days). Once every realm has
switched, turn hybrid signing on. This is the slow way: it can take up to the
whole period.

The command refuses a realm that already holds a `next` Ed25519 key ("already
holds a next"): the scheduled rotation creates one `KEY_PREPUBLISH_DAYS`
before each switch. Let that key become active, then create the pair, which
then waits the next whole period.

From the moment the `next` pair is published, the realm's JWKS lists an `AKP`
key, and a guard with `pqc` unset requires the post-quantum half: it refuses
the Ed25519-only tokens the server still issues. That fails closed, so it is a
loss of availability, not of security. Before you run the command, set `pqc`
on each resource server's guard to `'accept'`, the migration window of
[What verifiers must do](#what-verifiers-must-do), and set it to `'required'`
once every node runs with hybrid signing on.

To see each realm's active and waiting token keys, query the database as the
signer's user where each role has a user of its own (only it reads
`realm_keys`), or as the deployment's one user
([Database users](/operate/topology/#database-users)):

```sql
SELECT r.name AS realm, k.algorithm, k.kid, k.status, k.pair_id
FROM realm_keys k JOIN realms r ON r.id = k.realm_id
WHERE k.purpose = 'token_signing' AND k.status IN ('active', 'next')
ORDER BY r.name, k.status, k.algorithm;
```

A realm is ready when its `active` rows hold one `EdDSA` key and one
`ML-DSA-65` key with the same `pair_id`. An RS256 key, which signs ID tokens,
stays outside any pair.

**A pair imported at boot (default realm only, no overlap).** Set
`JWT_PRIVATE_KEY` to a new Ed25519 key and `JWT_MLDSA_PRIVATE_KEY` to a new
ML-DSA-65 seed ([Keys](/operate/keys/#ml-dsa-65-seed--only-with-hybrid-signing)
gives the commands), with the two settings, and restart. The boot step stores
the pair and
[replaces](/operate/keys/#replacing-a-signing-key) the realm's active Ed25519
key: the old key leaves the JWKS at once, with no retention, so every token it
signed stops verifying, at the server and at every verifier. Users sign in
again, and clients without a refresh token ask for a new token. This works for
the default realm alone: a key variable is only read by its boot step. Remove
both variables once the store holds the pair.

If a realm hits the refusal after the switch, turn hybrid signing off again
(that realm issues classical tokens again at once) and prepare it as above.

## What verifiers must do

On `@qauth-labs/resource-guard`, the `pqc` option is the resource server's
policy ([PQC Verifier Guide §5](/operate/pqc-verifier-guide/#5-verifying-with-resource-guard)).

- **`'required'` is the target.** The guard verifies the ML-DSA-65 signature of
  every token, and refuses a token signed with Ed25519 alone. Left unset, `pqc`
  follows the issuer: `'required'` while the realm's JWKS publishes an `AKP`
  key, `'off'` while it publishes none. Set `'required'` explicitly once
  hybrid signing is on, so the policy does not depend on what the JWKS lists.
- **What `'required'` does not cover.** The guard fetches the JWKS, and calls
  introspection, over ordinary HTTPS. Whoever can break the TLS certificate in
  front of the issuer, an ECDSA or RSA certificate today, can serve another
  `AKP` key and answer the introspection calls, and every token they forge
  then passes `'required'` too. The guard takes no pinned key yet. Where that
  attacker matters, keep the guard's path to the issuer on a network such an
  attacker cannot reach, and see the
  [PQC Verifier Guide](/operate/pqc-verifier-guide/#if-you-want-to-validate-the-post-quantum-signature)
  on getting the key over a post-quantum channel.
- **`'accept'` is a downgrade, not a safe middle.** It accepts a token whose
  header asserts no post-quantum signature on its Ed25519 signature alone.
  Whoever can forge Ed25519 writes such a header and is accepted, so a guard
  in `'accept'` mode has Ed25519 security only, against every token. It exists
  for a bounded migration window: from the moment the realm's JWKS first lists
  an `AKP` key while the server still issues Ed25519-only tokens, until every
  node of the server signs hybrid. From then on the server itself refuses
  every token issued before the switch, so a guard that stays in `'accept'`
  keeps only those tokens working, and pays for it with Ed25519 security for
  every token. Write down when the window ends, and set `'required'` then. The
  guard logs a warning at start while `pqc` is `'accept'`.
- **`'off'` checks Ed25519 alone**, as a classical verifier does.
- **The guard needs no credentials** to get the detached signature
  ([#1234](https://github.com/qauth-labs/qauth/issues/1234)). It takes it from
  the request's `PQC-Signature` header when the client sends one, from its
  cache, from introspection when it has `introspectionClient`, and otherwise
  from the reference endpoint, `GET /pqc/signature`, which the discovery
  documents name `pqc_signature_endpoint` while hybrid signing is on. A token
  the endpoint answers `404` for is refused as missing its signature; an
  endpoint that cannot be reached makes the guard throw an
  `IntrospectionError`, as an introspection outage does, which a Fastify host
  answers with `503`.

```ts
await app.register(resourceGuardPlugin, {
  resource: 'https://notes.example.com',
  authorizationServer: 'https://auth.example.com',
  pqc: 'required',
});
```

A verifier that is not the guard follows the checklist of the
[PQC Verifier Guide](/operate/pqc-verifier-guide/#if-you-want-to-validate-the-post-quantum-signature),
and needs a policy of its own: never infer from a token whether its
post-quantum half is required. ID tokens have no post-quantum half yet, so a
relying party checks their Ed25519 or RS256 signature alone.

## Sizing

Measured on 2026-12-05 by the size bench,
`apps/auth-server/src/app/token-size.bench.test.ts`
([#1194](https://github.com/qauth-labs/qauth/issues/1194); ADR-005 has the
table of 2026-12-04, taken before the store moved to the digest key, and the
ML-DSA-87 table of [#1198](https://github.com/qauth-labs/qauth/issues/1198)),
on a user token from the authorization code grant and an agent token with an
`act` chain of depth 2, for a realm whose pair has an ML-DSA-65 partner and
for one whose pair has an ML-DSA-87 partner:

| What                                                      | ML-DSA-65 | ML-DSA-87 |
| --------------------------------------------------------- | --------- | --------- |
| User access token (the bearer JWS)                        | 1007      | 1007      |
| Agent access token, `act` chain of depth 2                | 970       | 970       |
| Detached signature, raw                                   | 3309      | 4627      |
| Detached signature, base64url                             | 4412      | 6170      |
| Store entry per live access token                         | 4575      | 6333      |
| Store entries for 10 000 live access tokens               | 43.6 MiB  | 60.4 MiB  |
| Store entries for 100 000 live access tokens              | 436.3 MiB | 604.0 MiB |
| Introspection response, user token, with `pqc_signature`  | 4747      | 6505      |
| Introspection response, agent token, with `pqc_signature` | 4728      | 6486      |
| Reference endpoint answer (`GET /pqc/signature`)          | 4454      | 6212      |
| Realm JWKS, one active hybrid pair                        | 2876      | 3729      |
| Realm JWKS, one active and one retired hybrid pair        | 5742      | 7448      |

**Redis.** Each live hybrid access token keeps one entry,
`pqc-signature:<digest>`, until the token expires. The number of live tokens
is the rate at which the server issues access tokens times their lifetime: 10
tokens a second with the default 900 seconds is 9000 live tokens, about 39
MiB, or 54 MiB with an ML-DSA-87 partner. A `development` client's tokens live 28800 seconds by default, 32 times as
long. The memory above is for the entries alone: Redis adds its own overhead
per key and rounds each allocation up. Size Redis with `MEMORY USAGE` on a
sample `pqc-signature:*` key of your own instance, and alert on its memory use.

Run Redis with `maxmemory-policy noeviction`, as
[Observability](/operate/observability/#per-account-failure-ladder) already
asks. A full Redis then refuses the write, and the token request fails. An
evicting policy would drop signatures instead, and every token whose signature
is dropped is refused at the server's own checks before it expires. Both fail
closed; `noeviction` shows the shortage at once, at issuance.

**JWKS.** Each hybrid pair adds about 2.9 KB to the realm JWKS: the ML-DSA-65
public key is 1952 bytes, 2603 base64url characters. The JWKS holds two pairs,
5742 bytes, from the day a rotation publishes the `next` pair until the old
pair's retention ends: 21 days of every 90 with the defaults
(`KEY_PREPUBLISH_DAYS` and `KEY_RETIRED_RETENTION_DAYS`). The bench's realm has
no RS256 key; a realm that has one, as a fresh realm does, publishes about 450
bytes more. Check that every verifier's JWKS client takes a set of that size.

**Introspection responses.** A response that carries the signature is about
4.7 KB, almost all of it the signature. It travels in a response body, which
no header or cookie ceiling limits. The bearer token stays about 1 KB in every
header, cookie and URL.

## A set with an SLH-DSA key

Two modes add the hash-based signature
([#1248](https://github.com/qauth-labs/qauth/issues/1248)):
`ecdsa-p384+ml-dsa-87+slh-dsa-sha2-128f` and
`ecdsa-p384+ml-dsa-65+slh-dsa-sha2-128f`. Neither is a default. With hybrid
signing on and one of them in `SIGNING_ALGORITHM_MODE`, every new hybrid key
set has three keys under one `pair_id`: the P-384 key, the ML-DSA key and an
SLH-DSA-SHA2-128f key
([FIPS 205](https://csrc.nist.gov/pubs/fips/205/final)). The three are
published, activated, rotated and retired together, and an SLH-DSA key is never
added to a set that exists. A realm whose active set has no SLH-DSA key while
the mode names one stops the boot with `HYBRID_PAIR_INCOMPLETE`, as a set
without its ML-DSA key does. A fresh deployment, and a realm created under such
a mode, gets a set of three at once. An existing realm moves at a rotation:
while the server still runs on its previous mode, create the next set with
`keys:create --purpose=token_signing --status=next` run under the new mode, let
the rotation activate it, then switch the server to the new mode. Moving every
realm this way is planned, in
[#1195](https://github.com/qauth-labs/qauth/issues/1195).

What changes for such a realm:

- **Its tokens carry `pqc_ver` `urn:qauth:jws:parallel-hybrid:v1-rc.1`** and
  name the SLH-DSA key in `pqc_hbs_alg` and `pqc_hbs_kid`. The bearer token
  grows by about 80 bytes.
- **The JWKS publishes the SLH-DSA key** as an `AKP` entry with `alg`
  `SLH-DSA-SHA2-128f`. Discovery's `pqc_ver_values_supported` lists
  `v1-rc.1` beside `v1-rc.0`.
- **Introspection and the reference endpoint answer `pqc_hbs_signature` and
  `pqc_hbs_alg`** beside `pqc_signature` and `pqc_alg`: about 29 KB an answer
  with an ML-DSA-87 partner. No request header and no token response member
  carries the hash-based signature: at 22784 characters it is over the header
  limits of nginx, Apache and Node.js.
- **The server's own check requires it.** It finds the token's key set from
  the token's `kid`, and refuses a token of a set with an SLH-DSA key whose
  stored hash-based signature is missing or does not verify.

A set keeps signing with its SLH-DSA key until a rotation replaces it, even
after the mode drops the suffix: a rollback does not strip the signature from
the tokens of a realm that has one.

**The signing pool.** An SLH-DSA-SHA2-128f signature takes about 25 ms of one
core, so the `signer` role makes them on a pool of worker threads, off the
event loop and off libuv's thread pool. `PQC_HBS_SIGNING_THREADS` sets its
size: by default the available parallelism minus one, at least 1. Each thread
makes about 40 signatures a second on a free core; the size bench measured 21
to 27 a thread on a loaded shared host
([ADR-005](/reference/records/adr/005-pqc-hybrid-signing/), the #1248
amendment). One hybrid access token is one SLH-DSA signature, so a `signer`
node that issues 50 tokens a second at its peak needs 2 threads, with room. The
ML-DSA and classical signatures of each token are still made on the event
loop: through the pool, the bench issued about half as many tokens a second as
the pool made signatures.

Each realm queues at most 32 signatures per thread, and the realms' queues are
served in turn, so one busy realm does not starve another. With a realm's
queue full, the token request is refused at once: `503` with `Retry-After: 1`
and `temporarily_unavailable`, and no token is issued without the signature its
set makes. A signature that waits more than 1 second for a thread, as it may
when many realms are busy at once, is refused the same way, so a split `api`
node gets the `503` back before its 2-second signer call timeout counts the call
as an outage. The `signer` node logs an `error` with the event
`pqc_hbs_signing_queue_full`, at most once a realm every 10 seconds, with the
realm, the queue, whether the wait ran out (`expired`) and the refusals since
the last line: alert on it, and raise
`PQC_HBS_SIGNING_THREADS` or add `signer` nodes. A split `api` node passes the
same `503` on. At shutdown the pool refuses new signatures and finishes the
queued ones before the process exits.

**Redis.** An entry of such a token keeps both signatures, base64url, in one
JSON value under its digest: about 29 KB with an ML-DSA-87 partner, 27 KB with
an ML-DSA-65 one, against 6.3 KB and 4.5 KB without the hash-based signature.
The 9000 live tokens of the example above take about 250 MiB. Size Redis as
[Sizing](#sizing) says, with `MEMORY USAGE` on a sample key of a realm that
signs with three keys.

## Introspection load

A guard with `introspectionClient` gets the detached signature from
introspection; one without gets it from the reference endpoint, which needs no
credentials and costs the server one Redis read under its per-address rate
limit, and a client that sends the `PQC-Signature` header spares both. So
every hybrid verification at a guard with credentials is an introspection
call, or a cached one:

- **In `jwt` mode**, a guard introspects a token once, the first time it sees
  it, and keeps the signature until the token expires, up to 1,000 tokens per
  guard process. A guard process that sees more distinct live tokens than that
  introspects some of them again.
- **In `introspection` mode**, a guard introspects on every request, as it did
  before hybrid signing.

The numbers to plan for:

- **Calls.** In `jwt` mode, the introspection rate is the number of distinct
  live tokens each guard process sees, divided by the token lifetime, summed
  over the guard processes. With 900-second tokens, a guard process that sees
  450 distinct tokens makes about one call every two seconds.
- **The rate limit.** `/oauth/introspect` allows `INTROSPECT_RATE_LIMIT`
  calls per `INTROSPECT_RATE_WINDOW` seconds, 30 per 60 by default, for each
  realm and client address, not for each client. Every resource server behind
  one outbound address shares it. At the default, the resource servers behind
  one address can verify about 450 distinct 900-second tokens before they meet
  the limit, which refuses the excess with `429`. That holds only while their
  first sightings spread evenly: the limit counts calls in each window, so 31
  new tokens within one minute meet it. Raise it to the peak of new tokens per
  window, with headroom.
- **Latency.** An introspection call answers no sooner than 300 milliseconds,
  a floor the server keeps against timing attacks. In `jwt` mode that delays
  the first request with each new token; in `introspection` mode, every
  request.
- **Work on the server.** Each call authenticates the resource server's
  client. A client secret is an Argon2id check, the largest cost of the call,
  and `qauth_client_secret_checks_shed_total` counts the checks refused with
  `503` when too many wait (`PASSWORD_HASH_QUEUE_LIMIT`). Then the call
  verifies the token's Ed25519 signature, reads the stored signature from
  Redis, verifies it, and reads it once more to hand it out: about 4.5 KB read
  from Redis twice and 4.7 KB sent per call.

The server's own checks (userinfo, the APIs, revocation, logout and token
exchange) read the store once per request, and make no introspection call.

## Rotation and retirement

### The scheduled rotation

The [scheduled rotation](/operate/keys/#the-scheduled-rotation) treats a pair
as one key. Both keys are created together as `next` keys
(`urn:qauth:event:key.next_created:v1-rc.0`), published 7 days ahead, and
switched together in one transaction
(`urn:qauth:event:key.rotated:v1-rc.0`), so the JWKS never shows half a pair.
While hybrid signing is on, the rotation refuses to switch to a `next`
Ed25519 key with no ML-DSA-65 partner (`SPLIT_HYBRID_PAIR`).

### The retired-key window

After the switch, the old pair is `retired`: both keys stay in the JWKS and
keep verifying the tokens they signed for the retention,
`KEY_RETIRED_RETENTION_DAYS` (14 days by default, never less than a day, the
longest an access token lives). Then both leave the JWKS. During the window
the JWKS holds two pairs ([Sizing](#sizing)), and a hybrid token signed before
the switch verifies with the retired ML-DSA-65 key its `pqc_kid` names.

### Adding a pair ahead of the schedule

`auth-server:keys:create --purpose=token_signing --status=next` under the two
settings creates a `next` pair at once, as in
[A deployment that already has realms](#a-deployment-that-already-has-realms).
The scheduled rotation still switches to it only once the active pair has
served its period. A manual rotation that switches sooner ships in the key
library, with no command or admin API route yet
([Manual rotation](/operate/keys/#manual-rotation)).

### Emergency retirement

A pair that may be compromised is retired at once, without the overlap
([Emergency retirement](/operate/keys/#emergency-retirement)). Run the command
on a host that holds the KEK, with the server's environment, the two settings
included:

```bash
pnpm nx run auth-server:keys:retire --kid=<the Ed25519 key's kid> --realm=<realm> --yes
```

- The ML-DSA-65 partner goes with the Ed25519 key: both are marked
  `compromised`, leave the JWKS, and go on the realm's denylist.
- A new pair signs at once, with no pre-publication. The command creates a
  pair only when it runs with hybrid signing on. Run without the two settings
  while the server has hybrid signing on, it creates a lone Ed25519 key: the
  realm then cannot issue a token (`no complete hybrid pair`), and the default
  realm's next boot stops with `HYBRID_PAIR_INCOMPLETE`.
- Every refresh token family and browser session of the realm used since the
  pair may have signed is revoked or ended.
- `urn:qauth:event:key.emergency_retired:v1-rc.0`, a critical event, names each
  retired `kid`.
- QAuth's own servers refuse the pair's tokens within 10 seconds while Redis
  works. A guard refuses them once its JWKS cache expires, at most 5 minutes
  after its last fetch. The JWKS is served with
  `Cache-Control: public, max-age=300`, so a shared cache between the guard
  and the issuer can hand out the old set for up to 5 minutes more: count on
  about 10 minutes at a guard, and longer where a guard allows a longer
  `jwksCacheTtlMs`.

The new pair is not published ahead, so a guard meets its first tokens with a
`pqc_kid` it has not seen, and fetches the JWKS again for it, at most once a
minute.

## TLS in front of the server

Signing protects tokens from forgery. The traffic that carries them is
protected by the TLS key exchange, and traffic recorded today can be decrypted
once its key exchange breaks. QAuth offers the hybrid key exchange
X25519MLKEM768 first on every TLS connection it makes or accepts itself, and
requires it on its internal traffic
([#1188](https://github.com/qauth-labs/qauth/issues/1188)). The public and
admin listeners speak plain HTTP behind your TLS terminator, so the terminator
decides what browsers, clients and resource servers get.

Configure the terminator in front of the public listener, and the admin
listener's when it has its own, to offer X25519MLKEM768 first, as
[TLS Key Exchange](/operate/tls-key-exchange/#the-tls-terminator) shows for
nginx, HAProxy, Caddy, Traefik, Envoy and a managed load balancer. For nginx,
in the `http` block:

```nginx
ssl_ecdh_curve X25519MLKEM768/X25519:prime256v1:secp384r1;
```

Then check it from outside, from a machine with OpenSSL 3.5 or later:

```bash
openssl s_client -connect auth.example.com:443 -servername auth.example.com \
  -groups X25519MLKEM768 -brief </dev/null
```

It prints `Negotiated TLS1.3 group: X25519MLKEM768`, or fails the handshake
when the terminator does not offer it. Run it against the admin API's address
too, and once with `-groups X25519` to see that classical clients still
connect. A resource server's JWKS fetch and its introspection calls cross the
same terminator: an attacker who can break a classical key exchange or a
classical certificate there can read the detached signatures and swap the
`AKP` key, which is why the PQC Verifier Guide asks verifiers to get the key
over a post-quantum channel.

## Turning it off

Turning hybrid signing off is a change of the same two settings, in the
reverse order of turning it on.

1. **The resource servers first.** The realm's ML-DSA-65 key stays in the JWKS
   after the switch: it leaves only when a rotation retires the pair and the
   retention ends, up to the rotation period and the retention later. A guard
   with `pqc` unset or `'required'` refuses every Ed25519-only token while the
   JWKS lists it. Set `pqc` to `'accept'` on each guard before you turn
   hybrid signing off: it keeps checking the post-quantum half of the hybrid
   tokens still in flight, and accepts the Ed25519-only tokens that follow.
   From then on the resource servers have Ed25519 security only, which is what
   turning hybrid signing off means.
2. **Then the server.** Set `HYBRID_SIGNING_ENABLED=false` on every node, at
   once or with `CONFIG_DIGEST_ROLLOUT=true` for the rollout. In a split
   deployment, change the other roles before the `signer` nodes.
   `SIGNING_ALGORITHM_MODE` may stay `ed25519+ml-dsa-65`, or go back to
   `ed25519`: either way the stored ML-DSA-65 keys stay published and
   verifying until the rotation retires them.

What happens to what was already issued:

- **New access tokens** are signed with the Ed25519 key of the realm's pair
  alone, and carry no `pqc_*` header member.
- **Hybrid tokens already issued** keep working until they expire. The server
  checks them under Ed25519 alone; their header still asserts the post-quantum
  half, so a guard in any mode but `'off'` still verifies it.
- **Their stored signatures** stay in Redis until each token expires, and
  introspection and the reference endpoint still hand them out: they are read
  whatever the switch says. Once the longest access token lifetime of any
  realm has passed since the switch, the store is empty. A realm's policy may
  set that lifetime above the defaults
  ([Realm Policies](/reference/realm-policies/#tokens)).
- **The pair stays active.** The scheduled rotation's next key is an Ed25519
  key alone; at that switch the ML-DSA-65 key is retired with its partner, and
  it leaves the JWKS when the retention ends. Until then, turning hybrid
  signing on again needs no new key.

An Ed25519 key imported with `JWT_PRIVATE_KEY` while hybrid signing is off also
retires the pair at once, both keys with no retention, and every token they
signed stops verifying. Prefer the rotation.

## Logs and events to watch

The server logs JSON lines, named here by their message. Events reach you
through the routes the [Events](/reference/events/) page describes.

### The signature store is down

- **The line:** `the ML-DSA-65 signature store cannot be read: tokens of this
  server are refused until it answers`, at `error`, whose `event` member is
  `pqc_signature_store_unavailable`. Alert on it.
- **What clients see:** introspection answers `active: false`, and records
  `urn:qauth:event:token.introspection_failed:v1-rc.0` with the reason
  `pqc_signature_unavailable`. Every other route that checks one of the
  server's tokens (userinfo, the APIs, revocation, logout and token exchange)
  answers `503` with `Retry-After: 5`. The reference endpoint answers `503`.
- **What it means:** every token of the server is refused until Redis answers.
  The server never falls back to Ed25519 alone. `GET /ready` fails its `redis`
  check on the `web`, `api` and `admin` roles
  ([Health and readiness](/operate/observability/#health-and-readiness)).
- **Writes:** while the store cannot be written, token requests fail with
  `server_error` once the Redis client gives up, and the `Error occurred` line
  carries the Redis error. No token is issued without its stored signature.

### A token's ML-DSA-65 half is refused

- **At the server:** introspection answers `active: false` and records
  `urn:qauth:event:token.introspection_failed:v1-rc.0` with the reason
  `token_invalid`; userinfo and the APIs answer `401`. A missing stored
  signature, a signature that does not verify and a token signed with Ed25519
  alone are refused alike, and the reason does not tell them apart.
- **At a guard:** `401` `invalid_token`, whose `error_description` says why:
  `token carries no post-quantum signature, which this resource requires`,
  `post-quantum signature unavailable`, `no matching post-quantum key` or
  `post-quantum signature verification failed`.
- **Reading a rise:** right after the switch, it is the tokens issued before
  it, for the longest access token lifetime. Later, with Redis well, it is a
  forged or altered token, or store entries that were lost.

### The ML-DSA-65 backend

- **At boot,** each process logs `ML-DSA-65 backend: native`, with
  `mlDsaBackend: native`, the binding's file, its `sha256` and
  `integrity: verified`, or `ML-DSA-65 backend: typescript` when no native
  binding is installed. The published image ships the native binding
  ([Images](/operate/images/#the-native-ml-dsa-65-binding)), so expect
  `native` there.
- **A node that signs ML-DSA-65 without the native binding,** one that holds
  the `signer` role while `SIGNING_ALGORITHM_MODE` enables ML-DSA-65, stops
  the boot with `MlDsaBackendBootError`, naming `ML_DSA_BACKEND=typescript`.
  Run the published image, or build the binding for the host. Setting
  `ML_DSA_BACKEND=typescript` lets the node start and sign with
  `@noble/post-quantum` instead. That is the weaker choice: the library has
  not been independently audited and does not claim constant-time execution,
  and signing handles the private key. The node then logs a warning at every
  boot. Where the binding loads, it signs whichever value is set. A node that
  only verifies, without the `signer` role, keeps the TypeScript backend where
  no binding is installed. The commands that make a key, `keys:create`,
  `keys:retire` and break-glass `retire-key`, choose the backend the same way:
  run them where the binding is, or with the same `ML_DSA_BACKEND`.
- **A binding that is present but fails its checksum, or does not load,**
  stops the boot with `MlDsaBackendBootError`, whatever `ML_DSA_BACKEND` says.
  Restore the image.

### Keys

- **Half a pair:** the default realm's boot stops with
  `HYBRID_PAIR_INCOMPLETE`; another realm's token requests fail with
  `no complete hybrid pair` in the `Error occurred` line
  ([A deployment that already has realms](#a-deployment-that-already-has-realms)).
- **At boot:** `realm keys ready` names each key the boot step imported or
  created.
- **The rotation:** `urn:qauth:event:key.next_created:v1-rc.0` when a `next`
  pair is created, and `urn:qauth:event:key.rotated:v1-rc.0`, with both keys of
  the pair under `activated`, at the switch.
- **An emergency retirement:** `urn:qauth:event:key.emergency_retired:v1-rc.0`,
  critical, names each retired `kid`.

### TLS

At boot, each process logs `TLS key exchange: hybrid post-quantum
X25519MLKEM768`, with the OpenSSL version and the groups of each kind of
connection ([TLS Key Exchange](/operate/tls-key-exchange/#at-boot)).

### Metrics

No metric counts hybrid verifications yet. `qauth_client_secret_checks_shed_total`
counts the introspection calls, among other secret checks, refused under load.
`qauth_ml_dsa_backend_info` names each node's ML-DSA-65 backend, and
`qauth_ml_dsa_signatures_total` counts the signatures it made, by `backend`: on
nodes that sign natively, only `native` rises
([Observability](/operate/observability/#metrics-get-internalmetrics)).

## See also

- [PQC Verifier Guide](/operate/pqc-verifier-guide/): what resource servers and
  other verifiers do.
- [Keys](/operate/keys/): the key store, the boot step, rotation and emergency
  retirement.
- [TLS Key Exchange](/operate/tls-key-exchange/): the hybrid key exchange on
  every connection.
- [ADR-005](/reference/records/adr/005-pqc-hybrid-signing/): the design, and
  the measured sizes.
- [Security gate review](/reference/records/security/005-pqc-hybrid-signing-review/):
  the pre-default-on checklist; this page is its item 11.
