---
title: PQC Operator Runbook
description: How an operator runs hybrid post-quantum signing, on by default, and turns it off — the two settings, how each realm moves to its key set, the resource servers' policy, the Redis, JWKS and introspection sizes to plan for, rotation and emergency retirement of a hybrid set, the TLS terminator, and the logs and events to watch.
sidebar:
  order: 6
lastVerified: '2026-12-30'
---

This page is for the operator of the QAuth server: what hybrid post-quantum
signing does, how each realm moves to it, and how to turn it off. The people
who run resource servers have the
[PQC Verifier Guide](/operate/pqc-verifier-guide/); this page says where they
have to act, and when.

Hybrid signing is on by default since 0.2.11
([#1195](https://github.com/qauth-labs/qauth/issues/1195)). A realm's token
keys are a set of three under one `pair_id`: an ECDSA P-384 key, an ML-DSA-87
key and an SLH-DSA-SHA2-128f key, as the 2026-12-05 amendments to
[ADR-005](/reference/records/adr/005-pqc-hybrid-signing/) and
[ADR-022](/reference/records/adr/022-pqc-signature-delivery/) decide. A realm
that holds a key of an earlier release, an Ed25519 key alone or an Ed25519 and
ML-DSA-65 pair, moves to that set once
([A deployment that already has realms](#a-deployment-that-already-has-realms)).
Some sections below still give the numbers of an ML-DSA-65 or ML-DSA-87 pair
without the hash-based key: such a pair keeps verifying until it retires, and a
mode without `+slh-dsa-sha2-128f` still makes one.
[A set with an SLH-DSA key](#a-set-with-an-slh-dsa-key) covers the hash-based
third key.

## What hybrid signing changes

- **Each realm's token key is a set**: a P-384 key, an ML-DSA-87 key
  ([FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)) and an
  SLH-DSA-SHA2-128f key ([FIPS 205](https://csrc.nist.gov/pubs/fips/205/final)).
  Every access token is signed with all three. The token stays an ordinary
  `ES384` JWS of about 1 KB. Its signed header names the construction
  (`pqc_ver`), the ML-DSA algorithm and key (`pqc_alg`, `pqc_kid`) and the
  hash-based ones (`pqc_hbs_alg`, `pqc_hbs_kid`). The two post-quantum
  signatures, 4627 and 17088 bytes, travel apart from the token.
- **The server keeps those signatures in Redis** for as long as the token lives,
  and hands them out by introspection and by the reference endpoint
  `GET /pqc/signature`.
- **The server checks every signature of its own access tokens** wherever it
  checks one: introspection, revocation, logout, token exchange, userinfo, the
  admin API and every other API it guards. It requires what the set of the
  token's key makes: a token of a set with no valid stored signature is
  refused. A token whose key belongs to no set, as a realm's old key does
  until the realm moves, has no post-quantum signature to check, and is
  accepted on its classical one.
- **The realm JWKS publishes the ML-DSA and SLH-DSA public keys** as `AKP`
  entries beside the P-384 key, and marks every classical token key with
  `pqc_algs`: the post-quantum algorithms of its set
  (`["ML-DSA-87", "SLH-DSA-SHA2-128f"]`), or `[]` for a key outside any set.
- **Every other token is hybrid too**
  ([#1235](https://github.com/qauth-labs/qauth/issues/1235),
  [ADR-022](/reference/records/adr/022-pqc-signature-delivery/) §5): ID
  tokens, RS256 ones included, back-channel logout tokens, ID-JAG assertions
  and Security Event Tokens. The RS256 token key and the event key each lead
  a key set of their own; the event key's set is published in
  `/ssf/jwks.json`, never in the realm JWKS. Each token's signatures go
  beside it where a body carries it (`id_token_pqc_signature`,
  `logout_token_pqc_signature`) and to the reference endpoint.

A hybrid signature protects a token only where the verifier checks the
post-quantum signatures. A verifier that ignores `pqc_alg` checks the classical
signature alone, and gets classical security only: whoever can forge ECDSA
P-384, or Ed25519 for an older key, can forge the token for it. And it protects
a token only as far as the verifier's copy of the post-quantum keys can be
trusted: a key fetched over TLS with a classical certificate can be swapped by
whoever breaks that certificate
([What verifiers must do](#what-verifiers-must-do)).

## Before you upgrade

1. Redis has room for the signatures, and runs with
   `maxmemory-policy noeviction` ([Sizing](#sizing)).
2. Every resource server runs a release of `@qauth-labs/resource-guard`, or a
   verifier of its own, that verifies ES384, ML-DSA-87 and SLH-DSA-SHA2-128f
   and reads `pqc_algs`, and the server can take the introspection calls that
   costs ([What verifiers must do](#what-verifiers-must-do),
   [Introspection load](#introspection-load)). A host that sets
   `allowedAlgorithms` adds `ES384`.
3. The TLS terminator in front of the public and admin listeners offers
   X25519MLKEM768 ([TLS](#tls-in-front-of-the-server)).
4. Every node that holds the `signer` role runs with the native ML-DSA-65
   binding, as the published image does: without it, such a node refuses to
   start ([The ML-DSA-65 backend](#the-ml-dsa-65-backend)). The binding signs
   ML-DSA-87 too. The boot log says which backend signs.
5. No `JWT_PRIVATE_KEY` holds a realm's lone classical key: with hybrid signing
   on, such a variable stops the boot
   ([A deployment that already has realms](#a-deployment-that-already-has-realms)).

## Hybrid signing by default

### The two settings

```bash
# The defaults: neither needs to be set.
HYBRID_SIGNING_ENABLED=true
SIGNING_ALGORITHM_MODE=ecdsa-p384+ml-dsa-87+slh-dsa-sha2-128f
```

- `HYBRID_SIGNING_ENABLED` turns hybrid signing on. Its default is `true` since
  0.2.11; it was `false` before.
- `SIGNING_ALGORITHM_MODE` names the signature algorithms the deployment may
  use, and the ones a realm's new keys get. Unset, it follows the switch:
  `ecdsa-p384+ml-dsa-87+slh-dsa-sha2-128f` with hybrid signing on,
  `ecdsa-p384` with it off. A hybrid mode without `+slh-dsa-sha2-128f`, such
  as `ecdsa-p384+ml-dsa-87`, boots with a warning that points to ADR-022: its
  tokens carry no hash-based signature.
- Hybrid signing on with a mode that names no ML-DSA set stops the boot.
  `ed25519` and `ed25519+ml-dsa-65`, the values of before, boot with a warning
  that points to ADR-005, and are read as `ecdsa-p384` and the default hybrid
  mode: no realm gets an Ed25519 key any more. So
  `SIGNING_ALGORITHM_MODE=ed25519` with `HYBRID_SIGNING_ENABLED` unset stops
  the boot. Remove the mode to take the default, or set
  `HYBRID_SIGNING_ENABLED=false`.

Give both settings the same value on every node. Each is a
[setting every node shares](/operate/service-roles/#settings-every-node-shares):
a node of the same release whose value differs refuses to boot. Restart every
node at once when you change one. A rolling restart needs
`CONFIG_DIGEST_ROLLOUT=true` on the nodes that start with the new values,
removed once every node runs them. During such a rollout, a node with hybrid
signing on refuses the classical tokens that a node with it off signs with a
key of a set, and a node with it off checks every token, hybrid ones included,
on its classical signature alone: until the last node switches, the deployment
has classical security only. Keep the rollout short.

In a deployment that splits the [service roles](/operate/service-roles/),
start the `signer` nodes with the new values first. A signer with hybrid signing
off refuses every hybrid signature (`HYBRID_SIGNING_DISABLED`), and a signer
with it on still signs a classical token alone for a node that asks for that.

Hybrid signing does not refuse the tokens a key outside any set signed before
it: such a key makes no post-quantum signature, and the server accepts its
tokens on their classical signature. It does refuse the classical tokens a key
of a set signed while hybrid signing was off, as on a deployment that turns it
off and on again: introspection answers `active: false`, and userinfo and the
APIs answer `401`. A client with a refresh token gets a new token; a machine
client asks for a new one. Turn it back on at a quiet hour.

### A fresh deployment

On a fresh deployment, set no key variable. The
[key boot step](/operate/keys/#the-key-boot-step) runs for the default realm,
on every process that holds the signer, and creates:

| Purpose         | Keys                                                           | Published at             |
| --------------- | -------------------------------------------------------------- | ------------------------ |
| `token_signing` | a P-384, an ML-DSA-87 and an SLH-DSA-SHA2-128f key, as one set | `/.well-known/jwks.json` |
| `token_signing` | an RS256 key, which signs ID tokens                            | `/.well-known/jwks.json` |
| `event_signing` | a P-384 key                                                    | `/ssf/jwks.json`         |
| `cookie_hmac`   | an HS256 key                                                   | never                    |
| `data_at_rest`  | an A256GCM key                                                 | never                    |

It logs `realm keys ready`, naming each key by purpose, algorithm and `kid`.
Only `token_signing` has post-quantum keys.

The boot step runs for the default realm only. Another realm gets its token
keys from [`auth-server:keys:create`](/operate/keys/#adding-a-key-auth-serverkeyscreate),
run with the server's environment, and, where the roles have database users of
their own, with `DATABASE_URL` set to the tables' owner, since it records each
key in the audit log. Under the defaults, a `token_signing` key comes as the set
of three:

```bash
pnpm nx run auth-server:keys:create --realm=<realm> --purpose=token_signing
```

For an ML-DSA-65 key in place of the ML-DSA-87 one, add
`--companion=ML-DSA-65`. A realm that has a set changes it by a new one: create
it with `--status=next`, and the scheduled rotation switches to the whole set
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
# The JWKS lists two AKP keys, ML-DSA-87 and SLH-DSA-SHA2-128f, beside the EC
# key, whose pqc_algs names them.
curl -s https://auth.example.com/.well-known/jwks.json | jq '[.keys[] | {kty, alg, kid, pqc_algs}]'

# A token from a machine client of the realm (client_secret_basic here).
TOKEN=$(printf 'user = "%s:%s"\n' "$CLIENT_ID" "$CLIENT_SECRET" \
  | curl -s -K - https://auth.example.com/oauth/token \
    -d grant_type=client_credentials -d scope="$SCOPE" \
  | jq -r .access_token)

# Its signed header: "alg": "ES384", with pqc_ver, pqc_alg, pqc_kid,
# pqc_hbs_alg and pqc_hbs_kid.
printf '%s' "$TOKEN" \
  | node -e 'const t = require("fs").readFileSync(0, "utf8");
      console.log(JSON.parse(Buffer.from(t.split(".")[0], "base64url")))'

# Introspected by the resource server's client: active, with the signature.
printf 'user = "%s:%s"\ndata = "token=%s"\n' "$RS_CLIENT_ID" "$RS_CLIENT_SECRET" "$TOKEN" \
  | curl -s -K - https://auth.example.com/oauth/introspect \
  | jq '{active, pqc_alg, signature_length: (.pqc_signature | length),
         pqc_hbs_alg, hbs_signature_length: (.pqc_hbs_signature | length)}'

# Through the resource server, whose guard requires the post-quantum signatures: 200.
printf 'header = "Authorization: Bearer %s"\n' "$TOKEN" \
  | curl -s -o /dev/null -w '%{http_code}\n' -K - "$RS_URL"
```

The introspection call prints `"active": true`, `"pqc_alg": "ML-DSA-87"` and a
signature 6170 characters long, and `"pqc_hbs_alg": "SLH-DSA-SHA2-128f"` with
a hash-based signature 22784 characters long. A realm whose set has an
ML-DSA-65 key prints `"pqc_alg": "ML-DSA-65"` and 4412 characters. The
resource server's client must be one the realm lets introspect the token, as
for any introspection: its audience includes the token's. The last call prints
`200`: the guard verified every signature, and the route's handler sees
`tokenClaims.pqcVerified` set to `true` on the request. A `401` names the
reason in its `WWW-Authenticate` header
([A token's post-quantum signature is refused](#a-tokens-post-quantum-signature-is-refused)).
The integration suite
`apps/auth-server/src/app/resource-guard-hybrid.integration.test.ts` checks the
same against a server booted this way: the realm JWKS lists the `AKP` keys, and
a guard in `pqc: 'required'` mode accepts the token endpoint's token, in both
of its validation modes.

A realm that is still waiting for its move signs classical tokens: the header
has no `pqc_*` member, introspection carries no signature, and a guard in
`pqc: 'required'` mode refuses the token. Run the check again once the realm
has switched.

### A deployment that already has realms

A realm that got its keys from an earlier release holds an Ed25519 token key
alone, or an Ed25519 and ML-DSA-65 pair. QAuth never pairs a new key with a key
that exists. Instead, each such realm moves to a new set once (#1195):

1. **The new set is planned.** The key boot step plans it for the default
   realm, and the hourly key rotation for every realm. The set, a P-384 key
   with an ML-DSA-87 and an SLH-DSA-SHA2-128f key under the default mode, is
   written as `next` and published at once. The boot logs a warning that names
   the new keys and the time they sign from ("the new keys are published now
   and sign from"): the end of `KEY_PREPUBLISH_DAYS`, 7 days by default. A
   realm that already has a `next` key waiting moves after that key's switch.
2. **The wait.** Until then the realm signs classical access tokens with its
   old key, `EdDSA`, with no post-quantum signature. The signer refuses a
   hybrid signature for a key with no set (`NO_HYBRID_SET`), and the token
   endpoint issues a classical token in its place. The server accepts these
   tokens, because their key belongs to no set; its JWKS marks that key with
   `"pqc_algs": []`, and a guard of the current release with `pqc` unset
   requires nothing more of its tokens. A realm that had an Ed25519 and
   ML-DSA-65 pair keeps signing hybrid tokens with it until the switch.
3. **The switch.** Once the wait has run, the
   [scheduled rotation](/operate/keys/#the-scheduled-rotation) switches the
   realm to the new set. The old keys retire like rotated keys, and the
   tokens they signed keep working. A pair stays published for the retention
   (`KEY_RETIRED_RETENTION_DAYS`, 14 days). An old key outside any set stays
   published only as long as the tokens it signed live, a day: its tokens
   carry no post-quantum signature, and whoever holds the key could mint
   them for as long as it is published.

A later boot plans nothing more. To end the wait at once, retire the old key
in an emergency (`keys.retire` in the admin API, or `auth-server:keys:retire`,
[#551](https://github.com/qauth-labs/qauth/issues/551)): the waiting set signs
from that moment ([Emergency retirement](#emergency-retirement)). With hybrid
signing off, a realm on Ed25519 moves the same way to a P-384 key alone.

**A key a variable holds is never moved.** The key store holds the key of
`JWT_PRIVATE_KEY` since 0.2, and QAuth moves a realm only from keys it holds
itself. With hybrid signing on, a `JWT_PRIVATE_KEY` that holds the realm's
lone Ed25519 or P-384 key stops the boot: the message says the key "has no
ML-DSA partner, and hybrid signing is on". Remove the variable, with
`JWT_PUBLIC_KEY`, and the realm moves to a set it generates; or set
`HYBRID_SIGNING_ENABLED=false`. A deployment that upgrades from 0.1 holds its
key in the variable alone, and the message then says so: boot once with
`HYBRID_SIGNING_ENABLED=false`, which imports the key, then remove the
variable. Removing it first would start the realm on new keys, and every token
the old key signed would stop verifying. A pair imported through `JWT_PRIVATE_KEY` and
`JWT_MLDSA_PRIVATE_KEY` is kept as it is, with a warning at every boot ("so
the realm keeps it"), until you remove both.

**A set without its classical key stops the boot.** With hybrid signing on, a
realm whose active post-quantum key has lost the classical key of its set
refuses to boot with `HYBRID_PAIR_INCOMPLETE`: the message says the realm
"holds an active post-quantum token key without the classical (EdDSA or ES384)
key of its set". A realm in that state that is not the default realm cannot
issue a token: its token requests fail with `server_error`, and the server's
`Error occurred` line names the realm's id and says
`no complete hybrid pair`. A lone classical key is no such case any more: it
is moved, or held, as above.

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

A realm waits for its move while its `next` rows hold the new set, and has
switched when its `active` rows hold one `ES384` key, one `ML-DSA-87` key and
one `SLH-DSA-SHA2-128f` key with the same `pair_id`. An RS256 key, which signs
ID tokens, stays outside any set.

## What verifiers must do

On `@qauth-labs/resource-guard`, the `pqc` option is the resource server's
policy ([PQC Verifier Guide §5](/operate/pqc-verifier-guide/#5-verifying-with-resource-guard)).

- **`'required'` is the target.** The guard verifies the post-quantum
  signatures of every token, and refuses a token signed with a classical key
  alone. It refuses the classical tokens a realm signs while it waits for its
  move: set it once every realm the guard trusts has switched, and the policy
  then no longer depends on what the JWKS lists.
- **Left unset, `pqc` follows the key that signed the token** (#1195). The
  guard reads `pqc_algs` from the JWKS entry of that key, matched by `kid` and
  `alg`. A non-empty list requires the ML-DSA signature, and the hash-based one
  too when it names an SLH-DSA algorithm; `[]` requires none, so the classical
  tokens of the wait pass, and a token of a set never passes without its
  signatures. Without the member, or with a malformed one, the guard keeps
  the rule of earlier releases: `'required'` while the realm's JWKS publishes
  an `AKP` key, `'off'` while it publishes none. A guard of an earlier release
  knows only that rule, and refuses the classical tokens of the wait from the
  moment the new set is published: update it before you upgrade the server.
  Leave `pqc` unset until the realm has switched.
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
  header asserts no post-quantum signature on its classical signature alone.
  Whoever can forge the classical algorithm writes such a header and is
  accepted, so a guard in `'accept'` mode has classical security only, against
  every token. The move needs no `'accept'`: a guard with `pqc` unset already
  accepts the classical tokens of the wait, and only those. The guard logs a
  warning at start while `pqc` is `'accept'`.
- **`'off'` checks the classical signature alone**, as a classical verifier
  does.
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
post-quantum signatures are required. It may read `pqc_algs` from the JWKS
entry of the token's key, as the guard does. ID tokens have no post-quantum
signature yet, so a relying party checks their classical signature (`ES384`,
`EdDSA` before a realm switches, or `RS256`) alone.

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
MiB, or 54 MiB with an ML-DSA-87 partner. With the default set, whose entries
also keep the hash-based signature, they take about 250 MiB: about 29 KB a
token, 278 MiB for 10 000 live tokens
([A set with an SLH-DSA key](#a-set-with-an-slh-dsa-key)). A `development` client's tokens live 28800 seconds by default, 32 times as
long. The memory above is for the entries alone: Redis adds its own overhead
per key and rounds each allocation up. Size Redis with `MEMORY USAGE` on a
sample `pqc-signature:*` key of your own instance, and alert on its memory use.

Every token the server signs keeps an entry
([#1235](https://github.com/qauth-labs/qauth/issues/1235)). A sign-in
issues an ID token beside its access token, and the ID token lives as long:
one sign-in keeps two entries, 9150 bytes with ML-DSA-65 partners (the
2026-12-08 measurement), about 58 KB with the default set. A back-channel
logout token keeps one until its `exp`, and each delivery attempt of a
Security Event Token one for 24 hours. Count the SETs your streams receive a
day in the sizing. A SET that waits for a
[poll](/operate/ssf-transmitter/#poll-for-events) keeps its signatures in
Postgres too, about 30 KB with the default set: a stream with 10,000 waiting
SETs, the most it may hold, takes about 300 MB.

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
bytes more. An SLH-DSA-SHA2-128f public key is 32 bytes, so the default set
adds little beyond its ML-DSA-87 key. Check that every verifier's JWKS client
takes a set of that size.

**Introspection responses.** A response that carries the signature is about
4.7 KB, almost all of it the signature. It travels in a response body, which
no header or cookie ceiling limits. The bearer token stays about 1 KB in every
header, cookie and URL.

## A set with an SLH-DSA key

Two modes add the hash-based signature
([#1248](https://github.com/qauth-labs/qauth/issues/1248)):
`ecdsa-p384+ml-dsa-87+slh-dsa-sha2-128f` and
`ecdsa-p384+ml-dsa-65+slh-dsa-sha2-128f`. The first is the default since
0.2.11 ([#1195](https://github.com/qauth-labs/qauth/issues/1195)). With hybrid
signing on and one of them in `SIGNING_ALGORITHM_MODE`, every new hybrid key
set has three keys under one `pair_id`: the P-384 key, the ML-DSA key and an
SLH-DSA-SHA2-128f key
([FIPS 205](https://csrc.nist.gov/pubs/fips/205/final)). The three are
published, activated, rotated and retired together, and an SLH-DSA key is never
added to a set that exists. A fresh deployment, and a realm created under such
a mode, gets a set of three at once. A realm whose active set has no SLH-DSA
key while the mode names one moves to a new set of three once, as
[A deployment that already has realms](#a-deployment-that-already-has-realms)
describes; until the switch it signs with its old pair.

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

A realm whose set has an SLH-DSA key keeps one, even after the mode drops the
suffix: every set the scheduled or a manual rotation makes for it has an
SLH-DSA key too. Changing the mode alone saves such a realm none of the costs
below. It decides only for a realm whose set has no SLH-DSA key, a new realm
included.

### Leaving the hash-based signature

To take a realm off it, make its next set by hand:

1. Set `SIGNING_ALGORITHM_MODE` to the mode without the suffix, such as
   `ecdsa-p384+ml-dsa-87`, on every process, and restart. The boot warns about
   it.
2. On a host that holds the KEK, create the next set, as the tables' owner where
   the roles have database users of their own. It gets no SLH-DSA key, because
   the mode names none:

   ```bash
   pnpm nx run auth-server:keys:create --realm=<realm> --purpose=token_signing --status=next --companion=ML-DSA-87
   ```

   The command is refused while a `next` key waits, as in the last days before
   a scheduled rotation: that set has an SLH-DSA key, so wait for its switch.

3. Do the same for each other set of the realm: add `--algorithm=RS256` for an
   RS256 key, and use `--purpose=event_signing` for the event key.

The [scheduled rotation](/operate/keys/#the-scheduled-rotation) switches to the
new set once the active key's period has run. Until then the realm's tokens
carry the hash-based signature. Later rotations make sets without it, for as
long as the mode has no suffix: a mode with the suffix moves the realm back to
a set of three.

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

Each realm queues at most 32 signatures per thread for each service role that
asks for them. The roles are served in turn, then each role's realms, so
neither a busy role nor a busy realm starves another. With its
queue full, the token request is refused at once: `503` with `Retry-After: 1`
and `temporarily_unavailable`, and no token is issued without the signature its
set makes. A signature that waits more than 1 second for a thread, as it may
when many realms are busy at once, is refused the same way, so a split `api`
node gets the `503` back before its 2-second signer call timeout counts the call
as an outage. The `signer` node logs an `error` with the event
`pqc_hbs_signing_queue_full`, at most once a realm and role every 10 seconds,
with the realm, the role (`caller`), the queue, whether the wait ran out (`expired`) and the refusals since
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
- **In `introspection` mode**, a guard introspects a token at most once per
  `introspectionCacheTtlMs` (60 seconds by default), and keeps the answer,
  signatures included, until then or the token's `exp`, whichever comes
  first, up to 1,000 tokens per guard process
  ([Token checks](/operate/token-checks/#the-introspection-budget)).

The numbers to plan for:

- **Calls.** In `jwt` mode, the introspection rate is the number of distinct
  live tokens each guard process sees, divided by the token lifetime, summed
  over the guard processes. With 900-second tokens, a guard process that sees
  450 distinct tokens makes about one call every two seconds.
- **The budget.** `/oauth/introspect` counts each resource server's calls
  against its own client's budget: `INTROSPECT_CLIENT_RATE_LIMIT` calls per
  `INTROSPECT_RATE_WINDOW` seconds, 600 per 60 by default, or the client's own
  `introspectionRateLimit` ([Clients](/operate/clients/#the-introspection-budget)).
  Resource servers behind one outbound address do not share it. At the
  default, a resource server in `jwt` mode can verify about 9,000 distinct
  900-second tokens before it meets its budget, which refuses the excess with
  `429`. That holds only while its first sightings spread evenly and one
  guard process makes them: the budget counts calls in each window, so 601
  new tokens within one minute meet it; every guard process that introspects
  as the client spends the same budget; and a process that sees more than
  1,000 live tokens asks again about those it dropped. Raise the client's
  budget to its peak of calls per window, summed over its guard processes,
  with headroom. Per address, the server counts only the calls whose client
  authentication fails (`INTROSPECT_RATE_LIMIT`, 30 per window).
- **Latency.** An introspection call answers no sooner than 300 milliseconds,
  a floor the server keeps against timing attacks. In `jwt` mode that delays
  the first request with each new token; in `introspection` mode, the first
  request with each token in each cache period.
- **Work on the server.** Each call authenticates the resource server's
  client. A client secret is an Argon2id check, the largest cost of the call,
  and `qauth_client_secret_checks_shed_total` counts the checks refused with
  `503` when too many wait (`PASSWORD_HASH_QUEUE_LIMIT`). Then the call
  verifies the token's classical signature, reads the stored signature from
  Redis, verifies it, and reads it once more to hand it out: about 4.5 KB read
  from Redis twice and 4.7 KB sent per call for an ML-DSA-65 pair; with the
  default set, whose answer carries the hash-based signature too, about 29 KB.

The server's own checks (userinfo, the APIs, revocation, logout and token
exchange) read the store once per request, and make no introspection call.

## Rotation and retirement

### The scheduled rotation

The [scheduled rotation](/operate/keys/#the-scheduled-rotation) treats a set
as one key. Its keys are created together as `next` keys
(`urn:qauth:event:key.next_created:v1-rc.0`), published 7 days ahead, and
switched together in one transaction
(`urn:qauth:event:key.rotated:v1-rc.0`), so the JWKS never shows part of a
set. While hybrid signing is on, the rotation refuses to switch to a `next`
classical key with no ML-DSA partner (`SPLIT_HYBRID_PAIR`). The hourly run also
plans a realm's move to the mode's set
([A deployment that already has realms](#a-deployment-that-already-has-realms)).
The realm's `event_signing` key does not move: an Ed25519 event key stays
Ed25519.

### The retired-key window

After the switch, the old set is `retired`: its keys stay in the JWKS and
keep verifying the tokens they signed for the retention,
`KEY_RETIRED_RETENTION_DAYS` (14 days by default, never less than a day, the
longest an access token lives). Then they leave the JWKS. During the window
the JWKS holds two sets ([Sizing](#sizing)), and a hybrid token signed before
the switch verifies with the retired keys its `pqc_kid` and `pqc_hbs_kid`
name.

### Adding a set ahead of the schedule

`auth-server:keys:create --purpose=token_signing --status=next`, run with the
server's environment (as [the tables' owner](/operate/keys/#adding-a-key-auth-serverkeyscreate)
where the roles have database users of their own), creates a `next` set at once. It refuses a realm that
already holds a `next` key ("already holds a next"), as a realm waiting for
its move does. The scheduled rotation still switches to it only once the
active set has served its period (`KEY_ROTATION_PERIOD_DAYS`, 90 days by
default). To switch sooner, do not create the set this way: start a rotation
from the admin console's keys page, or with `keys.rotate`, which creates a set
that signs once it has been published for `KEY_PREPUBLISH_DAYS`, however much
of the period is left ([Manual rotation](/operate/keys/#manual-rotation)). A
set that waits already keeps its own date, and a rotation changes nothing about
it.

### Emergency retirement

A set that may be compromised is retired at once, without the overlap
([Emergency retirement](/operate/keys/#emergency-retirement)), through the
admin API (`keys.retire`) or the command. Run the command on a host that holds
the KEK, with the server's environment, the two settings included:

```bash
pnpm nx run auth-server:keys:retire --kid=<the classical key's kid> --realm=<realm> --yes
```

- The post-quantum keys go with the classical key: all are marked
  `compromised`, leave the JWKS, and go on the realm's denylist.
- A new set signs at once, with no pre-publication. In a realm that waits for
  its move, the waiting set is that set: it signs from that moment, and the
  move ends there (#1195). Otherwise the command creates a set when it runs
  with hybrid signing on. Run with `HYBRID_SIGNING_ENABLED=false` while the
  server has hybrid signing on, it creates a lone P-384 key: the realm then
  signs classical tokens and moves to a set again, as above.
- Every refresh token family and browser session of the realm used since the
  set may have signed is revoked or ended.
- `urn:qauth:event:key.emergency_retired:v1-rc.0`, a critical event, names each
  retired `kid`.
- QAuth's own servers refuse the set's tokens within 10 seconds while Redis
  works. A guard refuses them once its JWKS cache expires, at most 5 minutes
  after its last fetch. The JWKS is served with
  `Cache-Control: public, max-age=300`, so a shared cache between the guard
  and the issuer can hand out the old set for up to 5 minutes more: count on
  about 10 minutes at a guard, and longer where a guard allows a longer
  `jwksCacheTtlMs`.

A new set made by the retirement is not published ahead, so a guard meets its first tokens with a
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

Hybrid signing is on by default; turning it off is an opt-out, and a
downgrade to classical security. It is a change of the same two settings,
resource servers first.

1. **The resource servers first.** The realm's post-quantum keys stay in the
   JWKS after the change: they leave only when a rotation retires the set and
   the retention ends, up to the rotation period and the retention later.
   Their classical key keeps its `pqc_algs`, so a guard with `pqc` unset or
   `'required'` refuses every classical token that key signs. Set `pqc` to
   `'accept'` on each guard before you turn hybrid signing off: it keeps
   checking the post-quantum signatures of the hybrid tokens still in flight,
   and accepts the classical tokens that follow. From then on the resource
   servers have classical security only, which is what turning hybrid signing
   off means.
2. **Then the server.** Set `HYBRID_SIGNING_ENABLED=false` on every node, at
   once or with `CONFIG_DIGEST_ROLLOUT=true` for the rollout. In a split
   deployment, change the other roles before the `signer` nodes. Leave
   `SIGNING_ALGORITHM_MODE` unset, and it follows the switch to `ecdsa-p384`;
   a hybrid mode may also stay. Either way the stored post-quantum keys stay
   published and verifying until the rotation retires them.

What happens to what was already issued:

- **New access tokens** are signed with the classical key of the realm's set
  alone, and carry no `pqc_*` header member.
- **Hybrid tokens already issued** keep working until they expire. The server
  checks them on their classical signature alone; their header still asserts
  the post-quantum signatures, so a guard in any mode but `'off'` still
  verifies them.
- **Their stored signatures** stay in Redis until each token expires, and
  introspection and the reference endpoint still hand them out: they are read
  whatever the switch says. Once the longest access token lifetime of any
  realm has passed since the switch, the store is empty. A realm's policy may
  set that lifetime above the defaults
  ([Realm Policies](/reference/realm-policies/#tokens)).
- **The set stays active.** The scheduled rotation's next key is a P-384 key
  alone; at that switch the post-quantum keys are retired with their classical
  key, and they leave the JWKS when the retention ends. Until then, turning
  hybrid signing on again needs no new key.
- **A realm still on Ed25519 moves anyway**, to a P-384 key alone, the same
  way as above: published as `next`, signing after `KEY_PREPUBLISH_DAYS`.

A classical key imported with `JWT_PRIVATE_KEY` while hybrid signing is off
also retires the set at once, every key with no retention, and every token they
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
  The server never falls back to the classical signature alone. `GET /ready` fails its `redis`
  check on the `web`, `api` and `admin` roles
  ([Health and readiness](/operate/observability/#health-and-readiness)).
- **Writes:** while the store cannot be written, token requests fail with
  `server_error` once the Redis client gives up, and the `Error occurred` line
  carries the Redis error. No token is issued without its stored signature.

### A token's post-quantum signature is refused

- **At the server:** introspection answers `active: false` and records
  `urn:qauth:event:token.introspection_failed:v1-rc.0` with the reason
  `token_invalid`; userinfo and the APIs answer `401`. A missing stored
  signature, a signature that does not verify and a classical token of a key
  that has a set are refused alike, and the reason does not tell them apart.
- **At a guard:** `401` `invalid_token`, whose `error_description` says why:
  `token carries no post-quantum signature, which this resource requires`,
  `post-quantum signature unavailable`, `no matching post-quantum key` or
  `post-quantum signature verification failed`.
- **Reading a rise:** right after hybrid signing is turned back on, it is the
  classical tokens a key of a set signed while it was off, for the longest
  access token lifetime. At a guard right after the upgrade, it is a guard of
  an earlier release, or one set to `'required'`, refusing the classical tokens
  of a realm that waits for its move. Later, with Redis well, it is a forged
  or altered token, or store entries that were lost.

### The ML-DSA-65 backend

- **At boot,** each process logs `ML-DSA-65 backend: native`, with
  `mlDsaBackend: native`, the binding's file, its `sha256` and
  `integrity: verified`, or `ML-DSA-65 backend: typescript` when no native
  binding is installed. The published image ships the native binding
  ([Images](/operate/images/#the-native-ml-dsa-65-binding)), so expect
  `native` there.
- **A node that signs ML-DSA-65 without the native binding,** one that holds
  the `signer` role while `SIGNING_ALGORITHM_MODE` enables ML-DSA-65, as every
  hybrid mode does, the default included, stops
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

- **A planned move:** a `warn` line that names the realm, its old key, the
  new keys and the time they sign from ("the new keys are published now and
  sign from"), once, at the boot or the rotation that plans it. Update the
  resource servers' guards before that time
  ([A deployment that already has realms](#a-deployment-that-already-has-realms)).
- **A held key:** a `warn` line at every boot while `JWT_PRIVATE_KEY` and
  `JWT_MLDSA_PRIVATE_KEY` hold the realm's pair ("so the realm keeps it"),
  saying what to remove. A `JWT_PRIVATE_KEY` that holds a lone classical key
  stops the boot instead, with hybrid signing on.
- **The mode:** a `warn` line at every boot for `ed25519` or
  `ed25519+ml-dsa-65`, which point to ADR-005, and for a hybrid mode without
  `+slh-dsa-sha2-128f`, which points to ADR-022.
- **A set without its classical key:** the default realm's boot stops with
  `HYBRID_PAIR_INCOMPLETE`; another realm's token requests fail with
  `no complete hybrid pair` in the `Error occurred` line
  ([A deployment that already has realms](#a-deployment-that-already-has-realms)).
- **At boot:** `realm keys ready` names each key the boot step imported or
  created.
- **The rotation:** `urn:qauth:event:key.next_created:v1-rc.0` when a `next`
  set is created, and `urn:qauth:event:key.rotated:v1-rc.0`, with every key of
  the set under `activated`, at the switch.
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
