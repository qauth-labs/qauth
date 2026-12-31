---
title: Keys
description: How QAuth keeps its keys in each realm's encrypted key store behind a KEK — what the store holds, how keys are imported, replaced and added with auth-server:keys:create, a provider-issued client-assertion key such as Sign in with Apple's, the rotation windows, and the JWKS rule for relying parties.
sidebar:
  order: 2
lastVerified: '2026-12-31'
---

Every realm keeps its keys in its own encrypted key store in Postgres, one set
per purpose
([ADR-019 Decision 9](/reference/records/adr/019-deployment-topology-and-trust-boundaries/)).
A key-encryption key (KEK) wraps every stored key. Only the signer role holds
the KEK and the private keys. This page says what the store holds, how keys
get into it, how they are replaced, and what relying parties do with the
published keys. What QAuth imports is verified against
`libs/server/keys/src/lib/environment-keys.ts`.

QAuth signs tokens with these key types:

| Key                          | Variable needed?                                                                    | Signs                                                                                                  |
| ---------------------------- | ----------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------ |
| Key                          | Variable needed?                                                                    | Signs                                                                                                  |
| ---------------------------  | ----------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------ |
| ES384 (P-384)                | No — generated for a fresh realm                                                    | Access tokens; ID tokens when the realm has no RS256 key                                               |
| EdDSA (Ed25519)              | Only to keep a key you hold: no realm gets a new one since 0.2.11 (#1195)           | What the P-384 key signs, for a realm of an earlier release until it moves                             |
| RS256                        | No — generated for a fresh realm; import one to keep yours                          | ID tokens and logout tokens, when the realm has one; access tokens for a resource that asks (#1177)    |
| ML-DSA-87, SLH-DSA-SHA2-128f | No — generated with each classical key while hybrid signing is on, as by default    | The post-quantum signatures of every hybrid token; an ML-DSA-65 seed may be imported instead           |

A realm signs with one classical algorithm, ES384 or EdDSA. Every mode lets
the server verify both, and names ES384 for a realm's new keys. A realm whose
token key is Ed25519, alone or in an Ed25519 and ML-DSA-65 pair, moves once to
a new P-384 key set, published ahead for `KEY_PREPUBLISH_DAYS` and then
switched to by the scheduled rotation, unless a key variable holds its key
(#1195;
[PQC Operator Runbook](/operate/pqc-runbook/#a-deployment-that-already-has-realms)).

With hybrid signing on, every classical key that signs tokens or events leads
a key set of its own
([#1235](https://github.com/qauth-labs/qauth/issues/1235),
[ADR-022](/reference/records/adr/022-pqc-signature-delivery/) §5): the realm's
P-384 token key, its RS256 token key and its event key, each with an ML-DSA
key and, under the default mode, an SLH-DSA key. Every token and every
Security Event Token they sign is hybrid: access tokens, ID tokens, logout
tokens, ID-JAG assertions and SETs. A set's keys are created, published ahead
and rotated together. An ML-DSA key is never shared by two sets, nor added to
a key that exists: a realm whose RS256 or event key has no set gets a new set
once, published ahead and switched to as the token key's move is, and the
event key moves to the mode's classical algorithm, P-384, with it. An RS256
key that `JWT_RS256_PRIVATE_KEY` holds keeps signing classical tokens, with a
warning at every boot.

## The key store

The store has two tables. `realm_keys` holds each key's private material,
wrapped under the KEK; only the signer reads it. `realm_public_keys` holds the
public halves, which every process reads to verify tokens and to serve the
JWKS, without a KEK.

A key has one of four statuses:

| Status        | Signs | Verifies | In the JWKS                   |
| ------------- | ----- | -------- | ----------------------------- |
| `next`        | No    | No       | Yes, before it signs          |
| `active`      | Yes   | Yes      | Yes                           |
| `retired`     | No    | Yes      | Yes, until its retention ends |
| `compromised` | No    | No       | No                            |

A realm has one active key per purpose and algorithm, and EdDSA and ES384
count as one algorithm there: the key factory refuses an active or next key of
one beside an active or next key of the other, for the same purpose
(`CLASSICAL_ALGORITHM_CONFLICT`). The ML-DSA and SLH-DSA keys of a set count
per set instead (migration 0091, #1235): a realm's P-384 and RS256 token sets
each hold an active ML-DSA key. A fresh default realm gets these keys at its
first boot:

| Purpose         | Algorithm | When                                    | Published at                                     |
| --------------- | --------- | --------------------------------------- | ------------------------------------------------ |
| `token_signing` | ES384     | Always                                  | `/.well-known/jwks.json`                         |
| `token_signing` | RS256     | A fresh realm only                      | `/.well-known/jwks.json`                         |
| `token_signing` | ML-DSA-87 | With hybrid signing on: one in each set | `/.well-known/jwks.json`                         |
| `token_signing` | SLH-DSA   | Under the default mode: one in each set | `/.well-known/jwks.json`                         |
| `event_signing` | ES384     | Always                                  | `/ssf/jwks.json`, for the SSF transmitter's SETs |
| `event_signing` | ML-DSA-87 | With hybrid signing on, in its set      | `/ssf/jwks.json`                                 |
| `event_signing` | SLH-DSA   | Under the default mode, in its set      | `/ssf/jwks.json`                                 |
| `cookie_hmac`   | HS256     | Always                                  | Never: it signs the browser cookies              |
| `data_at_rest`  | A256GCM   | Always                                  | Never: it encrypts the realm's secrets           |

The OID4VP request-signing key exists only when the key boot step imports it
from `OID4VP_VERIFIER_SIGNING_KEY`. A key a realm lacks, such as an RS256 key
for an upgraded realm, is added with
[`auth-server:keys:create`](#adding-a-key-auth-serverkeyscreate).

## The KEK

Every stored key is wrapped with the KEK. `KEK_PROVIDER` picks where the KEK
lives. The default, `local`, reads `KEK` or `KEK_PATH`.

**Make one.** The KEK is the standard base64 of exactly 32 random bytes:

```bash
mkdir -p -m 700 ~/qauth-secrets
(umask 077 && openssl rand -base64 32 > ~/qauth-secrets/qauth-kek)
```

Set `KEK_PATH` to the file, or `KEK` to its content. `KEK_PATH` wins when both
are set. The server warns when group or others can read or write the file.
Hex and base64url values are refused.

`umask 077` keeps the file its owner's alone from the start. Keep it in a
directory of its own, outside any git checkout and apart from the database
backups. In a container the server reads the file as its own user, uid `1001`
in QAuth's image. A Compose secret from a file is the host file, with its
owner and mode, so give it to that user:
`sudo chown 1001 ~/qauth-secrets/qauth-kek`.

**Where it goes.** Only a process whose `SERVICE_ROLES` holds `signer`, or is
`all`, receives the KEK. Any other process refuses to boot when it finds one
([Service roles](/operate/service-roles/#keys-stay-on-the-signer)).

**Keep it apart from the database.** The database, and every backup of it,
holds the stored keys, wrapped. Whoever has a backup and the KEK has every
key. Never store the KEK in the database backup. Back it up on its own, for
example in a secret manager and once more offline. Restoring a backup needs the
KEK it was taken under.

**Losing it loses every stored key.** Nothing opens a stored key without the
KEK that wrapped it, and nothing recovers one. The signing keys, the cookie
key and the data-at-rest key are lost, and with the last one the realm's
encrypted secrets, such as the mail password. The server cannot sign a token
or a cookie any more, and `/ready` fails its `kek` check.

**Without a KEK.** `NODE_ENV=production` refuses to start without one, and
refuses the published development KEK. The auth-server image runs in production
mode unless the container sets another `NODE_ENV`
([since 0.4.2](/operate/upgrades/#the-auth-server-image-runs-in-production-mode)),
and a run from source is in development mode unless you set it. Outside
production the server falls back to that development KEK and warns. It refuses
to import a key variable under it in every environment: the development KEK
would protect nothing.

**A previous KEK.** `KEK_PREVIOUS` (or `KEK_PREVIOUS_PATH`) holds the KEK in
use before a change of KEK. Keys wrapped under it still open; every new key is
wrapped under `KEK`. A key wrapped under the previous KEK opens only while
`KEK_PREVIOUS` holds it, until
[`auth-server:keys:rewrap`](#rotating-the-kek-auth-serverkeysrewrap) moves it
to the new KEK.

**A key management service.** An optional adapter package can keep the KEK
in a key service or an HSM. Three ship. For example, `KEK_PROVIDER=aws-kms` with
`@qauth-labs/keys-aws-kms`, which sends data keys to AWS KMS to be wrapped and
unwrapped, while signing stays in QAuth. Its
[guide](https://github.com/qauth-labs/qauth/blob/main/libs/keys/aws-kms/README.md)
gives the settings, the IAM policy of the signer role and what happens when
KMS is unavailable. `KEK_PROVIDER=vault` with `@qauth-labs/keys-vault` keeps it
in a Vault Transit key, logging in with a token file or AppRole; its
[guide](https://github.com/qauth-labs/qauth/blob/main/libs/keys/vault/README.md)
gives the settings, the Vault policy of the signer role and the token renewal.
`KEK_PROVIDER=pkcs11` with `@qauth-labs/keys-pkcs11` keeps it in a hardware
security module, through the vendor's PKCS#11 library, which the signer loads.
Its [guide](https://github.com/qauth-labs/qauth/blob/main/libs/keys/pkcs11/README.md)
gives the settings, the key and its versions, the mechanisms and the fallback,
and SoftHSM for tests. The auth-server image holds none of the packages:
install the one you need into your image. Choose the provider before the first
boot that stores keys: a key wrapped under one KEK does not open under another.

## The key boot step

At every boot the server runs a key step for the default realm, on every
process that holds the signer, after the realm's own step and under an
advisory lock, so nodes that start together do it once:

1. It imports each key variable the realm's store does not hold yet:
   `JWT_PRIVATE_KEY` as the Ed25519 signing key, `JWT_RS256_PRIVATE_KEY` as the
   RS256 one, `JWT_MLDSA_PRIVATE_KEY` (with `HYBRID_SIGNING_ENABLED` on) as the
   ML-DSA-65 key of the hybrid pair, `SESSION_COOKIE_SECRET`, when you set it,
   as the cookie key, and `OID4VP_VERIFIER_SIGNING_KEY` as the wallet
   verifier's request-signing key. A `_PATH` variable counts as its variable.
   A key variable that holds a key the store lacks replaces the store's active
   key of its kind (see [Replacing a signing key](#replacing-a-signing-key) and
   [Replacing the cookie key](#replacing-the-cookie-key)).
2. It creates the keys the realm still lacks: the event-signing and
   data-at-rest keys, and the cookie key when `SESSION_COOKIE_SECRET` is unset.
   A realm that neither holds nor imports a signing key gets a P-384 and an
   RS256 signing key (and, with hybrid signing on, as by default, the
   ML-DSA-87 and SLH-DSA-SHA2-128f keys of its set), so a fresh deployment
   needs no key variable at all. A realm whose token key is not the set the
   mode gives a new realm gets that set as `next` keys, once, and signs with
   its old key until the scheduled rotation switches (#1195).
3. It logs `realm keys ready`, naming each key it imported or created by
   purpose, algorithm and `kid`.
4. It warns once for each key variable that is still set, naming it.

Each imported key keeps `JWT_RS256_KID` or `JWT_MLDSA_KID` as its `kid` when
set, and otherwise gets the RFC 7638 thumbprint of its public key. The cookie
key gets a random `kid`. The keys themselves do not change, so tokens signed
before the upgrade still verify.

The boot stops, and names the variable, when:

- a key must be imported and no KEK is set;
- `JWT_PUBLIC_KEY` or `JWT_RS256_PUBLIC_KEY` is not the public half of its
  private key;
- `JWT_RS256_PRIVATE_KEY` is shorter than 2048 bits (RFC 7518 §3.3);
- a new key comes with a `JWT_RS256_KID` or `JWT_MLDSA_KID` that already
  names a stored key: a new key needs a new `kid`;
- with hybrid signing on, only one of `JWT_PRIVATE_KEY` and
  `JWT_MLDSA_PRIVATE_KEY` holds a new key: the two keys of a pair are stored,
  and replaced, together;
- with hybrid signing on, `JWT_PRIVATE_KEY` holds the realm's lone classical
  (Ed25519 or P-384) signing key, with no ML-DSA key beside it: QAuth moves a
  realm to a new set only from keys it holds itself. Remove the variable, and
  the realm moves to a set it generates, or set
  `HYBRID_SIGNING_ENABLED=false` (#1195). A key the store does not hold yet,
  as after an upgrade from 0.1, is imported first: boot once with
  `HYBRID_SIGNING_ENABLED=false`, then remove the variable, or the realm
  starts on new keys and the old key's tokens stop verifying;
- with hybrid signing on, the realm holds an active post-quantum key without
  the classical key of its set (`HYBRID_PAIR_INCOMPLETE`);
- a key variable holds a key the realm retired in an
  [emergency](#emergency-retirement): remove the variable.

A key variable never holds a key another realm stores: the step refuses to
import one, naming the variable, so a token signed by one realm's key never
verifies as another realm's.

The key variables are read only by this step. Once the store holds a key, the
variable signs nothing, and a new key in it is how you replace the stored one.
The server boots without them. Each boot warns about every one still set:

```text
JWT_PRIVATE_KEY is in the realm's key store, which signs the tokens: the variable is read only at boot, where a new key in it replaces the stored key and unpublishes the old one at once. Remove it unless you may roll back to a release that signs with it.
```

Remove them once you no longer need to roll back to a release that signs with
them. [Remove the key variables](/operate/upgrades/#remove-the-key-variables)
says when, and which public key to keep a little longer. Production refuses
every `SESSION_COOKIE_SECRET` value QAuth's examples published
([Replacing the cookie key](#replacing-the-cookie-key)).

### Tokens are signed through the key store

Every access token, ID token and hybrid token is signed with the keys of the
realm it is issued in, by the signer. The token's `iss` is the realm's issuer,
and its protected header names the key that signed it in `kid` (a hybrid token
also names its ML-DSA-65 key in `pqc_kid`). Each realm publishes its own keys
at its own `/.well-known/jwks.json`, and the server verifies a token only with
the keys of the realm the request is for, so a token one realm issued is
refused by another.

The server picks the key by the token's `kid` and `alg` together, from the
realm's verification set: its active keys, and its retired keys until their
retention ends. A `next` key and a `compromised` key verify nothing. A hybrid
token's ML-DSA-65 key is found the same way, by its `pqc_kid`. Every process
reads a realm's key list again at most every 60 seconds, and refuses the
tokens of a key [retired in an emergency](#emergency-retirement) within 10
seconds. When the retiring host cannot write to Redis, that takes up to 13
seconds while the database answers each node within 5 seconds, and longer
when it does not.

A token issued before the upgrade to 0.2 carries no `kid`. It still verifies,
but only against the Ed25519 key that `JWT_PRIVATE_KEY` or `JWT_PUBLIC_KEY`
holds, never against a key the store generated. Keep one of them set until the
tokens issued before the upgrade have expired (the longest access token
lifetime of any realm, a development client's included): the next release
refuses every token without a `kid`.

If `JWT_ISSUER` ends with a slash, the tokens now name the issuer without it,
as discovery does, while 0.1 named it with the slash. Upgrade such a
deployment all at once rather than node by node: in a mixed fleet each release
refuses the other's access tokens until they expire. A relying party that
compares `iss` with the slashed form must drop the slash.

## Rotation

### The rotation windows

ADR-019 fixes how a scheduled or manual rotation overlaps the old and the new
key, so that a relying party's JWKS cache never meets a token signed by a key
it has not seen, and nobody signs in again:

| When                       | The old key                          | The new key                                     |
| -------------------------- | ------------------------------------ | ----------------------------------------------- |
| 7 days before the rotation | `active`: signs                      | `next`: in the JWKS, signs and verifies nothing |
| The rotation               | `retired`: in the JWKS, verifies     | `active`: signs                                 |
| 14 days after the rotation | Leaves the JWKS and verifies nothing | `active`                                        |

- The next key is published **7 days** before it starts signing.
- A retired key stays published **14 days** after the rotation, and never for
  less than the longest lifetime of a token it signed. An access token lives at
  most a day (`ACCESS_TOKEN_LIFESPAN` is capped at 86400 seconds), and a
  Security Event Token waits up to seven days for a receiver that
  [polls](/operate/ssf-transmitter/#poll-for-events), so 14 days covers every
  token. An event signing key is kept for eight days at least.
- A key rotates every **90 days**.
- Both keys of a hybrid pair rotate together. The cookie key and the
  data-at-rest key rotate the same way: the new key signs or encrypts, and the
  old one only verifies or decrypts until it is retired.

`KEY_ROTATION_PERIOD_DAYS`, `KEY_PREPUBLISH_DAYS` and
`KEY_RETIRED_RETENTION_DAYS` change the three windows for the whole deployment
(advanced keys of [the configuration](/operate/configuration/)). A period
shorter than the pre-publication window is refused at boot.

### The scheduled rotation

The `key-rotation` job rotates every realm's keys on these windows
([#542](https://github.com/qauth-labs/qauth/issues/542)). It runs every hour on
the nodes of the `signer` role, the only role that holds the KEK, for the token
signing, event signing, cookie, data-at-rest, OID4VP response and agent
wrapping keys of each realm:

- Once the active key has served the period less the pre-publication window
  (day 83 by default), the job creates the `next` key, and the event
  `key.next_created` records it. A token signing key is in the realm JWKS from
  then on, an event signing key in the SSF transmitter's (`/ssf/jwks.json`); a
  cookie or data-at-rest key is never published.
- Once the period has run and the `next` key has been published for the whole
  window (day 90), the job switches: the `next` key becomes `active` and the
  old key `retired`, and the event `key.rotated` records both. A hybrid pair
  moves together, in one transaction, so the JWKS never shows half of it.
- The retired key stays published and verifying for the retention (until day
  104), and longer when a token, cookie or ciphertext it made may live longer.
- A job that was down past a due date creates the `next` key when it runs
  again and waits the whole window before the switch: a missed run never
  shortens the overlap.

Every process reads a realm's key list at most once a minute, so the switch is
written two refresh intervals ahead (two minutes by default): every process
lists the new key as `active`, and verifies with it, before any signer uses it.
Until that moment the old key signs on.

The job takes the job runner's advisory lock and each realm's key lock, and
plans each step again from what is stored, so many nodes and repeated runs
rotate once. A step and its audit event commit together. A step that fails is
logged and left as it was, and the next run retries it.

How long a retired key is kept:

| Key                                      | Kept after the switch                                                                                          |
| ---------------------------------------- | -------------------------------------------------------------------------------------------------------------- |
| Token and event signing, OID4VP response | The retention, at least a day: no access or ID token lives longer (`ACCESS_TOKEN_LIFESPAN` is capped at 86400) |
| Cookie                                   | The retention, or the realm's longest browser session (`sso_max_lifespan` or `SESSION_COOKIE_TTL`) if longer   |
| Data at rest, agent wrapping             | For good: a stored secret has no end, and nothing re-seals it under the new key yet                            |

A cookie key's switch waits, too, until the cookie key before it has left its
retention: a process verifies the cookies of one previous cookie key only.

A key variable such as `JWT_PRIVATE_KEY` or `SESSION_COOKIE_SECRET` that still
holds a key the job has retired changes nothing, and each boot warns about it.
Remove the key variables once the store holds the keys
([Upgrades](/operate/upgrades/#upgrading-from-01-to-02)).

### Keys in the admin API and the console

An admin sees a realm's keys on the **Keys** page of the admin console, or with
`keys.list` and `keys.get` in the
[admin API](/reference/admin-api/#keys)
([#1510](https://github.com/qauth-labs/qauth/issues/1510)). Reading needs
`keys.read`, which every built-in role that reads holds, and shows:

- the keys by purpose, each with its state, algorithm, `kid` and dates;
- for each purpose the schedule rotates, when the next key is published and the
  earliest moment it signs;
- the JWKS the realm serves, as relying parties fetch it;
- the hybrid-signing state, read only: it is the deployment's
  `HYBRID_SIGNING_ENABLED` and `SIGNING_ALGORITHM_MODE`.

No operation answers a private key, and none can: the `admin` role reads the
keys' metadata through a database function that names no column of a key's
material or of its wrapping.

Two operations change a key: a [manual rotation](#manual-rotation) and an
[emergency retirement](#emergency-retirement). Both create a key, and a new key
is sealed under the KEK, so they run on a process that runs both `admin` and
`signer`. In a deployment whose `admin` processes hold no KEK
([Service roles](/operate/service-roles/#keys-stay-on-the-signer)) the page
still shows every key, both operations answer `503`, and the commands below run
on a signer host instead. The KEK's own rotation is
[a host command](#rotating-the-kek-auth-serverkeysrewrap) everywhere.

### Manual rotation

A manual rotation starts a key's rotation before it is due
([#544](https://github.com/qauth-labs/qauth/issues/544)). It is a security
operation, so it runs only under an approval of that exact rotation. An admin
starts it in the [admin console](#keys-in-the-admin-api-and-the-console), on
the page of an active key, or with `keys.rotate` in the admin API. Both need
the `keys.security` permission under `qauth:admin:security`, a fresh passkey
approval that names the key, and a second admin's approval where the realm
lists `keys.rotate` in its `admin.twoAdminMandatoryOperations` policy. It
rotates the key's purpose whole: every active key of that purpose, of each
algorithm, gets a `next` one. It keeps the windows above:

- The `next` key is created and published at once, and signs nothing yet. Both
  keys of a hybrid pair are created together.
- The scheduled rotation switches to it once it has been published for the
  whole pre-publication window (7 days), however much of the active key's
  period is left. The old key stays published for the retention after that.
- If a `next` key waits already, it is the rotation's key: a manual rotation
  returns it and creates none, and it keeps its own schedule. A `next` key
  that the job or `auth-server:keys:create` made switches once the active
  key's period has run, as the scheduled rotation does.

It covers the keys the scheduled rotation rotates (token signing, event
signing, cookie, data-at-rest, OID4VP response and agent wrapping keys). A key
that may be compromised needs an [emergency retirement](#emergency-retirement)
instead, which skips the windows.

The rotation creates a key, which only a process that holds the KEK can seal.
A process that runs the `admin` role without `signer` answers `keys.rotate`
with `503`, changes nothing and leaves the approval unused
([below](#keys-in-the-admin-api-and-the-console)). There, and on any other
deployment, `auth-server:keys:create --status next` on a signer host, run as the
tables' owner ([below](#adding-a-key-auth-serverkeyscreate)), publishes a next
key, and the scheduled rotation activates it when it is due: once the active
key's period has run and the next key has been published for the whole window.

A key that belongs to something else rotates with its owner, not here: a
webhook's signing secret through `webhooks.rotateSecret`, and a provider
plugin's client-assertion key, which the provider issued, through its own
operations ([below](#a-provider-issued-client-assertion-key)). That one's
switch waits for no window, since the provider holds the key's public half
already.

### Emergency retirement

An emergency retirement retires a token-signing key that may be compromised at
once, without the overlap
([#551](https://github.com/qauth-labs/qauth/issues/551)). Start it in one of
two ways:

- **From the admin console or with `keys.retire`** in the admin API, under an
  approval that names the key
  ([below](#from-the-admin-api-or-the-console)).
- **From a host** that holds the database credentials and the KEK, with the
  server's environment. This works with no admin, and on a deployment whose
  `admin` processes do not run `signer`:

```bash
# From a checkout, with the server's environment:
pnpm nx run auth-server:keys:retire --kid=<kid> --yes

# A realm other than DEFAULT_REALM_NAME:
pnpm nx run auth-server:keys:retire --kid=<kid> --realm=<name> --yes

# In the auth-server image, from /app:
node keys-retire.js --kid <kid> --yes
```

The admin API makes at most 12 emergency retirements an hour for a realm, and
answers `429` past them with the approval unused. The host command has no such
limit.

The break-glass CLI's `retire-key` runs the same retirement, recorded and
announced as a break-glass run first
([Break-glass](/operate/break-glass/#retire-a-key-in-an-emergency)).

In one transaction:

- the key is marked `compromised` and leaves the JWKS. When it is one key of a
  hybrid pair, its partner goes with it;
- its `kid` goes on the realm's denylist, which every token verification checks
  for the 30 days after; from then on the key's `compromised` mark alone refuses
  it;
- where it was the realm's active key of its algorithm, a new key of that
  algorithm signs at once, with no pre-publication (with its ML-DSA-65
  companion when hybrid signing is on). A `next` or a `retired` key needs no
  replacement;
- every refresh-token family of the realm created or used since the key may
  have signed is revoked, Authority Trees included. That moment is the key's
  activation time less the 2-minute activation delay, as a switch is written
  that far ahead, and never before the key was made;
- a critical `key.emergency_retired` event names each retired `kid`: an admin
  event in the realm's audit chain, and a security event for every
  [SSF stream](/reference/ssf-events/) of the realm that requested it;
- the run is recorded in the realm's admin audit log as a `keys.retire`
  operation by the operating-system user that ran it, with the keys before and
  after, the operation digest and the approval id.

Then every browser session of the realm used since that moment is ended, with
[back-channel logout](/integrate/oauth-flow/#back-channel-logout) to the
clients it served. A session's last use is stored
at most `SESSION_LAST_SEEN_INTERVAL` late, so a session last seen that long
before the moment ends too. The command prints the
retired and the new `kid`s and what it revoked. No key material is ever
printed.

**Remove the key's variable before the next restart.** If a key variable, such
as `JWT_PRIVATE_KEY`, still holds the retired key, the running servers go on,
but no server starts with it: a restart, a new node or a rolling deployment
stops at the boot.

How fast the key stops working:

- **On QAuth's own servers, within 10 seconds while Redis works.** Every node
  keeps a copy of the denylist and reads it every 2 seconds, mostly from a
  Redis snapshot that lives 5 seconds. It reads the database instead when
  Redis has no snapshot or does not answer within 250 ms, and at least every 8
  seconds whatever Redis holds. Only a database read can take a `kid` off the
  node's copy. Every token verification checks the copy once the signature
  verified, an expired token's included: a bearer token on any protected
  route, userinfo (`401`), introspection (`active: false`), revocation, logout
  and the end-session hint. The signer stops signing with the key and the JWKS
  drops it in the same time, without waiting for the 60-second key refresh.
  After the commit, the command stores the database's list as the snapshot, so
  the other nodes see the change at their next read. When it cannot store the
  snapshot, each node sees the change at its first database read that begins
  after the commit. That read begins within 8 seconds of the commit, and a
  node waits at most 5 seconds for it: while the database answers in that
  time, the key stops working within 13 seconds. A read that only waited for a
  query begun earlier counts from when that query began, so it never passes
  for a later one. While no database read succeeds, the 30-second bound below
  applies.
- **On a node that cannot read the denylist, within 30 seconds.** A node that
  has not read it, from Redis or the database, for 30 seconds refuses every
  token until it can again, and logs a warning. The denylist lives in the
  database, so it survives a restart, and Redis being down only costs
  database reads.
- **At a relying party, when its JWKS cache expires.** That is at most 5
  minutes later if it follows [the JWKS rule](#what-relying-parties-do-with-the-jwks),
  or at once if it acts on the `key.emergency_retired` security event.

Only keys that sign tokens are retired this way, those of `token_signing` and
`ml_dsa_token_signing`; the command refuses a key of another purpose and
changes nothing. For a leaked cookie secret, see
[Replacing the cookie key](#replacing-the-cookie-key).

It exits `0` once the key is retired and the sessions ended. It exits `3` when
the key is retired but ending the sessions failed, or when the run failed and
whether the key was retired cannot be read, as when the database connection
drops: run the same command again, for the same `kid`, once the database
answers.
For a key retired already, it changes no key and ends the realm's sessions
again, from the key's activation time less the delay, or from when the key was
made if it has no activation time. That run is recorded in the admin audit
log and announced as `key.emergency_retired` too. A usage error, such as a missing
`--yes`, exits `2`. Any other error, such as a `kid` the realm does not hold,
exits `1` with nothing changed.

| Flag      | Default              | Meaning                                                             |
| --------- | -------------------- | ------------------------------------------------------------------- |
| `--kid`   | required             | The `kid` of the key to retire, as the realm's JWKS lists it.       |
| `--realm` | `DEFAULT_REALM_NAME` | The realm's name.                                                   |
| `--yes`   | required             | Confirms it: the key leaves at once and the sessions it served end. |

The command runs where the database credentials and the KEK are, so it needs
no admin's approval: whoever holds them can replace every stored key anyway,
and ADR-019 Decision 7 puts that holder outside the approval rule on the
condition that each use is recorded and announced. Its database user must be
allowed to write the keys, the refresh tokens, the sessions, the event log and
the audit log: in a deployment that splits the roles, the owner's, not one
process role's.

#### From the admin API or the console

`keys.retire`, and **Retire this key** on a key's page in the admin console, do
what the command does ([#1510](https://github.com/qauth-labs/qauth/issues/1510)).
What differs:

- **It says first what it ends.** `keys.get`, and the key's page, answer the
  keys that go (the one named and the rest of its hybrid set), whether a new
  key signs in their place, since when they may have signed, and how many live
  sessions and refresh-token families end. Every token the keys signed is
  refused too, whatever its expiry; QAuth stores no access token, so it cannot
  count those. The counts move while people sign in.
- **It needs an approval** of exactly that key, under `qauth:admin:security`,
  with a fresh passkey. Where the realm lists `keys.retire` in
  `admin.twoAdminMandatoryOperations`, two admins approve. A retirement also
  creates the key that signs next and signs people out, so a realm that lists
  `keys.rotate`, or any bulk sign-out, needs two admins for it as well.
- **The sessions end after the answer**, in batches. The keys, the refresh
  tokens and the authorization codes go in the call's own transaction. The
  answer's `sessionRevocation` is the sign-out of the sessions, and
  `realms.sessionRevocations.get`, or the realm's **Sessions** page, says how
  far it is. A key that never signed ends no session, and it is `null`.
- **Only a process that runs both `admin` and `signer` does it**
  (`SERVICE_ROLES=all`, or `admin,signer`). An `admin` process without the
  signer holds no KEK to seal the new key under: it answers `503`, changes
  nothing, and the approval stays unused. Run the command on a signer host
  there.
- **It also ends what a session opened meanwhile.** The command leaves one
  thing: an app that got a refresh token from a session in the moments before
  the command ended that session keeps it. After the command, [sign the whole
  realm out](/reference/admin-api/#realm-sessions) from the admin console or the
  admin API, which ends it and needs no signer.
- **A key retired already is refused** with `409`. To end the sessions of such
  a key again, run the command, or
  [sign the whole realm out](/reference/admin-api/#realm-sessions).

It cannot be undone, and the realm's other admins read of it in the critical
`key.emergency_retired` event.

### Replacing a signing key

The scheduled rotation replaces a signing key with an overlap. To replace one
at once, as before the key store, put the new key in its variable and restart. At boot, a
key variable that holds a key the store lacks replaces the store's active key
of that algorithm. The old key is retired and leaves the JWKS at once, so
tokens it signed stop verifying. Each node logs a warning with the new and the
retired `kid`.

- Give a new RS256 or ML-DSA-65 key a new `JWT_RS256_KID` or `JWT_MLDSA_KID`,
  or unset the variable to use the key's thumbprint.
- With hybrid signing on, change `JWT_PRIVATE_KEY` and `JWT_MLDSA_PRIVATE_KEY`
  together. Turning hybrid signing on after the upgrade is such a replacement:
  set a new `JWT_PRIVATE_KEY` along with the ML-DSA-65 key.
- A variable that holds a key the store retired changes nothing in the store,
  and each boot warns about it: the store keeps its active key, which signs. So
  a node that still has the old value during a rolling restart boots, and
  warns.

### The browser cookies

The session cookie, the login-CSRF cookie and the wallet-flow cookie are signed
with the realm's `cookie_hmac` key, which the signer hands the browser-facing
role. Each value is `<kid>.<payload>.<mac>`: it names the key that signed it,
and its HMAC-SHA256 covers the cookie's name, the realm id, the `kid` and the
payload, so a value never passes for another cookie or for a cookie of another
realm, even if two realms held the same key. A new cookie is signed with the
realm's current key. A cookie of the previous key, the one the last rotation
retired, still verifies until its retention ends, or, for a key a replacement
retired, until the next replacement. During the two minutes before a rotation
takes effect, a cookie of the new key verifies already. A cookie that
does not verify is cleared; one that names a key the process has not read yet
is left for the next request.

Each process reads a realm's cookie keys from the signer at most once a minute,
and once more, at most every five seconds, when a cookie names a key it has not
read yet. The session cookie's `Max-Age` is the time left until the session's
absolute end. A cookie 0.1 signed with `SESSION_COOKIE_SECRET` does not
verify: its user signs in again
([the upgrade guide](/operate/upgrades/#users-sign-in-once-more-after-the-upgrade-to-v02)).

A process without the signer role gets the cookie keys from the signer service,
which this release cannot call
([#497](https://github.com/qauth-labs/qauth/issues/497)): its browser routes
that read or set a signed cookie answer 503.

### Replacing the cookie key

You replace the cookie key through `SESSION_COOKIE_SECRET`, as for a signing
key: set a new secret, at least 32 characters, and restart. At boot, each
stored cookie key is opened with the KEK and compared with the variable in
constant time. A secret the store lacks becomes the active cookie key, and the
one it replaces is retired: unlike a replaced signing key, it stays the realm's
previous cookie key and keeps verifying the cookies it signed until the next
replacement, so nobody is signed out. The node that replaces it logs a warning
with the new and the retired `kid`. A variable that holds a cookie key the
store retired changes nothing, and each boot warns about it, so a node that
still has the old value during a rolling restart boots. To tell a new secret
from a retired key, the boot opens every stored cookie key, so a retired one
sealed under a KEK that is no longer configured refuses the boot of any node
whose secret differs from the active key: keep `KEK_PREVIOUS` set after a
change of KEK.

To cut off a leaked cookie secret, replace it twice, restarting after each new
secret: the second replacement drops the leaked key from the previous slot. A
restarted node refuses the cookies it signed at once. A node that keeps
running can accept them for up to about two minutes after the replacement, as
it keeps a realm's cookie keys for up to a minute and the signer it reads them
from keeps its own list for up to a minute too; restart every node to cut that
window.

If `SESSION_COOKIE_SECRET` holds a value from QAuth's own examples
(`.env.example`, or the `.env.docker.example` of earlier releases), anyone can
sign cookies with it: production refuses to start with it. Set a new secret
first, so the boot step replaces the stored key, and only then remove the
variable; removing it alone leaves the stored key as it is.

## Adding a key: `auth-server:keys:create`

On a host that holds the KEK, with the server's environment, one command
creates a key for a realm, purpose and algorithm. The usual case is an RS256
key for a realm that has none. A deployment upgraded from 0.1 without
`JWT_RS256_PRIVATE_KEY` is one: it signs its ID tokens with EdDSA, which the
OpenID Foundation's certification refuses.

```bash
# From a checkout, with the server's environment:
pnpm nx run auth-server:keys:create --purpose=token_signing --algorithm=RS256

# In the auth-server image, from /app:
node keys-create.js --purpose token_signing --algorithm RS256

# With Docker Compose:
docker compose exec auth-server node keys-create.js --purpose token_signing --algorithm RS256
```

| Flag          | Default               | Meaning                                                                                                                                                                                                                                                                                                                                                                            |
| ------------- | --------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `--purpose`   | required              | The key's purpose, such as `token_signing`, `event_signing` or `cookie_hmac`. `trust_anchor` is refused.                                                                                                                                                                                                                                                                           |
| `--algorithm` | the purpose's default | The algorithm, such as `EdDSA`, `ES384` or `RS256` for `token_signing`; the default classical algorithm is the one `SIGNING_ALGORITHM_MODE` names. A `token_signing` or `event_signing` ML-DSA key is never created alone: with hybrid signing on, each classical key creates its set (#1235). `ml_dsa_token_signing` takes `ML-DSA-44`, `ML-DSA-65` (its default) or `ML-DSA-87`. |
| `--realm`     | `DEFAULT_REALM_NAME`  | The realm that gets the key.                                                                                                                                                                                                                                                                                                                                                       |
| `--status`    | `active`              | `active`, or `next` for a key that is published before it signs.                                                                                                                                                                                                                                                                                                                   |
| `--scope`     | none                  | The scope of a purpose that has one per subscription or upstream, such as `webhook_signing`; refused for any other purpose.                                                                                                                                                                                                                                                        |
| `--companion` | the mode's ML-DSA set | With hybrid signing on, the post-quantum partner of a classical `token_signing` or `event_signing` key's set: `ML-DSA-65` or `ML-DSA-87`. Refused for any other key.                                                                                                                                                                                                               |

It prints each new key as one JSON line, with its `kid`, status and public JWK,
and exits `0`. A usage error exits `2`, and any other error, such as a realm
that already has an active key of that purpose and algorithm, exits `1` with a
message on stderr. It takes the realm's advisory lock, so it does not race a
booting node.

The command records what it created, by the operating-system user that ran it,
in the transaction that stores the keys
([#1842](https://github.com/qauth-labs/qauth/issues/1842)):

- an [`admin.change_applied`](/reference/events/#adminchange_applied-v1-rc0)
  event for each key, with the operation `keys.create`, the actor
  `operator_cli` and the key's `kid` as its target. A hybrid set gets one event
  per key. Read them with `events.list` of the admin API or on the admin
  console's events page;
- a row in the realm's admin audit log, the table `admin_audit_log`: the
  operation `keys.create`, the actor kind `host_operator`, and every key of the
  run.

Both name each key's `kid`, purpose, algorithm and status, and the scope of a
scoped key, and never its private key, sealed or not. When the record cannot be
written, the command stores no key and exits `1`. Its database user must be
allowed to write the keys, the event log and the audit log: in a deployment that
splits the roles, the owner's, not the signer's. A refused run records nothing.
In a container the operating-system user is the container's, not the person who
ran `docker compose exec`: keep who may do that on record where you manage it.

A new active RS256 key signs the realm's ID tokens as soon as each process
reads the realm's key list again, within a minute, and discovery lists `RS256`
in `id_token_signing_alg_values_supported`. Leave `JWT_RS256_PRIVATE_KEY` unset
afterwards: a key in it would replace the one you created at the next boot.

A realm has one active key per purpose and algorithm, so the command cannot
replace one: a second active key is refused. A `next` key is published, and
[the scheduled rotation](#the-scheduled-rotation) makes it active when it is
due.

### An ML-DSA-87 partner

A hybrid pair's post-quantum key is ML-DSA-65 unless the realm's pair was
created with ML-DSA-87 (FIPS 204, category 5;
[#1198](https://github.com/qauth-labs/qauth/issues/1198)). ML-DSA-87's
signature is 4627 bytes against 3309, and its public key 2592 bytes against
1952: every introspection response and signature store entry grows by about
1.7 KB, and the JWKS by about 0.9 KB per pair
([ADR-005](/reference/records/adr/005-pqc-hybrid-signing/),
the #1245/#1198 amendment). Every `SIGNING_ALGORITHM_MODE` that names an
ML-DSA set enables both. Since 0.2.11 the default mode gives a new set an
ML-DSA-87 key (#1195); a realm with an ML-DSA-65 key keeps that parameter set
at its rotations.

A realm changes its partner only by a new pair, never by editing one key.
Create the next pair with the partner, and the scheduled rotation switches to
the whole pair; the old pair stays published for its retention:

```bash
pnpm nx run auth-server:keys:create --realm=<realm> --purpose=token_signing --status=next --companion=ML-DSA-87
```

From then on every rotation keeps the realm's partner. Each verifier must
know ML-DSA-87 before the switch: the server's own check, `verifyHybrid` and
`@qauth-labs/resource-guard` do from this release; a verifier that does not
refuses the realm's tokens rather than reading them as classical. The
federation keys (`federation_entity`, `trust_anchor`) take no ML-DSA key yet:
that waits for OpenID Federation to name one.

### Keys for plain ML-DSA tokens

A client that registers an ML-DSA `id_token_signed_response_alg`, and a
resource that asks for ML-DSA access tokens, get plain ML-DSA tokens
([#1241](https://github.com/qauth-labs/qauth/issues/1241),
[ADR-022](/reference/records/adr/022-pqc-signature-delivery/), the 2026-12-06
amendment): a JWS whose `alg` is `ML-DSA-44`, `ML-DSA-65` or `ML-DSA-87`
(RFC 9964), signed by the realm's ML-DSA key alone. They are signed with keys
of their own purpose, `ml_dsa_token_signing`, one per parameter set, never
with the ML-DSA key of a hybrid pair. No realm gets one by itself: create the
first key of each set the realm's clients and resources need.

```bash
pnpm nx run auth-server:keys:create --realm=<realm> --purpose=ml_dsa_token_signing --algorithm=ML-DSA-65
```

- **The setting.** `SIGNING_ALGORITHM_MODE` must name an ML-DSA set
  (the default, `ecdsa-p384+ml-dsa-87+slh-dsa-sha2-128f`, or another
  `+ml-dsa-` value); each of those enables all three sets for plain tokens,
  ML-DSA-44 included, with hybrid signing on or off. Under `ecdsa-p384` the command
  refuses the key, and the realm signs no plain token.
- **Discovery and the JWKS.** Once each process reads the realm's key list
  again, within a minute, the JWKS publishes the key as an `AKP` entry with
  its `alg`, and `id_token_signing_alg_values_supported` lists the set.
  Registration, the admin API and the realm file accept the set from then on.
- **Rotation.** The scheduled rotation rotates each key like the realm's other
  token keys: the next key is published before it signs, and a retired key
  stays published for its retention.
- **Emergency retirement.** A key that may be compromised is retired at once,
  as [any other token key](#emergency-retirement) is: a new key of the same set signs in its
  place, and the realm's other keys stay as they are.
- **No fallback.** Retire the last active key of a set, and every token for a
  client or a resource that asked for it is refused with `server_error`, the
  event reason `id_token_signing_key_missing` or
  `access_token_signing_key_missing`, before an authorization code is spent.
  It is never signed with another key, which its verifier would refuse.
- **At QAuth's own endpoints.** QAuth accepts a plain ML-DSA access token only
  by the rule it issues one by
  ([#1850](https://github.com/qauth-labs/qauth/issues/1850)): every audience of
  it is an approved resource that asks for exactly its algorithm. For any other
  audience, such as userinfo or the admin API, one key alone would stand behind
  it, so it is refused. QAuth reads the registrations at each check: once a
  resource asks for another algorithm, or is disabled or deleted, introspection
  answers `active: false` for its earlier ML-DSA tokens, and none of them can be
  exchanged. Nor can one be revoked then: `/oauth/revoke` answers `200` and
  revokes nothing, so a token that has not expired is active again if the
  resource goes back to its algorithm, or is approved again. A resource server
  that verifies tokens against the JWKS itself accepts one until it expires, as
  it does a revoked token. While the registrations cannot be read, introspection answers
  `active: false`, every other route `503`, and each refused check logs an error
  with `event: resource_registrations_unavailable`.
- **The trade-off.** A plain ML-DSA token has no classical signature: a
  verifier that does not know ML-DSA cannot check it, and the token holds only
  while ML-DSA holds, where a hybrid token holds while either of its
  signatures does. Its signature is 3.2 KB in base64url for ML-DSA-44, 4.4 KB
  for ML-DSA-65 and 6.2 KB for ML-DSA-87. It is the client's or the
  resource's choice, never the realm's default.

## Rotating the KEK: `auth-server:keys:rewrap`

A KEK rotation moves every stored key from the old KEK to a new one without an
outage ([#545](https://github.com/qauth-labs/qauth/issues/545)). Each key's
material stays encrypted under its own data key; only the data key is
unwrapped under the old KEK and wrapped again under the new one, so a store of
hundreds of keys moves in seconds. It is a security operation (ADR-019
Decision 9).

1. **Give every signer node the new KEK before any node wraps under it.**
   Make a new KEK ([above](#the-kek)). A node wraps new keys under its `KEK`
   and opens only its `KEK` and `KEK_PREVIOUS`, so switch in two rolling
   passes, with no earlier rotation still in progress:
   - Pass 1: keep the old KEK as `KEK` (or `KEK_PATH`), set the new one as
     `KEK_PREVIOUS` (or `KEK_PREVIOUS_PATH`), and restart the signer nodes one
     at a time. Every node now opens keys wrapped under the new KEK, and none
     wraps under it yet.
   - Pass 2: set the new KEK as `KEK` and the old one as `KEK_PREVIOUS`, and
     restart the signer nodes one at a time. New keys are wrapped under the
     new KEK from then on, and every stored key still opens on every node, so
     signing goes on.

   Go on to the next steps only once pass 2 is done on every node. A single
   deployment, one process, can skip pass 1.

2. **Find the old KEK's reference.** Each stored key names its KEK in
   `kek_ref`: for the default provider, the first 8 bytes of the KEK's
   SHA-256 in hex. On a host with both KEKs and the server's environment:

   ```bash
   pnpm nx run auth-server:keys:rewrap --status
   ```

   It prints the stored keys per `kek_ref` and changes nothing. The line that
   says `wraps new keys` is the new KEK; the other is the old one. It lists
   only references that stored keys name, so right after pass 2 the output
   may show the old reference alone: no key is wrapped under the new KEK yet.
   That one line is the old KEK's reference, the `--from` of the next step;
   there is no need to create a key first.

3. **Re-wrap.** On the same host:

   ```bash
   # From a checkout, with the server's environment:
   pnpm nx run auth-server:keys:rewrap --from=<the old kek_ref>

   # In the auth-server image, from /app:
   node keys-rewrap.js --from <the old kek_ref>
   ```

   It moves every key, of every realm and status, from `--from` to the KEK
   the host wraps under (`--to` names it, and must be that KEK). One key moves
   per write, so a run that stops leaves each key under one KEK or the other:
   run it again and it moves the rest. Two hosts running it at once never
   write over each other.

   It refuses the published development KEK as the new KEK, in every
   environment ([#1852](https://github.com/qauth-labs/qauth/issues/1852)).
   Outside production, that is the KEK of a host where `KEK` and `KEK_PATH` are
   not set. The command then exits `1` and says so, and no key has moved and
   nothing is recorded: set the new KEK on the host, and run it again.
   `--status` works there as everywhere.

4. **Remove the old KEK.** The command prints the stored keys per `kek_ref`
   again, with whether the host opens each one. When every stored key is on
   the new reference and opens, it says that it is safe to remove
   `KEK_PREVIOUS`, and exits `0`. Remove it from every signer node and restart
   them. If a node still had the old KEK as `KEK` and wrapped a new key under
   it in the meantime, run the command again first; a signer node that cannot
   open a key in use fails its `/ready` `kek` check.

| Flag       | Default                      | Meaning                                                    |
| ---------- | ---------------------------- | ---------------------------------------------------------- |
| `--from`   | required                     | The `kek_ref` the keys move from: the old KEK.             |
| `--to`     | the KEK the host wraps under | The `kek_ref` the keys move to.                            |
| `--status` | off                          | Print the stored keys per `kek_ref` alone; change nothing. |

It exits `3`, and does not say the old KEK can go, while any key is on a
reference other than the new one (the old reference, a third KEK, or one the
host cannot open) or a key did not open under the old one: the report lists
them. A `--from` that names no stored key moves nothing and exits `3` while
keys remain on another reference. A usage error exits `2`. Any other error,
such as a `--from` the host holds no KEK for, exits `1` with a message on
stderr and the stored keys per `kek_ref`. Nothing is moved before the command
has checked that the host wraps under the new KEK and opens the old one.

The command records and announces the rotation as a `kek.rotate` operation
by the operating-system user that ran it. Before any key moves, in one
transaction, every realm that holds a key gets:

- a critical
  [`key.kek_rotated`](/reference/events/#keykek_rotated-v1-rc0) security
  event, naming both references, the operating-system user and the approval
  id, which every event route of the realm sends: the event API, and the
  SSF streams that request
  [`kek-rotated`](/reference/ssf-events/#kek-rotated)
  ([#1137](https://github.com/qauth-labs/qauth/issues/1137));
- a row in its admin audit log (actor `break_glass_operator`, the two
  references, the operation digest, and the approval id as its trace id).

The command prints that record. If an event or a row cannot be written, for
example because the database user lacks the grant, nothing moves and the
command exits `1`; run it again once the cause is fixed. Its database user
must be allowed to write the keys, the event log and the audit log: in a
deployment that splits the roles, the owner's, not one process role's.

It runs where both KEKs are, so it needs no admin's approval: whoever holds
the host and both KEKs can open every stored key anyway, and ADR-019
Decision 7 puts that holder outside the approval rule on the condition that
each use is recorded and announced.

**It stays a host command.** The admin API has no operation for it, and the
admin console's keys page only names the command: a rotation needs both KEKs in
one process, and a KEK never passes through the admin API or a browser.

A key service adapter rotates the same way. Its `kek_ref` names the key and
its version, so once the key service has rotated its key, `--from` names the
old version, the command moves every key to the version the adapter wraps
under now, and the old version can be retired in the key service once the
command says it is safe.

Production mode refuses the published development KEK as `KEK_PREVIOUS` too. To
move a store away from it, run the command once with `NODE_ENV=development`
([the steps](/operate/upgrades/#move-the-keys-away-from-the-development-kek)).

## A provider-issued client-assertion key

Some upstream providers issue the key a client signs with. Sign in with Apple
is one: the developer downloads a private key (a `.p8` file, ES256) with its
Key ID, and Apple accepts a client secret only when that key signed it. A
provider plugin that authenticates this way (a preset with
`clientAuthentication: { method: 'signed_client_secret' }`,
[Write a preset plugin](/extend/preset-plugins/#what-a-preset-may-set-beyond-a-realms-provider))
needs that key in the realm's key store, as its `upstream_client_assertion`
key, scoped to the plugin's type. QAuth generates every other key itself; this
is the one that comes in from outside, through two admin API operations
([Security operations](/reference/security-operations/)):

| Operation               | Request                                                               | What it does                                                                                        |
| ----------------------- | --------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------- |
| `plugins.keys.import`   | `POST /admin/v1-rc.0/realms/{realmId}/plugins/{plugin}/keys`          | Imports the key under the provider's key id. The first key signs at once; a second waits as `next`. |
| `plugins.keys.activate` | `POST /admin/v1-rc.0/realms/{realmId}/plugins/{plugin}/keys/activate` | Makes the `next` key sign, and retires the one that signed until then.                              |

Both are security operations (`key-custody`; the import also
`credential-path`): each needs `qauth:admin:security` (the permission
`plugins.security`) and an approval, and `qauth:admin:write` reaches neither.

The key is handled like a generated one:

- It reaches the server only sealed: `secrets.seal` encrypts it for
  `plugins.keys.import`, the member `/privateKey` and the plugin, and the import
  names the sealed value. The approval stores that ciphertext, never the key.
- The signer seals it under the KEK, as it seals every stored key, in the same
  transaction as the call's audit row. No response, approval display, audit
  row, event or log line holds it; they name the key id, its algorithm and its
  status.
- It must be an unencrypted private key (PKCS#8 or SEC 1 PEM) of the algorithm
  the realm's configuration of the plugin asks for, ES256 for Apple: a key of
  another type, curve or size is refused with `400`. So configure the plugin
  first; an import for a plugin whose configuration names no client assertion
  is refused with `409`.
- The key id is the provider's, printable ASCII without spaces, at most 255
  characters, and unique in the realm.
- A deployment that runs on the published development KEK refuses the import:
  a key sealed under a KEK everyone has is not in custody.
- The signer signs with it only for the plugin: `iss` is the assertion issuer
  the configuration names (Apple's Team ID), or the client id, `sub` is the
  client id (Apple's Services ID), and `kid` is the provider's key id. It is
  never published in the realm's JWKS, which serves only token signing keys.

The signer reads the client id and the assertion issuer from what the admin
API stores beside the plugin's configuration at each `plugins.update`, and at
each `plugins.enable` that switches the plugin on, from the members the
plugin's manifest names, since neither runs plugin code. An enable of a plugin that is already on writes
nothing. So after upgrading a plugin whose mapping of its configuration
changed, or a plugin enabled before this release, configure it again.

A generic OpenID Connect provider
([Identity providers](/reference/admin-api/#identity-providers)) that uses
`private_key_jwt` has no such operations: these two are a plugin's alone, and
none makes or imports a key for it. Until one does, such a provider signs
nobody in. Use a client secret where the provider takes one.

The operations run on the process that holds the signer role, which holds the
KEK: in a deployment that splits the roles, the admin API of a process without
it answers `503`.

"At once" means from the next sign-in that starts after the call answers, on
the process that ran the operation. Once the import or the switch has
committed, and before it answers, that process's signer reads the plugin's
keys again, so the client assertions it signs from then on use the new key.
This holds even when a sign-in just before the import failed for want of a
key. Every other process that holds the signer role, on this node or another,
reads the plugin's keys again within a minute, so a sign-in it serves in that
minute still fails, or still uses the old key after a switch. In a deployment
with a single signer process, only a sign-in already under way when the call
answered can still miss the new key.

### Sign in with Apple, step by step

1. In the Apple Developer account, note the **Team ID** (ten characters), and
   create or pick the **Services ID** that is the client id. Register the
   realm's callback, `https://<realm host>/upstream/<type>/callback`, as its
   return URL.
2. Under Keys, create a key with Sign in with Apple enabled for the app, and
   download it. Apple offers the `.p8` file once. Note its **Key ID**.
3. Install the Apple plugin and configure it for the realm with the Services ID
   and the Team ID (`plugins.update`, then `plugins.enable`,
   [Installing and enabling a plugin](/extend/auth-method-contract/#installing-and-enabling-a-plugin)).
4. Seal the `.p8` file's contents, then file an approval for the import and
   send it:

   ```http
   POST /admin/v1-rc.0/realms/{realmId}/secrets/seal
   { "operation": "plugins.keys.import", "member": "/privateKey",
     "params": { "plugin": "apple" },
     "value": "-----BEGIN PRIVATE KEY-----\n…\n-----END PRIVATE KEY-----\n" }
   → 200 { "operation": "plugins.keys.import", "member": "/privateKey", "sealed": "v1.…" }

   POST /admin/v1-rc.0/realms/{realmId}/plugins/apple/keys
   QAuth-Approval: {approvalId}
   { "kid": "ABC123DEFG", "privateKey": { "sealed": "v1.…" } }
   → 200 { "kid": "ABC123DEFG", "algorithm": "ES256", "status": "active" }
   ```

5. Keep the downloaded `.p8` file until the import answered `200`: Apple
   offers it once, and a refused import is sent again with the same file.
   Then delete it from wherever it passed through.

`apple` and `ABC123DEFG` stand for the plugin's name and the Key ID Apple
showed.

### Replacing the key

To replace the key without a gap, create a new key at Apple while the old one
still works, and import it as above: it becomes `next`, and the old key keeps
signing. Switch when you are ready. The switch runs as soon as it is
approved: unlike a rotation of a key QAuth generates, it waits for no
pre-publication window, since Apple holds the new key's public half from the
moment it issued it. A wrong, revoked or leaked key is replaced the same way,
at once:

```http
POST /admin/v1-rc.0/realms/{realmId}/plugins/apple/keys/activate
QAuth-Approval: {approvalId}
{ "kid": "XYZ987WVUT" }
→ 200 { "activatedKid": "XYZ987WVUT", "retiredKid": "ABC123DEFG", "activatedAt": "…" }
```

The process that ran the switch signs with the new key from its next sign-in;
every other signer process does once it reads the realm's key list again,
within a minute. A switch for a key id that is not the plugin's `next` key is
refused with `409`, and so is a third import while a `next` key waits. Revoke
the old key at Apple once every process signs with the new one, a minute after
the switch: a process that has not read the list again still signs with the
old key, and Apple refuses what it signs. With a single signer process there
is no such minute, though a sign-in already under way when the switch
answered may still sign with the old key. A leaked key may be revoked at
once, at the cost of sign-ins through Apple failing on such a process for that
minute.

### Why there is no command or realm-file path

The import exists only in the admin API.
[ADR-019 Decision 11](/reference/records/adr/019-deployment-topology-and-trust-boundaries/)
moves configuration between realms through the realm file, and never copies a
secret value in it: a live realm's secrets are set on the live realm. A
private key is such a value, so a realm file never carries one, and the key is
imported into each realm that uses the plugin. Decision 11 asks for no
command-line import either, and `auth-server:keys:create` creates keys rather
than taking one in: the admin API's import is approved with a passkey, audited
and bound to the plugin and its configuration, which a command on the host
would have to do again.

## What relying parties do with the JWKS

A relying party or resource server that verifies QAuth's tokens itself follows
one rule (ADR-019 Decision 9):

- **Cache the JWKS for at most 5 minutes.** `/.well-known/jwks.json` answers
  `Cache-Control: public, max-age=300`.
- **Fetch it again when a token names a `kid` the cached set lacks, at most
  once a minute.** A token whose `kid` is still unknown after that fetch is
  refused, not retried.
- **Drop every key the JWKS no longer lists.** A key leaves the JWKS when its
  retention ends, or when it is replaced or retired as compromised. A token it
  signed must stop verifying then.

Pick the key by `kid` and `alg` together, never by `kid` alone.
`@qauth-labs/resource-guard` follows the rule by default: it caches the JWKS
for 5 minutes, fetches it again for an unknown `kid` at most once a minute, and
each fetch replaces the whole cached set. The
[OAuth 2.1 flow](/integrate/oauth-flow/#caching-the-jwks) page has the
details.

The 7-day pre-publication and the 14-day retention are far longer than this
cache, so a rotation through the store will change nothing for a relying party
that follows the rule. A key replaced through its variable, or retired in an
emergency, leaves the JWKS at once: such a relying party refuses the old key's
tokens within 5 minutes, and an SSF receiver can drop it on the
`key.emergency_retired` security event, as `resource-guard` does at once when
its `securityEvents` option names its stream.

The token keys sign
[back-channel logout tokens](/integrate/oauth-flow/#back-channel-logout) too,
in the algorithm of the realm's ID tokens, as OpenID Connect Back-Channel
Logout 1.0 §2.4 asks: a relying party verifies them at this JWKS, as it
verifies ID tokens.

## Key formats

### PEM keys: PKCS#8 recommended

Generate every private key with `openssl genpkey`, which writes **PKCS#8** PEM
(first line `-----BEGIN PRIVATE KEY-----`) on every OpenSSL version. The key
boot step reads PKCS#8, and for RSA also **PKCS#1**
(`-----BEGIN RSA PRIVATE KEY-----`), and stores either as PKCS#8. 0.1 reads
PKCS#8 only and refuses a PKCS#1 key at boot, so keep the variable in PKCS#8
for as long as you may roll back to it. To convert a PKCS#1 key:

```bash
openssl pkcs8 -topk8 -nocrypt -in old-rsa-key.pem -out jwt-rs256-private.pem
```

Which format `openssl genrsa` writes depends on your OpenSSL: since 3.0 it
writes PKCS#8 unless you pass `-traditional`; 1.1.x and earlier write PKCS#1.

Public keys, where you supply one, must be **SPKI PEM**
(`-----BEGIN PUBLIC KEY-----`). `openssl pkey -pubout` (used below) always
writes this format.

### EdDSA (Ed25519)

Signed access tokens, and ID tokens whenever the realm has no RS256 key,
before 0.2.11. No realm gets a new Ed25519 key since then (#1195): a realm that
holds one moves to a P-384 key set, and signs with its Ed25519 key until the
switch. Set a variable only to bring the key a deployment already signs with:
with hybrid signing on, a lone Ed25519 key in `JWT_PRIVATE_KEY` stops the
boot.

```bash
openssl genpkey -algorithm Ed25519 -out jwt-ed25519-private.pem
openssl pkey -in jwt-ed25519-private.pem -pubout -out jwt-ed25519-public.pem
```

Set `JWT_PRIVATE_KEY` (or `JWT_PRIVATE_KEY_PATH`) to the private key. The key
step derives the public half itself, with `node:crypto`; `JWT_PUBLIC_KEY` (or
`JWT_PUBLIC_KEY_PATH`) is optional, and the boot stops when it is set and is
not the private key's public half.

Before tokens were signed through the key store, the JWT plugin also imported
the key and could not derive its public half, so a boot without
`JWT_PUBLIC_KEY` failed ([issue #359](https://github.com/qauth-labs/qauth/issues/359)).
The plugin no longer holds a key, so that failure no longer happens.

### ES384 (P-384)

Signs access tokens, except those for a registered resource that asks for
RS256 ([below](#access-tokens-for-a-resource-that-verifies-rsa-only)), and ID
tokens whenever the realm has no RS256 key (#1245). A fresh realm gets one
generated under every mode since 0.2.11 (#1195). The JWKS publishes it as
`kty: "EC"`, `crv: "P-384"`, `alg: "ES384"`, with `pqc_algs`, the
post-quantum algorithms of its set.

```bash
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out jwt-p384-private.pem
openssl pkey -in jwt-p384-private.pem -pubout -out jwt-p384-public.pem
```

`JWT_PRIVATE_KEY` (or `JWT_PRIVATE_KEY_PATH`) takes it as it takes an Ed25519
key, and `JWT_PUBLIC_KEY` is checked against it the same way. Like any new key
there, it replaces the realm's active classical token key at the next boot,
whether that key is Ed25519 or P-384: the replaced key is retired and leaves
the JWKS at once, so the tokens it signed stop verifying. The boot refuses the
switch while a rotation has a `next` key of the other algorithm waiting: let
the rotation make it active first, or take it out with an emergency
retirement. Without a variable, a realm that signs with Ed25519 moves to
P-384 by itself, with a set published ahead (#1195).

With wallet federation on (`WALLET_FEDERATION_ENABLED`), a default realm that
signs with P-384 needs the OID4VP verifier certificate chain and its ES256
key: the boot check of the `oid4vp-1.0-base` profile counts an Ed25519 token
key as its signing capability and not a P-384 one, so without the chain the
boot stops.

Every verifier QAuth ships accepts ES384 in this release. A resource server
running `@qauth-labs/resource-guard` with its own `allowedAlgorithms` must add
`ES384` to it before a realm it trusts signs with P-384.

### RS256 — optional, for OIDF certification

OpenID Foundation Basic/Config OP certification hard-fails an EdDSA-only OP on
its `id_token` signature test, so a realm with an RS256 key signs its ID tokens
with RS256. Access tokens keep the realm's classical algorithm, EdDSA or
ES384, except those for a registered resource that asks for RS256
([below](#access-tokens-for-a-resource-that-verifies-rsa-only)). A fresh realm
gets one generated. A deployment that upgraded without `JWT_RS256_PRIVATE_KEY` has none
and keeps signing ID tokens with EdDSA, until you import one with the variable
or [create one](#adding-a-key-auth-serverkeyscreate).

**Make it 3072 bits. It must be at least 2048, and the boot checks it.** The
key boot step refuses a shorter `JWT_RS256_PRIVATE_KEY` (RFC 7518 §3.3): the
server stops at startup with an `InvalidConfigurationError` that names the
variable and gives the key's length in its details, and it stores nothing. A
key of 2048 bits up to 3072 is accepted, and every boot logs a warning that
names the variable and the key's length: QAuth generates RSA keys of 3072
bits, the interim size CNSA 1.0 names, and a later release may refuse shorter
ones ([#1251](https://github.com/qauth-labs/qauth/issues/1251)). The same
warning covers every published RSA key in use in any realm, imported or
generated by an earlier release. Upstream identity keys are never published,
so it does not cover them.

```bash
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out jwt-rs256-private.pem
openssl pkey -in jwt-rs256-private.pem -pubout -out jwt-rs256-public.pem

# The size, if you want to see it:
openssl rsa -in jwt-rs256-private.pem -noout -text | head -1
# → "Private-Key: (3072 bit, 2 primes)" (or larger)
```

Set `JWT_RS256_PRIVATE_KEY` (or `_PATH`); `JWT_RS256_PUBLIC_KEY` (or `_PATH`)
is optional, as for EdDSA: the key step derives the public half itself. An
optional `JWT_RS256_KID` gives the published RSA JWK a stable `kid`; without
it the key's `kid` is its RFC 7638 thumbprint.

For the full certification flow — deploying, driving the conformance suite,
and the residual-uncertainty checklist — see the
[OIDF OP Certification Runbook](https://github.com/qauth-labs/qauth/blob/main/docs/oidf-op-certification-runbook.md).

#### Access tokens for a resource that verifies RSA only

A resource server that verifies RSA signatures only, such as a third-party API
a workload reaches by exchanging a QAuth token for its own (RFC 7523), cannot
take the realm's EdDSA or ES384 access tokens. Register it as a protected
resource that asks for RS256 (#1177): `access_token_signing_alg: "RS256"` in
the seed manifest's `resources` entry, or `accessTokenSigningAlg` in the admin
API's `resourceServers.*` operations.
Every access token whose audience is that resource is then signed with the
realm's active RS256 `token_signing` key, the key of its ID tokens, with
`typ: at+jwt`; the [integration guide](/integrate/oauth-flow/#access-tokens-for-a-resource-server-that-verifies-rsa-only)
shows the client's side.

- The token is signed with the RS256 key the realm already has: no other key
  is made for it. The admin API refuses RS256 while the realm holds no active
  RS256 key (422, naming the key); create one first with
  `pnpm nx run auth-server:keys:create --realm=<realm> --purpose=token_signing --algorithm=RS256`.
  So does its realm-file import, which takes the same entry in its
  [`resources` section](/reference/realm-file/#resources), for a resource it
  registers or whose algorithm it changes. The seed (`db:seed-oauth-clients`)
  does not check the key.
- Retire the realm's RS256 key, or let it go, and the token endpoint refuses
  every token for the resource with `server_error` (the event reason
  `access_token_signing_key_missing`): it never signs one with another key,
  which the resource would refuse. Rotate the RS256 key like any other: the
  next key is published before it signs.
- With hybrid signing on, an RS256 access token is hybrid once the RS256 key
  has its set (#1235): its header names the set's ML-DSA key, its signatures
  are stored, and the token response carries `access_token_pqc_signature`.
  A resource server that verifies RSA signatures only reads the classical
  half and ignores the rest. An RS256 key that `JWT_RS256_PRIVATE_KEY` holds
  has no set, and its access tokens stay classical.
- A token for the resource is issued only to a client whose `audience` lists
  it (for the JWT bearer grant, its ID-JAG targets), on every grant: any
  other client is refused with `invalid_target`, at `/oauth/authorize` before
  sign-in and at the token endpoint. A third party that trusts a token by its
  issuer and audience alone would otherwise take one issued to any client of
  the realm. A dynamically registered client lists nothing.
- QAuth's own APIs accept no RS256 access token, and introspection answers
  `active: false` for one: the token is for the resource that asked for it.
  Revocation does not reach one either: `/oauth/revoke` answers `200` and the
  token stays valid at the resource until it expires, so its lifetime is the
  only bound on a leaked one.

A resource may ask for `ML-DSA-44`, `ML-DSA-65` or `ML-DSA-87` the same way,
for a resource server that verifies ML-DSA: its tokens are then signed with
the realm's key of that set, and introspection reports them active. See
[Keys for plain ML-DSA tokens](#keys-for-plain-ml-dsa-tokens).

### ML-DSA-65 seed — only with hybrid signing

Only used when `HYBRID_SIGNING_ENABLED=true`, the default since 0.2.11
(#1195). A fresh realm gets its set generated; set the variable to import a
seed you already have, together with `JWT_PRIVATE_KEY`. An imported pair is
kept as it is, with a warning at every boot, and never moves to the mode's
set. Unlike EdDSA/RS256, this is not a PEM key: QAuth's
canonical private form is the raw **32-byte seed**, base64url-encoded,
unpadded (`libs/server/config/src/lib/schemas/crypto.ts` validates exactly
this shape at startup — wrong length or alphabet fails fast with a clear
message, without printing the seed).

Generate 32 CSPRNG bytes and encode them as unpadded base64url:

```bash
openssl rand 32 | base64 | tr '+/' '-_' | tr -d '=\n'
```

Set the result as `JWT_MLDSA_PRIVATE_KEY` (or point
`JWT_MLDSA_PRIVATE_KEY_PATH` at a file containing it). Hybrid signing also
needs a `SIGNING_ALGORITHM_MODE` that names an ML-DSA set, as the default
does, or the boot fails fast.
An optional `JWT_MLDSA_KID` names the key in the published JWKS.

**Treat the seed like a private key** — anyone with it can forge the
post-quantum component of a hybrid token.

See the [PQC Operator Runbook](/operate/pqc-runbook/) for hybrid signing and
turning it off, the [PQC Verifier Guide](/operate/pqc-verifier-guide/) for
what changes for token verifiers once this is on, and the
[Security Gate Review](/reference/records/security/005-pqc-hybrid-signing-review/) for
the reviewed behavior and the pre-default-on checklist.

## Environment variables

Verified against `libs/server/config/src/lib/schemas/jwt.ts`,
`libs/server/config/src/lib/schemas/crypto.ts`,
`libs/server/config/src/lib/schemas/key-rotation.ts`, the KEK keys of the
configuration registry and the three adapters' settings.

| Variable                          | Default                                                                        | What it is                                                                       |
| --------------------------------- | ------------------------------------------------------------------------------ | -------------------------------------------------------------------------------- |
| `KEK_PROVIDER`                    | `local`                                                                        | Where the KEK lives: `local`, or an adapter's name, such as `aws-kms` or `vault` |
| `KEK` / `KEK_PATH`                | none; outside production, a published development KEK                          | The KEK of the `local` provider, as base64 of 32 bytes; the file wins            |
| `KEK_PREVIOUS` / `_PATH`          | none                                                                           | The KEK in use before a change of KEK; only opens keys                           |
| `KEK_AWS_KMS_KEY_ID`              | none; required with `aws-kms`                                                  | The key ARN of a symmetric KMS key                                               |
| `KEK_AWS_REGION`                  | the region the ARN names                                                       | The key's region; must agree with the ARN                                        |
| `KEK_VAULT_ADDR`                  | none; required with `vault`                                                    | The `https://` origin of the Vault server                                        |
| `KEK_VAULT_TRANSIT_KEY`           | none; required with `vault`                                                    | The name of the Transit key that is the KEK                                      |
| `KEK_VAULT_TRANSIT_MOUNT`         | `transit`                                                                      | The path the Transit engine is mounted at                                        |
| `KEK_VAULT_NAMESPACE`             | none                                                                           | The Vault namespace, sent as `X-Vault-Namespace`                                 |
| `KEK_VAULT_CA_CERT_FILE`          | none; Node's own CA certificates                                               | A PEM file of the CAs that sign Vault's certificate                              |
| `KEK_VAULT_TOKEN_FILE`            | none                                                                           | Token login: a file holding a Vault token                                        |
| `KEK_VAULT_ROLE_ID`               | none                                                                           | AppRole login: the role ID                                                       |
| `KEK_VAULT_SECRET_ID_FILE`        | none                                                                           | AppRole login: a file holding a secret ID                                        |
| `KEK_VAULT_APPROLE_MOUNT`         | `approle`                                                                      | The path the AppRole auth method is mounted at                                   |
| `KEK_PKCS11_MODULE`               | none; required with `pkcs11`                                                   | The absolute path of the HSM vendor's PKCS#11 library                            |
| `KEK_PKCS11_SLOT`                 | none; required with `pkcs11`                                                   | The ID of the slot that holds the token                                          |
| `KEK_PKCS11_KEY_LABEL`            | none; required with `pkcs11`                                                   | The label of the AES-256 key that is the KEK                                     |
| `KEK_PKCS11_PIN_PATH`             | none; required with `pkcs11`                                                   | A file holding the token's user PIN                                              |
| `KEK_PKCS11_MECHANISM`            | `aes-gcm`                                                                      | `aes-gcm`, or `aes-key-wrap` for an HSM without AES-GCM                          |
| `JWT_PRIVATE_KEY` / `_PATH`       | none                                                                           | EdDSA or ES384: imported into the key store when set                             |
| `JWT_PUBLIC_KEY` / `_PATH`        | derived from the private key                                                   | EdDSA or ES384: checked when set; verifies tokens without a `kid`                |
| `JWT_RS256_PRIVATE_KEY` / `_PATH` | none                                                                           | RS256: imported when set                                                         |
| `JWT_RS256_PUBLIC_KEY` / `_PATH`  | derived from the private key                                                   | RS256: checked when set                                                          |
| `JWT_RS256_KID`                   | the key's thumbprint                                                           | RS256: the imported key's `kid`                                                  |
| `JWT_MLDSA_PRIVATE_KEY` / `_PATH` | none                                                                           | ML-DSA: imported with `JWT_PRIVATE_KEY` as a hybrid pair when set                |
| `JWT_MLDSA_KID`                   | the key's thumbprint                                                           | ML-DSA: the imported key's `kid`                                                 |
| `HYBRID_SIGNING_ENABLED`          | `true` (since 0.2.11)                                                          | Signs hybrid access tokens                                                       |
| `SIGNING_ALGORITHM_MODE`          | `ecdsa-p384+ml-dsa-87+slh-dsa-sha2-128f`; `ecdsa-p384` with hybrid signing off | Must name an ML-DSA set for hybrid signing                                       |
| `KEY_ROTATION_PERIOD_DAYS`        | `90`                                                                           | The days a key serves before the scheduled rotation replaces it                  |
| `KEY_PREPUBLISH_DAYS`             | `7`                                                                            | The days a `next` key is published before it signs; at most the period           |
| `KEY_RETIRED_RETENTION_DAYS`      | `14`                                                                           | The days a retired key is kept at least                                          |

## See also

- [Upgrades](/operate/upgrades/#upgrading-from-01-to-02) — the upgrade to 0.2
  that imports the key variables, and when to remove them.
- [Topology](/operate/topology/) — where the signer and the KEK sit in a
  deployment.
- [Docker](/operate/docker/) — where these keys get mounted into the stack.
- [Service roles](/operate/service-roles/) — which processes may hold these
  keys once the roles run apart.
- [PQC Verifier Guide](/operate/pqc-verifier-guide/) — the ML-DSA key from a
  verifier's perspective.
