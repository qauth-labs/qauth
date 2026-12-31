# @qauth-labs/server-keys

The keys QAuth stores per realm and purpose: the fixed list of key purposes, key generation,
envelope encryption, the provider of the key-encryption key (KEK) that protects them, and the
signer, the one component that uses them
([ADR-019 Decision 9](../../../docs/adr/019-deployment-topology-and-trust-boundaries.md)).

> **Status:** the library, its default provider, the in-process signer and the key boot step are
> complete. The auth-server registers the signer's wiring,
> [`@qauth-labs/fastify-plugin-signer`](../../fastify/plugins/signer/README.md), for the key boot
> step that imports the environment keys at first boot (#485). Token signing moves onto the signer
> with #491, and the session cookie with #493.

## Entry points

| Import                            | Holds                                                                                                                                                | Who may import it                                                          |
| --------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------- |
| `@qauth-labs/server-keys`         | The `Signer` interface, the caller roles and their policy, the `typ` table, the key purposes, the approval of a key operation, and the typed errors. | Any project.                                                               |
| `@qauth-labs/server-keys/custody` | The KEK provider, envelope encryption, key generation, the key factory, the in-process signer and the storage ports. Everything that touches a KEK.  | This library, the signer's wiring and the KEK adapter packages, no others. |

ADR-019 provisions the KEK to the signer role alone, so a rule in `.oxlintrc.json` fails
`nx lint` for an import of `@qauth-labs/server-keys/custody`, or of a deep path into the package,
from any other project. Every other component signs, encrypts and reads keys through `Signer`. The
KEK adapter packages are on that rule's list too, since they implement `KekProvider` and run in the
signer's process: [`@qauth-labs/keys-aws-kms`](../../keys/aws-kms/README.md) (#577) and
[`@qauth-labs/keys-vault`](../../keys/vault/README.md) (#578).
[`@qauth-labs/keys-pkcs11`](../../keys/pkcs11/README.md) (#579) is the third.

## Overview

Each stored key gets its own random 256-bit data key. The data key encrypts the key material with
AES-256-GCM ([NIST SP 800-38D](https://csrc.nist.gov/pubs/sp/800/38/d/final)), and a
`KekProvider` wraps the data key under the KEK. A KEK rotation therefore re-wraps only the data
keys; the material stays as it is.

- **`sealKeyMaterial` / `openKeyMaterial`**: encrypt and decrypt one key's material. The result has
  the columns `realm_keys` stores: `ciphertext` (with its tag), `iv`, `wrapped_dek`, `kek_ref` and
  `aad_version`.
- **`encodeKeyAad`**: the associated data both GCM operations authenticate. It binds `realmId`,
  `purpose`, `scopeId`, `kid`, `algorithm` and the format version, so a row copied to another
  realm, purpose or key fails to open. The format is fixed, and a test vector pins it.
- **`KekProvider`**: `wrap(dek, aad)`, `unwrap(wrapped, aad, kekRef)` and `health()`, and an
  optional `close()` that releases a backend session, which the signer calls when the server
  closes. Providers wrap data keys only. Signing stays in the signer, because KMS support for EdDSA
  and ML-DSA varies.
- **`loadKekProvider`**: creates the provider `KEK_PROVIDER` selects.
- **`runKekProviderContract`**: the tests every provider passes.
- **`KEY_PURPOSES`**: the fixed list of key purposes and their rules. See
  [Key purposes](#key-purposes).
- **`generateKeyMaterial`**: a new key of one algorithm, with its `kid`.
- **`createKeyFactory`**: `createKey` and `provisionRealmKeys`, which generate, seal and store keys,
  and `activateNextKey` and `deleteScopedKeys` for the scoped keys. See
  [Creating keys](#creating-keys) and [Scoped keys](#scoped-keys).
- **`bootRealmKeys`**: a realm's key boot step, which imports the key variables and creates the
  standard keys the realm lacks. See [Importing the key variables](#importing-the-key-variables).

The library may import only `scope:core` and `scope:shared` libraries. Its `type:key-custody` tag
carries that rule in `.oxlintrc.json`.

- **`Signer`** and **`createInProcessSigner`**: see [The signer](#the-signer).

## The default provider

`KEK_PROVIDER=local`, the default, keeps the KEK in the signer's memory.

| Variable            | Meaning                                                       |
| ------------------- | ------------------------------------------------------------- |
| `KEK`               | The KEK, as the base64 of 32 random bytes.                    |
| `KEK_PATH`          | A file holding the KEK as base64. It wins over `KEK`.         |
| `KEK_PREVIOUS`      | The KEK in use before a rotation. It only unwraps.            |
| `KEK_PREVIOUS_PATH` | A file holding the previous KEK. It wins over `KEK_PREVIOUS`. |

```console
openssl rand -base64 32 > /run/secrets/qauth-kek
chmod 600 /run/secrets/qauth-kek
```

- A KEK that is not base64 of exactly 32 bytes is refused, with an error that names the variable
  and never the value.
- A KEK file that group or others can read or write gives a warning.
- `kekRef` is the first 8 bytes of the KEK's SHA-256, in hex. It is stored with each key and is
  safe to log. The KEK itself is held as a key object and appears in no property, error or warning.
- Outside production, an unset KEK falls back to `DEV_KEK_DEFAULT`, a published development key,
  with a warning. `NODE_ENV=production` refuses a missing KEK and the development KEK, as `KEK` and
  as `KEK_PREVIOUS`.

During a KEK rotation, set the new KEK as `KEK` and the old one as `KEK_PREVIOUS`. New data keys are
wrapped under the new KEK, and keys wrapped under the old one still open until they are re-wrapped.

## KEK rotation

`createKekRewrap({ store, kekProvider })` (custody) moves the stored keys from one KEK to another
(#545). `rewrapAll({ from, to, approval, onAudit })` unwraps each key's data key under the KEK
reference `from` and wraps it under `to`, which must be the KEK the provider wraps under; the
material, its IV and `aadVersion` stay as they are, and each new wrap must open to the same data key
before it is written. It refuses a `to` the provider does not wrap under, the published development
KEK as `to` in every environment, and a `from` it holds no KEK for, before it uses its approval, an
`ApprovedOperation` of `kek.rotate` bound to the canonical record
`{ op, from, to, requester, nonce }` (`kekRotationOperation`, on the public entry point). One key
moves per write, which matches only the row as it was read, so a run that stops resumes when run
again. The report counts the keys per KEK reference and says whether the node opens each one;
`complete` is true only when every key is on `to`, none failed and `to` opens: a key left under
any other reference, a mistyped `from` included, keeps it false.
`census()` counts alone. The auth server's operator command `auth-server:keys:rewrap` runs it.

## Usage

```typescript
import {
  loadKekProvider,
  openKeyMaterial,
  sealKeyMaterial,
} from '@qauth-labs/server-keys/custody';

const provider = await loadKekProvider({
  env: process.env,
  warn: ({ variable, message }) => log.warn({ variable }, message),
});

const identity = {
  realmId,
  purpose: 'token_signing',
  scopeId: null,
  kid,
  algorithm: 'EdDSA',
};
const sealed = await sealKeyMaterial(provider, pkcs8, identity);
// Store sealed.ciphertext, sealed.iv, sealed.wrappedDek, sealed.kekRef and sealed.aadVersion.

const material = await openKeyMaterial(provider, sealed, identity);
// Import the key, then zero the buffer: material.fill(0).
```

`openKeyMaterial` throws a `KeyDecryptionError` when the identity, the wrapped data key or the
ciphertext does not match, and an `UnknownKekRefError` when no configured KEK has the row's
`kekRef`. It never tries another KEK.

## Writing an adapter

An adapter is an optional package named `@qauth-labs/keys-<name>`, selected with
`KEK_PROVIDER=<name>` and imported only when selected. It exports
`createKekProvider(context): KekProvider`, reads its own settings from `context.env`, and reports
configuration warnings through `context.warn`. It lives under `libs/keys/<name>`, is tagged
`type:kek-adapter` (no project may depend on it) and is added to the key custody guard's
`excludeFiles` in `.oxlintrc.json`. [`@qauth-labs/keys-aws-kms`](../../keys/aws-kms/README.md) and
[`@qauth-labs/keys-vault`](../../keys/vault/README.md) are two, and
[`@qauth-labs/keys-pkcs11`](../../keys/pkcs11/README.md) a third.

- Bind the associated data. A byte-oriented backend can authenticate `encodeKeyAad(aad)`.
- Return a fresh buffer from every `unwrap`. The caller zeroes it, so never hand out a cached data
  key.
- Map backend failures onto the typed errors: `KeyDecryptionError` for bytes that do not
  authenticate, `UnknownKekRefError` for a reference it holds no key for, `KekUnavailableError` for
  an outage or throttling, and `KekAccessDeniedError` for a refused call. Callers branch on `code`
  (`isKeyCustodyError`), since an adapter may carry its own copy of this library.
- Run the contract against the backend or a test double of it:

```typescript
import { runKekProviderContract } from '@qauth-labs/server-keys/custody';
import { describe, it } from 'vitest';

runKekProviderContract({ name: 'my-adapter', createProvider, describe, it });
```

## Key purposes

`realm_keys.purpose` stores one of these names. The list is part of the wire-level promise once keys
exist, so a purpose that has no consumer yet still has its entry. The first algorithm is the
default.

| Purpose                      | Kind       | Algorithms                                          | Scoped | Published | Rotation |
| ---------------------------- | ---------- | --------------------------------------------------- | ------ | --------- | -------- |
| `token_signing`              | signing    | `EdDSA`, `ES384`, `RS256`, `ML-DSA-65`, `ML-DSA-87` | no     | yes       | 90 days  |
| `event_signing`              | signing    | `EdDSA`, `ES384`, `RS256`                           | no     | yes       | 90 days  |
| `federation_entity`          | signing    | `RS256`, `ES256`, `EdDSA`                           | no     | yes       | manual   |
| `trust_anchor`               | signing    | `RS256`, `ES256`, `EdDSA`                           | no     | yes       | manual   |
| `oid4vp_request_signing`     | signing    | `ES256`                                             | no     | yes       | manual   |
| `oid4vp_response_encryption` | encryption | `ECDH-ES`                                           | no     | yes       | 90 days  |
| `data_at_rest`               | symmetric  | `A256GCM`                                           | no     | no        | 90 days  |
| `cookie_hmac`                | symmetric  | `HS256`                                             | no     | no        | 90 days  |
| `webhook_signing`            | symmetric  | `HS256`                                             | yes    | no        | manual   |
| `upstream_client_assertion`  | signing    | `RS256`, `ES256`, `EdDSA`                           | yes    | yes       | manual   |
| `agent_upstream_identity`    | signing    | `RS256`, `ES256`, `EdDSA`                           | yes    | no        | manual   |
| `agent_wrap`                 | symmetric  | `A256GCM`                                           | no     | no        | 90 days  |

- **Scoped**: each key belongs to one owner inside the realm, named by `scope_id`: a webhook
  subscription, an upstream provider, or an upstream app identity (ADR-014 §13).
- **Published**: the public half is stored in `realm_public_keys`, where roles that hold no key can
  read it. Its consumer decides where it appears: the JWKS, an entity configuration or client
  metadata.
- **Manual rotation**: someone outside the deployment holds the key or its public half, such as
  the subscriber of a webhook secret, the certificate that names the OID4VP verifier key, or the
  superior whose subordinate statement lists the federation entity keys.
- `ML-DSA-65` and `ML-DSA-87` are never created alone. Each is the second key of a hybrid
  `token_signing` pair (ADR-005): `ML-DSA-65` unless `createKey` names `ML-DSA-87` as its
  `companion` (#1198). A realm changes its partner only by a new pair, and a rotation keeps the
  active pair's partner. The federation keys take no ML-DSA key until OpenID Federation names one.
- Only a federation-operator deployment creates `trust_anchor` keys.

## Creating keys

`createKeyFactory` takes the deployment's switches and returns `createKey`, `provisionRealmKeys`,
`activateNextKey` and `deleteScopedKeys`.

```typescript
import { createKeyFactory } from '@qauth-labs/server-keys/custody';

const keys = createKeyFactory({
  store, // a RealmKeyStore, below
  kekProvider: provider,
  enabledSignatureAlgorithms: cryptoEnv.enabledSignatureAlgorithms, // SIGNING_ALGORITHM_MODE
  hybridSigning: cryptoEnv.HYBRID_SIGNING_ENABLED,
});

await keys.provisionRealmKeys(realmId); // token_signing, event_signing, cookie_hmac, data_at_rest
const [webhook] = await keys.createKey({
  realmId,
  purpose: 'webhook_signing',
  scopeId: subscriptionId,
});
// webhook.secret: 'whsec_…', shown to the subscriber once
await keys.createKey({ realmId, purpose: 'token_signing', algorithm: 'RS256' });
```

`createKey` generates the key, seals it under the KEK, checks that the realm holds no key with the
new `kid`, and writes `realm_keys` and `realm_public_keys` in one transaction. A new key is
`active` unless the caller asks for `next`. It refuses with a `KeyCreationRefusedError` before
anything is generated when:

- the purpose is unknown, or is `trust_anchor` outside a federation-operator deployment;
- the purpose does not allow the algorithm;
- `SIGNING_ALGORITHM_MODE` does not enable the algorithm. The mode governs `EdDSA`, `ES384`,
  `ML-DSA-65` and `ML-DSA-87`: every mode enables both classical algorithms, and every mode with
  `+ml-dsa-` both ML-DSA sets; it does not name the other algorithms;
- a scoped purpose gets no scope id, or an unscoped one gets one.

A `kid` the realm already uses gives a `KeyIdConflictError`. A second `active` key for the same
realm, purpose, scope and algorithm gives an `ActiveKeyConflictError`; a replacement is created as
`next`. A second `next` key for the same realm, purpose, scope and algorithm gives a
`NextKeyConflictError`: a rotation has one key waiting. `EdDSA` and `ES384` count as one algorithm
here, the purpose's `leadAlgorithms`: an `active` or `next` key of one beside an `active` or `next`
key of the other gives a `KeyCreationRefusedError` with the reason `CLASSICAL_ALGORITHM_CONFLICT`,
since a realm signs with one classical algorithm (#1245). Nothing is stored in any of these cases.

A key created with no `algorithm` gets the purpose's default: for `token_signing` and
`event_signing`, the first classical algorithm of the enabled list, so `ES384` under an
`ecdsa-p384` mode and `EdDSA` otherwise.

A `webhook_signing` key's result carries `secret`, the new secret in the Standard Webhooks form
(`whsec_` and the base64 of its 32 bytes). That result is the only place the secret ever appears: no
later call of the factory or the signer returns it. No other purpose's result carries a secret.

With `HYBRID_SIGNING_ENABLED` on, an `EdDSA` or `ES384` `token_signing` key is created with an
ML-DSA key, the one its `companion` names or else the mode's set, and both rows share one
`pair_id`. A `companion` given
for any other key is refused (`NO_HYBRID_PAIR`).

`provisionRealmKeys` creates a realm's standard keys in one transaction: all of them or none. It
skips a purpose that already holds an active key of its default algorithm (with hybrid signing on,
both keys of the `token_signing` pair), so it can run at every boot. It refuses a realm that holds
only one half of that pair. Two calls for one realm must not run at once: a caller on several nodes
serializes them, as the boot step's advisory lock does (#485). Both functions take an outer
transaction (`tx`) so a realm and its keys can be created together.

`federationOperator` is the seam for the federation-operator deployment. It defaults to `false`;
the federation work names the switch that sets it.

### Scoped keys

A webhook subscription's secrets and an upstream provider's client-assertion keys are scoped keys:
`scope_id` is the subscription id or the provider id. The subscription and provider records belong
to the events and upstream-login work; this library creates, rotates and deletes their keys.

```typescript
const scope = {
  realmId,
  purpose: 'webhook_signing',
  scopeId: subscriptionId,
} as const;

const [current] = await keys.createKey(scope); // current.secret, shown once
const [next] = await keys.createKey({ ...scope, status: 'next' }); // next.secret, shown once
// ... at least 7 days later:
await keys.activateNextKey(scope); // next signs alone; the old secret is retired

await keys.deleteScopedKeys({ ...scope, tx }); // with the subscription, in its transaction
```

A rotation follows the overlap rules of the automatic rotation (ADR-019, #542):

- It starts with `createKey({ ..., status: 'next' })`. A next client-assertion key is published at
  once, in the provider's JWKS (`getUpstreamJwks`), but does not sign. A next webhook secret is
  shown to the subscriber and signs every message beside the active one, so the receiver can switch
  at any time.
- `activateNextKey` makes the next key `active` and the active key `retired`, in one transaction. It
  refuses with a `KeyChangeRefusedError` (`OVERLAP_NOT_ELAPSED`, with `notBefore`) until the next
  key has been published, or handed out, for `prepublishMs` (default 7 days,
  `DEFAULT_KEY_PREPUBLISH_DAYS`).
- A retired client-assertion key stays in the provider's JWKS for `retiredRetentionMs` (default 14
  days, `DEFAULT_KEY_RETIRED_RETENTION_DAYS`). A retired webhook secret signs nothing more.
- `activateNextKey` takes scoped purposes only; the scheduled rotation (`createKeyRotation`, #542)
  rotates the others.

`deleteScopedKeys` deletes every key of one scope, whatever its status, with their public rows. It is
the hook the deletion of a subscription or a provider calls, in the same transaction (`tx`), so the
owner and its keys go together. A signer that holds one of the keys in memory drops it at its next
key-list read, within one refresh interval.

### Manual rotation

`createKeyRotation(...).rotateNow` starts the rotation of one purpose of a realm before it is due
(ADR-019 Decision 9, #544). It takes the purposes the scheduled rotation rotates
(`AUTOMATIC_ROTATION_PURPOSES`) and no scope id; scoped keys rotate through their owners' operations
above, and the federation keys through their own.

```ts
const record = await rotation.rotateNow({
  realmId,
  purpose: 'token_signing',
  approval, // ApprovedOperation<'keys.rotate', Tx>: required, consumed in the rotation's transaction
  onAudit: async (entry, tx) => {
    /* write the audit row: entry.actor, entry.approvalId */
  },
  onStep: async (step, tx) => {
    /* one `next_created` step per new key or hybrid pair */
  },
});
```

- It is a security operation (ADR-019 Decision 7), so it runs only under an `ApprovedOperation`: the
  approval of exactly this rotation. The type is required, so a call without one, or with the
  approval of another operation, does not compile; at run time a missing or malformed approval is
  refused with an `OperationApprovalError` before anything is read. The interface is structural, so
  the type cannot tell a real approval from an object shaped like one: the guarantee lies in
  `consume`, which the admin API's approvals (#512) implement, and the break-glass CLI may on a
  key-holding host.
- The binding: `rotateNow` builds the canonical record `{ op: 'keys.rotate', realm, purpose, scope,
  requester, nonce }` from its own arguments, the approval's requester and its nonce
  (`keyRotationOperation`), and hands the SHA-256 of its RFC 8785 form (`operationDigest`) to
  `approval.consume(digest, tx)`. A golden test pins the record's bytes. `consume` resolves only for
  the digest of the record it rebuilds from what its approver approved, compared in constant time,
  and records the use with a conditional write in `tx`, a transaction of the database the approval
  lives in. The admin API's approval is filed for its own canonical request, which holds the same
  realm, purpose, requester and nonce and whose hash the passkey challenge is derived from; the
  admin route rebuilds this record from that request. To refuse, `consume` rejects with an
  `OperationApprovalError`; any other error is a fault, passed on as it is.
- `tx`, a transaction of the store, runs the rotation inside the caller's own (#1510): the admin API
  gives its call's, so the keys, the approval's use and the audit row commit together. `retireNow`
  takes one too.
- For each algorithm the realm holds an active key of, it creates the `next` key at once (both keys
  of a hybrid pair together), which is published at once and signs nothing. The windows hold: the
  new key carries the moment it may sign as its `activateAt`, and the scheduled rotation switches
  to it then, once it has been published for `prepublishMs`, however much of the active key's
  period is left; the old key stays for the retention after that. Any other `next` key (the job's
  own, or one made with `createKey({ status: 'next' })`) waits for the period as well: only the
  rotation's own factory call (`createPlannedNextKey`, not exported) writes the moment. A key that
  must go at once is retired in an emergency instead (#551).
- A `next` key that waits already is the rotation's key: it is returned (`created: false`), on its
  own schedule, and no second one is made. The approval is consumed either way, and `onAudit` is called once per
  operation, with the actor and the approval id, after the keys changed. Everything runs in one
  transaction under the realm's key lock: a refusal of `consume`, or a throw of either hook, leaves
  the keys as they were.

### What an operation would do

Two pure functions answer it from the keys' metadata alone, with no KEK, for a page that shows the
keys (#1510). Each is the plan the operation itself runs on, so what an admin reads is what then
happens.

- `plannedKeyRotation({ purpose, algorithm, keys, settings, hybridSigning, now })`: the `next` keys
  that wait, when they were or are to be published, and the earliest moment they sign; `null` for a
  key that nothing rotates on a schedule.
- `planKeyRetirement(named, keys, now)`: the keys an emergency retirement takes out with the one it
  names, and since when one of them may have signed: what the retirement revokes from.

### What is stored

- **`kid`**: the RFC 7638 SHA-256 thumbprint of the public JWK for an asymmetric key, and 128 random
  bits for a symmetric one.
- **Sealed material**: PKCS#8 DER for `EdDSA`, `ES384`, `RS256`, `ES256` and `ECDH-ES`; the 32-byte seed for
  `ML-DSA-65`; 32 random bytes for `HS256` and `A256GCM`. The plaintext is zeroed after sealing.
- **Public JWK**: fully specified, with `kid`, `alg` and `use`, for a published purpose only.

### The store

This library may not import `@qauth-labs/infra-db`, so it writes through a `RealmKeyStore` port
shaped like the realm keys repository (#461): `findByKid`, `listByRealm`, `create`, `updateStatus`
and `deleteByScope`. The signer's wiring builds it from the repository:
`createRepositoryKeyStore(db)` in `@qauth-labs/fastify-plugin-signer`.

## Importing the key variables

Before the key store, a deployment configured its keys in environment variables. ADR-019's answer
on existing issuers imports them once, at the first boot after the upgrade, into the default realm's
store (#485). `bootRealmKeys` is that step; the signer's wiring runs it at every boot, on every node.

```typescript
import { bootRealmKeys } from '@qauth-labs/server-keys/custody';

const result = await bootRealmKeys({
  store, // a RealmKeyBootStore: the factory's store, plus lockRealm, listPublicKeys and getWrappedKey
  kekProvider,
  enabledSignatureAlgorithms: cryptoEnv.enabledSignatureAlgorithms,
  hybridSigning: cryptoEnv.HYBRID_SIGNING_ENABLED,
  realmId,
  environmentKeys: {
    ed25519: { privateKey: { value: pem, variables: ['JWT_PRIVATE_KEY'] } },
    cookieSecret: { value: secret, variables: ['SESSION_COOKIE_SECRET'] },
  },
});
// result.imported, .replaced, .alreadyStored, .inactive and .generated name keys by kid; no material.
```

| Variable                                           | Becomes                                                                                      |
| -------------------------------------------------- | -------------------------------------------------------------------------------------------- |
| `JWT_PRIVATE_KEY` (or `_PATH`)                     | The active classical `token_signing` key: an Ed25519 or a P-384 one.                         |
| `JWT_RS256_PRIVATE_KEY` (or `_PATH`)               | The active RS256 `token_signing` key.                                                        |
| `JWT_MLDSA_PRIVATE_KEY` (or `_PATH`)               | With hybrid signing on only: the ML-DSA-65 key, in one hybrid pair with the classical key.   |
| `SESSION_COOKIE_SECRET`                            | The active `cookie_hmac` key, the secret's UTF-8 bytes.                                      |
| `OID4VP_VERIFIER_SIGNING_KEY` (or `_PATH`)         | The active ES256 `oid4vp_request_signing` key: EC P-256, PKCS#8 or SEC1 PEM, kept as PKCS#8. |
| `JWT_PUBLIC_KEY`, `JWT_RS256_PUBLIC_KEY` (`_PATH`) | Nothing: the public key is derived with `node:crypto`, and one that differs stops the boot.  |

- The `kid` is `JWT_RS256_KID` or `JWT_MLDSA_KID` when set, else the RFC 7638 thumbprint, as for a
  generated key. The cookie key gets a random `kid`. The OID4VP verifier key's `kid` is its
  thumbprint: a request object names its key through `x5c`, not `kid`.
- A signing key counts as stored when the realm has a published key with the same public key,
  whatever its `kid`. So the import happens once, and removing `JWT_RS256_KID` later changes nothing.
- The cookie secret counts as stored when a stored `cookie_hmac` key holds the same bytes. It has
  no public half, so each stored cookie key is opened with the KEK, the active one first, and
  compared with the secret in constant time (the SHA-256 digests of both); every opened copy is
  zeroed (#493).
- A signing key or a cookie secret the store lacks, while the realm has an active key of its
  algorithm, replaces that key: the stored key, and its hybrid partner, are retired, and a
  published one is unpublished at once (`replaced`). Until rotation through the store ships (manual
  rotation #544, emergency retirement #551), changing the variable is how a deployment replaces a
  signing key or the cookie key. Tokens are signed with the stored keys (#491) and the session
  cookie with the realm's cookie key (#493), so the replacement is what signs from then on. A
  replaced cookie key is never published: it is the realm's previous cookie key, so cookies it
  signed keep verifying until the next replacement (a retention limit comes with
  rotation through the store, #542).
- A variable that holds a key the store keeps, but not as its active key (one a replacement
  retired), changes nothing; it is reported in `inactive`.
- It all runs in one transaction under `lockRealm`, a transaction-level advisory lock: nodes that
  boot together import once.
- After the import, `provisionRealmKeys` fills the standard keys still missing. A fresh realm, one
  with no `token_signing` key that imported none, also gets an RS256 `token_signing` key: OpenID
  Connect requires an OP to support RS256 ID tokens.

It stores nothing and throws an `InvalidConfigurationError`, naming the variables and never a value,
when:

- a key must be imported and the KEK is the published development KEK (no `KEK` or `KEK_PATH`);
- a configured public key is not the private key's public half, or an RSA key is shorter than 2048
  bits;
- a variable holds a key the realm marked `compromised`;
- one key of the hybrid pair is new to the store and the other is not: both keys of a pair are
  stored, and replaced, together;
- a new key comes with a configured `kid` (`JWT_RS256_KID`, `JWT_MLDSA_KID`) that is already
  another stored key's: a new key needs a new `kid`.

The OID4VP verifier key is imported like a signing key (#546): once, then a warning at each later
boot until the variable is removed. Its certificate chain (`OID4VP_VERIFIER_CERTIFICATE_CHAIN*`)
is public configuration and stays a variable; the auth server checks at boot that the chain's leaf
names the stored key. `OID4VP_RESPONSE_KEY_SECRET` is not imported: the ephemeral response keys are
sealed with the realm's `data_at_rest` key instead (see [Data at rest](#data-at-rest)).

## The signer

`Signer` is the one interface for private-key work. Every call names the caller's role first:

```typescript
const token = await signer.signJws('api', {
  realmId,
  purpose: 'token_signing',
  typ: 'at+jwt',
  claims: { sub, aud, client_id, scope, iat, exp, jti },
});
```

| Operation                                                                    | Returns                                                                                                                                                                                                                                                                                       |
| ---------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `signJws({ realmId, purpose, typ, algorithm?, claims })`                     | A compact JWS signed by the realm's active key of the purpose. `algorithm` defaults to the realm's active classical algorithm for `token_signing` and `event_signing` (`EdDSA` or `ES384`), else the purpose's default; a logout token's is the ID tokens' (`idTokenAlgorithm`) and no other. |
| `signHybrid({ realmId, typ, claims })`                                       | The detached-parallel hybrid carrier of ADR-005: `{ token, pqcSignature, pqcAlg }`. Needs `HYBRID_SIGNING_ENABLED`.                                                                                                                                                                           |
| `signWebhook({ realmId, subscriptionId, id, timestamp, body })`              | The `webhook-signature` header value. See [Webhook signatures](#webhook-signatures).                                                                                                                                                                                                          |
| `signClientAssertion({ realmId, providerId, audience, algorithm?, claims })` | A `private_key_jwt` client assertion toward an upstream provider. See [Client assertions](#client-assertions).                                                                                                                                                                                |
| `signRequestObject({ realmId, certificateChain, claims })`                   | An OID4VP request object signed by the realm's ES256 verifier key. See [Request objects](#request-objects).                                                                                                                                                                                   |
| `getCookieSecrets(realmId, { kid? })`                                        | The active cookie HMAC secret and the most recently retired one, as fresh buffers; a `kid` its list lacks reads the store again.                                                                                                                                                              |
| `encrypt({ realmId, plaintext, context? })`                                  | A `data_at_rest` ciphertext that names its key. See [Data at rest](#data-at-rest).                                                                                                                                                                                                            |
| `decrypt({ realmId, ciphertext, context? })`                                 | The plaintext. An `active` or `retired` key decrypts; a `compromised` one is refused.                                                                                                                                                                                                         |
| `getVerificationKeys(realmId, purpose)`                                      | The public keys that may verify the purpose's tokens: `active` keys and `retired` keys still inside their publication window.                                                                                                                                                                 |
|                                                                              | The purposes are `token_signing`, `event_signing` and `oid4vp_request_signing` (`VERIFICATION_KEY_PURPOSES`).                                                                                                                                                                                 |
| `getJwks(realmId)`                                                           | The realm's JWKS: the published `token_signing` keys in their window, `next` keys included, in a fixed order. No `event_signing` key.                                                                                                                                                         |
| `getUpstreamJwks(realmId, providerId)`                                       | The JWKS of one upstream provider's client-assertion keys, by the same window rules as `getJwks`.                                                                                                                                                                                             |

What the signer guarantees:

- **It names the issuer and the key.** `iss` comes from the realm row and `kid` from the active
  key. A claims set with `iss`, or a request with any field the operation does not take (`kid`,
  `alg`, a header), is refused with `SignerRequestRefusedError`. The claims are serialized once
  before signing, so what is checked is what is signed.
- **Each purpose signs its own token types only** (`JWS_TYP_BY_PURPOSE`). Any other pair is refused.

  | Purpose         | `typ`                                                                                |
  | --------------- | ------------------------------------------------------------------------------------ |
  | `token_signing` | `at+jwt`, `JWT` (ID token), `oauth-id-jag+jwt` (ID-JAG), `logout+jwt` (logout token) |
  | `event_signing` | `secevent+jwt`                                                                       |

  A logout token is signed with the keys that sign ID tokens, in their algorithm, as OpenID Connect
  Back-Channel Logout 1.0 §2.4 asks (#624): a relying party verifies it at the realm JWKS. The
  signer holds it, and a Security Event Token, to its kind (`eventTokenClaimsProblem`): no grant
  claim and no `nonce`, the back-channel logout event alone, at most two minutes of life, and for a
  logout token no claim outside `LOGOUT_TOKEN_CLAIMS` (`aud`, `iat`, `exp`, `jti`, `events`, `sub`,
  `sid`).
  `signHybrid` signs no logout token.

  The scoped purposes and the OID4VP request key sign through their own operations, each with one
  fixed `typ`: `client-authentication+jwt` (`CLIENT_ASSERTION_TYP`) and `oauth-authz-req+jwt`
  (`OID4VP_REQUEST_OBJECT_TYP`).

- **Each role calls only what `SIGNER_POLICY` grants.** Anything else is a
  `SignerAccessDeniedError`. Every role may read public keys. A `signJws` grant names token types,
  so it names the key and the kind of token together.

  | Role       | May call                                                                                                                                                                                                                                                                                                                                      |
  | ---------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
  | `local`    | Everything. The caller inside the signer's own process, in a single deployment.                                                                                                                                                                                                                                                               |
  | `web`      | `getCookieSecrets`, `getCookieDerivedKey`, `signRequestObject`, `signClientAssertion`, `encrypt` of an `oid4vp-response-key:`, `totp-secret:` or `recovery-codes:` context, `decrypt` of a `realm_secrets:mail.`, `upstream-oidc:client-secret:`, `auth-method-plugin:`, `totp-secret:` or `recovery-codes:` context only. It signs no token. |
  | `api`      | `signJws` for `at+jwt`, `JWT` and `oauth-id-jag+jwt`, `signHybrid`, `signClientAssertion`, `getCookieDerivedKey`, `verifyCookieMac`, `encrypt`, `decrypt` of a `realm_secrets:mail.`, `upstream-oidc:client-secret:`, `auth-method-plugin:`, `oid4vp-response-key:` or `totp-secret:` context only.                                           |
  | `delivery` | `signJws` for `secevent+jwt` and `logout+jwt`, `signWebhook`, `decrypt` of a `delivery:` context only.                                                                                                                                                                                                                                        |
  | `admin`    | `signJws` for `at+jwt` and `signHybrid`, held to the act-chain profile (`actChainTokenClaimsProblem`, #523): the account API's audience and scopes, the admin as the one actor, DPoP-bound, at most ten minutes, no sign-in claim. `encrypt` and `decrypt` of an `admin-sealed-value:` context only.                                          |

  The public keys are `getVerificationKeys`, `getJwks` and `getUpstreamJwks`.

- **The two signing purposes publish apart** (#865). The realm JWKS holds only
  `token_signing` keys (`REALM_JWKS_PURPOSES`). The SSF transmitter serves the `event_signing`
  keys at its own `jwks_uri`, from `getVerificationKeys`. A verifier that reads the realm JWKS and
  skips the `typ` check still cannot take a Security Event Token for an access token.

- **No key leaves it.** No operation returns a private key, a key object or symmetric material,
  except the cookie HMAC secret, which ADR-019 hands to the browser-facing role. A webhook secret
  is shown once, by `createKey`, never by the signer. A compromised caller still gets signatures
  for its allowed purposes, never a key. Errors carry roles, purposes, algorithms, realm ids and
  `kid`s only.
- **It never creates a key.** A realm without the key an operation needs gets a
  `SignerKeyNotFoundError`. A realm without an issuer gets a `RealmIssuerNotFoundError`.
- **It never falls back to another key.** A key that does not unwrap fails the call with the KEK
  provider's typed error (`KEY_DECRYPTION_FAILED`, `KEK_UNKNOWN_REF`, `KEK_UNAVAILABLE`,
  `KEK_ACCESS_DENIED`).

### Webhook signatures

`signWebhook` signs one message for one subscription in the
[Standard Webhooks](https://www.standardwebhooks.com/) symmetric form: HMAC-SHA256 over
`id.timestamp.body`, base64, prefixed `v1,`. The delivery role holds no secret (ADR-019 Decision 8):
it sends the message and gets back the value of the `webhook-signature` header.

```typescript
const signature = await signer.signWebhook('delivery', {
  realmId,
  subscriptionId,
  id: event.id, // webhook-id: the same on every retry
  timestamp: Math.floor(Date.now() / 1000), // webhook-timestamp: this attempt
  body, // the exact bytes, or text sent as UTF-8
});
```

- The subscription's `active` secret signs, and during a rotation its `next` secret too. The header
  then carries both signatures, separated by a space, the active one first, so a receiver verifies
  with either secret. The output matches the reference libraries' test vector.
- `id` is printable ASCII without a full stop or a space, at most 255 characters; `timestamp` is
  whole seconds. A body is signed byte for byte; send it as signed.
- The secrets are imported as non-extractable HMAC keys, and only sign.
- If the events work chooses the asymmetric form (`v1a`, Ed25519), the purpose's key kind changes in
  `KEY_PURPOSES` and `signWebhook` signs under `v1a`; the operation, its request and its callers
  stay as they are.

### Client assertions

`signClientAssertion` signs the JWT QAuth sends as a client authenticating with `private_key_jwt`
to an upstream provider ([RFC 7523](https://www.rfc-editor.org/rfc/rfc7523) §2.2, OpenID Connect
Core §9), with the provider's active key. ADR-019 Decision 12: a provider plugin holds no private key
and asks the signer.

```typescript
const assertion = await signer.signClientAssertion('api', {
  realmId,
  providerId,
  audience: provider.issuer, // the upstream issuer identifier, its sole value
  claims: { jti: randomUUID(), iat, exp: iat + 60 },
});
```

- `iss` and `sub` are the client id the realm's configuration of the provider names. The signer
  reads it through `SignerKeyStore.findUpstreamClient`, at most once per refresh interval; a claims
  set with `iss`, `sub` or `aud` is refused. A realm without a configuration for the provider gets
  an `UpstreamClientNotFoundError`. Until the upstream-login work adds that configuration, the
  repository wiring has none, so no assertion is signed.
- `aud` is `audience`, one string, as RFC 10070 requires for client authentication. `exp` and
  `jti` are required.
- The protected header is `alg`, `kid` and `typ: client-authentication+jwt` (`CLIENT_ASSERTION_TYP`,
  RFC 10070). No realm verifier accepts that `typ`, so an assertion is never a QAuth token.
- `algorithm` picks the key, `RS256` by default; the provider may need `ES256` or `EdDSA`.
- `getUpstreamJwks(realmId, providerId)` serves the provider's published keys, for a provider that
  registers QAuth's public key or fetches it from a `jwks_uri`. The realm JWKS never lists them.

### Request objects

`signRequestObject` signs the OID4VP Authorization Request QAuth's verifier hands a wallet (a
JWT-Secured Authorization Request, [RFC 9101](https://www.rfc-editor.org/rfc/rfc9101)), with the
realm's active ES256 `oid4vp_request_signing` key (#546). The `web` role, which serves the wallet
sign-in pages, holds no PEM and asks the signer.

```typescript
const requestObject = await signer.signRequestObject('web', {
  realmId,
  certificateChain: material.x5c, // base64 DER, leaf first, no trust anchor
  claims: { ...authorizationRequest, iat, exp }, // client_id among them; no iss
});
```

- The protected header is `alg: ES256`, `typ: oauth-authz-req+jwt` (`OID4VP_REQUEST_OBJECT_TYP`) and
  `x5c`. It carries no `kid`: the wallet takes the key from `x5c[0]`, which the `client_id` names.
- `iss` is the `client_id` claim (RFC 9101 §4); a claims set with `iss`, or without a `client_id`
  string, is refused.
- The leaf certificate must hold the public half of the key that signs, compared by curve and
  coordinates. A chain that names another key is refused with `CERTIFICATE_KEY_MISMATCH`, so a
  request object never carries an `x5c` its signature does not match. The chain is 1 to 10
  standard-base64 certificates; the signer validates nothing else in it. The auth server validates
  the chain against its trust anchors at boot, and the wallet does again.

### The in-process signer

`createInProcessSigner` (from `/custody`) is the signer of a single deployment.

```typescript
const signer = createInProcessSigner({
  store, // a SignerKeyStore; the wiring builds it from the repositories
  kekProvider,
  enabledSignatureAlgorithms: cryptoEnv.enabledSignatureAlgorithms,
  hybridSigning: cryptoEnv.HYBRID_SIGNING_ENABLED,
});
```

- A key is read and unwrapped the first time a call needs it, then kept in memory under a size limit
  (`keyCacheSize`, default 256 keys). Signing and encryption keys are imported as non-extractable
  WebCrypto keys, and the plaintext material is zeroed as soon as it is imported. Concurrent first
  calls unwrap a key once.
- Which key is active is read at most once per `refreshIntervalMs` (default 60 seconds) per realm
  and purpose, so a signature with a warm cache runs no database query. Concurrent callers share one
  read. A rotation is followed within one interval; the old key stays published and verifiable
  meanwhile. When the key list changes, or the node has no earlier list to compare with, it reads
  its published keys again and drops the answer of any published-key read already running, so it
  never signs with a key its own verification keys leave out. Two nodes can disagree for up to one
  interval, which the rotation schedule (#542) must allow for. The realm's issuer never changes
  once set, so it is read once.
- A key marked `compromised` stops signing, decrypting and appearing in the JWKS at each node's next
  read, not at once. Emergency retirement (#551) adds an invalidation that reaches every node.
- Scoped keys are read per realm, purpose and scope, and unwrapped under their scope: a row moved to
  another subscription, provider or realm does not open. A rotation or a deletion of a scope reaches
  a node within one interval.
- With hybrid signing off, `signHybrid` is refused and the ML-DSA-65 private key is never unwrapped
  (ADR-005, #248 F10).

The remote signer of a distributed deployment (#497) is not built yet. It is to implement the same
interface.

### Data at rest

A ciphertext is four parts joined by `.`: the version `v1`, the `kid` of the `data_at_rest` key,
the 96-bit nonce and the AES-256-GCM ciphertext with its 128-bit tag, both base64url. The
associated data binds the realm id, the `kid` and the caller's `context` (at most 1024
characters), each length-prefixed, so a ciphertext decrypts only in the realm and for the context it
was made for. Pass the row it belongs to as `context`, so a ciphertext copied to another row fails.

A role whose `encrypt` or `decrypt` grant is a list of prefixes uses only contexts that start with
one of them. The contexts in use:

| Context                         | What it seals                                                                                            | Encrypts     | Decrypts     |
| ------------------------------- | -------------------------------------------------------------------------------------------------------- | ------------ | ------------ |
| `delivery:…`                    | An event destination's credentials.                                                                      | `api`        | `delivery`   |
| `realm_secrets:mail.…`          | A realm's mail transport secret.                                                                         | `api`        | `api`, `web` |
| `upstream-oidc:client-secret:…` | An upstream provider's client secret.                                                                    | `api`        | `api`, `web` |
| `auth-method-plugin:…`          | An authentication-method plugin's secret.                                                                | `api`        | `api`, `web` |
| `oid4vp-response-key:<kid>`     | An OID4VP request's ephemeral response-decryption key, until the wallet answers.                         | `web`        | `api`        |
| `totp-secret:<realm>:<user>`    | An account's TOTP secret, which a code is checked against (#653).                                        | `api`, `web` | `api`, `web` |
| `recovery-codes:<realm>:<user>` | The codes of an account's new recovery-code set, in the interaction record until they are shown (#1869). | `web`        | `web`        |

## Testing

```bash
pnpm nx test server-keys
pnpm nx test-integration server-keys # needs Docker
```
