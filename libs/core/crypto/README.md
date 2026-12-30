# Core Crypto Library

Algorithm-agnostic cryptographic signing abstraction for QAuth
(`@qauth-labs/core-crypto`). This is the stable seam that decouples token
signing/verification from any specific cryptographic backend, per
[ADR-005](../../../docs/adr/005-pqc-hybrid-signing.md).

## Why

QAuth signs OAuth 2.1 access tokens and OIDC ID tokens as a core function. To
keep crypto-agility (Ed25519 by default, ECDSA P-384 as an option; hybrid
ML-DSA-65 or ML-DSA-87 + Ed25519 or P-384 as an option)
without rewriting service code on every backend change, signing,
verification, and key generation are meant to go through this small interface.
`@qauth-labs/server-jwt` signs, verifies and imports keys through it, but calls
`jose` directly to decode tokens unverified and export public keys.
Three more libraries call `jose` directly. `@qauth-labs/server-dpop` verifies
DPoP proofs with it, `@qauth-labs/server-federation` uses it in wallet
federation, and `@qauth-labs/server-keys` uses it for the key store's JWS
signing and key generation.

Behind the seam, `jose` signs the classical JWS. ML-DSA-65 and ML-DSA-87
(#1198) run on `@noble/post-quantum` (`ml_dsa65`, `ml_dsa87`), one backend
each, and a key is of one set only: `MlDsaKey.alg`. Hybrid ML-DSA + Ed25519
or P-384 signing (`signHybrid` / `verifyHybrid`) has shipped, off by default behind
`HYBRID_SIGNING_ENABLED`. The signed `pqc_alg` names the key's set, and
`verifyHybrid` refuses a key of another set than the one it names.
The native binding in
[`@qauth-labs/crypto-native`](../crypto-native/README.md) implements the same
backend. The auth server does not register it.

### SLH-DSA, the hash-based second signature (#1247)

ADR-022's 2026-12-05 amendment adds a second post-quantum signature to the
hybrid token, SLH-DSA-SHA2-128f (FIPS 205), which rests on its hash function
alone. Its backend signs and verifies over `node:crypto` (OpenSSL): pure
SLH-DSA with the empty context, never HashSLH-DSA, a 17088-byte signature.
`sign` returns a promise and runs on libuv's pool; the server's signing pool
(#1248) registers its own backend in its place with `registerSignatureBackend`.
`getSignatureBackend('SLH-DSA-SHA2-128f', enabled)` gates it on the operator
allowlist like ML-DSA, and no `SIGNING_ALGORITHM_MODE` names it yet.
`@noble/post-quantum` verifies it only in tests, and the native binding has no
SLH-DSA.

- `SlhDsaKey` holds the FIPS 205 bytes: a 64-byte private key
  (`SK.seed‖SK.prf‖PK.seed‖PK.root`) or the 32-byte public key, redacted from
  logs. `deriveSlhDsaPublicKey` takes the public key off a private one.
- `exportPublicSlhDsaJwk` / `importPublicSlhDsaJwk` read and write the `AKP`
  JWK: `alg: "SLH-DSA-SHA2-128f"`, `pub` of 43 characters, the members of
  `PQC_AKP_PUBLIC_JWK_MEMBERS`. Import refuses a private member, a `pub` that is
  not canonical base64url and a key of the wrong length.
- `signHybrid(claims, { …, slhDsa: { key, kid } }, options)` adds the signed
  `pqc_hbs_alg` and `pqc_hbs_kid`, stamps `pqc_ver`
  `urn:qauth:jws:parallel-hybrid:v1-rc.1` (`PQC_PARALLEL_HYBRID_ID`), and
  returns the detached signature as `pqcHbsSignature`. Without `slhDsa` the
  token keeps `v1-rc.0` (`PQC_PARALLEL_HYBRID_ID_V1_RC_0`), as every token the
  server signs does until #1248.
- `verifyHybrid` accepts both versions, refuses a `v1-rc.0` header with a
  hash-based member, and checks the hash-based signature after the ML-DSA one,
  with the key `keys.slhDsa` gives or resolves from the signed `pqc_hbs_kid`.
  `requirePqcHbs: true` refuses a token whose header carries no
  `pqc_hbs_alg`: set it once the issuer's JWKS publishes an SLH-DSA key.

## API

```typescript
import {
  sign,
  verify,
  generateSigningKeyPair,
  importPrivateSigningKey,
  importPublicSigningKey,
  CryptoVerificationError,
  type SignatureAlgorithm,
  type SigningKey,
  type SigningKeyPair,
} from '@qauth-labs/core-crypto';
```

### `sign(claims, privateKey, alg, options): Promise<string>`

Signs an already-shaped claims record into a compact JWT. Stamps the protected
header (`alg`) and the registered `iat` / `exp` / `iss` / `aud` claims only —
all business/claims shaping is the caller's responsibility.

```typescript
const jwt = await sign(
  { sub: 'user-1', scope: 'openid' },
  privateKey,
  'EdDSA',
  {
    issuer: 'https://auth.example.com',
    expiresIn: 900,
    audience: 'client-1',
  }
);
```

### `verify(token, publicKey, options): Promise<Record<string, unknown>>`

Verifies the signature, algorithm, and (when supplied) issuer/audience, and
returns the raw claims. Temporal-claim evaluation can be tuned with
`clockTolerance` (allowed skew in seconds) and `currentDate` (reference time,
useful for deterministic tests). Application-level claim-shape validation is
**not** done here — the caller validates the returned claims. On failure it
throws a `CryptoVerificationError`.

```typescript
const claims = await verify(jwt, publicKey, {
  algorithms: ['EdDSA'],
  issuer: 'https://auth.example.com',
});
```

### `CryptoVerificationError`

Backend-neutral verification error. Branch on `reason` (`'expired' | 'invalid'`)
and, for diagnostic failures, `detail` — never on the underlying backend's error
types. This is what lets callers map verification failures onto their own domain
errors without coupling to `jose`.

### `generateSigningKeyPair(alg, options?)` / `importPrivateSigningKey(pem, alg)` / `importPublicSigningKey(pem, alg)`

Asymmetric key generation and PKCS#8/SPKI PEM import. Generated private keys are
non-extractable by default.

### `exportPublicSigningJwk(publicKey, { alg, kid? })` / `importPublicSigningJwk(jwk, alg)`

JWK serialization for the wallet-federation surface, where verification keys are
published as JWKs rather than PEM. Exports are fully specified (`alg` + `use:
'sig'`), and the importer pins `kty`/`crv` against the **caller-chosen** `alg`,
refuses private key material, and refuses a JWK whose own `alg`/`use` contradicts
the pin.

## ES256 and JWE (#298)

`JwsAlgorithm` is `'EdDSA' | 'RS256' | 'ES256' | 'ES384'`. `ES256` (ECDSA P-256 +
SHA-256) exists for the **wallet-federation** surface — OID4VP request-object
signing and verification of wallet-supplied JWTs — because HAIP §7 names it as
the one mandatory signature algorithm and wallet secure elements do P-256.

Two properties are load-bearing and must not be relaxed:

- **ES256 is deliberately absent from `SignatureAlgorithm`.** That union is the
  byte-level `SignatureBackend` dispatch seam behind ADR-005 hybrid signing.
  Keeping ES256 out of it means `getSignatureBackend`, `PqcBackendSelection` and
  `SIGNING_ALGORITHM_MODE` cannot even name it, so QAuth's own token issuance
  stays EdDSA/ES384/hybrid as a _structural_ fact rather than a convention.
- **Widening the union widens nothing at any verifier.** Acceptance is decided
  per call site by `VerifyOptions.algorithms`, which every verifier pins
  explicitly. `verifyAccessToken` pins `['EdDSA', 'ES384']`.

`ES384` (ECDSA P-384 + SHA-384, #1245) is the other classical half of QAuth's
own tokens, beside `EdDSA` (`HYBRID_CLASSICAL_ALGORITHMS`): ADR-005's
2026-12-05 amendment moves the classical half to P-384. It IS a
`SignatureAlgorithm`, so `SIGNING_ALGORITHM_MODE` can name it, but like
`EdDSA` it has no byte-level backend: `jose` signs it. `signHybrid` takes the
classical key's algorithm as `classicalAlg` (`EdDSA` by default), and
`verifyHybrid` takes either, the key deciding which.

### JWE — `ECDH-ES` (P-256) with `A128GCM` / `A256GCM`

For the OID4VP `direct_post.jwt` encrypted-response mode (HAIP §5). One cipher
suite, allowlisted: key wrapping, `dir`, `RSA1_5` and the AES-CBC-HMAC family are
unreachable, not merely discouraged.

```typescript
// Verifier: one ephemeral key pair per Authorization Request.
const pair = await generateEphemeralEncryptionKeyPair({ kid: requestId });
const clientMetadataJwk = await exportEncryptionPublicJwk(pair);

// Wallet: encrypt the Authorization Response to the published key.
const jwe = await encryptJwe(
  response,
  await importEncryptionPublicJwk(clientMetadataJwk),
  {
    enc: 'A256GCM',
    kid: clientMetadataJwk.kid,
  }
);

// Verifier: decrypt with the algorithms PINNED — both lists are required.
const { payload } = await decryptJwe(jwe, pair.privateKey, {
  keyManagementAlgorithms: ['ECDH-ES'],
  contentEncryptionAlgorithms: ['A128GCM', 'A256GCM'],
});
```

Every failure — wrong key, tampered ciphertext/tag/IV, rejected `alg`/`enc`, a
`zip` header, malformed input, a non-JSON plaintext — throws a
`CryptoDecryptionError` whose `message` is the fixed constant
`CRYPTO_DECRYPTION_ERROR_MESSAGE`. That uniformity is deliberate: a caller able
to tell those apart is a decryption oracle. The backend's own text is kept on the
separate `.detail` field, which **does** distinguish them and is therefore for
local logs only — never for a response to a remote party.

`zip` is refused in **both** directions: `encryptJwe` rejects it as a reserved
protected-header member, and `decryptJwe` rejects an incoming JWE that carries it
(RFC 8725 §3.5, CRIME/BREACH). Decrypt is the attacker-controlled direction — the
per-request encryption public key is published in client metadata by design — so
refusing it only on encrypt would leave anyone who reads that key able to force
decompression on every post.

Ephemeral private keys are non-extractable by default. A multi-instance
deployment that must carry one across HTTP requests generates it with
`{ extractable: true }` and persists `exportEncryptionPrivateJwk` **encrypted at
rest**, scoped to its one request. Age them with
`isEphemeralEncryptionKeyPairExpired`.

## Extending

Adding a backend/algorithm (e.g. a composite signature) means widening
`SignatureAlgorithm` and branching inside `sign` / `verify` / the key functions.
A call site that goes through this interface needs no change when a backend is
added; that is the point of the seam. The direct `jose` calls listed under
[Why](#why) sit outside it, so a new algorithm must be checked there too.

## Development

```bash
pnpm nx test core-crypto
pnpm nx typecheck core-crypto
pnpm nx lint core-crypto
```

## License

Apache-2.0
