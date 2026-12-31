# JWT Plugin

Fastify plugin wrapping `@qauth-labs/server-jwt` for JWT signing, verification, and route protection.
It also serves each realm's JWKS, and can sign hybrid ML-DSA + Ed25519 or P-384 tokens and accept DPoP-bound tokens.

The plugin holds no key (ADR-019 Decision 9). Every token is signed through the signer for its
realm, which sets `iss` from the realm row and `kid` from the realm's active key, and every token
is verified with the public keys the signer lists for the realm. A realm's tokens therefore verify
only in that realm.

## Usage

```typescript
import { jwtPlugin } from '@qauth-labs/fastify-plugin-jwt';

await fastify.register(jwtPlugin, {
  signer: fastify.signer, // @qauth-labs/fastify-plugin-signer
  requestRealm: (request) => ({
    id: request.realm.id,
    issuer: request.realm.issuer,
  }),
  accessTokenLifespan: env.ACCESS_TOKEN_LIFESPAN,
  refreshTokenLifespan: env.REFRESH_TOKEN_LIFESPAN,
});

// Sign an access token for a realm. `sub` and `clientId` are required;
// `email` / `email_verified` are optional. Pass them only when the grant
// includes the `email` scope, and never for client_credentials grants.
//
// Since ADR-002 (#230) the `users` row carries no email — resolve it from
// `user_attributes` in the trust order (wallet > oidc_* > self_reported) and
// omit both claims entirely when there is no verified address.
const token = await fastify.jwtUtils.signAccessToken(realm, {
  sub: user.id,
  clientId: client.clientId,
  ...(emailScopeGranted && verifiedEmail
    ? { email: verifiedEmail, email_verified: true }
    : {}),
});

// Protect a route with requireJwt preHandler: the token must be one of the
// request realm's.
fastify.get('/userinfo', {
  preHandler: [fastify.requireJwt],
  handler: async (request) => {
    // request.jwtPayload is guaranteed to be set
    return { sub: request.jwtPayload!.sub };
  },
});
```

## Options

The auth-server's source for each option is named in parentheses.

| Option                       | Type                            | Required | Description                                                                                            |
| ---------------------------- | ------------------------------- | -------- | ------------------------------------------------------------------------------------------------------ |
| `signer`                     | `TokenSigner`                   | yes      | Signs every token and lists each realm's verification keys and JWKS (`fastify.signer`)                 |
| `requestRealm`               | `(request) => TokenRealm`       | yes      | The realm (`id`, `issuer`) a request belongs to, for `requireJwt` (`request.realm`)                    |
| `accessTokenLifespan`        | `number`                        | yes      | Access and ID token TTL in seconds when the caller passes no `expiresInOverride`                       |
| `refreshTokenLifespan`       | `number`                        | yes      | Refresh token TTL in seconds, read back by `getRefreshTokenLifespan()`                                 |
| `requireAccessTokenTyp`      | `boolean`                       | no       | Also refuse access tokens without `typ: at+jwt` (default `false`; not set by the auth-server)          |
| `kidlessKeyIds`              | `readonly string[]`             | no       | `kid`s a token without a `kid` may verify with (the key variable's thumbprint); transitional           |
| `hybridSigningEnabled`       | `boolean`                       | no       | Issue hybrid access tokens with the realm's pair (`HYBRID_SIGNING_ENABLED`, default `false`)           |
| `enabledSignatureAlgorithms` | `readonly SignatureAlgorithm[]` | no       | Enabled signature algorithms (`SIGNING_ALGORITHM_MODE`); ML-DSA-65 in it for hybrid signing            |
| `audiencesTakeAlgorithm`     | function                        | no       | `(realm, audiences, algorithm) => Promise<boolean>`; without it, no plain ML-DSA access token verifies |
| `isTokenRevoked`             | function                        | no       | `(jti) => boolean`, sync or async; `requireJwt` refuses a revoked token (the revocation denylist)      |
| `verifyDpopProof`            | function                        | no       | `(request, token, claims) => Promise<void>`; turns on the `DPoP` scheme (set when `DPOP_ENABLED`)      |

## Keys and signing modes

- The realm's keys live in its encrypted key store; the plugin is given none. The auth-server's
  key boot step imports the `JWT_*` variables into the default realm's store, and a fresh realm
  gets generated keys. See [Keys](https://docs.qauth.dev/operate/keys/).
- Access tokens are signed with the realm's active classical key, Ed25519 (`EdDSA`) or, for a
  realm that signs with P-384, `ES384` (#1245), and carry its `kid`. The plugin verifies both.
- A realm with an active RS256 key signs its ID tokens with RS256, under that key's `kid`. Without
  one, they use the classical key.
- With `hybridSigningEnabled`, `signHybridAccessToken` adds a detached ML-DSA signature with
  the realm's hybrid pair, naming its ML-DSA key in `pqc_kid` and its set (`ML-DSA-65` or
  `ML-DSA-87`) in `pqc_alg`. Registration fails unless
  `enabledSignatureAlgorithms` has `ML-DSA-65` in it.
- Verification picks the realm's key by the token's `(kid, alg)` pair (`selectJwksKey`) among
  its verification set: its `active` keys and its `retired` keys still inside their retention
  (their publication window). `next` and `compromised` keys are never in it. So a token a retired
  key signed keeps verifying after a rotation, and a `kid` that names a key of another algorithm
  finds none. A hybrid token's ML-DSA key is found the same way, by its signed `pqc_kid`, and
  must be of the set its signed `pqc_alg` names.
- A token with no `kid`, from before tokens named their key, is tried only against the keys of
  the set that `kidlessKeyIds` names: the auth-server names the key its key variable holds, never
  a key the store generated, active or retired since. This path is removed in the next release.
- A plain ML-DSA access token has no classical signature. It verifies only when
  `audiencesTakeAlgorithm` says that every audience of it takes its algorithm: the auth-server
  answers with the rule that issues one, a registered resource that asked for it (#1850). It is asked
  once the signature verified, and of no other token; when it fails, the token is refused with a 503.
- `getJwks(realm)` is the realm's JWKS as the signer serves it.
- On a process without the `signer` role (#495), the auth-server's `signer` refuses every signature with 503 `temporarily_unavailable`, and reads each realm's verification keys and JWKS from its published public keys, without a KEK. The plugin passes the 503 on, and still verifies the realm's tokens.

See [Keys](https://docs.qauth.dev/operate/keys/) and the
[PQC verifier guide](https://docs.qauth.dev/operate/pqc-verifier-guide/).

## DPoP

With `verifyDpopProof` set, `requireJwt` also accepts `Authorization: DPoP <token>` (RFC 9449). The token must carry `cnf.jkt`, and `verifyDpopProof` must accept the request's DPoP proof. The auth-server sets it when `DPOP_ENABLED` is on (default `false`). A DPoP-bound token sent as a Bearer token is refused either way. A route that reads a Bearer token by hand calls the exported `refuseBoundTokenAsBearer(claims)`.

## Decorated Properties

### `fastify.jwtUtils`

- `signAccessToken(realm, payload)` - Sign an access token with the realm's classical key (EdDSA or ES384); `expiresInOverride` sets its lifetime in place of `accessTokenLifespan`
- `signIdToken(realm, payload)` - Sign an ID token with RS256 when the realm has an RS256 key, otherwise its classical algorithm (EdDSA or ES384); `expiresInOverride` as for access tokens
- `isHybridSigningEnabled()` - Whether hybrid issuance is on
- `signHybridAccessToken(realm, payload)` - Sign a hybrid access token; throws when hybrid signing is off
- `verifyHybridAccessToken(realm, hybrid, options)` - Verify both signatures; throws `JWTInvalidError` without ML-DSA-65 enabled
- `verifyAccessToken(realm, token, options?)` - Verify and decode an access token of the realm, under its issuer; `options` takes `audience`
- `generateRefreshToken()` - Generate a refresh token pair `{ token, tokenHash }`
- `hashRefreshToken(token)` - Hash a refresh token
- `extractFromHeader(authHeader)` - Extract Bearer token from `Authorization` header
- `extractCredentialFromHeader(authHeader)` - Extract `{ scheme, token }`; `DPoP` only with `verifyDpopProof`
- `decodeTokenUnsafe(token)` - Decode without verification (expired tokens, debugging)
- `getAccessTokenLifespan()` - Get configured access token TTL
- `getRefreshTokenLifespan()` - Get configured refresh token TTL
- `getIdTokenSigningAlgValuesSupported(realm)` - `RS256` first when the realm has an active RS256 key, then each classical algorithm, `EdDSA` or `ES384`, the realm has a verification key for, its active key's first (#1245); an Ed25519 realm lists `EdDSA` alone
- `getJwks(realm)` - The realm's JWKS document for `/.well-known/jwks.json`

### `fastify.requireJwt`

PreHandler that extracts and verifies the access token from the `Authorization` header, with the keys of the request's realm. It requires that realm's issuer, then runs `isTokenRevoked` when set. A `DPoP` credential goes to `verifyDpopProof`; a Bearer token with `cnf` is refused. On success, sets `request.jwtPayload` with the verified `JWTPayload`. Throws `MissingAccessTokenError` (401) when the request carries no credential (no `Authorization` header, no token in it, or a scheme the plugin does not take), and `JWTInvalidError` (401) for a token that does not verify, is revoked, or fails its binding. It lets `JWTExpiredError` (401) and errors from `verifyDpopProof` propagate. `verifyRequestAccessToken` throws the same.

### `fastify.verifyRequestAccessToken(request, policy?)`

The checks `requireJwt` makes, returning the verified `JWTPayload` instead of setting `request.jwtPayload`. A route that needs a stricter check passes an `AccessTokenCheckPolicy`:

- `acceptIssuer(issuer, request)` replaces the comparison with the issuer of the request's realm. It runs after the signature check with that realm's keys, and a token with no `iss` is refused before it is called. Since the keys are always the request realm's, it can narrow which tokens pass, never admit another realm's.
- `requireTyp: true` requires the RFC 9068 `typ: at+jwt` header whatever `requireAccessTokenTyp` says. It can only tighten that setting.

The signature, expiry, revocation and DPoP checks always run. The auth server's API family guards (`requireFamilyToken`) are built on it.
