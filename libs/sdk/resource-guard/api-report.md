# API report: `@qauth-labs/resource-guard`

Every name each entry point exports. `src/api-report.test.ts` compares this
list with the entry points and fails when they differ, so a change to the
public API always changes this file in the same pull request. A name marked
`(type)` exists only for TypeScript.

## `@qauth-labs/resource-guard`

The framework-agnostic core (`src/index.ts`). It never imports Fastify.

- `ActChain` (type)
- `AuthenticateRequest` (type)
- `BearerErrorCode` (type)
- `buildProtectedResourceMetadata`
- `buildWwwAuthenticate`
- `ChallengeParams` (type)
- `createDpopNonceSource`
- `DEFAULT_DPOP_ALGORITHMS`
- `DEFAULT_MAX_ACT_DEPTH`
- `DpopMode` (type)
- `DpopNonceSource` (type)
- `DpopNonceSourceOptions` (type)
- `DpopProofCheck` (type)
- `DpopProofError`
- `DpopProofVerifier`
- `DpopProofVerifierOptions` (type)
- `dpopRequestUrl`
- `DpopRejectionReason` (type)
- `DpopReplayStore` (type)
- `extractBearerToken`
- `FetchLike` (type)
- `hasRequiredScopes`
- `InsufficientScopeError`
- `IntrospectionClientCredentials` (type)
- `IntrospectionError`
- `IntrospectionValidator`
- `IntrospectionValidatorOptions` (type)
- `InvalidTokenError`
- `JWKS_CACHE_MAX_AGE_MS`
- `JWKS_UNKNOWN_KID_COOLDOWN_MS`
- `JwtValidator`
- `JwtValidatorOptions` (type)
- `KEY_EMERGENCY_RETIRED_EVENT`
- `KidDenylist`
- `MemoryDpopReplayStore`
- `MemoryDpopReplayStoreOptions` (type)
- `metadataPathForResource`
- `metadataUrlForResource`
- `missingScopes`
- `MissingTokenError`
- `parseScopes`
- `PqcMode` (type)
- `PRM_WELL_KNOWN_PREFIX`
- `ProtectedResourceMetadata` (type)
- `readActChain`
- `ReceivedSecurityEvent` (type)
- `ResourceGuard`
- `ResourceGuardConfig` (type)
- `ResourceGuardConfigError`
- `ResourceGuardError`
- `ResourceGuardLogger` (type)
- `SECEVENT_MEDIA_TYPE`
- `SecurityEventError`
- `SecurityEventErrorCode` (type)
- `SecurityEventPushRequest` (type)
- `SecurityEventPushResponse` (type)
- `SecurityEventsConfig` (type)
- `TokenActor` (type)
- `ValidatedToken` (type)
- `ValidationMode` (type)
- `VerifiedDpopProof` (type)

## `@qauth-labs/resource-guard/fastify`

The Fastify 5 plugin (`src/fastify.ts`). It needs `fastify`, an optional peer
dependency of the package.

- `default`
- `ResourceGuardPluginOptions` (type)
- `resourceGuardPlugin`
- `sendBearerChallenge`
