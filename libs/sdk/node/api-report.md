# API report: `@qauth-labs/node`

Every name each entry point exports. `src/api-report.test.ts` compares this
list with the entry points and fails when they differ, so a change to the
public API always changes this file in the same pull request. A name marked
`(type)` exists only for TypeScript.

## `@qauth-labs/node`

The framework-agnostic core (`src/index.ts`). It imports `jose` and nothing
else.

- `ACCESS_TOKEN_TYPE`
- `AuthorizationServerMetadata` (type)
- `ClientAuthentication` (type)
- `ClientConfig` (type)
- `codeChallengeS256`
- `ConfigurationError`
- `createClient`
- `createMemoryPendingLoginStore`
- `createMemorySessionStore`
- `createRedisSessionStore`
- `createSessionManager`
- `DpopAlgorithm` (type)
- `DpopCallOptions` (type)
- `DpopKey` (type)
- `EndSessionOptions` (type)
- `FetchLike` (type)
- `generateCodeVerifier`
- `IdTokenClaims` (type)
- `IdTokenFailure` (type)
- `LoginCallbackResult` (type)
- `LoginError`
- `LoginErrorCode` (type)
- `Logger` (type)
- `LoginStartOptions` (type)
- `LoginStartResult` (type)
- `LogoutOptions` (type)
- `LogoutResult` (type)
- `LogoutTokenClaims` (type)
- `LogoutTokenError`
- `LogoutTokenErrorCode` (type)
- `LogoutTokenFailure` (type)
- `MemoryPendingLoginStoreOptions` (type)
- `MemorySessionStoreOptions` (type)
- `PendingLogin` (type)
- `PendingLoginStore` (type)
- `Prompt` (type)
- `QAuthClient` (type)
- `RedisSessionStoreOptions` (type)
- `RevokeOptions` (type)
- `Session` (type)
- `SESSION_RECORD_FORMAT`
- `SessionError`
- `SessionErrorCode` (type)
- `SessionFetchOptions` (type)
- `SessionManager` (type)
- `SessionManagerOptions` (type)
- `SessionRecord` (type)
- `SessionRedisClient` (type)
- `SessionStartResult` (type)
- `SessionStore` (type)
- `SessionTokens` (type)
- `TokenError`
- `TokenErrorCode` (type)
- `TokenExchangeRequest` (type)
- `TokenExchangeResult` (type)
- `TokenRequestProblem` (type)
- `TokenSet` (type)

## `@qauth-labs/node/fastify`

The Fastify adapter (`src/fastify.ts`). It imports Fastify's types only.

- `QAuthLoginOptions` (type)
- `qauthLogin`
- `toWebRequest`

## `@qauth-labs/node/express`

The Express adapter (`src/express.ts`), on Node's `http` request and
response. It imports nothing of Express.

- `ExpressHandler` (type)
- `ExpressNext` (type)
- `ExpressRequest` (type)
- `QAuthLoginHandlers` (type)
- `QAuthLoginOptions` (type)
- `qauthLogin`
- `toWebRequest`

## `@qauth-labs/node/first-party`

Experimental (`src/first-party.ts`, #717): outside the stability promise until
FiPA is an RFC (ADR-018 §4). It imports `jose` and nothing else, and no other
entry imports it.

- `AccountStartOptions` (type)
- `CaptchaStep` (type)
- `ConfigurationError`
- `createFirstPartyClient`
- `createMemoryFirstPartyStore`
- `createRedisFirstPartyStore`
- `DpopAlgorithm` (type)
- `DpopKey` (type)
- `dpopProof`
- `DpopProofRequest` (type)
- `EmailCodeStep` (type)
- `EndUser` (type)
- `EndUserProblem` (type)
- `FailedResult` (type)
- `FetchLike` (type)
- `FIRST_PARTY_MESSAGES`
- `FIRST_PARTY_RECORD_FORMAT`
- `FIRST_PARTY_STEPS`
- `FirstPartyClient` (type)
- `FirstPartyClientConfig` (type)
- `FirstPartyError`
- `FirstPartyErrorCode` (type)
- `FirstPartyErrorOptions` (type)
- `firstPartyMessage`
- `FirstPartyMessageKey` (type)
- `FirstPartyRecord` (type)
- `FirstPartyResult` (type)
- `FirstPartyStore` (type)
- `FirstPartyTokens` (type)
- `IdentifierStep` (type)
- `IdTokenClaims` (type)
- `Logger` (type)
- `MemoryFirstPartyStoreOptions` (type)
- `NewPasswordStep` (type)
- `PasswordRejection` (type)
- `PasswordResetStep` (type)
- `PasswordSignInOptions` (type)
- `PasswordStep` (type)
- `PendingRequest` (type)
- `PendingSignIn` (type)
- `PendingWebLeg` (type)
- `RedirectToWebCompleteOptions` (type)
- `RedirectToWebResponse` (type)
- `RedirectToWebResult` (type)
- `RedirectToWebStartOptions` (type)
- `RedisFirstPartyStoreOptions` (type)
- `RoundOptions` (type)
- `SessionOptions` (type)
- `SessionRedisClient` (type)
- `SignedInTokens` (type)
- `SignInContinueOptions` (type)
- `SignInStartOptions` (type)
- `SignOutResult` (type)
- `Step` (type)
- `STEP_VIEW_JSON_SCHEMA`
- `StepAnswer` (type)
- `StepErrorOf` (type)
- `StepName` (type)
- `StepResult` (type)
- `StepView` (type)
- `TokensResult` (type)
- `TotpStep` (type)
- `WebauthnCreateStep` (type)
- `WebauthnGetStep` (type)
