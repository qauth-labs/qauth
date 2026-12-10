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
