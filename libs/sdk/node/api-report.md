# API report: `@qauth-labs/node`

Every name each entry point exports. `src/api-report.test.ts` compares this
list with the entry points and fails when they differ, so a change to the
public API always changes this file in the same pull request. A name marked
`(type)` exists only for TypeScript.

## `@qauth-labs/node`

The framework-agnostic core (`src/index.ts`). It imports `jose` and nothing
else.

- `AuthorizationServerMetadata` (type)
- `ClientAuthentication` (type)
- `ClientConfig` (type)
- `codeChallengeS256`
- `ConfigurationError`
- `createClient`
- `createMemoryPendingLoginStore`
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
- `MemoryPendingLoginStoreOptions` (type)
- `PendingLogin` (type)
- `PendingLoginStore` (type)
- `Prompt` (type)
- `QAuthClient` (type)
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
