/**
 * `@qauth-labs/node`: redirect login for server-side apps and BFFs (#598,
 * ADR-018 §6), and their server-side sessions: refresh, logout, back-channel
 * logout, token exchange and DPoP (#676). The root entry is framework-agnostic
 * and needs `jose` alone; the Fastify and Express adapters are the `/fastify`
 * and `/express` entries.
 */
export {
  ACCESS_TOKEN_TYPE,
  type ClientConfig,
  createClient,
  type DpopCallOptions,
  type EndSessionOptions,
  type Logger,
  type LoginCallbackResult,
  type LoginStartOptions,
  type LoginStartResult,
  type Prompt,
  type QAuthClient,
  type RevokeOptions,
  type TokenExchangeRequest,
  type TokenExchangeResult,
  type TokenSet,
} from './lib/client.js';
export type { ClientAuthentication } from './lib/client-auth.js';
export type { AuthorizationServerMetadata } from './lib/discovery.js';
export { type DpopAlgorithm, type DpopKey } from './lib/dpop.js';
export {
  ConfigurationError,
  type IdTokenFailure,
  LoginError,
  type LoginErrorCode,
  LogoutTokenError,
  type LogoutTokenErrorCode,
  type LogoutTokenFailure,
  SessionError,
  type SessionErrorCode,
  TokenError,
  type TokenErrorCode,
  type TokenRequestProblem,
} from './lib/errors.js';
export type { FetchLike } from './lib/http.js';
export type { IdTokenClaims } from './lib/id-token.js';
export type { LogoutTokenClaims } from './lib/logout-token.js';
export {
  createMemoryPendingLoginStore,
  type MemoryPendingLoginStoreOptions,
  type PendingLogin,
  type PendingLoginStore,
} from './lib/pending-login.js';
export { codeChallengeS256, generateCodeVerifier } from './lib/pkce.js';
export {
  createMemorySessionStore,
  createRedisSessionStore,
  type MemorySessionStoreOptions,
  type RedisSessionStoreOptions,
  SESSION_RECORD_FORMAT,
  type SessionRecord,
  type SessionRedisClient,
  type SessionStore,
  type SessionTokens,
} from './lib/session-store.js';
export {
  createSessionManager,
  type LogoutOptions,
  type LogoutResult,
  type Session,
  type SessionFetchOptions,
  type SessionManager,
  type SessionManagerOptions,
  type SessionStartResult,
} from './lib/sessions.js';
