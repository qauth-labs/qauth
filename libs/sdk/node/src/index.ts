/**
 * `@qauth-labs/node`: redirect login for server-side apps and BFFs (#598,
 * ADR-018 §6). The root entry is framework-agnostic and needs `jose` alone;
 * the Fastify and Express adapters are the `/fastify` and `/express` entries.
 */
export type { ClientAuthentication } from './lib/client-auth.js';
export {
  type ClientConfig,
  createClient,
  type LoginCallbackResult,
  type LoginStartOptions,
  type LoginStartResult,
  type Logger,
  type Prompt,
  type QAuthClient,
  type TokenSet,
} from './lib/client.js';
export type { AuthorizationServerMetadata } from './lib/discovery.js';
export {
  ConfigurationError,
  type IdTokenFailure,
  LoginError,
  type LoginErrorCode,
} from './lib/errors.js';
export type { FetchLike } from './lib/http.js';
export type { IdTokenClaims } from './lib/id-token.js';
export {
  createMemoryPendingLoginStore,
  type MemoryPendingLoginStoreOptions,
  type PendingLogin,
  type PendingLoginStore,
} from './lib/pending-login.js';
export { codeChallengeS256, generateCodeVerifier } from './lib/pkce.js';
