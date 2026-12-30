/**
 * `@qauth-labs/node/first-party`: sign users in inside a native app's own
 * screens, from the app's backend (#717, ADR-017 Decision 13), through the
 * authorization challenge endpoint of QAuth.
 *
 * EXPERIMENTAL. This entry point, like the endpoint it calls, is outside
 * QAuth's 1.0 stability promise (ADR-018 §4): it may change in a minor release,
 * without a deprecation window, until the specification it implements is an
 * RFC. The package's root entry never imports it.
 *
 * It is for the server side of a first-party app, and only for that: never for
 * a browser, a third-party app, an MCP client or an agent.
 *
 * @experimental
 * @packageDocumentation
 */
export {
  type AccountStartOptions,
  createFirstPartyClient,
  type FailedResult,
  type FirstPartyClient,
  type FirstPartyClientConfig,
  type FirstPartyResult,
  type PasswordSignInOptions,
  type RedirectToWebCompleteOptions,
  type RedirectToWebResponse,
  type RedirectToWebResult,
  type RedirectToWebStartOptions,
  type RoundOptions,
  type SessionOptions,
  type SignedInTokens,
  type SignInContinueOptions,
  type SignInStartOptions,
  type SignOutResult,
  type StepResult,
  type TokensResult,
} from './lib/first-party/client.js';
export type { EndUser } from './lib/first-party/end-user.js';
export {
  type EndUserProblem,
  FirstPartyError,
  type FirstPartyErrorCode,
  type FirstPartyErrorOptions,
} from './lib/first-party/errors.js';
export {
  FIRST_PARTY_MESSAGES,
  firstPartyMessage,
  type FirstPartyMessageKey,
} from './lib/first-party/messages.js';
export { STEP_VIEW_JSON_SCHEMA } from './lib/first-party/step-view-schema.js';
export {
  type CaptchaStep,
  type EmailCodeStep,
  FIRST_PARTY_STEPS,
  type IdentifierStep,
  type NewPasswordStep,
  type PasswordRejection,
  type PasswordResetStep,
  type PasswordStep,
  type Step,
  type StepAnswer,
  type StepErrorOf,
  type StepName,
  type StepView,
  type TotpStep,
  type WebauthnCreateStep,
  type WebauthnGetStep,
} from './lib/first-party/steps.js';
export {
  createMemoryFirstPartyStore,
  createRedisFirstPartyStore,
  FIRST_PARTY_RECORD_FORMAT,
  type FirstPartyRecord,
  type FirstPartyStore,
  type FirstPartyTokens,
  type MemoryFirstPartyStoreOptions,
  type PendingRequest,
  type PendingSignIn,
  type PendingWebLeg,
  type RedisFirstPartyStoreOptions,
} from './lib/first-party/store.js';
// What an app needs beside them, so it imports from one entry point.
export type { Logger } from './lib/client.js';
export {
  type DpopAlgorithm,
  type DpopKey,
  dpopProof,
  type DpopProofRequest,
} from './lib/dpop.js';
export { ConfigurationError } from './lib/errors.js';
export type { FetchLike } from './lib/http.js';
export type { IdTokenClaims } from './lib/id-token.js';
export type { SessionRedisClient } from './lib/session-store.js';
