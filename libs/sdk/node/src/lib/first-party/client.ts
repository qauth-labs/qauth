import {
  createRemoteJWKSet,
  type CryptoKey,
  customFetch,
  type JWK,
  type JWTVerifyGetKey,
} from 'jose';

import {
  bounded,
  configUrl,
  isDpopTokenType,
  isToken,
  isTokenValue,
  type Logger,
  objectOf,
  tokenSetOf,
} from '../client.js';
import { clientAuthenticator } from '../client-auth.js';
import {
  type AuthorizationServerMetadata,
  DISCOVERY_CACHE_DEFAULT_SECONDS,
  DISCOVERY_CACHE_MAX_SECONDS,
  DiscoveryCache,
  isEndpoint,
} from '../discovery.js';
import {
  DPOP_ALGORITHMS,
  type DpopAlgorithm,
  type DpopKey,
  DpopNonces,
  dpopProof,
  generateDpopKey,
} from '../dpop.js';
import {
  base64urlEncode,
  randomToken,
  sha256,
  timingSafeEqual,
} from '../encoding.js';
import { ConfigurationError, LoginError, oauthErrorCode } from '../errors.js';
import {
  boundedFetch,
  type FetchLike,
  type HttpLimits,
  isPlainLoopback,
  type JsonResponse,
  requestJson,
} from '../http.js';
import {
  DEFAULT_ID_TOKEN_ALGORITHMS,
  ID_TOKEN_ALGORITHMS,
  type IdTokenClaims,
  isForbiddenAlgorithm,
  MAX_CLOCK_TOLERANCE_SECONDS,
  validateIdToken,
} from '../id-token.js';
import { codeChallengeS256, generateCodeVerifier } from '../pkce.js';
import { END_USER_IP_CLAIM, type EndUser, endUserIp } from './end-user.js';
import { FirstPartyError } from './errors.js';
import {
  encodeAnswer,
  FIRST_PARTY_STEPS,
  isPasswordInput,
  isStepName,
  offeredStep,
  type PasswordRejection,
  readIdentifierInput,
  type Step,
  type StepAnswer,
  type StepName,
  stepUrn,
  type StepView,
} from './steps.js';
import {
  asFirstPartyRecord,
  createMemoryFirstPartyStore,
  FIRST_PARTY_RECORD_FORMAT,
  type FirstPartyRecord,
  type FirstPartyStore,
  type FirstPartyTokens,
  type PendingRequest,
  type PendingSignIn,
} from './store.js';
import { readChallengeAnswer, retryAfterOf } from './wire.js';

/**
 * `createFirstPartyClient` (#717, ADR-017 Decision 13): the backend of a
 * native first-party app signs its users in through the authorization
 * challenge endpoint, in the app's own screens. The app shows the
 * {@link StepView} each call returns and sends the person's answer back to its
 * backend; everything else stays here: the client assertion that names the
 * user's address, PKCE, the `auth_session` handle, the `iss` check, DPoP and
 * the tokens.
 */

/**
 * The configuration of {@link createFirstPartyClient}.
 *
 * @experimental
 */
export interface FirstPartyClientConfig {
  /** The issuer identifier, exactly as the server's metadata gives it, such as `https://auth.example.com`. */
  readonly issuer: string;
  /** The client, which an operator made a `native_backend` client of the server. */
  readonly clientId: string;
  /** The client's private signing key, as a JWK or a WebCrypto key. It signs every client assertion. */
  readonly signingKey: JWK | CryptoKey;
  /** Its JWS algorithm; taken from the JWK's `alg` when absent. */
  readonly signingAlgorithm?: string;
  /** Its key id; taken from the JWK's `kid` when absent. */
  readonly signingKeyId?: string;
  /**
   * The steps the app has a screen for. A sign-in that needs another one
   * continues in the system browser.
   */
  readonly steps: readonly StepName[];
  /**
   * The app's own registered redirect URI, where the system browser returns
   * (RFC 8252 §7): a claimed `https` URL on mobile, a private-use scheme or a
   * loopback address on desktop. Never a URL this backend serves. A call may
   * name another one, such as a loopback address with its port.
   */
  readonly redirectUri: string;
  /** Where sign-ins and tokens live. Default: this process's memory, which fits a single instance only. */
  readonly store?: FirstPartyStore;
  /** The scopes to request when a call names none. Default `['openid']`. */
  readonly scopes?: readonly string[];
  /**
   * DPoP (RFC 9449): whether the sign-in, its code and its tokens are bound to
   * a key made for each sign-in. Default: on when the server's metadata lists
   * the DPoP algorithms, off when it does not, as the server refuses a proof
   * it cannot check.
   */
  readonly dpop?: boolean | { readonly algorithm?: DpopAlgorithm };
  /** How long tokens are kept from their last use here, in seconds: 300 to 31 536 000, default 2 592 000 (30 days). */
  readonly sessionTtlSeconds?: number;
  /** The ID token algorithms to accept. Default: those of the server's metadata this SDK verifies. */
  readonly idTokenSigningAlgorithms?: readonly string[];
  /** Clock tolerance for the ID token's times, in seconds: 0 to 300, default 60. */
  readonly clockToleranceSeconds?: number;
  /** How long the server's metadata is cached, in seconds: 0 to 86400, default 3600. */
  readonly discoveryCacheSeconds?: number;
  /** The time limit of each call to the server, in milliseconds. Default 10 000. */
  readonly httpTimeoutMs?: number;
  /** The `fetch` to call the server with. Default: the platform's. */
  readonly fetch?: FetchLike;
  /** `warn(message, fields)` when a call is refused; the fields never hold a secret, a token or an address. */
  readonly logger?: Logger;
}

/**
 * What names the app's session.
 *
 * @experimental
 */
export interface SessionOptions {
  /**
   * The app-side session this call belongs to: an unguessable id that the
   * backend gave this one app instance and checked on this request. Each has
   * one sign-in at a time, and its own tokens. Two people must never share one.
   */
  readonly sessionKey: string;
}

/**
 * What every sign-in request carries.
 *
 * @experimental
 */
export interface RoundOptions extends SessionOptions {
  /** Where the user's app connected from. The server's abuse limits count by it. */
  readonly endUser: EndUser;
}

/**
 * Options of `signIn.start`.
 *
 * @experimental
 */
export interface SignInStartOptions extends RoundOptions {
  /** The user's email address, when the app has asked for it. */
  readonly identifier?: string;
  /** The scopes to request, in place of the client's. */
  readonly scope?: string | readonly string[];
  /** The API the access token is for (RFC 8707): an absolute URI without a fragment. */
  readonly resource?: string;
  /** Where a browser leg returns to, in place of the client's `redirectUri`. */
  readonly redirectUri?: string;
}

/**
 * Options of `register.start` and `reset.start`.
 *
 * @experimental
 */
export interface AccountStartOptions extends SignInStartOptions {
  readonly identifier: string;
}

/**
 * Options of `signInWithPassword`.
 *
 * @experimental
 */
export interface PasswordSignInOptions extends AccountStartOptions {
  readonly password: string;
}

/**
 * Options of `signIn.continue`.
 *
 * @experimental
 */
export interface SignInContinueOptions extends RoundOptions {
  /** The person's answer to the step the last result showed, or to one of its alternatives. */
  readonly answer: StepAnswer;
}

/**
 * Options of `redirectToWeb.start`.
 *
 * @experimental
 */
export interface RedirectToWebStartOptions extends SessionOptions {
  readonly identifier?: string;
  readonly scope?: string | readonly string[];
  readonly resource?: string;
  readonly redirectUri?: string;
  /** `login`, the default, or `create` to register. Every leg is a fresh sign-in. */
  readonly prompt?: 'login' | 'create';
}

/**
 * The parameters the system browser brought back to the app's redirect URI.
 *
 * @experimental
 */
export interface RedirectToWebResponse {
  readonly state?: string;
  readonly iss?: string;
  readonly code?: string;
  readonly error?: string;
}

/**
 * Options of `redirectToWeb.complete`.
 *
 * @experimental
 */
export interface RedirectToWebCompleteOptions extends SessionOptions {
  /** What the app read from its redirect URI and posted over the same app session. */
  readonly response: RedirectToWebResponse;
}

/**
 * The tokens of a signed-in user. The refresh token is not among them: it
 * stays in the store, for `tokens.refresh` and `signOut`.
 *
 * @experimental
 */
export interface SignedInTokens {
  readonly accessToken: string;
  /** `Bearer`, or `DPoP` for a token bound to {@link dpopKey}. */
  readonly tokenType: string;
  /** When the access token expires, in Unix seconds, if the server said. */
  readonly expiresAt?: number;
  readonly scope?: string;
  /** The ID token of a sign-in, validated, when the scopes include `openid`. A refresh gives none. */
  readonly idToken?: string;
  /** The key a `DPoP` access token is bound to, for `dpopProof`. Keep it on the backend. */
  readonly dpopKey?: DpopKey;
}

/**
 * The user is signed in.
 *
 * @experimental
 */
export interface TokensResult {
  readonly kind: 'tokens';
  readonly tokens: SignedInTokens;
  /** The verified ID token's claims, when there is one. */
  readonly claims?: IdTokenClaims;
}

/**
 * The sign-in cannot go on, or not now.
 *
 * @experimental
 */
export type FailedResult =
  /** The sign-in or the session is over: start again. */
  | { readonly kind: 'failed'; readonly reason: 'session_expired' }
  /**
   * Too many attempts: wait `retryAfter` seconds. When `resumable`, what was
   * under way is still there, and the same call may be made again.
   */
  | {
      readonly kind: 'failed';
      readonly reason: 'throttled';
      readonly retryAfter: number;
      readonly resumable: boolean;
    }
  /**
   * The server could not be reached, or cannot answer now. A round that was
   * sent is over, as the server may have used its handle: start again. When
   * `resumable`, the same call may be made again. A repeated `tokens.refresh`
   * may answer `session_expired`: the server ends a session whose refresh
   * token it had already replaced.
   */
  | {
      readonly kind: 'failed';
      readonly reason: 'unavailable';
      readonly retryAfter?: number;
      readonly resumable: boolean;
    }
  /** The email address or the password cannot be one as written. Nothing was sent. */
  | {
      readonly kind: 'failed';
      readonly reason: 'invalid_input';
      readonly field: 'identifier' | 'password';
    }
  /** The browser leg came back without a code: the person cancelled, or the server refused. */
  | {
      readonly kind: 'failed';
      readonly reason: 'web_refused';
      readonly oauthError?: string;
    };

/**
 * Continue in the system browser, never in a web view.
 *
 * @experimental
 */
export interface RedirectToWebResult {
  readonly kind: 'redirect_to_web';
  /** The URL the app opens. It returns to the redirect URI; post what it brought to `redirectToWeb.complete`. */
  readonly url: string;
}

/**
 * The next step of the sign-in.
 *
 * @experimental
 */
export interface StepResult {
  readonly kind: 'step';
  readonly step: StepView;
}

/**
 * What a sign-in call returns. Results are values: only a mistake in the
 * calling code or an answer that must not be trusted throws a
 * {@link FirstPartyError}.
 *
 * @experimental
 */
export type FirstPartyResult =
  | TokensResult
  | StepResult
  | RedirectToWebResult
  | FailedResult;

/**
 * What `signOut` returns.
 *
 * @experimental
 */
export interface SignOutResult {
  /** Whether the server accepted the revocation. The session is dropped either way. */
  readonly revoked: boolean;
}

/**
 * The first-party client of one issuer.
 *
 * @experimental
 */
export interface FirstPartyClient {
  readonly issuer: string;
  readonly clientId: string;
  readonly signIn: {
    /** Start a sign-in. It takes the place of any other in progress for the `sessionKey`. */
    start(options: SignInStartOptions): Promise<FirstPartyResult>;
    /** Answer the step the last result showed. */
    continue(options: SignInContinueOptions): Promise<FirstPartyResult>;
  };
  /**
   * Sign in with an email address and a password in one call. A wrong password
   * is a `step` whose `error` is `invalid_credentials`, never a `failed`; an
   * account with a second factor gets its step.
   */
  signInWithPassword(options: PasswordSignInOptions): Promise<FirstPartyResult>;
  readonly register: {
    /** Start a registration, for a client whose operator allows it. Needs the `openid` scope. */
    start(options: AccountStartOptions): Promise<FirstPartyResult>;
  };
  readonly reset: {
    /** Start a password reset, for a client whose operator allows it. */
    start(options: AccountStartOptions): Promise<FirstPartyResult>;
  };
  readonly tokens: {
    /**
     * A new access token from the session's refresh token. Calls that overlap
     * share one refresh. A refresh token the server refused ends the session.
     */
    refresh(options: SessionOptions): Promise<TokensResult | FailedResult>;
  };
  /** Sign out: revoke the refresh token, then drop everything kept under the `sessionKey`. */
  signOut(options: SessionOptions): Promise<SignOutResult>;
  readonly redirectToWeb: {
    /** Start a browser leg without being told to, such as for a "sign in with your browser" link. */
    start(
      options: RedirectToWebStartOptions
    ): Promise<RedirectToWebResult | FailedResult>;
    /**
     * Finish the browser leg of this `sessionKey`. Call it only for a request
     * that came over the app session the leg was started in: a `state` of
     * another session throws `state_mismatch`, and nothing is redeemed. A
     * session with no leg under way is `session_expired`, whatever the `state`.
     */
    complete(
      options: RedirectToWebCompleteOptions
    ): Promise<TokensResult | FailedResult>;
  };
}

/** How long a sign-in or a browser leg can take, in seconds: the longest the server keeps one (ADR-017 Decision 6). */
const PENDING_TTL_SECONDS = 900;

/** The most calls one locked operation makes, each bounded by `httpTimeoutMs`: metadata, a round and the code's exchange each with a DPoP nonce retry, the keys, a revocation. */
const LOCKED_CALLS = 8;

/** The time the lock leaves for the store's own reads and writes, in milliseconds. */
const LOCK_STORE_MS = 2000;

/** How often a refresh waiting for the lock tries again, in milliseconds. */
const LOCK_POLL_MS = 50;

/** The longest `sessionKey`, in characters. */
const MAX_SESSION_KEY_LENGTH = 512;

const FORM = 'application/x-www-form-urlencoded';

const EXPIRED: FailedResult = { kind: 'failed', reason: 'session_expired' };

const nowSeconds = () => Math.floor(Date.now() / 1000);

const sleep = (ms: number) =>
  new Promise<void>((resolve) => setTimeout(resolve, ms));

const unavailable = (
  resumable: boolean,
  retryAfter?: number
): FailedResult => ({
  kind: 'failed',
  reason: 'unavailable',
  ...(retryAfter === undefined ? {} : { retryAfter }),
  resumable,
});

/** Whether `value` is a redirect URI a native app can own (RFC 8252 §7). */
function isAppRedirectUri(value: unknown): value is string {
  if (typeof value !== 'string' || value.includes('#')) return false;
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    return false;
  }
  if (url.username !== '' || url.password !== '') return false;
  // A private-use scheme is a reversed domain name (§7.1), so it has a dot;
  // `javascript:`, `data:` and the like have none.
  return (
    url.protocol === 'https:' ||
    isPlainLoopback(url) ||
    url.protocol.includes('.')
  );
}

/** `value` without its members `names`. */
function without<T extends object, K extends keyof T>(
  value: T,
  ...names: K[]
): Omit<T, K> {
  const rest = { ...value };
  for (const name of names) delete rest[name];
  return rest;
}

/** `view` with the step `name` in front and why its answer was not sent; the others become its alternatives. */
function refusedView(
  view: StepView,
  name: StepName,
  reasons: readonly PasswordRejection[] | undefined
): StepView {
  const { alternatives } = view;
  const steps = [
    without(view, 'alternatives', 'error') as Step,
    ...alternatives,
  ];
  const answered = steps.find((step) => step.type === name) as Step;
  return {
    ...answered,
    ...(reasons === undefined ? {} : { reasons }),
    alternatives: steps.filter((step) => step !== answered),
    error: 'invalid_format',
  } as StepView;
}

/**
 * Create a first-party client: read the server's metadata, check its issuer,
 * and refuse to start when it advertises no `authorization_challenge_endpoint`.
 * Throws a {@link ConfigurationError} for a configuration that cannot work and
 * a {@link FirstPartyError} for a server that cannot serve one.
 *
 * @experimental
 */
export async function createFirstPartyClient(
  config: FirstPartyClientConfig
): Promise<FirstPartyClient> {
  if (typeof config !== 'object' || config === null) {
    throw new ConfigurationError(
      'invalid_config',
      'createFirstPartyClient needs a configuration'
    );
  }
  const issuerUrl = configUrl(config.issuer, 'issuer', false);
  const { issuer, clientId, steps, logger } = config;
  if (issuerUrl.href.replace(/\/$/, '') !== issuer.replace(/\/$/, '')) {
    throw new ConfigurationError(
      'invalid_config',
      'issuer must be written in its normal form'
    );
  }
  if (
    typeof clientId !== 'string' ||
    clientId === '' ||
    clientId.length > 2048
  ) {
    throw new ConfigurationError(
      'invalid_config',
      'clientId must be a non-empty string'
    );
  }
  if (!isAppRedirectUri(config.redirectUri)) {
    throw new ConfigurationError(
      'invalid_config',
      'redirectUri must be the app’s own: https, a loopback address, or a private-use scheme with a dot'
    );
  }
  const configuredRedirectUri = config.redirectUri;
  if (
    !Array.isArray(steps) ||
    steps.length === 0 ||
    !steps.every(isStepName) ||
    new Set(steps).size !== steps.length
  ) {
    throw new ConfigurationError(
      'invalid_config',
      `steps must list, once each, some of ${FIRST_PARTY_STEPS.join(', ')}`
    );
  }
  const listing = steps.map(stepUrn).join(',');
  const defaultScope = scopeOf(config.scopes ?? ['openid']);
  if (defaultScope === undefined) {
    throw new ConfigurationError(
      'invalid_config',
      'scopes must be non-empty scope tokens'
    );
  }
  const authenticator = clientAuthenticator(clientId, {
    method: 'private_key_jwt',
    privateKey: config.signingKey,
    ...(config.signingAlgorithm === undefined
      ? {}
      : { algorithm: config.signingAlgorithm }),
    ...(config.signingKeyId === undefined
      ? {}
      : { keyId: config.signingKeyId }),
  });
  const configuredAlgorithms = config.idTokenSigningAlgorithms;
  if (
    configuredAlgorithms !== undefined &&
    (configuredAlgorithms.length === 0 ||
      !configuredAlgorithms.every((alg) => ID_TOKEN_ALGORITHMS.includes(alg)))
  ) {
    throw new ConfigurationError(
      'unsupported_alg',
      `an ID token is verified with one of ${ID_TOKEN_ALGORITHMS.join(', ')}; never none or an HMAC algorithm`
    );
  }
  const dpopSetting = config.dpop;
  if (
    dpopSetting !== undefined &&
    typeof dpopSetting !== 'boolean' &&
    (typeof dpopSetting !== 'object' || dpopSetting === null)
  ) {
    throw new ConfigurationError(
      'invalid_config',
      'dpop must be a boolean or { algorithm }'
    );
  }
  const dpopAlgorithm: DpopAlgorithm =
    (typeof dpopSetting === 'object' ? dpopSetting.algorithm : undefined) ??
    'ES256';
  if (!DPOP_ALGORITHMS.includes(dpopAlgorithm)) {
    throw new ConfigurationError(
      'unsupported_alg',
      `a DPoP key uses one of ${DPOP_ALGORITHMS.join(', ')}`
    );
  }
  const sessionTtl = bounded(
    config.sessionTtlSeconds,
    'sessionTtlSeconds',
    300,
    31_536_000,
    2_592_000
  );
  const tolerance = bounded(
    config.clockToleranceSeconds,
    'clockToleranceSeconds',
    0,
    MAX_CLOCK_TOLERANCE_SECONDS,
    60
  );
  const discoveryTtl = bounded(
    config.discoveryCacheSeconds,
    'discoveryCacheSeconds',
    0,
    DISCOVERY_CACHE_MAX_SECONDS,
    DISCOVERY_CACHE_DEFAULT_SECONDS
  );
  const timeoutMs = bounded(
    config.httpTimeoutMs,
    'httpTimeoutMs',
    100,
    120_000,
    10_000
  );
  const lockMs = LOCKED_CALLS * timeoutMs + LOCK_STORE_MS;

  const given = config.store ?? createMemoryFirstPartyStore();
  const limits: HttpLimits = {
    fetch: config.fetch ?? ((input, init) => globalThis.fetch(input, init)),
    timeoutMs,
  };
  const discovery = new DiscoveryCache(issuer, true, discoveryTtl, limits);
  const nonces = new DpopNonces();
  /** The refresh each session has under way in this process. */
  const refreshes = new Map<string, Promise<TokensResult | FailedResult>>();
  /** The sessions whose refresh here holds the lock, rather than waits for a round to end. */
  const refreshing = new Set<string>();

  let jwks: { uri: string; keys: JWTVerifyGetKey } | undefined;
  const keysFor = (uri: string): JWTVerifyGetKey => {
    if (jwks?.uri !== uri) {
      jwks = {
        uri,
        keys: createRemoteJWKSet(new URL(uri), {
          timeoutDuration: timeoutMs,
          [customFetch]: boundedFetch(limits),
        }),
      };
    }
    return jwks.keys;
  };

  /** The server's metadata and its challenge endpoint; throws when it advertises none. */
  async function serverMetadata(): Promise<{
    readonly metadata: AuthorizationServerMetadata;
    readonly challengeEndpoint: string;
  }> {
    const metadata = await discovery.get();
    const challengeEndpoint = metadata['authorization_challenge_endpoint'];
    if (challengeEndpoint === undefined)
      throw new FirstPartyError('endpoint_not_advertised');
    if (!isEndpoint(challengeEndpoint, issuerUrl))
      throw new FirstPartyError('discovery_failed');
    return { metadata, challengeEndpoint };
  }

  const usesDpop = (metadata: AuthorizationServerMetadata): boolean => {
    if (dpopSetting !== undefined) return dpopSetting !== false;
    const supported = metadata['dpop_signing_alg_values_supported'];
    return Array.isArray(supported) && supported.includes(dpopAlgorithm);
  };

  /** Throw `error`, once an operator can read of it. */
  const refuse = (error: FirstPartyError): never => {
    logger?.warn('qauth first-party call refused', {
      code: error.code,
      ...(error.reason === undefined ? {} : { reason: error.reason }),
      ...(error.oauthError === undefined
        ? {}
        : { oauthError: error.oauthError }),
    });
    throw error;
  };

  /** `call` with a failure as a fault of fixed text: a store's own error may hold the record. */
  const guarded =
    <Args extends unknown[], Result>(
      call: (...args: Args) => Promise<Result> | Result
    ) =>
    async (...args: Args): Promise<Result> => {
      try {
        return await call(...args);
      } catch {
        return refuse(new FirstPartyError('store_unavailable'));
      }
    };
  const store = {
    get: guarded((key: string) => given.get(key)),
    set: guarded((key: string, record: FirstPartyRecord, ttl: number) =>
      given.set(key, record, ttl)
    ),
    replace: guarded((key: string, record: FirstPartyRecord, ttl: number) =>
      given.replace(key, record, ttl)
    ),
    delete: guarded((key: string) => given.delete(key)),
    lock: guarded((key: string, ttlMs: number) => given.lock(key, ttlMs)),
  };

  /** The store's key of `sessionKey`: a hash, so the store never holds the app's session ids. */
  async function keyOf(options: SessionOptions): Promise<string> {
    const sessionKey = (options as SessionOptions | undefined)?.sessionKey;
    if (
      typeof sessionKey !== 'string' ||
      sessionKey === '' ||
      sessionKey.length > MAX_SESSION_KEY_LENGTH
    ) {
      return refuse(new FirstPartyError('invalid_session_key'));
    }
    return base64urlEncode(
      await sha256(JSON.stringify([issuer, clientId, sessionKey]))
    );
  }

  const read = async (key: string): Promise<FirstPartyRecord | undefined> =>
    asFirstPartyRecord(await store.get(key), issuer, clientId);

  /** What stays of `record` when a sign-in starts, goes on or ends: the tokens it already holds. */
  const settled = (record: FirstPartyRecord | undefined): FirstPartyRecord => ({
    format: FIRST_PARTY_RECORD_FORMAT,
    issuer,
    clientId,
    ...(record?.tokens === undefined ? {} : { tokens: record.tokens }),
    ...(record?.lastAuthSession === undefined
      ? {}
      : { lastAuthSession: record.lastAuthSession }),
  });

  const ttlOf = (record: FirstPartyRecord): number =>
    record.tokens === undefined ? PENDING_TTL_SECONDS : sessionTtl;

  const replace = async (
    key: string,
    record: FirstPartyRecord
  ): Promise<boolean> => store.replace(key, record, ttlOf(record));

  /**
   * What a new sign-in or browser leg of `key` starts from, written before
   * anything goes out: a sign-out from here on removes it, and the call finds
   * it gone. One that came first, since the read, leaves no token to keep.
   */
  async function begin(key: string): Promise<FirstPartyRecord> {
    const record = await read(key);
    if (record !== undefined) {
      const base = settled(record);
      if (await replace(key, base)) return base;
    }
    const base = settled(undefined);
    await store.set(key, base, ttlOf(base));
    return base;
  }

  /** Run `body` as the only one holding `token`, the lock of `key`. */
  async function holding<T>(
    key: string,
    token: string,
    body: () => Promise<T>
  ): Promise<T> {
    try {
      return await body();
    } finally {
      try {
        await given.unlock(key, token);
      } catch {
        // The lock ends by itself; the result stands.
        logger?.warn('qauth first-party lock not released');
      }
    }
  }

  /** Run `body` as the one round in flight of `key`; another one is refused, not queued. */
  async function exclusively<T>(
    key: string,
    body: () => Promise<T>
  ): Promise<T> {
    // A refresh is not a round: one that runs in this process is waited for.
    if (refreshing.has(key)) await refreshes.get(key)?.catch(() => undefined);
    const token = await store.lock(key, lockMs);
    if (token === undefined)
      return refuse(new FirstPartyError('round_in_flight'));
    return holding(key, token, body);
  }

  /**
   * POST `params` to `url`, authenticated as the client, with a proof of
   * `dpopKey`. It is sent once. The one exception is the server's
   * `use_dpop_nonce`, which it answers before it reads the handle or the code:
   * the request goes again with that nonce, a new proof and a new assertion
   * (RFC 9449 §8). A transport failure throws a {@link LoginError}.
   */
  async function post(
    url: string,
    params: URLSearchParams,
    options: {
      readonly dpopKey?: DpopKey | undefined;
      readonly claims?: Readonly<Record<string, string>>;
    } = {}
  ): Promise<JsonResponse> {
    const { dpopKey, claims } = options;
    for (let attempt = 1; ; attempt += 1) {
      const body = new URLSearchParams(params);
      const headers = new Headers({
        'content-type': FORM,
        accept: 'application/json',
      });
      await authenticator.apply(body, headers, issuer, claims);
      if (dpopKey !== undefined) {
        const nonce = nonces.get(url);
        const proof = {
          method: 'POST',
          url,
          ...(nonce === undefined ? {} : { nonce }),
        };
        headers.set('dpop', await dpopProof(dpopKey, proof));
      }
      const response = await requestJson(
        limits,
        url,
        { method: 'POST', headers, body: body.toString() },
        'invalid_token_response'
      );
      if (dpopKey === undefined) return response;
      const nonce = nonces.remember(url, response.headers);
      const again =
        attempt === 1 &&
        nonce !== undefined &&
        objectOf(response.body)?.['error'] === 'use_dpop_nonce';
      if (!again) return response;
    }
  }

  /** The scope, resource and redirect URI of a call, checked. */
  function requestOf(options: {
    readonly scope?: string | readonly string[];
    readonly resource?: string;
    readonly redirectUri?: string;
  }) {
    const scope =
      options.scope === undefined ? defaultScope : scopeOf(options.scope);
    const redirectUri = options.redirectUri ?? configuredRedirectUri;
    const { resource } = options;
    if (
      scope === undefined ||
      !isAppRedirectUri(redirectUri) ||
      (resource !== undefined && !isResource(resource))
    ) {
      return refuse(new FirstPartyError('invalid_request'));
    }
    return {
      scope,
      redirectUri,
      ...(resource === undefined ? {} : { resource }),
    };
  }

  /** A new authorization request: its PKCE verifier and nonce, and the parameters both flows send. */
  async function newRequest(options: ReturnType<typeof requestOf>): Promise<{
    readonly pending: PendingRequest;
    readonly params: URLSearchParams;
  }> {
    const codeVerifier = generateCodeVerifier();
    const nonce = hasOpenid(options.scope) ? randomToken(32) : undefined;
    const params = new URLSearchParams({
      response_type: 'code',
      scope: options.scope,
      code_challenge: await codeChallengeS256(codeVerifier),
      code_challenge_method: 'S256',
    });
    if (nonce !== undefined) params.set('nonce', nonce);
    if (options.resource !== undefined)
      params.set('resource', options.resource);
    return {
      pending: {
        codeVerifier,
        ...(nonce === undefined ? {} : { nonce }),
        ...options,
        expiresAt: nowSeconds() + PENDING_TTL_SECONDS,
      },
      params,
    };
  }

  /** Start a browser leg under `key`, whose record `base` stays: the URL for the system browser. */
  async function startWebLeg(
    key: string,
    base: FirstPartyRecord,
    metadata: AuthorizationServerMetadata,
    options: ReturnType<typeof requestOf>,
    prompt: 'login' | 'create',
    identifier: string | undefined
  ): Promise<RedirectToWebResult | FailedResult> {
    const { pending, params } = await newRequest(options);
    const state = randomToken(32);
    if (!(await replace(key, { ...base, webLeg: { ...pending, state } })))
      return EXPIRED;
    const url = new URL(metadata.authorization_endpoint);
    params.set('client_id', clientId);
    params.set('redirect_uri', options.redirectUri);
    params.set('state', state);
    params.set('prompt', prompt);
    if (identifier !== undefined) params.set('login_hint', identifier);
    for (const [name, value] of params) url.searchParams.set(name, value);
    return { kind: 'redirect_to_web', url: url.href };
  }

  /** `create` for the browser leg of a registration, where the server offers it. */
  const webPromptOf = (
    metadata: AuthorizationServerMetadata,
    register: boolean
  ) => {
    const prompts = metadata['prompt_values_supported'];
    return register && Array.isArray(prompts) && prompts.includes('create')
      ? 'create'
      : 'login';
  };

  /** Revoke `token`; whether the server accepted it. It never throws. */
  async function revoke(
    token: string,
    hint: 'refresh_token' | 'access_token'
  ): Promise<boolean> {
    let refused: string | undefined;
    try {
      const { revocation_endpoint: endpoint } = await discovery.get();
      if (endpoint !== undefined) {
        const params = new URLSearchParams({ token, token_type_hint: hint });
        const response = await post(endpoint, params);
        if (response.status === 200) return true;
        refused = oauthErrorCode(objectOf(response.body)?.['error']);
      }
    } catch (error) {
      // RFC 7009: a 200 is the answer; its body, if any, says nothing.
      if (error instanceof LoginError && error.upstreamStatus === 200)
        return true;
    }
    logger?.warn('qauth first-party token not revoked', {
      ...(refused === undefined ? {} : { oauthError: refused }),
    });
    return false;
  }

  const revokeTokens = (tokens: FirstPartyTokens): Promise<boolean> =>
    tokens.refreshToken === undefined
      ? revoke(tokens.accessToken, 'access_token')
      : revoke(tokens.refreshToken, 'refresh_token');

  const signedIn = (
    tokens: FirstPartyTokens,
    idToken?: string,
    claims?: IdTokenClaims
  ): TokensResult => ({
    kind: 'tokens',
    tokens: {
      accessToken: tokens.accessToken,
      tokenType: tokens.tokenType,
      ...(tokens.expiresAt === undefined
        ? {}
        : { expiresAt: tokens.expiresAt }),
      ...(tokens.scope === undefined ? {} : { scope: tokens.scope }),
      ...(idToken === undefined ? {} : { idToken }),
      ...(tokens.dpop === undefined ? {} : { dpopKey: tokens.dpop }),
    },
    ...(claims === undefined ? {} : { claims }),
  });

  /**
   * The tokens of the token endpoint's answer to `params`, or why there are
   * none. `keepIdToken` only for an answer whose ID token is validated next.
   */
  async function requestTokens(
    metadata: AuthorizationServerMetadata,
    params: URLSearchParams,
    dpop: DpopKey | undefined,
    keepIdToken: boolean
  ): Promise<{ tokens: FirstPartyTokens; idToken?: string } | FailedResult> {
    let response: JsonResponse;
    try {
      response = await post(metadata.token_endpoint, params, { dpopKey: dpop });
    } catch (error) {
      if (error instanceof LoginError) return unavailable(false);
      throw error;
    }
    const answer = objectOf(response.body);
    if (response.status !== 200) {
      const oauthError = oauthErrorCode(answer?.['error']);
      const retryAfter = retryAfterOf(response.headers);
      if (oauthError === 'invalid_grant') return EXPIRED;
      if (response.status === 429) {
        return {
          kind: 'failed',
          reason: 'throttled',
          retryAfter: retryAfter ?? 5,
          resumable: false,
        };
      }
      if (
        oauthError === undefined ||
        oauthError === 'temporarily_unavailable' ||
        oauthError === 'server_error'
      ) {
        return unavailable(false, retryAfter);
      }
      return refuse(new FirstPartyError('request_refused', { oauthError }));
    }
    const set =
      answer === undefined ? undefined : tokenSetOf(answer, keepIdToken);
    if (set === undefined)
      return refuse(new FirstPartyError('invalid_response'));
    if (isDpopTokenType(set.tokenType) !== (dpop !== undefined)) {
      await revokeTokens(set);
      return refuse(
        new FirstPartyError(
          dpop === undefined ? 'invalid_response' : 'dpop_unsupported'
        )
      );
    }
    return {
      tokens: {
        accessToken: set.accessToken,
        tokenType: set.tokenType,
        ...(set.expiresAt === undefined ? {} : { expiresAt: set.expiresAt }),
        ...(set.refreshToken === undefined
          ? {}
          : { refreshToken: set.refreshToken }),
        ...(set.scope === undefined ? {} : { scope: set.scope }),
        ...(dpop === undefined ? {} : { dpop }),
      },
      ...(set.idToken === undefined ? {} : { idToken: set.idToken }),
    };
  }

  /** The verified claims of `idToken`, or a failure when the issuer's keys cannot be read. */
  async function verifiedClaims(
    metadata: AuthorizationServerMetadata,
    idToken: string | undefined,
    nonce: string
  ): Promise<IdTokenClaims | FailedResult> {
    if (idToken === undefined)
      return refuse(new FirstPartyError('invalid_response'));
    const algorithms =
      configuredAlgorithms ??
      (
        metadata.id_token_signing_alg_values_supported ??
        DEFAULT_ID_TOKEN_ALGORITHMS
      ).filter(
        (alg) => !isForbiddenAlgorithm(alg) && ID_TOKEN_ALGORITHMS.includes(alg)
      );
    try {
      return await validateIdToken(idToken, {
        issuer,
        clientId,
        nonce,
        algorithms,
        keys: keysFor(metadata.jwks_uri as string),
        now: nowSeconds(),
        clockTolerance: tolerance,
      });
    } catch (error) {
      if (!(error instanceof LoginError)) throw error;
      if (error.code === 'jwks_unavailable') return unavailable(false);
      return refuse(new FirstPartyError('id_token_invalid'));
    }
  }

  /**
   * Redeem `code` for the request `pending` and keep the tokens under `key`,
   * in place of the `previous` ones. `redirectUri` is sent for a browser leg's
   * code alone.
   */
  async function redeem(
    key: string,
    metadata: AuthorizationServerMetadata,
    code: string,
    pending: PendingRequest,
    dpop: DpopKey | undefined,
    rest: {
      readonly previous: FirstPartyTokens | undefined;
      readonly redirectUri?: string;
      readonly lastAuthSession?: string;
    }
  ): Promise<TokensResult | FailedResult> {
    const params = new URLSearchParams({
      grant_type: 'authorization_code',
      code,
      code_verifier: pending.codeVerifier,
    });
    if (rest.redirectUri !== undefined)
      params.set('redirect_uri', rest.redirectUri);
    if (pending.resource !== undefined)
      params.set('resource', pending.resource);
    const answer = await requestTokens(
      metadata,
      params,
      dpop,
      pending.nonce !== undefined
    );
    if ('kind' in answer) return answer;
    let claims: IdTokenClaims | undefined;
    let kept = false;
    try {
      if (pending.nonce !== undefined) {
        const verified = await verifiedClaims(
          metadata,
          answer.idToken,
          pending.nonce
        );
        if ('kind' in verified) return verified as FailedResult;
        claims = verified;
      }
      kept = await replace(key, {
        ...settled(undefined),
        tokens: answer.tokens,
        ...(rest.lastAuthSession === undefined
          ? {}
          : { lastAuthSession: rest.lastAuthSession }),
      });
      // Signed out while the code was redeemed: the sign-out wins.
      if (!kept) return EXPIRED;
    } finally {
      // Whatever went wrong, tokens nobody holds do not stay live.
      if (!kept) await revokeTokens(answer.tokens);
    }
    // Nor do those of the sign-in this one takes the place of.
    if (rest.previous !== undefined) await revokeTokens(rest.previous);
    return signedIn(answer.tokens, answer.idToken, claims);
  }

  /** One request of the sign-in: what it sends, and what the next one needs. */
  interface Round {
    readonly key: string;
    readonly metadata: AuthorizationServerMetadata;
    readonly challengeEndpoint: string;
    readonly ip: string;
    /** The record while the round is out: the handle it presents is no longer in it. */
    readonly base: FirstPartyRecord;
    readonly params: URLSearchParams;
    /** The sign-in without what this round's answer gives. */
    readonly pending: Omit<PendingSignIn, 'authSession' | 'step'>;
    /** The sign-in as it was, for an answer that did not use its handle; none at round 0. */
    readonly before?: PendingSignIn;
  }

  async function send(round: Round): Promise<FirstPartyResult> {
    const { key, metadata, base, pending, before } = round;
    let response: JsonResponse;
    try {
      response = await post(round.challengeEndpoint, round.params, {
        dpopKey: pending.dpop,
        claims: { [END_USER_IP_CLAIM]: round.ip },
      });
    } catch (error) {
      // The server may have taken the handle, so it is never presented again
      // (ADR-017 Decision 6): the sign-in is over here, and the app starts
      // another one.
      if (error instanceof LoginError) return unavailable(false);
      throw error;
    }
    const answer = readChallengeAnswer(response, issuer);
    /** Keep `signIn` for the next round; `false` when the app signed out meanwhile. */
    const keep = (signIn: PendingSignIn) => replace(key, { ...base, signIn });
    switch (answer.kind) {
      case 'step': {
        const { authSession, step } = answer;
        const kept = await keep({ ...pending, authSession, step });
        return kept ? { kind: 'step', step } : EXPIRED;
      }
      case 'code':
        return redeem(key, metadata, answer.code, pending, pending.dpop, {
          previous: base.tokens,
          ...(before === undefined
            ? {}
            : { lastAuthSession: before.authSession }),
        });
      case 'redirect_to_web': {
        const { scope, redirectUri, resource } = pending;
        return startWebLeg(
          key,
          base,
          metadata,
          {
            scope,
            redirectUri,
            ...(resource === undefined ? {} : { resource }),
          },
          webPromptOf(metadata, pending.register),
          pending.identifier
        );
      }
      case 'session_expired':
        return EXPIRED;
      case 'throttled': {
        const { retryAfter, authSession } = answer;
        const resumable = before !== undefined;
        if (before !== undefined) {
          // Without a new handle, the request was refused before its own was taken.
          const next =
            authSession === undefined ? before : { ...before, authSession };
          if (!(await keep(next))) return EXPIRED;
        }
        return { kind: 'failed', reason: 'throttled', retryAfter, resumable };
      }
      case 'unavailable':
        // The server ends a sign-in whose round it could not finish, so its
        // handle is not presented again.
        return unavailable(false, answer.retryAfter);
      case 'unreadable':
        return unavailable(false);
      case 'fault':
        return refuse(
          new FirstPartyError(answer.code, {
            ...(answer.oauthError === undefined
              ? {}
              : { oauthError: answer.oauthError }),
          })
        );
    }
  }

  /** The metadata for a call, or the failure to return when it cannot be read now. */
  async function metadataFor(
    resumable: boolean
  ): Promise<Awaited<ReturnType<typeof serverMetadata>> | FailedResult> {
    try {
      return await serverMetadata();
    } catch (error) {
      if (error instanceof LoginError) return unavailable(resumable);
      if (error instanceof FirstPartyError) refuse(error);
      throw error;
    }
  }

  /** The end user's address, or the fault to throw. */
  function addressOf(options: RoundOptions): string {
    try {
      return endUserIp(options.endUser);
    } catch (error) {
      if (error instanceof FirstPartyError) refuse(error);
      throw error;
    }
  }

  /** Round 0 of `flow`. */
  async function start(
    options: SignInStartOptions,
    flow: 'sign_in' | 'register' | 'reset',
    password?: string
  ): Promise<FirstPartyResult> {
    const key = await keyOf(options);
    const ip = addressOf(options);
    const request = requestOf(options);
    if (flow === 'register' && !hasOpenid(request.scope)) {
      return refuse(new FirstPartyError('invalid_request'));
    }
    let identifier: string | undefined;
    if (
      options.identifier !== undefined ||
      flow !== 'sign_in' ||
      password !== undefined
    ) {
      if (typeof options.identifier !== 'string') {
        return refuse(new FirstPartyError('invalid_request'));
      }
      identifier = readIdentifierInput(options.identifier);
      if (identifier === undefined) {
        return { kind: 'failed', reason: 'invalid_input', field: 'identifier' };
      }
    }
    return exclusively(key, async () => {
      const found = await metadataFor(false);
      if ('kind' in found) return found;
      const { metadata, challengeEndpoint } = found;
      const base = await begin(key);
      const dpop = usesDpop(metadata)
        ? await generateDpopKey(dpopAlgorithm)
        : undefined;
      const { pending, params } = await newRequest(request);
      params.set('interaction_types_supported', listing);
      if (identifier !== undefined) params.set('login_hint', identifier);
      if (flow === 'register') params.set('prompt', 'create');
      if (flow === 'reset')
        params.set('qauth_interaction_type', stepUrn('password_reset'));
      if (password !== undefined) {
        params.set('qauth_interaction_type', stepUrn('password'));
        params.set('password', password);
      }
      return send({
        key,
        metadata,
        challengeEndpoint,
        ip,
        base,
        params,
        pending: {
          ...pending,
          register: flow === 'register',
          ...(dpop === undefined ? {} : { dpop }),
          ...(identifier === undefined ? {} : { identifier }),
        },
      });
    });
  }

  async function continueSignIn(
    options: SignInContinueOptions
  ): Promise<FirstPartyResult> {
    const key = await keyOf(options);
    const ip = addressOf(options);
    const { answer } = options;
    const name = (answer as StepAnswer | undefined)?.type;
    if (!isStepName(name)) return refuse(new FirstPartyError('invalid_answer'));
    return exclusively(key, async () => {
      const record = await read(key);
      const before = record?.signIn;
      if (before === undefined || before.expiresAt <= nowSeconds())
        return EXPIRED;
      const step = offeredStep(before.step, name);
      if (step === undefined)
        return refuse(new FirstPartyError('invalid_answer'));
      const encoded = encodeAnswer(step, answer);
      if ('refused' in encoded) {
        // Sent, it would end the sign-in: a malformed answer always does.
        return encoded.refused === 'invalid_answer'
          ? refuse(new FirstPartyError('invalid_answer'))
          : {
              kind: 'step',
              step: refusedView(before.step, name, encoded.reasons),
            };
      }
      const found = await metadataFor(true);
      if ('kind' in found) return found;
      // Out of the store before it goes out: whatever becomes of this round,
      // its handle is presented once (ADR-017 Decision 6).
      const base = settled(record);
      if (!(await replace(key, base))) return EXPIRED;
      const pending = without(before, 'authSession', 'step');
      const params = new URLSearchParams({
        auth_session: before.authSession,
        qauth_interaction_type: stepUrn(name),
        ...encoded.fields,
      });
      const identifier = encoded.fields['login_hint'] ?? before.identifier;
      return send({
        key,
        ...found,
        ip,
        base,
        params,
        pending: {
          ...pending,
          ...(identifier === undefined ? {} : { identifier }),
        },
        before,
      });
    });
  }

  async function refreshOnce(
    key: string
  ): Promise<TokensResult | FailedResult> {
    const asked = (await read(key))?.tokens;
    if (asked?.refreshToken === undefined) return EXPIRED;
    const deadline = Date.now() + lockMs;
    let lock = await store.lock(key, lockMs);
    while (lock === undefined) {
      if (Date.now() >= deadline) return unavailable(true);
      await sleep(LOCK_POLL_MS);
      lock = await store.lock(key, lockMs);
    }
    refreshing.add(key);
    return holding(key, lock, async () => {
      const record = await read(key);
      const tokens = record?.tokens;
      if (record === undefined || tokens?.refreshToken === undefined)
        return EXPIRED;
      // Another instance refreshed, or the user signed in again, meanwhile.
      if (tokens.accessToken !== asked.accessToken) return signedIn(tokens);
      const found = await metadataFor(true);
      if ('kind' in found) return found;
      const params = new URLSearchParams({
        grant_type: 'refresh_token',
        refresh_token: tokens.refreshToken,
      });
      const answer = await requestTokens(
        found.metadata,
        params,
        tokens.dpop,
        false
      );
      if ('kind' in answer) {
        if (answer.reason === 'session_expired') {
          // The refresh token is no longer good: the session is over, and a
          // sign-in or a browser leg that is under way stays.
          await replace(key, without(record, 'tokens', 'lastAuthSession'));
          return answer;
        }
        // The tokens stay, so the call may be made again.
        return 'resumable' in answer ? { ...answer, resumable: true } : answer;
      }
      const next: FirstPartyTokens = {
        // rfc6749@rfc6749 §6: without a new refresh token, the old one stands.
        refreshToken: tokens.refreshToken,
        ...(tokens.scope === undefined ? {} : { scope: tokens.scope }),
        ...answer.tokens,
      };
      let kept = false;
      try {
        kept = await replace(key, { ...record, tokens: next });
      } finally {
        if (!kept) await revokeTokens(next);
      }
      return kept ? signedIn(next) : EXPIRED;
    });
  }

  async function refresh(
    options: SessionOptions
  ): Promise<TokensResult | FailedResult> {
    const key = await keyOf(options);
    let running = refreshes.get(key);
    if (running === undefined) {
      running = refreshOnce(key).finally(() => {
        refreshing.delete(key);
        refreshes.delete(key);
      });
      refreshes.set(key, running);
    }
    return running;
  }

  async function signOut(options: SessionOptions): Promise<SignOutResult> {
    const key = await keyOf(options);
    const tokens = (await read(key))?.tokens;
    let revoked = tokens === undefined ? false : await revokeTokens(tokens);
    // A round or a refresh may have stored newer tokens while the revocation
    // was out: what is removed says so. One that is still out finds the record
    // gone, and revokes its own.
    const last = asFirstPartyRecord(
      await store.delete(key),
      issuer,
      clientId
    )?.tokens;
    if (last !== undefined && last.accessToken !== tokens?.accessToken) {
      revoked = await revokeTokens(last);
    }
    return { revoked };
  }

  async function startLeg(
    options: RedirectToWebStartOptions
  ): Promise<RedirectToWebResult | FailedResult> {
    const key = await keyOf(options);
    const request = requestOf(options);
    const { prompt = 'login' } = options;
    if (
      (prompt !== 'login' && prompt !== 'create') ||
      (prompt === 'create' && !hasOpenid(request.scope)) ||
      (options.identifier !== undefined &&
        typeof options.identifier !== 'string')
    ) {
      return refuse(new FirstPartyError('invalid_request'));
    }
    const identifier = readIdentifierInput(options.identifier);
    if (options.identifier !== undefined && identifier === undefined) {
      return { kind: 'failed', reason: 'invalid_input', field: 'identifier' };
    }
    return exclusively(key, async () => {
      const found = await metadataFor(false);
      if ('kind' in found) return found;
      const base = await begin(key);
      return startWebLeg(
        key,
        base,
        found.metadata,
        request,
        prompt,
        identifier
      );
    });
  }

  async function completeLeg(
    options: RedirectToWebCompleteOptions
  ): Promise<TokensResult | FailedResult> {
    const key = await keyOf(options);
    const response = objectOf(options.response);
    const { state, iss, code, error } = response ?? {};
    if (
      response === undefined ||
      ![state, iss, code, error].every(
        (value) => value === undefined || typeof value === 'string'
      )
    ) {
      return refuse(new FirstPartyError('invalid_request'));
    }
    return exclusively(key, async () => {
      const record = await read(key);
      const leg = record?.webLeg;
      if (leg === undefined || leg.expiresAt <= nowSeconds()) return EXPIRED;
      // Only the leg of this session is ever looked at, so a response that
      // another session's leg brought back is never redeemed here (ADR-017
      // Decision 1). It does not end this session's own leg either.
      if (typeof state !== 'string' || !timingSafeEqual(state, leg.state)) {
        return refuse(new FirstPartyError('state_mismatch'));
      }
      const found = await metadataFor(true);
      if ('kind' in found) return found;
      const { metadata } = found;
      // Used once, whatever comes of it.
      if (!(await replace(key, settled(record)))) return EXPIRED;
      // rfc9207@rfc9207 §2.4: before the code is redeemed, and on an error too.
      // QAuth names itself in every response, so one without `iss` is refused.
      if (iss !== issuer) return refuse(new FirstPartyError('iss_mismatch'));
      if (error !== undefined) {
        const oauthError = oauthErrorCode(error);
        return {
          kind: 'failed',
          reason: 'web_refused',
          ...(oauthError === undefined ? {} : { oauthError }),
        };
      }
      if (!isTokenValue(code))
        return refuse(new FirstPartyError('invalid_response'));
      const dpop = usesDpop(metadata)
        ? await generateDpopKey(dpopAlgorithm)
        : undefined;
      return redeem(key, metadata, code, leg, dpop, {
        previous: record?.tokens,
        redirectUri: leg.redirectUri,
      });
    });
  }

  // Refuse to start on a server that cannot serve this client.
  try {
    await serverMetadata();
  } catch (error) {
    if (error instanceof LoginError)
      return refuse(new FirstPartyError('discovery_failed'));
    if (error instanceof FirstPartyError) refuse(error);
    throw error;
  }

  return {
    issuer,
    clientId,
    signIn: {
      start: (options) => start(options, 'sign_in'),
      continue: continueSignIn,
    },
    async signInWithPassword(options) {
      if (
        typeof options?.password !== 'string' ||
        !steps.includes('password')
      ) {
        return refuse(new FirstPartyError('invalid_request'));
      }
      if (!isPasswordInput(options.password)) {
        return { kind: 'failed', reason: 'invalid_input', field: 'password' };
      }
      return start(options, 'sign_in', options.password);
    },
    register: { start: (options) => start(options, 'register') },
    reset: { start: (options) => start(options, 'reset') },
    tokens: { refresh },
    signOut,
    redirectToWeb: { start: startLeg, complete: completeLeg },
  };
}

/** `value` as a `scope` parameter, or `undefined` when it is not one. */
function scopeOf(value: string | readonly string[]): string | undefined {
  const scopes =
    typeof value === 'string'
      ? value.split(' ').filter((scope) => scope !== '')
      : value;
  return Array.isArray(scopes) && scopes.length > 0 && scopes.every(isToken)
    ? scopes.join(' ')
    : undefined;
}

const hasOpenid = (scope: string): boolean =>
  scope.split(' ').includes('openid');

/** Whether `value` is a resource indicator: an absolute URI without a fragment (RFC 8707 §2). */
function isResource(value: unknown): boolean {
  if (typeof value !== 'string' || value.includes('#')) return false;
  try {
    return new URL(value).href !== '';
  } catch {
    return false;
  }
}
