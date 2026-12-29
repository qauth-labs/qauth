import { createRemoteJWKSet, customFetch, type JWTVerifyGetKey } from 'jose';

import {
  type ClientAuthentication,
  clientAuthenticator,
} from './client-auth.js';
import {
  clearLoginCookie,
  isCookieName,
  type LoginCookie,
  readCookie,
  serializeLoginCookie,
} from './cookie.js';
import {
  type AuthorizationServerMetadata,
  DISCOVERY_CACHE_DEFAULT_SECONDS,
  DISCOVERY_CACHE_MAX_SECONDS,
  DiscoveryCache,
} from './discovery.js';
import {
  DPOP_ALGORITHMS,
  type DpopAlgorithm,
  type DpopKey,
  DpopNonces,
  dpopProof,
  generateDpopKey,
} from './dpop.js';
import { randomToken, timingSafeEqual } from './encoding.js';
import {
  ConfigurationError,
  LoginError,
  LogoutTokenError,
  oauthErrorCode,
  TokenError,
  tokenErrorCodeOf,
  type TokenRequestProblem,
} from './errors.js';
import {
  boundedFetch,
  type FetchLike,
  type HttpLimits,
  isPlainLoopback,
  type JsonResponse,
  requestJson,
} from './http.js';
import {
  DEFAULT_ID_TOKEN_ALGORITHMS,
  ID_TOKEN_ALGORITHMS,
  type IdTokenClaims,
  isForbiddenAlgorithm,
  MAX_CLOCK_TOLERANCE_SECONDS,
  validateIdToken,
} from './id-token.js';
import { type LogoutTokenClaims, validateLogoutToken } from './logout-token.js';
import {
  asPendingLogin,
  createMemoryPendingLoginStore,
  type PendingLogin,
  type PendingLoginStore,
} from './pending-login.js';
import { codeChallengeS256, generateCodeVerifier } from './pkce.js';
import { safeReturnTo } from './return-to.js';

/**
 * `createClient` (#598): redirect login for a server-side app or a BFF, on
 * Web-standard `Request` and `Response`. `login.start` sends the browser to
 * the authorization server with PKCE S256, `state` and `nonce`;
 * `login.callback` checks the cookie binding, `state` and `iss`, redeems the
 * code and validates the ID token.
 */

/** Something to tell an operator about. Fields never hold a secret, code, state or token. */
export interface Logger {
  warn(message: string, fields?: Readonly<Record<string, unknown>>): void;
}

/** The configuration of {@link createClient}. */
export interface ClientConfig {
  /** The issuer identifier, exactly as the server's metadata gives it, such as `https://auth.example.com`. */
  readonly issuer: string;
  readonly clientId: string;
  /** The registered redirect URI that serves `login.callback`. */
  readonly redirectUri: string;
  /** The scopes to request. Default `['openid']`; with `openid` the callback requires and checks an ID token. */
  readonly scopes?: readonly string[];
  /** How the client authenticates at the token endpoint. */
  readonly clientAuthentication: ClientAuthentication;
  /** Where pending logins live. Default: this process's memory, which fits a single instance only. */
  readonly pendingLogins?: PendingLoginStore;
  /** How long a pending login lives, in seconds: 60 to 3600, default 600. */
  readonly pendingLoginTtlSeconds?: number;
  /** The login cookie. `secure` defaults to true; the name to `__Host-qauth-login`, or `qauth-login` when not secure. */
  readonly cookie?: { readonly name?: string; readonly secure?: boolean };
  /**
   * The ID token algorithms to accept. Default: those of the server's
   * `id_token_signing_alg_values_supported` this SDK verifies. Never `none`
   * or an HMAC algorithm.
   */
  readonly idTokenSigningAlgorithms?: readonly string[];
  /** Clock tolerance for `exp`, `nbf` and `auth_time`, in seconds: 0 to 300, default 60. */
  readonly clockToleranceSeconds?: number;
  /** How long the server's metadata is cached, in seconds: 0 to 86400, default 3600. */
  readonly discoveryCacheSeconds?: number;
  /** The time limit of each call to the server, in milliseconds. Default 10 000. */
  readonly httpTimeoutMs?: number;
  /** The `fetch` to call the server with. Default: the platform's. */
  readonly fetch?: FetchLike;
  readonly logger?: Logger;
  /**
   * DPoP (RFC 9449, #676): bind the tokens to a key made for each sign-in.
   * The callback sends a proof with the code and refuses tokens the server
   * did not bind (`dpop_unsupported`); refresh and token exchange send a
   * proof with the session's key. `true` uses ES256. Default off.
   */
  readonly dpop?: boolean | { readonly algorithm?: DpopAlgorithm };
}

/** The `prompt` values QAuth accepts. */
export type Prompt = 'none' | 'login' | 'consent' | 'select_account' | 'create';

const PROMPTS: readonly string[] = [
  'none',
  'login',
  'consent',
  'select_account',
  'create',
];

/** Options of one `login.start`. */
export interface LoginStartOptions {
  /** Where to send the user afterwards: a relative path. Default: the request's `returnTo` query parameter, else `/`. */
  readonly returnTo?: string;
  readonly prompt?: Prompt;
  /** The longest time since the user's last sign-in, in seconds; the ID token's `auth_time` is checked against it. */
  readonly maxAge?: number;
  readonly loginHint?: string;
  /** The resource indicators to ask the token's audience for (RFC 8707). */
  readonly resource?: string | readonly string[];
}

/** What `login.start` returns. */
export interface LoginStartResult {
  /** The authorization request URL to send the browser to. */
  readonly url: string;
  /** The `Set-Cookie` value of the login cookie, to set on that redirect. */
  readonly cookie: string;
  /** The redirect itself: `302` to {@link url}, with the cookie and `Cache-Control: no-store`. */
  readonly response: Response;
}

/** The token endpoint's answer. */
export interface TokenSet {
  readonly accessToken: string;
  readonly tokenType: string;
  /** When the access token expires, in Unix seconds, if the server said. */
  readonly expiresAt?: number;
  readonly refreshToken?: string;
  /**
   * The ID token, validated: present only when the scopes include `openid`.
   * Without `openid` the client checks no ID token, so it hands none out.
   */
  readonly idToken?: string;
  readonly scope?: string;
  /** Every member of the answer, as the server sent it, but a refresh answer's `id_token`, which is not validated. */
  readonly raw: Readonly<Record<string, unknown>>;
}

/** What a successful `login.callback` returns. */
export interface LoginCallbackResult {
  readonly tokens: TokenSet;
  /** The verified ID token's claims, when the scopes include `openid`. */
  readonly claims?: IdTokenClaims;
  /** The authorization server's session id (`sid`), kept for logout. */
  readonly sid?: string;
  /** Where to send the user now: the relative path `login.start` accepted. */
  readonly returnTo: string;
  /** The `Set-Cookie` value that removes the login cookie. */
  readonly clearCookie: string;
  /**
   * With DPoP on: the key pair the tokens are bound to, private key included.
   * Keep it on the server with the tokens (a session store does); never send it.
   */
  readonly dpopKey?: DpopKey;
  /** A `302` to {@link returnTo} that removes the login cookie; add the app's own session cookie to it. */
  redirect(): Response;
}

/** The token type URI of an access token (RFC 8693 §3), the default subject token type. */
export const ACCESS_TOKEN_TYPE =
  'urn:ietf:params:oauth:token-type:access_token';

/** The `grant_type` of a token exchange (RFC 8693 §2.1). */
const TOKEN_EXCHANGE_GRANT_TYPE =
  'urn:ietf:params:oauth:grant-type:token-exchange';

/** An RFC 8693 token exchange request (#676). */
export interface TokenExchangeRequest {
  /** The token to exchange, such as the session's access token. */
  readonly subjectToken: string;
  /** Its type. Default: an access token ({@link ACCESS_TOKEN_TYPE}). */
  readonly subjectTokenType?: string;
  /** The token of the party that acts for the subject; needs {@link actorTokenType}. */
  readonly actorToken?: string;
  /** The actor token's type; only with {@link actorToken}. */
  readonly actorTokenType?: string;
  /** The type of token to issue; the server's default when absent. */
  readonly requestedTokenType?: string;
  /** Resource indicators the token is for (RFC 8707): absolute URIs without a fragment. */
  readonly resource?: string | readonly string[];
  /** Logical names of the services the token is for. */
  readonly audience?: string | readonly string[];
  /** The scopes to narrow the token to. An empty list sends none. */
  readonly scope?: string | readonly string[];
}

/** The answer to a token exchange. */
export interface TokenExchangeResult {
  /** The issued token, whatever its type (RFC 8693 §2.2.1 names it `access_token`). */
  readonly accessToken: string;
  /** What the issued token is, such as {@link ACCESS_TOKEN_TYPE}. */
  readonly issuedTokenType: string;
  /** How to present it: `Bearer`, `DPoP`, or `N_A` for a token that is not an access token. */
  readonly tokenType: string;
  /** When it expires, in Unix seconds, if the server said. */
  readonly expiresAt?: number;
  readonly scope?: string;
  readonly refreshToken?: string;
  /** Every member of the answer, as the server sent it. */
  readonly raw: Readonly<Record<string, unknown>>;
}

/** Options of a token call that may carry a DPoP proof. */
export interface DpopCallOptions {
  /** The key the tokens are bound to: a proof under it goes with the request. */
  readonly dpopKey?: DpopKey;
}

/** Options of {@link QAuthClient.revoke}. */
export interface RevokeOptions {
  /** Which kind of token it is (RFC 7009 §2.1); the server checks the other kind too. */
  readonly tokenTypeHint?: 'refresh_token' | 'access_token';
}

/** The parameters of an RP-initiated logout request (openid-connect-rpinitiated-1_0@live §2). */
export interface EndSessionOptions {
  /** An ID token the server issued to this client, expired or not, naming the session to end. */
  readonly idTokenHint?: string;
  /** Where the server sends the browser afterwards: a URI registered for the client. */
  readonly postLogoutRedirectUri?: string;
  /** An opaque value the server hands back on that redirect. */
  readonly state?: string;
}

/** A redirect-login client of one issuer. */
export interface QAuthClient {
  readonly issuer: string;
  readonly clientId: string;
  readonly redirectUri: string;
  /** Whether the client binds its tokens to a DPoP key. */
  readonly dpop: boolean;
  /** The time limit of each call to the server, in milliseconds. */
  readonly httpTimeoutMs: number;
  /** The authorization server's metadata, from the bounded cache. */
  metadata(): Promise<AuthorizationServerMetadata>;
  /**
   * Redeem a refresh token (rfc6749@rfc6749 §6). The answer's refresh token,
   * when the server rotates it, replaces the one sent: keep it, and never
   * send the old one again. An ID token in the answer is not handed out.
   * Throws a {@link TokenError}, `invalid_grant` when the refresh token is
   * no longer valid.
   */
  refresh(refreshToken: string, options?: DpopCallOptions): Promise<TokenSet>;
  /** Revoke a token (RFC 7009), authenticated as the client. Throws a {@link TokenError}. */
  revoke(token: string, options?: RevokeOptions): Promise<void>;
  /**
   * An RFC 8693 token exchange. Throws a {@link TokenError}, such as
   * `invalid_target`; with `dpopKey`, `invalid_token_response` for an access
   * token the server did not bind to the key.
   */
  exchangeToken(
    request: TokenExchangeRequest,
    options?: DpopCallOptions
  ): Promise<TokenExchangeResult>;
  /**
   * The RP-initiated logout URL to send the browser to, with `client_id`
   * (openid-connect-rpinitiated-1_0@live §2), or `undefined` when the server
   * publishes no `end_session_endpoint`.
   */
  endSessionUrl(options?: EndSessionOptions): Promise<string | undefined>;
  /**
   * Verify a back-channel logout token (openid-connect-backchannel-1_0@live
   * §2.6): its claims, or a {@link LogoutTokenError}.
   */
  verifyLogoutToken(token: string): Promise<LogoutTokenClaims>;
  readonly login: {
    /** Start a sign-in: the redirect to the authorization server and the login cookie. */
    start(
      request?: Request,
      options?: LoginStartOptions
    ): Promise<LoginStartResult>;
    /** Finish it on the redirect URI: check the response, redeem the code, validate the ID token. */
    callback(request: Request): Promise<LoginCallbackResult>;
    /** The login cookie's name. */
    readonly cookieName: string;
    /** A `Set-Cookie` value that removes the login cookie, for an app's error path. */
    clearCookie(): string;
  };
}

/** A `Response` that redirects to `location` with `setCookie`. */
function redirectResponse(location: string, setCookie: string): Response {
  return new Response(null, {
    status: 302,
    headers: { location, 'set-cookie': setCookie, 'cache-control': 'no-store' },
  });
}

/** `value` as an absolute https URL (or http on a loopback host), with no fragment. */
export function configUrl(
  value: unknown,
  name: string,
  allowQuery: boolean
): URL {
  let url: URL;
  try {
    url = new URL(String(value));
  } catch {
    throw new ConfigurationError(
      'invalid_config',
      `${name} must be an absolute URL`
    );
  }
  if (url.protocol !== 'https:' && !isPlainLoopback(url)) {
    throw new ConfigurationError(
      'invalid_config',
      `${name} must use https (http only on localhost)`
    );
  }
  if (url.hash !== '' || (!allowQuery && url.search !== '')) {
    throw new ConfigurationError(
      'invalid_config',
      `${name} must have no fragment or query`
    );
  }
  if (url.username !== '' || url.password !== '') {
    throw new ConfigurationError(
      'invalid_config',
      `${name} must carry no credentials`
    );
  }
  return url;
}

/** An integer setting in `[min, max]`, or `fallback` when unset. */
export function bounded(
  value: number | undefined,
  name: string,
  min: number,
  max: number,
  fallback: number
): number {
  if (value === undefined) return fallback;
  if (!Number.isInteger(value) || value < min || value > max) {
    throw new ConfigurationError(
      'invalid_config',
      `${name} must be an integer from ${min} to ${max}`
    );
  }
  return value;
}

/** Whether `value` is a non-empty string with no control or space character. */
export const isToken = (value: unknown): value is string =>
  typeof value === 'string' &&
  /^[\x21-\x7e]+$/.test(value) &&
  !value.includes('"') &&
  !value.includes('\\');

/** Whether `value` holds a C0 control character or DEL. */
function hasControlCharacter(value: string): boolean {
  for (let i = 0; i < value.length; i += 1) {
    const unit = value.charCodeAt(i);
    if (unit < 0x20 || unit === 0x7f) return true;
  }
  return false;
}

/** The resource indicators of `value`: absolute URLs without a fragment (RFC 8707). */
function resourcesOf(
  value: string | readonly string[] | undefined
): string[] | undefined {
  if (value === undefined) return undefined;
  const list = typeof value === 'string' ? [value] : [...value];
  if (list.length === 0 || list.length > 10)
    throw new LoginError('invalid_request');
  for (const resource of list) {
    try {
      if (new URL(resource).hash !== '') throw new Error('fragment');
    } catch {
      throw new LoginError('invalid_request');
    }
  }
  return list;
}

/** The longest token the client sends or reads, in characters. */
const MAX_TOKEN_LENGTH = 16_384;

/** Whether `value` is a token the client may send: printable ASCII, no space, bounded. */
export const isTokenValue = (value: unknown): value is string =>
  typeof value === 'string' &&
  value.length <= MAX_TOKEN_LENGTH &&
  /^[\x21-\x7e]+$/.test(value);

/** `body` when it is a JSON object, otherwise `undefined`. */
export const objectOf = (body: unknown): Record<string, unknown> | undefined =>
  typeof body === 'object' && body !== null && !Array.isArray(body)
    ? (body as Record<string, unknown>)
    : undefined;

/** `value` as a list: one string, or the strings of an array. */
function listOf(value: string | readonly string[] | undefined): string[] {
  if (value === undefined) return [];
  if (typeof value === 'string') return [value];
  if (!Array.isArray(value)) throw new TypeError('not a list');
  return [...value];
}

/** An `invalid_request` the SDK refuses before sending. */
const notSent = (reason: TokenRequestProblem) =>
  new TokenError('invalid_request', { reason });

/**
 * The body of an RFC 8693 token exchange request, without the client's
 * authentication (`test-vectors/client/token-exchange-request.json`).
 * Values are sent as given, in this order: the grant type, the subject
 * token and its type, the actor token and its type, the requested token
 * type, each resource, each audience, and the scopes joined by spaces.
 */
function tokenExchangeBody(request: TokenExchangeRequest): URLSearchParams {
  if (typeof request !== 'object' || request === null)
    throw notSent('invalid_parameter');
  const subjectTokenType = request.subjectTokenType ?? ACCESS_TOKEN_TYPE;
  const { subjectToken, actorToken, actorTokenType, requestedTokenType } =
    request;
  if (!isTokenValue(subjectToken) || !isTokenValue(subjectTokenType)) {
    throw notSent('invalid_parameter');
  }
  // rfc8693 §2.1: actor_token_type is required with actor_token, and is
  // sent with nothing else.
  if (actorToken !== undefined && actorTokenType === undefined) {
    throw notSent('missing_actor_token_type');
  }
  if (actorTokenType !== undefined && actorToken === undefined) {
    throw notSent('actor_token_type_without_actor_token');
  }
  if (
    (actorToken !== undefined &&
      (!isTokenValue(actorToken) || !isTokenValue(actorTokenType))) ||
    (requestedTokenType !== undefined && !isTokenValue(requestedTokenType))
  ) {
    throw notSent('invalid_parameter');
  }
  let resources: string[];
  let audiences: string[];
  let scopes: string[];
  try {
    resources = listOf(request.resource);
    audiences = listOf(request.audience);
    scopes =
      typeof request.scope === 'string'
        ? request.scope.split(/\s+/).filter((scope) => scope !== '')
        : listOf(request.scope);
  } catch {
    throw notSent('invalid_parameter');
  }
  if (resources.length > 10 || audiences.length > 10 || scopes.length > 100) {
    throw notSent('invalid_parameter');
  }
  for (const resource of resources) {
    let url: URL;
    try {
      url = new URL(resource);
    } catch {
      throw notSent('invalid_parameter');
    }
    // RFC 8707 §2: an absolute URI without a fragment.
    if (
      url.hash !== '' ||
      typeof resource !== 'string' ||
      resource.includes('#')
    ) {
      throw notSent('invalid_parameter');
    }
  }
  for (const audience of audiences) {
    if (
      typeof audience !== 'string' ||
      audience === '' ||
      audience.length > 2048 ||
      hasControlCharacter(audience)
    ) {
      throw notSent('invalid_parameter');
    }
  }
  if (!scopes.every(isToken)) throw notSent('invalid_parameter');

  const body = new URLSearchParams({
    grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
    subject_token: subjectToken,
    subject_token_type: subjectTokenType,
  });
  if (actorToken !== undefined && actorTokenType !== undefined) {
    body.set('actor_token', actorToken);
    body.set('actor_token_type', actorTokenType);
  }
  if (requestedTokenType !== undefined)
    body.set('requested_token_type', requestedTokenType);
  for (const resource of resources) body.append('resource', resource);
  for (const audience of audiences) body.append('audience', audience);
  if (scopes.length > 0) body.set('scope', scopes.join(' '));
  return body;
}

/** `expires_in` as an absolute time, in Unix seconds. */
const expiresAtOf = (expiresIn: number): number =>
  Math.floor(Date.now() / 1000) + Math.max(0, Math.floor(expiresIn));

/**
 * The token set of a token endpoint answer, or `undefined` when it is not a
 * valid token response. The ID token is kept only when `keepIdToken`: one
 * the client validates.
 */
function tokenSetOf(
  answer: Record<string, unknown>,
  keepIdToken: boolean
): TokenSet | undefined {
  const {
    access_token: accessToken,
    token_type: tokenType,
    expires_in: expiresIn,
  } = answer;
  const refreshToken = answer['refresh_token'];
  const idToken = answer['id_token'];
  const granted = answer['scope'];
  if (
    typeof accessToken !== 'string' ||
    accessToken === '' ||
    typeof tokenType !== 'string' ||
    tokenType === '' ||
    (expiresIn !== undefined &&
      (typeof expiresIn !== 'number' || !Number.isFinite(expiresIn))) ||
    (refreshToken !== undefined &&
      (typeof refreshToken !== 'string' || refreshToken === '')) ||
    (idToken !== undefined && typeof idToken !== 'string') ||
    (granted !== undefined && typeof granted !== 'string')
  ) {
    return undefined;
  }
  return {
    accessToken,
    tokenType,
    ...(expiresIn === undefined
      ? {}
      : { expiresAt: expiresAtOf(expiresIn as number) }),
    ...(refreshToken === undefined
      ? {}
      : { refreshToken: refreshToken as string }),
    ...(idToken === undefined || !keepIdToken
      ? {}
      : { idToken: idToken as string }),
    ...(granted === undefined ? {} : { scope: granted as string }),
    raw: answer,
  };
}

/** The result of a token exchange answer, or `undefined` when it is not a valid one (rfc8693 §2.2.1). */
function exchangeResultOf(
  answer: Record<string, unknown>
): TokenExchangeResult | undefined {
  const tokens = tokenSetOf(answer, false);
  const issuedTokenType = answer['issued_token_type'];
  if (tokens === undefined || !isTokenValue(issuedTokenType)) return undefined;
  return {
    accessToken: tokens.accessToken,
    issuedTokenType,
    tokenType: tokens.tokenType,
    ...(tokens.expiresAt === undefined ? {} : { expiresAt: tokens.expiresAt }),
    ...(tokens.scope === undefined ? {} : { scope: tokens.scope }),
    ...(tokens.refreshToken === undefined
      ? {}
      : { refreshToken: tokens.refreshToken }),
    raw: answer,
  };
}

/** Whether a token answer's `token_type` is `DPoP`, compared without case (RFC 9449 §5). */
export const isDpopTokenType = (tokenType: string): boolean =>
  tokenType.toLowerCase() === 'dpop';

/** The {@link TokenError} of a token or revocation endpoint's refusal. */
function tokenRefusal(response: JsonResponse): TokenError {
  const oauthError = oauthErrorCode(objectOf(response.body)?.['error']);
  return new TokenError(tokenErrorCodeOf(oauthError), {
    upstreamStatus: response.status,
    ...(oauthError === undefined ? {} : { oauthError }),
  });
}

/** A discovery or transport failure, thrown as a {@link LoginError}, as the {@link TokenError} of its code. */
function asTokenError(error: unknown): unknown {
  if (
    error instanceof LoginError &&
    (error.code === 'network_error' ||
      error.code === 'discovery_failed' ||
      error.code === 'invalid_token_response')
  ) {
    return new TokenError(
      error.code,
      error.upstreamStatus === undefined
        ? {}
        : { upstreamStatus: error.upstreamStatus }
    );
  }
  return error;
}

/** The longest `state` sent to the end-session endpoint, in characters. */
const MAX_END_SESSION_STATE_LENGTH = 512;

/** Create a redirect-login client. Throws a {@link ConfigurationError} for a configuration that cannot work. */
export function createClient(config: ClientConfig): QAuthClient {
  if (typeof config !== 'object' || config === null) {
    throw new ConfigurationError(
      'invalid_config',
      'createClient needs a configuration'
    );
  }
  const issuerUrl = configUrl(config.issuer, 'issuer', false);
  const issuer = config.issuer;
  if (issuerUrl.href.replace(/\/$/, '') !== issuer.replace(/\/$/, '')) {
    throw new ConfigurationError(
      'invalid_config',
      'issuer must be written in its normal form'
    );
  }
  configUrl(config.redirectUri, 'redirectUri', true);
  const redirectUri = config.redirectUri;
  if (
    typeof config.clientId !== 'string' ||
    config.clientId === '' ||
    config.clientId.length > 2048
  ) {
    throw new ConfigurationError(
      'invalid_config',
      'clientId must be a non-empty string'
    );
  }
  const clientId = config.clientId;
  const scopes = [...(config.scopes ?? ['openid'])];
  if (scopes.length === 0 || !scopes.every(isToken)) {
    throw new ConfigurationError(
      'invalid_config',
      'scopes must be non-empty scope tokens'
    );
  }
  const scope = scopes.join(' ');
  const openid = scopes.includes('openid');
  const authenticator = clientAuthenticator(
    clientId,
    config.clientAuthentication
  );

  const configuredAlgorithms = config.idTokenSigningAlgorithms;
  if (configuredAlgorithms !== undefined) {
    if (configuredAlgorithms.length === 0) {
      throw new ConfigurationError(
        'invalid_config',
        'idTokenSigningAlgorithms must not be empty'
      );
    }
    for (const alg of configuredAlgorithms) {
      if (isForbiddenAlgorithm(alg) || !ID_TOKEN_ALGORITHMS.includes(alg)) {
        throw new ConfigurationError(
          'unsupported_alg',
          `an ID token is verified with one of ${ID_TOKEN_ALGORITHMS.join(', ')}; never none or an HMAC algorithm`
        );
      }
    }
  }

  const ttl = bounded(
    config.pendingLoginTtlSeconds,
    'pendingLoginTtlSeconds',
    60,
    3600,
    600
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

  const secure = config.cookie?.secure ?? true;
  const cookieName =
    config.cookie?.name ?? (secure ? '__Host-qauth-login' : 'qauth-login');
  if (!isCookieName(cookieName)) {
    throw new ConfigurationError(
      'invalid_config',
      'cookie.name must be a cookie token'
    );
  }
  if (cookieName.startsWith('__Host-') && !secure) {
    throw new ConfigurationError(
      'invalid_config',
      'a __Host- cookie must be secure'
    );
  }
  const cookie: LoginCookie = { name: cookieName, secure };

  const givenStore = config.pendingLogins ?? createMemoryPendingLoginStore();
  /**
   * The store, with its own errors left out: a client such as ioredis puts
   * the refused command on its error, and so the pending login.
   */
  const store: PendingLoginStore = {
    async set(key, login, ttlSeconds) {
      try {
        await givenStore.set(key, login, ttlSeconds);
      } catch {
        throw new LoginError('store_unavailable');
      }
    },
    async take(key) {
      try {
        return await givenStore.take(key);
      } catch {
        throw new LoginError('store_unavailable');
      }
    },
  };
  const fetchImpl =
    config.fetch ?? ((input, init) => globalThis.fetch(input, init));
  if (typeof fetchImpl !== 'function') {
    throw new ConfigurationError(
      'invalid_config',
      'no fetch: pass one, or run where fetch exists'
    );
  }
  const limits: HttpLimits = { fetch: fetchImpl, timeoutMs };
  const discovery = new DiscoveryCache(issuer, openid, discoveryTtl, limits);
  const logger = config.logger;

  let dpopAlgorithm: DpopAlgorithm | undefined;
  const dpopSetting = config.dpop;
  if (dpopSetting === true) {
    dpopAlgorithm = 'ES256';
  } else if (typeof dpopSetting === 'object' && dpopSetting !== null) {
    const algorithm = dpopSetting.algorithm ?? 'ES256';
    if (!DPOP_ALGORITHMS.includes(algorithm)) {
      throw new ConfigurationError(
        'unsupported_alg',
        `a DPoP key uses one of ${DPOP_ALGORITHMS.join(', ')}`
      );
    }
    dpopAlgorithm = algorithm;
  } else if (dpopSetting !== undefined && dpopSetting !== false) {
    throw new ConfigurationError(
      'invalid_config',
      'dpop must be a boolean or { algorithm }'
    );
  }
  const nonces = new DpopNonces();

  let jwks: { uri: string; keys: JWTVerifyGetKey } | undefined;
  /** The issuer's keys, one remote set per `jwks_uri`. */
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

  /** The algorithms to accept: the configured ones, or the server's this SDK verifies. */
  const algorithmsFor = (
    metadata: AuthorizationServerMetadata
  ): readonly string[] => {
    if (configuredAlgorithms !== undefined) return configuredAlgorithms;
    const listed =
      metadata.id_token_signing_alg_values_supported ??
      DEFAULT_ID_TOKEN_ALGORITHMS;
    const usable = listed.filter(
      (alg) => !isForbiddenAlgorithm(alg) && ID_TOKEN_ALGORITHMS.includes(alg)
    );
    if (usable.length === 0) throw new LoginError('discovery_failed');
    return usable;
  };

  const refuse = (error: LoginError): never => {
    logger?.warn('qauth login refused', {
      code: error.code,
      ...(error.reason === undefined ? {} : { reason: error.reason }),
      ...(error.oauthError === undefined
        ? {}
        : { oauthError: error.oauthError }),
    });
    throw error;
  };

  const refuseToken = (error: unknown): unknown => {
    if (error instanceof TokenError) {
      logger?.warn('qauth token request refused', {
        code: error.code,
        ...(error.reason === undefined ? {} : { reason: error.reason }),
        ...(error.oauthError === undefined
          ? {}
          : { oauthError: error.oauthError }),
        ...(error.upstreamStatus === undefined
          ? {}
          : { upstreamStatus: error.upstreamStatus }),
      });
    }
    return error;
  };

  /**
   * POST `params` to the token endpoint, with the client's authentication
   * and, with `dpopKey`, a DPoP proof; once more with the server's nonce when
   * it answers `use_dpop_nonce` (RFC 9449 §8). A transport failure, or a body
   * that is not JSON, throws a {@link LoginError}; the status is the
   * caller's to judge.
   */
  async function tokenCall(
    metadata: AuthorizationServerMetadata,
    params: URLSearchParams,
    dpopKey: DpopKey | undefined
  ): Promise<JsonResponse> {
    const endpoint = metadata.token_endpoint;
    for (let attempt = 1; ; attempt += 1) {
      const body = new URLSearchParams(params);
      const headers = new Headers({
        'content-type': 'application/x-www-form-urlencoded',
        accept: 'application/json',
      });
      // Applied on every attempt: a client assertion's jti is burned at the
      // first, so the retry carries a fresh one.
      await authenticator.apply(body, headers, metadata.issuer);
      if (dpopKey !== undefined) {
        const nonce = nonces.get(endpoint);
        headers.set(
          'dpop',
          await dpopProof(dpopKey, {
            method: 'POST',
            url: endpoint,
            ...(nonce === undefined ? {} : { nonce }),
          })
        );
      }
      const response = await requestJson(
        limits,
        endpoint,
        { method: 'POST', headers, body: body.toString() },
        'invalid_token_response'
      );
      if (dpopKey === undefined) return response;
      const nonce = nonces.remember(endpoint, response.headers);
      if (
        attempt === 1 &&
        response.status === 400 &&
        nonce !== undefined &&
        objectOf(response.body)?.['error'] === 'use_dpop_nonce'
      ) {
        continue;
      }
      return response;
    }
  }

  async function start(
    request?: Request,
    options: LoginStartOptions = {}
  ): Promise<LoginStartResult> {
    try {
      const requested =
        options.returnTo ??
        (request === undefined
          ? undefined
          : new URL(request.url).searchParams.get('returnTo')) ??
        '/';
      const returnTo = safeReturnTo(requested);
      if (returnTo === undefined) throw new LoginError('invalid_return_to');
      if (options.prompt !== undefined && !PROMPTS.includes(options.prompt)) {
        throw new LoginError('invalid_request');
      }
      const { maxAge, loginHint } = options;
      if (
        maxAge !== undefined &&
        (!Number.isInteger(maxAge) || maxAge < 0 || maxAge > 315_360_000)
      ) {
        throw new LoginError('invalid_request');
      }
      if (
        loginHint !== undefined &&
        (typeof loginHint !== 'string' ||
          loginHint === '' ||
          new TextEncoder().encode(loginHint).length > 254 ||
          hasControlCharacter(loginHint))
      ) {
        throw new LoginError('invalid_request');
      }
      const resource = resourcesOf(options.resource);

      const metadata = await discovery.get();
      const state = randomToken(32);
      const nonce = openid ? randomToken(32) : undefined;
      const codeVerifier = generateCodeVerifier();
      const key = randomToken(32);
      const pending: PendingLogin = {
        issuer,
        clientId,
        state,
        ...(nonce === undefined ? {} : { nonce }),
        codeVerifier,
        redirectUri,
        returnTo,
        scope,
        ...(maxAge === undefined ? {} : { maxAge }),
        ...(resource === undefined ? {} : { resource }),
        expiresAt: Math.floor(Date.now() / 1000) + ttl,
      };
      await store.set(key, pending, ttl);

      const url = new URL(metadata.authorization_endpoint);
      const params = url.searchParams;
      params.set('response_type', 'code');
      params.set('client_id', clientId);
      params.set('redirect_uri', redirectUri);
      params.set('scope', scope);
      params.set('state', state);
      if (nonce !== undefined) params.set('nonce', nonce);
      params.set('code_challenge', await codeChallengeS256(codeVerifier));
      params.set('code_challenge_method', 'S256');
      for (const value of resource ?? []) params.append('resource', value);
      if (options.prompt !== undefined) params.set('prompt', options.prompt);
      if (maxAge !== undefined) params.set('max_age', String(maxAge));
      if (loginHint !== undefined) params.set('login_hint', loginHint);

      const setCookie = serializeLoginCookie(cookie, key, ttl);
      return {
        url: url.href,
        cookie: setCookie,
        response: redirectResponse(url.href, setCookie),
      };
    } catch (error) {
      if (error instanceof LoginError) refuse(error);
      throw error;
    }
  }

  /** One response parameter; a repeated one is refused (rfc6749@rfc6749 §3.1). */
  function single(params: URLSearchParams, name: string): string | undefined {
    const values = params.getAll(name);
    if (values.length > 1) throw new LoginError('invalid_response');
    return values[0];
  }

  /** Redeem `code` at the token endpoint, with a proof under `dpopKey` when DPoP is on. */
  async function redeem(
    metadata: AuthorizationServerMetadata,
    pending: PendingLogin,
    code: string,
    dpopKey: DpopKey | undefined
  ): Promise<TokenSet> {
    const params = new URLSearchParams({
      grant_type: 'authorization_code',
      code,
      redirect_uri: pending.redirectUri,
      code_verifier: pending.codeVerifier,
    });
    for (const value of pending.resource ?? [])
      params.append('resource', value);
    const response = await tokenCall(metadata, params, dpopKey);
    const answer = objectOf(response.body);
    if (response.status !== 200) {
      throw new LoginError('token_error', {
        upstreamStatus: response.status,
        oauthError: oauthErrorCode(answer?.['error']),
      });
    }
    const tokens =
      answer === undefined ? undefined : tokenSetOf(answer, openid);
    if (tokens === undefined) throw new LoginError('invalid_token_response');
    // RFC 9449 §5: a bound token says so. An unbound one is refused, as the
    // client asked for bound tokens.
    if (dpopKey !== undefined && !isDpopTokenType(tokens.tokenType)) {
      throw new LoginError('dpop_unsupported');
    }
    return tokens;
  }

  async function callback(request: Request): Promise<LoginCallbackResult> {
    try {
      const key = readCookie(request.headers.get('cookie'), cookie.name);
      if (key === undefined) throw new LoginError('login_not_found');
      const metadata = await discovery.get();
      // Taken, so used once, before any check: a response that fails one
      // cannot be retried against the same pending login.
      const pending = asPendingLogin(await store.take(key));
      // Another client's, from a store and a cookie name they share: the state
      // and the verifier are known to that client's issuer, not to this one's.
      if (
        pending === undefined ||
        pending.issuer !== issuer ||
        pending.clientId !== clientId
      ) {
        throw new LoginError('login_not_found');
      }
      if (pending.expiresAt <= Math.floor(Date.now() / 1000))
        throw new LoginError('login_expired');

      const params = new URL(request.url).searchParams;
      const state = single(params, 'state');
      const iss = single(params, 'iss');
      const error = single(params, 'error');
      const code = single(params, 'code');

      // rfc6749@rfc6749 §10.12: the response belongs to this browser's request.
      if (
        pending.state === '' ||
        state === undefined ||
        !timingSafeEqual(state, pending.state)
      ) {
        throw new LoginError('state_mismatch');
      }
      // rfc9207@rfc9207 §2.4: the issuer the request went to, compared as a
      // string; an error response is checked too.
      if (iss !== undefined) {
        if (iss !== metadata.issuer) throw new LoginError('iss_mismatch');
      } else if (
        metadata.authorization_response_iss_parameter_supported === true
      ) {
        throw new LoginError('iss_missing');
      }
      if (error !== undefined) {
        throw new LoginError('authorization_error', { oauthError: error });
      }
      if (code === undefined || code === '')
        throw new LoginError('code_missing');

      // A key for this sign-in alone, made only once every check of the
      // response has passed.
      const dpopKey =
        dpopAlgorithm === undefined
          ? undefined
          : await generateDpopKey(dpopAlgorithm);
      const tokens = await redeem(metadata, pending, code, dpopKey);
      let claims: IdTokenClaims | undefined;
      if (openid) {
        if (tokens.idToken === undefined)
          throw new LoginError('invalid_token_response');
        if (metadata.jwks_uri === undefined)
          throw new LoginError('discovery_failed');
        claims = await validateIdToken(tokens.idToken, {
          issuer: metadata.issuer,
          clientId,
          nonce: pending.nonce ?? '',
          ...(pending.maxAge === undefined ? {} : { maxAge: pending.maxAge }),
          algorithms: algorithmsFor(metadata),
          keys: keysFor(metadata.jwks_uri),
          now: Math.floor(Date.now() / 1000),
          clockTolerance: tolerance,
        });
      }
      const clearCookie = clearLoginCookie(cookie);
      const sid = typeof claims?.sid === 'string' ? claims.sid : undefined;
      // Checked when the login started; checked again, as a shared store's
      // records are read as untrusted.
      const returnTo = safeReturnTo(pending.returnTo) ?? '/';
      return {
        tokens,
        ...(claims === undefined ? {} : { claims }),
        ...(sid === undefined ? {} : { sid }),
        returnTo,
        clearCookie,
        ...(dpopKey === undefined ? {} : { dpopKey }),
        redirect: () => redirectResponse(returnTo, clearCookie),
      };
    } catch (error) {
      if (error instanceof LoginError) refuse(error);
      throw error;
    }
  }

  async function refresh(
    refreshToken: string,
    options: DpopCallOptions = {}
  ): Promise<TokenSet> {
    try {
      if (!isTokenValue(refreshToken)) throw notSent('invalid_parameter');
      const metadata = await discovery.get();
      const params = new URLSearchParams({
        grant_type: 'refresh_token',
        refresh_token: refreshToken,
      });
      const response = await tokenCall(metadata, params, options.dpopKey);
      if (response.status !== 200) throw tokenRefusal(response);
      const answer = objectOf(response.body);
      // An ID token in a refresh answer is not validated, so not handed out,
      // in `raw` either (openid-connect-core-1_0@live §12.2 has its own rules).
      const unverified = answer === undefined ? undefined : { ...answer };
      if (unverified !== undefined) delete unverified['id_token'];
      const tokens =
        unverified === undefined ? undefined : tokenSetOf(unverified, false);
      if (
        tokens === undefined ||
        (options.dpopKey !== undefined && !isDpopTokenType(tokens.tokenType))
      ) {
        throw new TokenError('invalid_token_response', {
          upstreamStatus: response.status,
        });
      }
      return tokens;
    } catch (error) {
      throw refuseToken(asTokenError(error));
    }
  }

  async function revoke(
    token: string,
    options: RevokeOptions = {}
  ): Promise<void> {
    try {
      const hint = options.tokenTypeHint;
      if (
        !isTokenValue(token) ||
        (hint !== undefined &&
          hint !== 'refresh_token' &&
          hint !== 'access_token')
      ) {
        throw notSent('invalid_parameter');
      }
      const metadata = await discovery.get();
      const endpoint = metadata.revocation_endpoint;
      if (endpoint === undefined) throw new TokenError('discovery_failed');
      const body = new URLSearchParams({ token });
      if (hint !== undefined) body.set('token_type_hint', hint);
      const headers = new Headers({
        'content-type': 'application/x-www-form-urlencoded',
        accept: 'application/json',
      });
      await authenticator.apply(body, headers, metadata.issuer);
      let response: JsonResponse;
      try {
        response = await requestJson(
          limits,
          endpoint,
          { method: 'POST', headers, body: body.toString() },
          'invalid_token_response'
        );
      } catch (error) {
        // RFC 7009 §2.2: a 200 is the answer; its body, if any, is not read.
        if (error instanceof LoginError && error.upstreamStatus === 200) return;
        throw error;
      }
      if (response.status !== 200) throw tokenRefusal(response);
    } catch (error) {
      throw refuseToken(asTokenError(error));
    }
  }

  async function exchangeToken(
    request: TokenExchangeRequest,
    options: DpopCallOptions = {}
  ): Promise<TokenExchangeResult> {
    try {
      const params = tokenExchangeBody(request);
      const metadata = await discovery.get();
      const response = await tokenCall(metadata, params, options.dpopKey);
      if (response.status !== 200) throw tokenRefusal(response);
      const answer = objectOf(response.body);
      const result =
        answer === undefined ? undefined : exchangeResultOf(answer);
      // With a key, the access token issued is bound to it, as at sign-in and
      // refresh: an unbound one would leave a DPoP session holding a token
      // anyone could present. `N_A` is the token type of a token that is not
      // an access token (RFC 8693 §2.2.1).
      if (
        result === undefined ||
        (options.dpopKey !== undefined &&
          !isDpopTokenType(result.tokenType) &&
          result.tokenType.toUpperCase() !== 'N_A')
      ) {
        throw new TokenError('invalid_token_response', {
          upstreamStatus: response.status,
        });
      }
      return result;
    } catch (error) {
      throw refuseToken(asTokenError(error));
    }
  }

  async function endSessionUrl(
    options: EndSessionOptions = {}
  ): Promise<string | undefined> {
    const { idTokenHint, postLogoutRedirectUri, state } = options;
    if (idTokenHint !== undefined && !isTokenValue(idTokenHint)) {
      throw new TypeError('idTokenHint must be a token');
    }
    if (postLogoutRedirectUri !== undefined) {
      configUrl(postLogoutRedirectUri, 'postLogoutRedirectUri', true);
    }
    if (
      state !== undefined &&
      (typeof state !== 'string' ||
        state === '' ||
        state.length > MAX_END_SESSION_STATE_LENGTH ||
        hasControlCharacter(state))
    ) {
      throw new TypeError(
        'state must be a short string without control characters'
      );
    }
    const metadata = await discovery.get();
    if (metadata.end_session_endpoint === undefined) return undefined;
    const url = new URL(metadata.end_session_endpoint);
    const params = url.searchParams;
    if (idTokenHint !== undefined) params.set('id_token_hint', idTokenHint);
    // openid-connect-rpinitiated-1_0@live §2: the client, which the server
    // checks against the hint's audience.
    params.set('client_id', clientId);
    if (postLogoutRedirectUri !== undefined) {
      params.set('post_logout_redirect_uri', postLogoutRedirectUri);
    }
    if (state !== undefined) params.set('state', state);
    return url.href;
  }

  async function verifyLogoutToken(token: string): Promise<LogoutTokenClaims> {
    try {
      if (typeof token !== 'string' || token.length > MAX_TOKEN_LENGTH) {
        throw new LogoutTokenError('logout_token_invalid', 'malformed');
      }
      const metadata = await discovery.get();
      if (metadata.jwks_uri === undefined)
        throw new LogoutTokenError('discovery_failed');
      return await validateLogoutToken(token, {
        issuer: metadata.issuer,
        clientId,
        algorithms: algorithmsFor(metadata),
        keys: keysFor(metadata.jwks_uri),
        now: Math.floor(Date.now() / 1000),
        clockTolerance: tolerance,
      });
    } catch (error) {
      const refusal =
        error instanceof LoginError &&
        (error.code === 'discovery_failed' || error.code === 'network_error')
          ? new LogoutTokenError(error.code)
          : error;
      if (refusal instanceof LogoutTokenError) {
        logger?.warn('qauth logout token refused', {
          code: refusal.code,
          ...(refusal.reason === undefined ? {} : { reason: refusal.reason }),
        });
      }
      throw refusal;
    }
  }

  return {
    issuer,
    clientId,
    redirectUri,
    dpop: dpopAlgorithm !== undefined,
    httpTimeoutMs: timeoutMs,
    metadata: () => discovery.get(),
    refresh,
    revoke,
    exchangeToken,
    endSessionUrl,
    verifyLogoutToken,
    login: {
      start,
      callback,
      cookieName,
      clearCookie: () => clearLoginCookie(cookie),
    },
  };
}

export { tokenSetOf };
