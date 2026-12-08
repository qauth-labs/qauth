import { createRemoteJWKSet, customFetch, type JWTVerifyGetKey } from 'jose';

import { type ClientAuthentication, clientAuthenticator } from './client-auth.js';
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
import { randomToken, timingSafeEqual } from './encoding.js';
import { ConfigurationError, LoginError, oauthErrorCode } from './errors.js';
import {
  boundedFetch,
  type FetchLike,
  type HttpLimits,
  isPlainLoopback,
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
}

/** The `prompt` values QAuth accepts. */
export type Prompt = 'none' | 'login' | 'consent' | 'select_account' | 'create';

const PROMPTS: readonly string[] = ['none', 'login', 'consent', 'select_account', 'create'];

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
  /** Every member of the answer, as the server sent it. */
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
  /** A `302` to {@link returnTo} that removes the login cookie; add the app's own session cookie to it. */
  redirect(): Response;
}

/** A redirect-login client of one issuer. */
export interface QAuthClient {
  readonly issuer: string;
  readonly clientId: string;
  readonly redirectUri: string;
  /** The authorization server's metadata, from the bounded cache. */
  metadata(): Promise<AuthorizationServerMetadata>;
  readonly login: {
    /** Start a sign-in: the redirect to the authorization server and the login cookie. */
    start(request?: Request, options?: LoginStartOptions): Promise<LoginStartResult>;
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
function configUrl(value: unknown, name: string, allowQuery: boolean): URL {
  let url: URL;
  try {
    url = new URL(String(value));
  } catch {
    throw new ConfigurationError('invalid_config', `${name} must be an absolute URL`);
  }
  if (url.protocol !== 'https:' && !isPlainLoopback(url)) {
    throw new ConfigurationError(
      'invalid_config',
      `${name} must use https (http only on localhost)`
    );
  }
  if (url.hash !== '' || (!allowQuery && url.search !== '')) {
    throw new ConfigurationError('invalid_config', `${name} must have no fragment or query`);
  }
  if (url.username !== '' || url.password !== '') {
    throw new ConfigurationError('invalid_config', `${name} must carry no credentials`);
  }
  return url;
}

/** An integer setting in `[min, max]`, or `fallback` when unset. */
function bounded(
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
const isToken = (value: unknown): value is string =>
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
function resourcesOf(value: string | readonly string[] | undefined): string[] | undefined {
  if (value === undefined) return undefined;
  const list = typeof value === 'string' ? [value] : [...value];
  if (list.length === 0 || list.length > 10) throw new LoginError('invalid_request');
  for (const resource of list) {
    try {
      if (new URL(resource).hash !== '') throw new Error('fragment');
    } catch {
      throw new LoginError('invalid_request');
    }
  }
  return list;
}

/** Create a redirect-login client. Throws a {@link ConfigurationError} for a configuration that cannot work. */
export function createClient(config: ClientConfig): QAuthClient {
  if (typeof config !== 'object' || config === null) {
    throw new ConfigurationError('invalid_config', 'createClient needs a configuration');
  }
  const issuerUrl = configUrl(config.issuer, 'issuer', false);
  const issuer = config.issuer;
  if (issuerUrl.href.replace(/\/$/, '') !== issuer.replace(/\/$/, '')) {
    throw new ConfigurationError('invalid_config', 'issuer must be written in its normal form');
  }
  configUrl(config.redirectUri, 'redirectUri', true);
  const redirectUri = config.redirectUri;
  if (
    typeof config.clientId !== 'string' ||
    config.clientId === '' ||
    config.clientId.length > 2048
  ) {
    throw new ConfigurationError('invalid_config', 'clientId must be a non-empty string');
  }
  const clientId = config.clientId;
  const scopes = [...(config.scopes ?? ['openid'])];
  if (scopes.length === 0 || !scopes.every(isToken)) {
    throw new ConfigurationError('invalid_config', 'scopes must be non-empty scope tokens');
  }
  const scope = scopes.join(' ');
  const openid = scopes.includes('openid');
  const authenticator = clientAuthenticator(clientId, config.clientAuthentication);

  const configuredAlgorithms = config.idTokenSigningAlgorithms;
  if (configuredAlgorithms !== undefined) {
    if (configuredAlgorithms.length === 0) {
      throw new ConfigurationError('invalid_config', 'idTokenSigningAlgorithms must not be empty');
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

  const ttl = bounded(config.pendingLoginTtlSeconds, 'pendingLoginTtlSeconds', 60, 3600, 600);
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
  const timeoutMs = bounded(config.httpTimeoutMs, 'httpTimeoutMs', 100, 120_000, 10_000);

  const secure = config.cookie?.secure ?? true;
  const cookieName = config.cookie?.name ?? (secure ? '__Host-qauth-login' : 'qauth-login');
  if (!isCookieName(cookieName)) {
    throw new ConfigurationError('invalid_config', 'cookie.name must be a cookie token');
  }
  if (cookieName.startsWith('__Host-') && !secure) {
    throw new ConfigurationError('invalid_config', 'a __Host- cookie must be secure');
  }
  const cookie: LoginCookie = { name: cookieName, secure };

  const store = config.pendingLogins ?? createMemoryPendingLoginStore();
  const fetchImpl = config.fetch ?? ((input, init) => globalThis.fetch(input, init));
  if (typeof fetchImpl !== 'function') {
    throw new ConfigurationError('invalid_config', 'no fetch: pass one, or run where fetch exists');
  }
  const limits: HttpLimits = { fetch: fetchImpl, timeoutMs };
  const discovery = new DiscoveryCache(issuer, openid, discoveryTtl, limits);
  const logger = config.logger;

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
  const algorithmsFor = (metadata: AuthorizationServerMetadata): readonly string[] => {
    if (configuredAlgorithms !== undefined) return configuredAlgorithms;
    const listed = metadata.id_token_signing_alg_values_supported ?? DEFAULT_ID_TOKEN_ALGORITHMS;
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
      ...(error.oauthError === undefined ? {} : { oauthError: error.oauthError }),
    });
    throw error;
  };

  async function start(
    request?: Request,
    options: LoginStartOptions = {}
  ): Promise<LoginStartResult> {
    try {
      const requested =
        options.returnTo ??
        (request === undefined ? undefined : new URL(request.url).searchParams.get('returnTo')) ??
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
      return { url: url.href, cookie: setCookie, response: redirectResponse(url.href, setCookie) };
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

  /** Redeem `code` at the token endpoint. */
  async function redeem(
    metadata: AuthorizationServerMetadata,
    pending: PendingLogin,
    code: string
  ): Promise<TokenSet> {
    const body = new URLSearchParams({
      grant_type: 'authorization_code',
      code,
      redirect_uri: pending.redirectUri,
      code_verifier: pending.codeVerifier,
    });
    for (const value of pending.resource ?? []) body.append('resource', value);
    const headers = new Headers({
      'content-type': 'application/x-www-form-urlencoded',
      accept: 'application/json',
    });
    await authenticator.apply(body, headers, metadata.issuer);
    const response = await requestJson(
      limits,
      metadata.token_endpoint,
      { method: 'POST', headers, body: body.toString() },
      'invalid_token_response'
    );
    const answer =
      typeof response.body === 'object' && response.body !== null && !Array.isArray(response.body)
        ? (response.body as Record<string, unknown>)
        : undefined;
    if (response.status !== 200) {
      throw new LoginError('token_error', {
        upstreamStatus: response.status,
        oauthError: oauthErrorCode(answer?.['error']),
      });
    }
    if (answer === undefined) throw new LoginError('invalid_token_response');
    const { access_token: accessToken, token_type: tokenType, expires_in: expiresIn } = answer;
    const refreshToken = answer['refresh_token'];
    const idToken = answer['id_token'];
    const granted = answer['scope'];
    if (
      typeof accessToken !== 'string' ||
      accessToken === '' ||
      typeof tokenType !== 'string' ||
      tokenType === '' ||
      (expiresIn !== undefined && (typeof expiresIn !== 'number' || !Number.isFinite(expiresIn))) ||
      (refreshToken !== undefined && typeof refreshToken !== 'string') ||
      (idToken !== undefined && typeof idToken !== 'string') ||
      (granted !== undefined && typeof granted !== 'string')
    ) {
      throw new LoginError('invalid_token_response');
    }
    return {
      accessToken,
      tokenType,
      ...(expiresIn === undefined
        ? {}
        : {
            expiresAt: Math.floor(Date.now() / 1000) + Math.max(0, Math.floor(expiresIn as number)),
          }),
      ...(refreshToken === undefined ? {} : { refreshToken: refreshToken as string }),
      ...(idToken === undefined || !openid ? {} : { idToken: idToken as string }),
      ...(granted === undefined ? {} : { scope: granted as string }),
      raw: answer,
    };
  }

  async function callback(request: Request): Promise<LoginCallbackResult> {
    try {
      const key = readCookie(request.headers.get('cookie'), cookie.name);
      if (key === undefined) throw new LoginError('login_not_found');
      const metadata = await discovery.get();
      // Taken, so used once, before any check: a response that fails one
      // cannot be retried against the same pending login.
      const pending = asPendingLogin(await store.take(key));
      if (pending === undefined) throw new LoginError('login_not_found');
      if (pending.expiresAt <= Math.floor(Date.now() / 1000)) throw new LoginError('login_expired');

      const params = new URL(request.url).searchParams;
      const state = single(params, 'state');
      const iss = single(params, 'iss');
      const error = single(params, 'error');
      const code = single(params, 'code');

      // rfc6749@rfc6749 §10.12: the response belongs to this browser's request.
      if (pending.state === '' || state === undefined || !timingSafeEqual(state, pending.state)) {
        throw new LoginError('state_mismatch');
      }
      // rfc9207@rfc9207 §2.4: the issuer the request went to, compared as a
      // string; an error response is checked too.
      if (iss !== undefined) {
        if (iss !== metadata.issuer) throw new LoginError('iss_mismatch');
      } else if (metadata.authorization_response_iss_parameter_supported === true) {
        throw new LoginError('iss_missing');
      }
      if (error !== undefined) {
        throw new LoginError('authorization_error', { oauthError: error });
      }
      if (code === undefined || code === '') throw new LoginError('code_missing');

      const tokens = await redeem(metadata, pending, code);
      let claims: IdTokenClaims | undefined;
      if (openid) {
        if (tokens.idToken === undefined) throw new LoginError('invalid_token_response');
        if (metadata.jwks_uri === undefined) throw new LoginError('discovery_failed');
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
        redirect: () => redirectResponse(returnTo, clearCookie),
      };
    } catch (error) {
      if (error instanceof LoginError) refuse(error);
      throw error;
    }
  }

  return {
    issuer,
    clientId,
    redirectUri,
    metadata: () => discovery.get(),
    login: {
      start,
      callback,
      cookieName,
      clearCookie: () => clearLoginCookie(cookie),
    },
  };
}
