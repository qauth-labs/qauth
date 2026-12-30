import { randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';

import {
  type AuthorizationServerMetadata,
  createClient,
  createMemorySessionStore,
  createSessionManager,
  type FetchLike,
  LoginError,
  type QAuthClient,
  SessionError,
  type SessionManager,
  type SessionStore,
  TokenError,
} from '@qauth-labs/node';

import { flowTestRuns } from './flow-test-runs';
import { withForwardedFor } from './forwarded-for';
import {
  type PortalSettings,
  rawPortalSettings,
  readPortalSettings,
} from './settings';
import { createSignInLimit, type SignInLimit } from './sign-in-limit';

/**
 * THE PORTAL'S SIGN-IN AND SESSIONS (#710; ADR-017 phase F0 and Decision 12,
 * ADR-019 Decision 3).
 *
 * The portal is a backend-for-frontend: it signs the developer in through its
 * realm's `/oauth/authorize` as the system client, a `private_key_jwt` client
 * with the `web_redirect` first-party profile, with `@qauth-labs/node` (PKCE,
 * `state` and `nonce`, the authorization endpoint from discovery), redeems
 * the code at `/oauth/token` with a client assertion, and keeps every token
 * in its own session store. The browser holds the session cookie alone,
 * `__Host-qauth_portal_session`: a random 256-bit id, `HttpOnly`,
 * `SameSite=Lax`. The access token is refreshed on the server, and the
 * developer API is called by the server (`auth-server-client.ts`) with it:
 * no token reaches the browser, in a page, a server function's answer or a
 * cookie.
 *
 * This module answers the sign-in routes (`/auth/login`, `/auth/callback`,
 * `/auth/logout`, under `src/routes/auth/`) and `/register`, which starts the
 * realm's hosted sign-up the same way with `prompt=create` (#711), gives the server functions the
 * access token of a request's session, and checks the system client's row
 * before the server listens (`node-entry.ts`).
 */

/** Where a sign-in starts. `?returnTo=<path>` names the page it ends on. */
export const LOGIN_PATH = '/auth/login';

/** Where the realm sends the browser back with the code. */
export const CALLBACK_PATH = '/auth/callback';

/** Where the sign-out form posts. */
export const LOGOUT_PATH = '/auth/logout';

/**
 * The portal's sign-in page: where a sign-out ends, as the post-logout
 * redirect URI the migration runner registers on the system client
 * (`PORTAL_SIGNED_OUT_PATH` of `@qauth-labs/infra-db/system-client`).
 */
export const SIGNED_OUT_PATH = '/login';

/** The sign-in page, saying the sign-in did not finish. */
export const FAILED_SIGN_IN_PATH = `${SIGNED_OUT_PATH}?failed=true`;

/**
 * Where a sign-up starts (#711): the realm's hosted sign-up, while it offers
 * one. It was the portal's own sign-up page, so old links to it still work.
 */
export const SIGN_UP_PATH = '/register';

/**
 * How long the realm's discovery document is used before it is read again:
 * five minutes, not the SDK's hour, so the sign-up link follows the realm's
 * `accounts.allowSignUp` switch soon after it is turned.
 */
export const DISCOVERY_CACHE_SECONDS = 300;

/**
 * How long the sign-in page waits for the discovery document to learn whether
 * the realm offers sign-up. Past it the page shows no sign-up link; the read
 * goes on, and fills the cache for the next page.
 */
export const SIGN_UP_OFFER_TIMEOUT_MS = 2_000;

/** Where a sign-in that names no page of its own ends. */
export const DEFAULT_RETURN_TO = '/dashboard';

/** The session cookie over https (ADR-017 F0): a `__Host-` cookie, so only this origin sets it. */
export const SESSION_COOKIE_NAME = '__Host-qauth_portal_session';

/** The session cookie on a plain-http loopback origin, where a `__Host-` cookie cannot be set. */
export const DEVELOPMENT_SESSION_COOKIE_NAME = 'qauth_portal_session';

/**
 * How long a portal session lives from its sign-in: a working day. The access
 * token itself lives minutes and is refreshed on the server while the session
 * does.
 */
export const SESSION_TTL_SECONDS = 8 * 3600;

/**
 * The scopes the portal asks for: OpenID Connect, the developer's address for
 * the header, and the developer API's read and write scopes (#933). The
 * system client's row must hold them; the migration runner provisions it so
 * (`SYSTEM_CLIENT_SIGN_IN_SCOPES`). The token's audience is the row's, the
 * developer API's (#524).
 */
export const PORTAL_SCOPES: readonly string[] = [
  'openid',
  'email',
  'qauth:developer:read',
  'qauth:developer:write',
];

/** A line of the portal's log; the fields never hold a token, a code or a key. */
export type Logger = (
  level: 'warn' | 'error',
  message: string,
  fields?: Readonly<Record<string, string | number | boolean>>
) => void;

/** The portal's log: one line on stderr per event. */
export const portalLogger: Logger = (level, message, fields = {}) => {
  const detail =
    Object.keys(fields).length === 0 ? '' : ` ${JSON.stringify(fields)}`;
  console[level](`[developer-portal] ${message}${detail}`);
};

/**
 * The errors with which the authorization endpoint answers a `prompt=none`
 * request it took, from a browser with no session: they are about the person,
 * not the request.
 */
const PROBE_ACCEPTED_ERRORS: readonly string[] = [
  'login_required',
  'interaction_required',
  'account_selection_required',
  'consent_required',
];

/** What the start-up check found of the system client's row. */
export type ClientRowCheck =
  | { readonly status: 'ok' }
  /** The realm refused the client: the portal must not start. */
  | { readonly status: 'refused'; readonly reason: string }
  /** The realm could not be asked: the check may be tried again. */
  | { readonly status: 'unavailable'; readonly reason: string };

export interface PortalAuth {
  readonly settings: PortalSettings;
  /** The session cookie's name. */
  readonly cookieName: string;
  /** `GET /auth/login`: the redirect to the realm's authorization endpoint, with the login cookie. */
  login(request: Request): Promise<Response>;
  /**
   * `GET /register` (#711): the same redirect as {@link login}, asking for the
   * realm's hosted sign-up (`prompt=create`). While the realm offers none the
   * browser goes to the sign-in page, and one already signed in to the portal
   * goes to its first page.
   */
  signUp(request: Request): Promise<Response>;
  /**
   * Whether the realm offers sign-up: its discovery document's
   * `prompt_values_supported` lists `create` only then. `false` when the
   * document cannot be read in time; it never rejects.
   */
  signUpOffered(): Promise<boolean>;
  /** `GET /auth/callback`: the code redeemed, the session started, the browser sent on. */
  callback(request: Request): Promise<Response>;
  /**
   * `POST /auth/logout`: the refresh token revoked at the realm, the session
   * dropped, the cookie cleared, and the browser sent to the realm's
   * end-session endpoint, which ends its sign-in there too.
   */
  logout(request: Request): Promise<Response>;
  /**
   * The access token of the session the request's cookie names, refreshed on
   * the server when it is due; `undefined` when the cookie names no live
   * session, or the realm refused its refresh token.
   */
  accessToken(request: Request): Promise<string | undefined>;
  /**
   * The id of the live session the request's cookie names, or `undefined`:
   * what the flow test console keeps a run under (#715). Server-only, as the
   * cookie is.
   */
  sessionId(request: Request): Promise<string | undefined>;
  /** The realm's discovery document, from the SDK's bounded cache. */
  metadata(): Promise<AuthorizationServerMetadata>;
  /**
   * The start-up check of the system client's row (ADR-017 F0: the portal
   * refuses to start on any other row shape): the realm's discovery document
   * must name the endpoints the portal's sign-in and sign-out use, the realm
   * must accept the portal's client assertion, which it does only for a
   * `private_key_jwt` row that holds the public half of the portal's key, and
   * it must take a sign-in request for the portal's callback URL.
   */
  checkClientRow(): Promise<ClientRowCheck>;
}

export interface PortalAuthOptions {
  readonly settings: PortalSettings;
  /** What the SDK sends requests with; the platform's by default. */
  readonly fetch?: FetchLike;
  /** Where sessions live; this process's memory by default. */
  readonly store?: SessionStore;
  /** The limit on the sign-ins a browser starts; one of its own by default. */
  readonly signInLimit?: SignInLimit;
  /** The limit on the sign-ins a browser finishes, of the same size; one of its own by default. */
  readonly callbackLimit?: SignInLimit;
  /** How long {@link PortalAuth.signUpOffered} waits; {@link SIGN_UP_OFFER_TIMEOUT_MS} by default. */
  readonly signUpOfferTimeoutMs?: number;
  /** The address of a request's browser, as srvx reports it. */
  readonly clientAddress?: (request: Request) => string | undefined;
  readonly log?: Logger;
  /**
   * Called with a session's id as it ends: signed out, or replaced by a new
   * sign-in. The flow test console drops the session's run there (#715).
   */
  readonly onSessionEnd?: (sessionId: string) => void;
}

/** A `303` to `location`, with the `Set-Cookie` values given and no caching. */
function seeOther(location: string, cookies: readonly string[] = []): Response {
  const headers = new Headers({ location, 'cache-control': 'no-store' });
  for (const cookie of cookies) headers.append('set-cookie', cookie);
  return new Response(null, { status: 303, headers });
}

/** A short plain-text answer with no caching. */
function plain(
  status: number,
  text: string,
  headers: Record<string, string> = {}
): Response {
  return new Response(text, {
    status,
    headers: {
      'content-type': 'text/plain; charset=utf-8',
      'cache-control': 'no-store',
      ...headers,
    },
  });
}

/** The SDK's log fields the portal's log takes: strings, numbers and booleans. */
function plainFields(
  fields: Readonly<Record<string, unknown>> | undefined
): Record<string, string | number | boolean> {
  const kept: Record<string, string | number | boolean> = {};
  for (const [name, value] of Object.entries(fields ?? {})) {
    if (
      typeof value === 'string' ||
      typeof value === 'number' ||
      typeof value === 'boolean'
    ) {
      kept[name] = value;
    }
  }
  return kept;
}

/** The address srvx gives a request: the TCP peer, or a trusted proxy's `X-Forwarded-For`. */
function srvxAddress(request: Request): string | undefined {
  const ip = (request as Request & { ip?: unknown }).ip;
  return typeof ip === 'string' ? ip : undefined;
}

/**
 * Whether a post comes from the portal's own pages: `Sec-Fetch-Site:
 * same-origin`, or, from a browser that sends no `Sec-Fetch-Site`, an
 * `Origin` that is the portal's. A post with neither is refused.
 */
export function isOwnOriginPost(
  request: Request,
  publicOrigin: string
): boolean {
  const site = request.headers.get('sec-fetch-site');
  if (site !== null) return site === 'same-origin';
  return request.headers.get('origin') === publicOrigin;
}

/** The portal's sign-in and sessions, as `options` configure them. */
export function createPortalAuth(options: PortalAuthOptions): PortalAuth {
  const { settings } = options;
  const log = options.log ?? portalLogger;
  const secure = new URL(settings.publicOrigin).protocol === 'https:';
  const cookieName = secure
    ? SESSION_COOKIE_NAME
    : DEVELOPMENT_SESSION_COOKIE_NAME;
  const signInLimit = options.signInLimit ?? createSignInLimit();
  const callbackLimit = options.callbackLimit ?? createSignInLimit();
  const clientAddress = options.clientAddress ?? srvxAddress;
  const signedOutUrl = `${settings.publicOrigin}${SIGNED_OUT_PATH}`;
  const callbackUrl = `${settings.publicOrigin}${CALLBACK_PATH}`;
  const send: FetchLike = options.fetch ?? fetch;

  const client: QAuthClient = createClient({
    issuer: settings.issuer,
    clientId: settings.clientId,
    redirectUri: callbackUrl,
    scopes: PORTAL_SCOPES,
    clientAuthentication: {
      method: 'private_key_jwt',
      privateKey: settings.clientKey,
    },
    cookie: { secure },
    discoveryCacheSeconds: DISCOVERY_CACHE_SECONDS,
    ...(options.fetch === undefined ? {} : { fetch: options.fetch }),
  });

  const sessions: SessionManager = createSessionManager({
    client,
    store: options.store ?? createMemorySessionStore(),
    cookie: { name: cookieName, secure },
    ttlSeconds: SESSION_TTL_SECONDS,
    ...(options.fetch === undefined ? {} : { fetch: options.fetch }),
    logger: {
      warn: (message, fields) => log('warn', message, plainFields(fields)),
    },
  });

  /** The redirect to the realm that starts a sign-in, or with `prompt: 'create'` a sign-up. */
  async function start(
    request: Request,
    options: { prompt?: 'create' } = {}
  ): Promise<Response> {
    // Each start keeps a pending login, of which the SDK's store holds a
    // bounded number: a browser may start only so many, sign-ups included.
    const decision = signInLimit(clientAddress(request));
    if (!decision.allowed) {
      if (decision.firstRefusal)
        log('warn', 'a browser started too many sign-ins');
      return plain(429, 'Too many sign-ins started. Try again in a minute.', {
        'retry-after': String(decision.retryAfterSeconds),
      });
    }
    try {
      // `returnTo` comes from the query; the SDK takes a path of this site
      // only, and refuses anything a browser would read as another site.
      const named = new URL(request.url).searchParams.has('returnTo');
      const { response } = await client.login.start(request, {
        ...options,
        ...(named ? {} : { returnTo: DEFAULT_RETURN_TO }),
      });
      return response;
    } catch (error) {
      if (!(error instanceof LoginError)) throw error;
      log('warn', 'a sign-in could not start', {
        code: error.code,
        status: error.status,
      });
      return seeOther(FAILED_SIGN_IN_PATH);
    }
  }

  async function signUpOffered(): Promise<boolean> {
    let timer: ReturnType<typeof setTimeout> | undefined;
    const late = new Promise<false>((resolve) => {
      timer = setTimeout(
        () => resolve(false),
        options.signUpOfferTimeoutMs ?? SIGN_UP_OFFER_TIMEOUT_MS
      );
    });
    const offered = client.metadata().then(
      (metadata) => {
        const prompts = metadata['prompt_values_supported'];
        return Array.isArray(prompts) && prompts.includes('create');
      },
      () => false
    );
    try {
      return await Promise.race([offered, late]);
    } finally {
      clearTimeout(timer);
    }
  }

  return {
    settings,
    cookieName,

    login: (request) => start(request),

    async signUp(request) {
      if ((await sessions.get(request)) !== undefined)
        return seeOther(DEFAULT_RETURN_TO);
      // The realm decides again at its authorization endpoint; this spares a
      // browser with an old link an error it could do nothing about.
      if (!(await signUpOffered())) return seeOther(SIGNED_OUT_PATH);
      return start(request, { prompt: 'create' });
    },

    signUpOffered,

    async callback(request) {
      // Each callback makes a token request to the realm: a browser may make
      // only as many as it may start sign-ins.
      const decision = callbackLimit(clientAddress(request));
      if (!decision.allowed) {
        if (decision.firstRefusal)
          log('warn', 'a browser finished too many sign-ins');
        return plain(429, 'Too many sign-ins. Try again in a minute.', {
          'retry-after': String(decision.retryAfterSeconds),
        });
      }
      let result;
      try {
        result = await client.login.callback(request);
      } catch (error) {
        if (!(error instanceof LoginError)) throw error;
        // The code, the state and the tokens stay out of the log: the code
        // names why, and the error carries none of them.
        log('warn', 'a sign-in was refused', {
          code: error.code,
          status: error.status,
        });
        return seeOther(FAILED_SIGN_IN_PATH, [client.login.clearCookie()]);
      }
      // A sign-in the browser makes while signed in replaces its session: the
      // old one's refresh token is revoked, not left live with no session to
      // use it.
      const previous = await sessions.get(request).catch(() => undefined);
      if (previous !== undefined) {
        options.onSessionEnd?.(previous.id);
        const ended = await sessions
          .logout(previous)
          .catch(() => ({ revoked: false }));
        if (!ended.revoked)
          log('warn', 'a replaced session could not revoke its refresh token');
      }
      let created;
      try {
        created = await sessions.create(result, request);
      } catch (error) {
        if (!(error instanceof SessionError)) throw error;
        // The realm ended the session while this sign-in was completing, or
        // the store failed: the person starts again.
        log('warn', 'a sign-in started no session', { code: error.code });
        return seeOther(FAILED_SIGN_IN_PATH, [result.clearCookie]);
      }
      return seeOther(result.returnTo, [result.clearCookie, created.cookie]);
    },

    async logout(request) {
      // A sign-out is posted from the portal's own pages: another site cannot
      // sign the developer out.
      if (!isOwnOriginPost(request, settings.publicOrigin)) {
        return plain(403, 'A sign-out is posted from the portal itself.');
      }
      // A store that cannot be read fails the request: clearing the cookie
      // would leave the session, and its refresh token, live.
      const session = await sessions.get(request);
      if (session === undefined) {
        // No session here (it lapsed, or the portal restarted): the realm's
        // sign-in still ends. With no ID token to hint, the realm asks the
        // browser to confirm, then sends it back to the sign-in page.
        const url = await client
          .endSessionUrl({ postLogoutRedirectUri: signedOutUrl })
          .catch(() => undefined);
        if (url === undefined)
          log('warn', "a sign-out could not reach the realm's end-session");
        return seeOther(url ?? SIGNED_OUT_PATH, [sessions.clearCookie()]);
      }
      options.onSessionEnd?.(session.id);
      const result = await sessions.logout(session, {
        postLogoutRedirectUri: signedOutUrl,
      });
      if (!result.revoked)
        log('warn', 'a sign-out could not revoke its refresh token');
      // The end-session URL carries the ID token as `id_token_hint`: it goes
      // to the browser in `Location` alone, as the realm's end-session
      // endpoint needs it, and never in a body.
      return seeOther(result.url ?? SIGNED_OUT_PATH, [result.clearCookie]);
    },

    async accessToken(request) {
      const session = await sessions.get(request);
      if (session === undefined) return undefined;
      try {
        return await sessions.getAccessToken(session);
      } catch (error) {
        // A refused refresh token ends the session: the developer signs in
        // again. A refresh that failed for a reason that may pass is thrown.
        if (
          error instanceof SessionError &&
          (error.code === 'session_ended' || error.code === 'session_not_found')
        ) {
          return undefined;
        }
        throw error;
      }
    },

    async sessionId(request) {
      return (await sessions.get(request))?.id;
    },

    metadata() {
      return client.metadata();
    },

    async checkClientRow() {
      let metadata;
      try {
        metadata = await client.metadata();
      } catch {
        return {
          status: 'unavailable',
          reason: `the discovery document of ${settings.issuer} could not be read, or names another issuer`,
        };
      }
      const missing = ['revocation_endpoint', 'end_session_endpoint'].filter(
        (member) => typeof metadata[member] !== 'string'
      );
      if (missing.length > 0) {
        return {
          status: 'refused',
          reason: `the realm's discovery document names no ${missing.join(' and no ')}: the portal signs out through both`,
        };
      }
      const methods = metadata.token_endpoint_auth_methods_supported;
      if (methods !== undefined && !methods.includes('private_key_jwt')) {
        return {
          status: 'refused',
          reason:
            'the realm does not take private_key_jwt client authentication',
        };
      }
      // A revocation of a token that does not exist answers 200 (RFC 7009
      // §2.2) once the realm has authenticated the client, and nothing else
      // happens: the answer says whether the client assertion is accepted.
      try {
        await client.revoke(randomBytes(32).toString('base64url'), {
          tokenTypeHint: 'refresh_token',
        });
      } catch (error) {
        if (error instanceof TokenError && error.code === 'invalid_client') {
          return {
            status: 'refused',
            reason:
              `the realm refused the client assertion of "${settings.clientId}": its row is missing, ` +
              'is not a private_key_jwt client, or holds no public half of the key in PORTAL_CLIENT_KEY_FILE. ' +
              'Provision it with the migration runner (SYSTEM_CLIENT_REDIRECT_URI with SYSTEM_CLIENT_JWKS or SYSTEM_CLIENT_JWKS_URI)',
          };
        }
        const code = error instanceof TokenError ? error.code : 'network_error';
        return {
          status: 'unavailable',
          reason: `the realm's revocation endpoint answered ${code}`,
        };
      }
      return probeAuthorization(metadata.authorization_endpoint);
    },
  };

  /**
   * Ask the authorization endpoint for a sign-in as a browser with no session
   * would, with `prompt=none`. The realm checks the client, the callback URL,
   * the grant and the response type before it looks for a person, and
   * answers a request it takes with `login_required` on the callback; any
   * other answer is one every sign-in would meet. It parks nothing and
   * issues nothing. The scopes are not checked so: the realm reads them only
   * once a person is signed in.
   */
  async function probeAuthorization(endpoint: string): Promise<ClientRowCheck> {
    const state = randomBytes(16).toString('base64url');
    const url = new URL(endpoint);
    const params: Record<string, string> = {
      response_type: 'code',
      client_id: settings.clientId,
      redirect_uri: callbackUrl,
      scope: PORTAL_SCOPES.join(' '),
      state,
      nonce: randomBytes(16).toString('base64url'),
      code_challenge: randomBytes(32).toString('base64url'),
      code_challenge_method: 'S256',
      prompt: 'none',
    };
    for (const [name, value] of Object.entries(params))
      url.searchParams.set(name, value);
    let answer: Response;
    try {
      answer = await send(url.href, {
        redirect: 'manual',
        headers: { accept: 'text/html' },
      });
    } catch {
      return {
        status: 'unavailable',
        reason: "the realm's authorization endpoint could not be reached",
      };
    }
    await answer.body?.cancel();
    if (answer.status === 429 || answer.status >= 500) {
      return {
        status: 'unavailable',
        reason: `the realm's authorization endpoint answered ${answer.status}`,
      };
    }
    const location =
      answer.status >= 300 && answer.status < 400
        ? answer.headers.get('location')
        : null;
    const back = location === null ? undefined : new URL(location, endpoint);
    const onCallback =
      back !== undefined &&
      `${back.origin}${back.pathname}` === callbackUrl &&
      back.searchParams.get('state') === state;
    const error = onCallback ? back.searchParams.get('error') : null;
    if (error !== null && PROBE_ACCEPTED_ERRORS.includes(error))
      return { status: 'ok' };
    return {
      status: 'refused',
      reason:
        `the realm refused a sign-in request of "${settings.clientId}" for ${callbackUrl}` +
        (onCallback
          ? ` with ${error ?? 'no error'}`
          : ` (it answered ${answer.status})`) +
        ': the row does not list that redirect URI, does not take the authorization code grant, ' +
        'or is not a client a browser signs in to. Provision it with the migration runner ' +
        `(SYSTEM_CLIENT_REDIRECT_URI=${callbackUrl}), or set PORTAL_URL to the origin it lists`,
    };
  }
}

/** The portal's sign-in, read once from the environment: `undefined` when it is not set up. */
let configured: { readonly auth: PortalAuth | undefined } | undefined;

/**
 * The portal's sign-in, as the environment configures it (`settings.ts`), made
 * on first use and kept for the process: `undefined` when sign-in is not set
 * up. Server-only: the server routes, the server functions and `node-entry.ts`
 * share it.
 *
 * @throws Error naming the problem of an invalid setting, never a value of a secret.
 */
export function portalAuth(): PortalAuth | undefined {
  if (configured === undefined) {
    const settings = readPortalSettings(rawPortalSettings(), (path) =>
      readFileSync(path, 'utf8')
    );
    configured = {
      auth:
        settings === undefined
          ? undefined
          : createPortalAuth({
              settings,
              fetch: withForwardedFor(),
              // A session's flow test run ends with it (#715).
              onSessionEnd: (sessionId) => flowTestRuns.drop(sessionId),
            }),
    };
  }
  return configured.auth;
}
