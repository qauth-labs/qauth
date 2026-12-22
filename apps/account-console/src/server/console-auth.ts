import {
  createClient,
  createMemorySessionStore,
  createSessionManager,
  type FetchLike,
  LoginError,
  type QAuthClient,
  type Session,
  type SessionManager,
  type SessionStore,
} from '@qauth-labs/node';

import { csrfValue } from './csrf';
import type { LogFields, Logger } from './log';
import type { ConsoleSettings } from './settings';

/**
 * THE CONSOLE'S SIGN-IN AND SESSIONS (#684, ADR-019 Decision 3, ADR-020 §1).
 *
 * The console is a backend-for-frontend: a client of the realm it serves,
 * with the `web_redirect` first-party profile, that signs the person in
 * through `/oauth/authorize` with `@qauth-labs/node` (PKCE, `state` and
 * `nonce`), redeems the code as a `private_key_jwt` client, and keeps every
 * token in its own session store. The browser holds the session cookie alone:
 * a random 256-bit id, `HttpOnly`, `SameSite=Lax`, `__Host-` over https. No
 * token and no API client reaches the browser: the account API is called by
 * the server (`account-api.ts`), with the session's token.
 *
 * This module answers the sign-in routes (`/auth/login`, `/auth/callback`,
 * `/auth/logout`, which `handler.ts` routes to it) and finds the signed-in
 * person of a request.
 */

/** Where the realm sends the browser back with the code. */
export const CALLBACK_PATH = '/auth/callback';

/**
 * Where a sign-in starts. `?maxAge=<seconds>` asks the realm for a sign-in
 * that recent (OpenID Connect's `max_age`): the answer to the account API's
 * fresh-authentication challenge (ACC-02, `account-actions.ts`).
 * `?action=setup_passkey` asks the realm for a passkey set-up (#686).
 */
export const LOGIN_PATH = '/auth/login';

/**
 * The set-up a sign-in may ask the realm for (#686, ADR-020 §1): the
 * authorization request's `qauth_action=setup_passkey`. The realm signs the
 * person in afresh with the account's strongest factor, whatever session the
 * browser has, then its own pages ask for a passkey, created on the realm's
 * origin, and show the first recovery codes when the passkey is the account's
 * first factor beyond its password; the code comes back as any sign-in's
 * (`docs/integrate/account-api-backend`, "Adding a passkey").
 */
export const SETUP_PASSKEY_ACTION = 'setup_passkey';

/** Where the sign-out form posts. */
export const LOGOUT_PATH = '/auth/logout';

/** The page a failed sign-in and a sign-out lead to. */
export const SIGNED_OUT_PATH = '/signed-out';

/** The signed-out page, saying the sign-in did not finish. */
export const FAILED_SIGN_IN_PATH = `${SIGNED_OUT_PATH}?failed=true`;

/** The signed-out page, saying the account was deleted (#692). */
export const DELETED_ACCOUNT_PATH = `${SIGNED_OUT_PATH}?deleted=true`;

/**
 * How long a console session lives from its sign-in: a working day. The
 * access token itself lives minutes and is refreshed while the session does.
 */
export const SESSION_TTL_SECONDS = 8 * 3600;

/** The account API's audience: the RFC 8707 resource the console asks for (#1323 raised it). */
export const ACCOUNT_AUDIENCE = 'urn:qauth:aud:account:v1-rc.1';

/**
 * The scopes the console asks for: OpenID Connect, and the account API's
 * read and write scopes. Its client must hold them, and the account audience
 * (`docs/integrate/account-api-backend`); the migration runner provisions it so.
 */
export const CONSOLE_SCOPES: readonly string[] = [
  'openid',
  'qauth:account:read',
  'qauth:account:write',
];

/** The largest `max_age` a sign-in takes from the query: the account API asks for 300 or 0. */
export const MAX_SIGN_IN_AGE_SECONDS = 86_400;

/** The signed-in person of one request. */
export interface SignedInPerson {
  readonly session: Session;
  /** The check value of this session's posts (`csrf.ts`). */
  readonly csrf: string;
  /** What the console calls the person: a name from the ID token, else `null`. */
  readonly displayName: string | null;
}

export interface ConsoleAuth {
  readonly settings: ConsoleSettings;
  /** `GET /auth/login`: the redirect to the realm's authorization endpoint, with the login cookie. */
  login(request: Request): Promise<Response>;
  /**
   * `GET /auth/callback`: the code redeemed, the session started, the browser
   * sent on. A session the browser had is replaced, and `replaced` told its id
   * and the new one's.
   */
  callback(
    request: Request,
    replaced?: (previousSession: string, nextSession: string) => void
  ): Promise<Response>;
  /** `POST /auth/logout`: the refresh token revoked, the session dropped, the browser sent to the realm's end-session endpoint. */
  logout(signedIn: SignedInPerson): Promise<Response>;
  /**
   * End the console's own session of a person whose account is gone (#692),
   * and answer the `Set-Cookie` value that removes its cookie. The browser is
   * not sent to the realm's end-session endpoint: the realm ended its session
   * with the account.
   */
  forget(signedIn: SignedInPerson): Promise<string>;
  /** The signed-in person the request's session cookie names, or `undefined`. */
  signedIn(request: Request): Promise<SignedInPerson | undefined>;
}

export interface ConsoleAuthOptions {
  readonly settings: ConsoleSettings;
  /** What the SDK sends requests with; the platform's by default. */
  readonly fetch?: FetchLike;
  /** Where sessions live; this process's memory by default. */
  readonly store?: SessionStore;
  readonly log: Logger;
}

/** A `303` to `location`, with the `Set-Cookie` values given and no caching. */
function seeOther(location: string, cookies: readonly string[] = []): Response {
  const headers = new Headers({ location, 'cache-control': 'no-store' });
  for (const cookie of cookies) headers.append('set-cookie', cookie);
  return new Response(null, { status: 303, headers });
}

/** The SDK's log fields the console's log takes: strings, numbers and booleans. */
function plainFields(fields: Readonly<Record<string, unknown>> | undefined): LogFields {
  const plain: Record<string, string | number | boolean> = {};
  for (const [name, value] of Object.entries(fields ?? {})) {
    if (typeof value === 'string' || typeof value === 'number' || typeof value === 'boolean') {
      plain[name] = value;
    }
  }
  return plain;
}

/** The name the ID token gives the person, if any. */
function displayNameOf(claims: Readonly<Record<string, unknown>> | undefined): string | null {
  for (const claim of ['name', 'preferred_username', 'email']) {
    const value = claims?.[claim];
    if (typeof value === 'string' && value.trim() !== '') return value.trim().slice(0, 200);
  }
  return null;
}

/** Whether `?action=` asks for the realm's passkey set-up: any other value is ignored. */
export function asksPasskeySetUp(url: URL): boolean {
  return url.searchParams.get('action') === SETUP_PASSKEY_ACTION;
}

/**
 * The `max_age` of `?maxAge=`, or `undefined` when the query has none or one
 * that is no whole number of seconds up to {@link MAX_SIGN_IN_AGE_SECONDS}:
 * such a sign-in starts without one.
 */
export function maxAgeOf(url: URL): number | undefined {
  const value = url.searchParams.get('maxAge');
  if (value === null || !/^(?:0|[1-9]\d{0,5})$/.test(value)) return undefined;
  const seconds = Number(value);
  return seconds <= MAX_SIGN_IN_AGE_SECONDS ? seconds : undefined;
}

/** The console's sign-in and sessions, as `options` configure them. */
export function createConsoleAuth(options: ConsoleAuthOptions): ConsoleAuth {
  const { settings, log } = options;
  const secure = new URL(settings.publicOrigin).protocol === 'https:';
  const store = options.store ?? createMemorySessionStore();

  const client: QAuthClient = createClient({
    issuer: settings.issuer,
    clientId: settings.clientId,
    redirectUri: `${settings.publicOrigin}${CALLBACK_PATH}`,
    scopes: CONSOLE_SCOPES,
    clientAuthentication: { method: 'private_key_jwt', privateKey: settings.clientKey },
    cookie: { secure },
    ...(options.fetch === undefined ? {} : { fetch: options.fetch }),
  });

  const sessions: SessionManager = createSessionManager({
    client,
    store,
    cookie: { secure },
    ttlSeconds: SESSION_TTL_SECONDS,
    ...(options.fetch === undefined ? {} : { fetch: options.fetch }),
    logger: { warn: (message, fields) => log('warn', message, plainFields(fields)) },
  });

  return {
    settings,

    async login(request) {
      const url = new URL(request.url);
      const maxAge = maxAgeOf(url);
      try {
        // `returnTo` comes from the query; the SDK takes a path of this site only.
        const started = await client.login.start(request, {
          resource: ACCOUNT_AUDIENCE,
          ...(maxAge === undefined ? {} : { maxAge }),
        });
        if (!asksPasskeySetUp(url)) return started.response;
        // The SDK names no QAuth set-up: the request it built, with the
        // parameter added, and the same login cookie.
        const authorization = new URL(started.url);
        authorization.searchParams.set('qauth_action', SETUP_PASSKEY_ACTION);
        return new Response(null, {
          status: 302,
          headers: {
            location: authorization.href,
            'set-cookie': started.cookie,
            'cache-control': 'no-store',
          },
        });
      } catch (error) {
        if (!(error instanceof LoginError)) throw error;
        log('warn', 'a sign-in could not start', { code: error.code, status: error.status });
        return seeOther(FAILED_SIGN_IN_PATH, []);
      }
    },

    async callback(request, replaced) {
      let result;
      try {
        result = await client.login.callback(request);
      } catch (error) {
        if (!(error instanceof LoginError)) throw error;
        // The code, the state and the tokens stay out of the log: the code
        // names why, and the error carries none of them.
        log('warn', 'a sign-in was refused', { code: error.code, status: error.status });
        return seeOther(FAILED_SIGN_IN_PATH, [client.login.clearCookie()]);
      }
      // A sign-in the browser makes while signed in (the answer to a
      // fresh-authentication challenge) replaces its session: the old one's
      // refresh token is revoked, not left live with no session to use it.
      const previous = await sessions.get(request).catch(() => undefined);
      if (previous !== undefined) {
        const ended = await sessions.logout(previous).catch(() => ({ revoked: false }));
        if (!ended.revoked)
          log('warn', 'a replaced session could not revoke its refresh token', {});
      }
      const { session, cookie } = await sessions.create(result, request);
      // What the old session kept (an action waiting for this sign-in) is the new one's.
      if (previous !== undefined) replaced?.(previous.id, session.id);
      return seeOther(result.returnTo, [result.clearCookie, cookie]);
    },

    async logout(signedIn) {
      const result = await sessions.logout(signedIn.session, {
        postLogoutRedirectUri: `${settings.publicOrigin}${SIGNED_OUT_PATH}`,
      });
      if (!result.revoked) log('warn', 'a sign-out could not revoke its refresh token', {});
      return seeOther(result.url ?? SIGNED_OUT_PATH, [result.clearCookie]);
    },

    async forget(signedIn) {
      try {
        return (await sessions.logout(signedIn.session)).clearCookie;
      } catch (error) {
        // The account is gone whatever becomes of the console's session: the
        // browser still loses its cookie, and the session's token is dead.
        log('warn', 'the session of a deleted account could not be dropped', {
          error: error instanceof Error ? error.name : 'a non-error value',
        });
        return sessions.clearCookie();
      }
    },

    async signedIn(request) {
      const session = await sessions.get(request);
      if (session === undefined) return undefined;
      return {
        session,
        csrf: csrfValue(settings.sessionSecret, session.id),
        displayName: displayNameOf(session.claims as Readonly<Record<string, unknown>> | undefined),
      };
    },
  };
}
