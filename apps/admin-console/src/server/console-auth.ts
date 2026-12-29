import {
  ADMIN_AUDIENCE,
  ADMIN_SCOPES,
  type AdminClient,
  createAdminClient,
  type DpopKey as AdminDpopKey,
  importDpopKey,
} from '@qauth-labs/admin';
import {
  createClient,
  createMemorySessionStore,
  createSessionManager,
  type FetchLike,
  LoginError,
  type QAuthClient,
  type Session,
  SessionError,
  type SessionManager,
  type SessionStore,
} from '@qauth-labs/node';

import { arrivalCookie } from './arrival';
import { csrfValue } from './csrf';
import { withVisitorAddress } from './forwarded-address';
import type { LogFields, Logger } from './log';
import type { ConsoleSettings } from './settings';

/**
 * THE CONSOLE'S SIGN-IN AND SESSIONS (#677, ADR-019 Decision 3, ADR-020 §1).
 *
 * The console is a backend-for-frontend: a client of its realm that signs
 * the admin in through `/oauth/authorize` with `@qauth-labs/node` (the
 * realm's ceremony asks for the passkey an admin token needs), redeems the
 * code as a `private_key_jwt` client, and keeps every token in its own
 * session store. The browser holds the session cookie alone: a random
 * 256-bit id, `HttpOnly`, `SameSite=Lax`, `__Host-` over https.
 *
 * The tokens are bound to a DPoP key the SDK makes for each sign-in and
 * keeps beside them in the store (RFC 9449). Each admin API call goes
 * through `@qauth-labs/admin` with that key: the session's token, a fresh
 * proof for the call, and the approvals, ETags and problem answers the
 * client reads. No call leaves without a proof (the admin SDK makes one for
 * every request, and the admin API refuses one without).
 *
 * This module answers the sign-in routes (`/auth/login`, `/auth/callback`,
 * `/auth/logout`, which `handler.ts` routes to it) and finds the signed-in
 * admin of a request.
 */

/** Where the realm sends the browser back with the code. */
export const CALLBACK_PATH = '/auth/callback';

/** Where a sign-in starts. `?fresh` asks the realm to sign the admin in again, whatever its session. */
export const LOGIN_PATH = '/auth/login';

/** Where the sign-out form posts. */
export const LOGOUT_PATH = '/auth/logout';
/**
 * Where the realm posts a logout token when a session it signed in ends elsewhere: the client's
 * `backchannel_logout_uri` (OpenID Connect Back-Channel Logout 1.0 §2.5).
 */
export const BACKCHANNEL_LOGOUT_PATH = '/auth/backchannel-logout';

/** The page a failed sign-in and a sign-out lead to. */
export const SIGNED_OUT_PATH = '/signed-out';

/** The signed-out page, saying the sign-in did not finish. */
export const FAILED_SIGN_IN_PATH = `${SIGNED_OUT_PATH}?failed=true`;

/**
 * How long a console session lives from its sign-in: a working day. The
 * access token itself lives minutes and is refreshed while the session does.
 */
export const SESSION_TTL_SECONDS = 8 * 3600;

/** The scopes the console asks for: OpenID Connect and the three admin scopes (ADR-019 Decision 7). */
export const CONSOLE_SCOPES: readonly string[] = ['openid', ...ADMIN_SCOPES];

/** The DPoP keys of the sessions this process served lately, so a call does not import one again. */
const KEY_CACHE_SIZE = 500;

/** The signed-in admin of one request. */
export interface SignedInAdmin {
  readonly session: Session;
  /** The admin API, as this admin: the session's token, a proof of its key on each call. */
  readonly admin: AdminClient;
  /** The check value of this session's posts (`csrf.ts`). */
  readonly csrf: string;
  /** What the console calls the admin: a name from the ID token, else `null`. */
  readonly displayName: string | null;
  /**
   * The grant types the console's realm advertises (`grant_types_supported` of its discovery
   * document, which the sign-in reads and caches), or `null` when it lists none or cannot be read.
   * A screen offers a grant the deployment switches off only when it is listed (#701).
   */
  readonly grantTypesSupported: () => Promise<readonly string[] | null>;
}

export interface ConsoleAuth {
  readonly settings: ConsoleSettings;
  /** `GET /auth/login`: the redirect to the realm's authorization endpoint, with the login cookie. */
  login(request: Request): Promise<Response>;
  /** `GET /auth/callback`: the code redeemed, the session started, the browser sent on. */
  callback(request: Request): Promise<Response>;
  /** `POST /auth/logout`: the refresh token revoked, the session dropped, the browser sent to the realm's end-session endpoint. */
  logout(signedIn: SignedInAdmin): Promise<Response>;
  /**
   * `POST /auth/backchannel-logout`: the session the realm's logout token names, dropped. The
   * token is the only credential: its signature, issuer, audience and age are checked first.
   */
  backchannelLogout(request: Request): Promise<Response>;
  /** The signed-in admin the request's session cookie names, or `undefined`. */
  signedIn(request: Request): Promise<SignedInAdmin | undefined>;
}

export interface ConsoleAuthOptions {
  readonly settings: ConsoleSettings;
  /** What both SDKs send requests with; the platform's by default. */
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
function plainFields(
  fields: Readonly<Record<string, unknown>> | undefined
): LogFields {
  const plain: Record<string, string | number | boolean> = {};
  for (const [name, value] of Object.entries(fields ?? {})) {
    if (
      typeof value === 'string' ||
      typeof value === 'number' ||
      typeof value === 'boolean'
    ) {
      plain[name] = value;
    }
  }
  return plain;
}

/** The name the ID token gives the admin, if any. */
function displayNameOf(
  claims: Readonly<Record<string, unknown>> | undefined
): string | null {
  for (const claim of ['name', 'preferred_username', 'email']) {
    const value = claims?.[claim];
    if (typeof value === 'string' && value.trim() !== '')
      return value.trim().slice(0, 200);
  }
  return null;
}

/** The grant types `client`'s realm advertises, or `null` when it lists none or cannot be read. */
async function grantTypesOf(
  client: QAuthClient
): Promise<readonly string[] | null> {
  try {
    const listed = (await client.metadata())['grant_types_supported'];
    if (!Array.isArray(listed)) return null;
    return listed.filter((entry): entry is string => typeof entry === 'string');
  } catch {
    return null;
  }
}

/** The console's sign-in and sessions, as `options` configure them. */
export function createConsoleAuth(options: ConsoleAuthOptions): ConsoleAuth {
  const { settings, log } = options;
  const secure = new URL(settings.publicOrigin).protocol === 'https:';
  const store = options.store ?? createMemorySessionStore();
  const send = withVisitorAddress(
    options.fetch ?? ((input, init) => globalThis.fetch(input, init))
  );

  const client: QAuthClient = createClient({
    issuer: settings.issuer,
    clientId: settings.clientId,
    redirectUri: `${settings.publicOrigin}${CALLBACK_PATH}`,
    scopes: CONSOLE_SCOPES,
    clientAuthentication: {
      method: 'private_key_jwt',
      privateKey: settings.clientKey,
    },
    dpop: true,
    cookie: { secure },
    fetch: send,
  });

  const sessions: SessionManager = createSessionManager({
    client,
    store,
    cookie: { secure },
    ttlSeconds: SESSION_TTL_SECONDS,
    fetch: send,
    logger: {
      warn: (message, fields) => log('warn', message, plainFields(fields)),
    },
  });

  const keys = new Map<string, Promise<AdminDpopKey | undefined>>();

  /** The DPoP key of `sessionId`, as the admin SDK takes it, imported once. */
  function dpopKeyOf(sessionId: string): Promise<AdminDpopKey | undefined> {
    const known = keys.get(sessionId);
    if (known !== undefined) return known;
    const key = (async () => {
      const record = await store.get(sessionId);
      if (record?.dpop === undefined) return undefined;
      return importDpopKey(record.dpop.privateJwk, record.dpop.algorithm);
    })();
    // A failed import is not kept: the next request tries again.
    key.catch(() => keys.delete(sessionId));
    keys.set(sessionId, key);
    if (keys.size > KEY_CACHE_SIZE) {
      const oldest = keys.keys().next().value;
      if (oldest !== undefined) keys.delete(oldest);
    }
    return key;
  }

  return {
    settings,

    async login(request) {
      const url = new URL(request.url);
      const fresh = url.searchParams.has('fresh');
      try {
        // `returnTo` comes from the query; the SDK takes a path of this site only.
        const { response } = await client.login.start(request, {
          resource: ADMIN_AUDIENCE,
          // A security operation needs a sign-in of the last five minutes
          // (ADR-019 Decision 7): `fresh` makes the realm ask for the passkey again.
          ...(fresh ? { maxAge: 0 } : {}),
        });
        return response;
      } catch (error) {
        if (!(error instanceof LoginError)) throw error;
        log('warn', 'a sign-in could not start', {
          code: error.code,
          status: error.status,
        });
        return seeOther(FAILED_SIGN_IN_PATH, []);
      }
    },

    async callback(request) {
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
      return seeOther(result.returnTo, [
        result.clearCookie,
        created.cookie,
        arrivalCookie(secure),
      ]);
    },

    async logout(signedIn) {
      keys.delete(signedIn.session.id);
      const result = await sessions.logout(signedIn.session, {
        postLogoutRedirectUri: `${settings.publicOrigin}${SIGNED_OUT_PATH}`,
      });
      if (!result.revoked)
        log('warn', 'a sign-out could not revoke its refresh token', {});
      return seeOther(result.url ?? SIGNED_OUT_PATH, [result.clearCookie]);
    },

    backchannelLogout: (request) => sessions.backchannelLogout(request),

    async signedIn(request) {
      const session = await sessions.get(request);
      if (session === undefined) return undefined;
      const dpopKey = await dpopKeyOf(session.id);
      // The client binds every sign-in's tokens to a key (`dpop: true`), so
      // a session without one is not the console's: treat it as none.
      if (dpopKey === undefined) return undefined;
      const admin = createAdminClient({
        baseUrl: settings.adminApiUrl,
        auth: {
          method: 'access_token',
          accessToken: () => session.getAccessToken(),
        },
        dpopKey,
        ...(options.fetch === undefined ? {} : { fetch: options.fetch }),
      });
      return {
        session,
        admin,
        csrf: csrfValue(settings.sessionSecret, session.id),
        displayName: displayNameOf(
          session.claims as Readonly<Record<string, unknown>> | undefined
        ),
        grantTypesSupported: () => grantTypesOf(client),
      };
    },
  };
}
