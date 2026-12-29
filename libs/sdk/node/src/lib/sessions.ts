import type {
  Logger,
  LoginCallbackResult,
  QAuthClient,
  TokenExchangeRequest,
  TokenExchangeResult,
  TokenSet,
} from './client.js';
import {
  clearLoginCookie,
  isCookieName,
  type LoginCookie,
  readCookie,
  serializeLoginCookie,
} from './cookie.js';
import { asksForNonce, DpopNonces, dpopProof } from './dpop.js';
import { base64urlEncode, randomToken, sha256 } from './encoding.js';
import {
  ConfigurationError,
  LoginError,
  LogoutTokenError,
  SessionError,
  TokenError,
} from './errors.js';
import { boundedText, type FetchLike, isPlainLoopback } from './http.js';
import type { IdTokenClaims } from './id-token.js';
import type { LogoutTokenClaims } from './logout-token.js';
import {
  asSessionRecord,
  createMemorySessionStore,
  MAX_SID_LENGTH,
  SESSION_RECORD_FORMAT,
  type SessionRecord,
  type SessionStore,
  type SessionTokens,
} from './session-store.js';

/**
 * `createSessionManager` (#676): the app's own server-side sessions, for a
 * server-side app or a BFF. The browser holds an opaque id in a `__Host-`
 * cookie; the tokens stay in the store. A session gives a fresh access token,
 * refreshed once at a time however many requests ask, signs out with
 * revocation and RP-initiated logout, and ends when the authorization server
 * sends a back-channel logout token for its `sid`.
 *
 * An Authority Tree is not a session here: signing out ends the app session
 * and the user's refresh token family, never a tree (ADR-019 Decision 4).
 */

/** The configuration of {@link createSessionManager}. */
export interface SessionManagerOptions {
  /** The client of the issuer the sessions sign in with. */
  readonly client: QAuthClient;
  /** Where sessions live. Default: this process's memory, which fits a single instance only. */
  readonly store?: SessionStore;
  /** The session cookie. `secure` defaults to true; the name to `__Host-qauth-session`, or `qauth-session` when not secure. */
  readonly cookie?: { readonly name?: string; readonly secure?: boolean };
  /** How long a session lives from its sign-in, in seconds, whatever its tokens do: 300 to 2 592 000, default 86 400. */
  readonly ttlSeconds?: number;
  /** How long before its expiry an access token is refreshed, in seconds: 0 to 600, default 60. */
  readonly refreshSkewSeconds?: number;
  /**
   * How long a refresh holds the session's lock in the store, in seconds, and
   * how long another request waits for it: 5 to 300. It must outlast the
   * longest refresh, three of the client's `httpTimeoutMs` (discovery and up
   * to two token requests, with a DPoP nonce) and a second for the store, or
   * another instance could send the same refresh token while the first is
   * still out. A shorter one is refused. Default: 60, or that least time when
   * it is longer.
   */
  readonly refreshLockSeconds?: number;
  /** The `fetch` that `session.fetch` calls. Default: the platform's. */
  readonly fetch?: FetchLike;
  /** `warn(message, fields)` when a session ends or a revocation fails; the fields never hold a token. */
  readonly logger?: Logger;
}

/** One app session. Its tokens are not on it: ask for them. */
export interface Session {
  /** The session's id, the value of the session cookie. */
  readonly id: string;
  /** The user, the ID token's `sub`. */
  readonly sub?: string;
  /** The authorization server's session id (`sid`). */
  readonly sid?: string;
  /** The verified ID token claims of the sign-in. */
  readonly claims?: IdTokenClaims;
  /** The scopes the access token holds, as the server last said. */
  readonly scope?: string;
  /** When the session started, in Unix seconds. */
  readonly createdAt: number;
  /** When it ends, in Unix seconds. */
  readonly expiresAt: number;
  /** Whether its tokens are bound to a DPoP key, so only `session.fetch` can present them. */
  readonly dpopBound: boolean;
  /** A fresh access token: the manager's `getAccessToken` for this session. */
  getAccessToken(): Promise<string>;
  /**
   * Call a resource server with the session's access token: `Bearer`, or
   * `DPoP` with a proof for the request, retried once with the server's nonce
   * when it asks for one (RFC 9449 §9) and the body can be sent again. Only to
   * an `https` URL, or `http` on localhost, and redirects are not followed
   * unless `init.redirect` says so. The token goes wherever the URL points:
   * build it from your own configuration, never from a request.
   * `options.accessToken` presents another token of the session in its place,
   * such as one {@link SessionManager.exchangeToken} returned, which is bound
   * to the same DPoP key.
   */
  fetch(
    input: string | URL,
    init?: RequestInit,
    options?: SessionFetchOptions
  ): Promise<Response>;
}

/** Options of {@link Session.fetch}. */
export interface SessionFetchOptions {
  /**
   * The token to present instead of the session's access token: one obtained
   * for this session, such as an exchanged token. It is not refreshed.
   */
  readonly accessToken?: string;
}

/** What {@link SessionManager.create} returns. */
export interface SessionStartResult {
  readonly session: Session;
  /** The `Set-Cookie` value of the session cookie, to set on the response. */
  readonly cookie: string;
}

/** Options of {@link SessionManager.logout}. */
export interface LogoutOptions {
  /** Where the authorization server sends the browser after the logout: a URI registered for the client. */
  readonly postLogoutRedirectUri?: string;
  /** An opaque value it hands back on that redirect. */
  readonly state?: string;
}

/** What {@link SessionManager.logout} returns. */
export interface LogoutResult {
  /**
   * The RP-initiated logout URL, with `id_token_hint`, `client_id`,
   * `post_logout_redirect_uri` and `state`; `undefined` when the server
   * publishes no `end_session_endpoint`.
   */
  readonly url?: string;
  /** Whether the server accepted the revocation of the session's refresh token. The session is dropped either way. */
  readonly revoked: boolean;
  /** The `Set-Cookie` value that removes the session cookie. */
  readonly clearCookie: string;
  /** A `302` to {@link url}, or to `/` without one, that removes the session cookie. */
  redirect(): Response;
}

/** The session layer of one client. */
export interface SessionManager {
  /** The session cookie's name. */
  readonly cookieName: string;
  /**
   * Start the app session of a finished sign-in, under a new random id. The
   * session the request's cookie names, if any, is dropped, so a session id
   * from before the sign-in never survives it. A sign-in whose `sid` ended
   * after its tokens were issued starts none (`SessionError`
   * `session_ended`): sign the user in again.
   */
  create(
    login: LoginCallbackResult,
    request?: Request
  ): Promise<SessionStartResult>;
  /** The live session the request's cookie names, or `undefined`. */
  get(request: Request): Promise<Session | undefined>;
  /** The live session of `id`, or `undefined`. */
  load(id: string): Promise<Session | undefined>;
  /**
   * The session's access token, refreshed when it is within
   * `refreshSkewSeconds` of its expiry. One refresh at a time per session: in
   * this process, every caller waits for the same one; across instances, the
   * store's lock lets one through and the rest read its result. A refused
   * refresh token ends the session (`SessionError` `session_ended`).
   */
  getAccessToken(session: Session | string): Promise<string>;
  /**
   * Sign out: revoke the refresh token (the access token when there is
   * none), authenticated as the client, build the RP-initiated logout URL,
   * and drop the session.
   */
  logout(
    session: Session | string,
    options?: LogoutOptions
  ): Promise<LogoutResult>;
  /** Verify a back-channel logout token: the client's `verifyLogoutToken`. */
  verifyLogoutToken(token: string): Promise<LogoutTokenClaims>;
  /**
   * End every session of the authorization server's session `sid`: how many
   * ended. `endedAt`, in Unix seconds, is when it ended, by default now: pass
   * the `iat` of the logout token, whose clock is the server's.
   */
  endSessionBySid(sid: string, endedAt?: number): Promise<number>;
  /**
   * The back-channel logout URI (openid-connect-backchannel-1_0@live §2.5 to
   * §2.8): a POST with a `logout_token`, verified, and the sessions of its
   * `sid` ended. `200` when they did; `400` for a token that fails a check or
   * names no `sid`; `503` when the issuer's keys cannot be read or the store
   * fails, so the server tries again.
   */
  backchannelLogout(request: Request): Promise<Response>;
  /**
   * An RFC 8693 token exchange for the session: its fresh access token is
   * the subject token unless one is given, and its DPoP key signs the proof.
   */
  exchangeToken(
    session: Session | string,
    request?: Partial<TokenExchangeRequest>
  ): Promise<TokenExchangeResult>;
  /** A `Set-Cookie` value that removes the session cookie. */
  clearCookie(): string;
}

/** A session id: 32 random bytes, base64url. */
const SESSION_ID = /^[A-Za-z0-9_-]{43}$/;

/** How often a request waiting for another instance's refresh reads the store again, in milliseconds. */
const LOCK_POLL_MS = 50;

/** The calls one refresh can make, each bounded by the client's `httpTimeoutMs`: discovery, the token request, and its retry with a DPoP nonce. */
const REFRESH_CALLS = 3;

/** The time a refresh's lock leaves for the store's reads and writes around those calls, in milliseconds. */
const REFRESH_STORE_MS = 1000;

/**
 * How long an ended `sid` is remembered, in seconds: longer than any sign-in
 * takes from its tokens to its session.
 */
const ENDED_SID_SECONDS = 600;

/** The largest back-channel logout request body read, in bytes. */
const MAX_LOGOUT_REQUEST_BYTES = 64 * 1024;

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

const nowSeconds = () => Math.floor(Date.now() / 1000);

const sleep = (ms: number) =>
  new Promise<void>((resolve) => setTimeout(resolve, ms));

/** Whether a request body can be sent a second time. */
function isReplayable(body: RequestInit['body']): boolean {
  return (
    body === undefined ||
    body === null ||
    typeof body === 'string' ||
    body instanceof URLSearchParams ||
    body instanceof ArrayBuffer ||
    ArrayBuffer.isView(body) ||
    body instanceof Blob ||
    body instanceof FormData
  );
}

/** A plain response with `Cache-Control: no-store`, and `{ "error": error }` when given. */
function plainResponse(status: number, error?: string): Response {
  if (error === undefined) {
    return new Response(null, {
      status,
      headers: { 'cache-control': 'no-store' },
    });
  }
  return new Response(JSON.stringify({ error }), {
    status,
    headers: {
      'cache-control': 'no-store',
      'content-type': 'application/json',
    },
  });
}

/** The session tokens of a login's token set. */
function tokensOf(tokens: TokenSet): SessionTokens {
  return {
    accessToken: tokens.accessToken,
    tokenType: tokens.tokenType,
    ...(tokens.expiresAt === undefined ? {} : { expiresAt: tokens.expiresAt }),
    ...(tokens.refreshToken === undefined
      ? {}
      : { refreshToken: tokens.refreshToken }),
    ...(tokens.idToken === undefined ? {} : { idToken: tokens.idToken }),
    ...(tokens.scope === undefined ? {} : { scope: tokens.scope }),
  };
}

/** Create the session layer of `options.client`. Throws a {@link ConfigurationError} for a configuration that cannot work. */
export function createSessionManager(
  options: SessionManagerOptions
): SessionManager {
  if (
    typeof options !== 'object' ||
    options === null ||
    typeof options.client !== 'object' ||
    options.client === null ||
    !Number.isFinite(options.client.httpTimeoutMs) ||
    options.client.httpTimeoutMs <= 0
  ) {
    throw new ConfigurationError(
      'invalid_config',
      'createSessionManager needs a client'
    );
  }
  const { client, logger } = options;
  const given = options.store ?? createMemorySessionStore();
  /**
   * A call of the store, with its own error left out: a client such as
   * ioredis puts the refused command on its error, and so the session's
   * tokens and its DPoP key.
   */
  const guarded =
    <Args extends unknown[], Result>(
      operation: string,
      call: (...args: Args) => Promise<Result> | Result
    ) =>
    async (...args: Args): Promise<Result> => {
      try {
        return await call(...args);
      } catch {
        logger?.warn('qauth session store failed', { operation });
        throw new SessionError('store_unavailable');
      }
    };
  const store: SessionStore = {
    get: guarded('get', (id: string) => given.get(id)),
    set: guarded('set', (id: string, record: SessionRecord, seconds: number) =>
      given.set(id, record, seconds)
    ),
    replace: guarded(
      'replace',
      (id: string, record: SessionRecord, seconds: number) =>
        given.replace(id, record, seconds)
    ),
    delete: guarded('delete', (id: string) => given.delete(id)),
    findBySid: guarded('findBySid', (sid: string) => given.findBySid(sid)),
    lock: guarded('lock', (id: string, ms: number) => given.lock(id, ms)),
    unlock: guarded('unlock', (id: string, token: string) =>
      given.unlock(id, token)
    ),
    ...(given.markEnded === undefined || given.endedAt === undefined
      ? {}
      : {
          markEnded: guarded(
            'markEnded',
            (key: string, at: number, seconds: number) =>
              given.markEnded?.(key, at, seconds)
          ),
          endedAt: guarded('endedAt', (key: string) => given.endedAt?.(key)),
        }),
  };
  const ttl = bounded(options.ttlSeconds, 'ttlSeconds', 300, 2_592_000, 86_400);
  const skew = bounded(
    options.refreshSkewSeconds,
    'refreshSkewSeconds',
    0,
    600,
    60
  );
  // The lock outlasts the longest refresh: one that lapsed while the token
  // request was still out would let another instance send the same refresh
  // token, a replay that revokes the whole family.
  const refreshMs = REFRESH_CALLS * client.httpTimeoutMs + REFRESH_STORE_MS;
  const leastLock = Math.ceil(refreshMs / 1000);
  const lockSeconds = bounded(
    options.refreshLockSeconds,
    'refreshLockSeconds',
    5,
    300,
    Math.max(60, leastLock)
  );
  if (options.refreshLockSeconds !== undefined && lockSeconds < leastLock) {
    throw new ConfigurationError(
      'invalid_config',
      `refreshLockSeconds must outlast a refresh: at least ${leastLock} with httpTimeoutMs ${client.httpTimeoutMs}`
    );
  }
  const lockMs = lockSeconds * 1000;

  const secure = options.cookie?.secure ?? true;
  const cookieName =
    options.cookie?.name ?? (secure ? '__Host-qauth-session' : 'qauth-session');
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
  if (cookieName === client.login.cookieName) {
    throw new ConfigurationError(
      'invalid_config',
      'the session and login cookies need two names'
    );
  }
  const cookie: LoginCookie = { name: cookieName, secure };
  const fetchImpl: FetchLike =
    options.fetch ?? ((input, init) => globalThis.fetch(input, init));
  const nonces = new DpopNonces();
  /** The refresh each session has under way in this process. */
  const inFlight = new Map<string, Promise<SessionRecord>>();

  const idOf = (session: Session | string): string =>
    typeof session === 'string' ? session : session.id;

  /** The session id the request's cookie carries, when it is well-formed. */
  const idFromRequest = (request: Request): string | undefined => {
    const id = readCookie(request.headers.get('cookie'), cookie.name);
    return id !== undefined && SESSION_ID.test(id) ? id : undefined;
  };

  /**
   * The live record of `id`, when it is a session of this issuer and client;
   * an expired one is removed. Another app's record in a shared store is not
   * this manager's session, and is left alone.
   */
  async function read(id: string): Promise<SessionRecord | undefined> {
    if (!SESSION_ID.test(id)) return undefined;
    const record = asSessionRecord(await store.get(id));
    if (
      record === undefined ||
      record.issuer !== client.issuer ||
      record.clientId !== client.clientId
    ) {
      return undefined;
    }
    if (record.expiresAt <= nowSeconds()) {
      await store.delete(id);
      return undefined;
    }
    return record;
  }

  /** The seconds the record has left: the store keeps it no longer. */
  const remaining = (record: SessionRecord) =>
    Math.max(1, record.expiresAt - nowSeconds());

  /** Whether the record's access token is good for longer than the skew; one with no known expiry is. */
  const isFresh = (record: SessionRecord) =>
    record.tokens.expiresAt === undefined ||
    record.tokens.expiresAt - skew > nowSeconds();

  const endedBy = async (
    id: string,
    reason: string,
    cause?: TokenError
  ): Promise<never> => {
    await store.delete(id);
    logger?.warn('qauth session ended', { reason });
    throw new SessionError('session_ended', cause);
  };

  /** Redeem the record's refresh token and store what comes back, holding the lock. */
  async function refreshRecord(
    id: string,
    record: SessionRecord
  ): Promise<SessionRecord> {
    const refreshToken = record.tokens.refreshToken;
    if (refreshToken === undefined) return endedBy(id, 'no_refresh_token');
    let tokens: TokenSet;
    try {
      tokens = await client.refresh(
        refreshToken,
        record.dpop === undefined ? {} : { dpopKey: record.dpop }
      );
    } catch (error) {
      // Revoked, expired or replayed: the family is gone at the server, and
      // the session with it. The user signs in again.
      if (error instanceof TokenError && error.code === 'invalid_grant') {
        return endedBy(id, 'invalid_grant', error);
      }
      if (error instanceof TokenError)
        throw new SessionError('refresh_failed', error);
      throw error;
    }
    const scope = tokens.scope ?? record.tokens.scope;
    const next: SessionRecord = {
      ...record,
      tokens: {
        accessToken: tokens.accessToken,
        tokenType: tokens.tokenType,
        ...(tokens.expiresAt === undefined
          ? {}
          : { expiresAt: tokens.expiresAt }),
        // rfc6749@rfc6749 §6: a rotated refresh token replaces the old one.
        refreshToken: tokens.refreshToken ?? refreshToken,
        ...(record.tokens.idToken === undefined
          ? {}
          : { idToken: record.tokens.idToken }),
        ...(scope === undefined ? {} : { scope }),
      },
    };
    // Only while the session is still there: a logout or a back-channel
    // logout during the refresh is not undone by it.
    if (!(await store.replace(id, next, remaining(next)))) {
      throw new SessionError('session_not_found');
    }
    return next;
  }

  /** Refresh `id` once across instances: under the store's lock, or by reading another holder's result. */
  async function refreshShared(id: string): Promise<SessionRecord> {
    const deadline = Date.now() + lockMs;
    for (;;) {
      const record = await read(id);
      if (record === undefined) throw new SessionError('session_not_found');
      if (isFresh(record)) return record;
      const token = await store.lock(id, lockMs);
      if (token !== undefined) {
        try {
          // Read again under the lock: another instance may have refreshed
          // between the read above and the lock, and its refresh token
          // rotated. Sending the old one would be a replay, which revokes
          // the whole family.
          const current = await read(id);
          if (current === undefined)
            throw new SessionError('session_not_found');
          if (isFresh(current)) return current;
          return await refreshRecord(id, current);
        } finally {
          try {
            await store.unlock(id, token);
          } catch {
            // The lock expires with its TTL.
          }
        }
      }
      if (Date.now() >= deadline) throw new SessionError('refresh_busy');
      await sleep(LOCK_POLL_MS);
    }
  }

  /** The record of `id` with an access token good past the skew. */
  async function currentRecord(id: string): Promise<SessionRecord> {
    const record = await read(id);
    if (record === undefined) throw new SessionError('session_not_found');
    if (isFresh(record)) return record;
    let flight = inFlight.get(id);
    if (flight === undefined) {
      flight = refreshShared(id).finally(() => inFlight.delete(id));
      inFlight.set(id, flight);
    }
    return flight;
  }

  async function sessionFetch(
    id: string,
    input: string | URL,
    init: RequestInit = {},
    fetchOptions: SessionFetchOptions = {}
  ): Promise<Response> {
    const url = new URL(input instanceof URL ? input.href : String(input));
    if (url.protocol !== 'https:' && !isPlainLoopback(url)) {
      throw new TypeError(
        'session.fetch sends the access token over https only'
      );
    }
    const given = fetchOptions.accessToken;
    if (
      given !== undefined &&
      (typeof given !== 'string' || !/^[\x21-\x7e]{1,16384}$/.test(given))
    ) {
      throw new TypeError('accessToken must be a token');
    }
    // A token of the session's own: its record is read (and refreshed) only
    // for the session's token, but always for its DPoP key.
    const record =
      given === undefined ? await currentRecord(id) : await read(id);
    if (record === undefined) throw new SessionError('session_not_found');
    const accessToken = given ?? record.tokens.accessToken;
    const method = (init.method ?? 'GET').toUpperCase();
    const send = async (nonce: string | undefined): Promise<Response> => {
      const headers = new Headers(init.headers);
      if (record.dpop === undefined) {
        headers.set('authorization', `Bearer ${accessToken}`);
      } else {
        headers.set('authorization', `DPoP ${accessToken}`);
        headers.set(
          'dpop',
          await dpopProof(record.dpop, {
            method,
            url: url.href,
            accessToken,
            ...(nonce === undefined ? {} : { nonce }),
          })
        );
      }
      // A redirect is not followed unless the caller asks: the token goes to
      // the URL given and nowhere else.
      return fetchImpl(url.href, {
        redirect: 'manual',
        ...init,
        method,
        headers,
      });
    };
    if (record.dpop === undefined) return send(undefined);
    let response = await send(nonces.get(url.href));
    const nonce = nonces.remember(url.href, response.headers);
    if (
      response.status === 401 &&
      nonce !== undefined &&
      asksForNonce(response.headers) &&
      isReplayable(init.body)
    ) {
      await response.body?.cancel();
      response = await send(nonce);
      nonces.remember(url.href, response.headers);
    }
    return response;
  }

  function sessionOf(id: string, record: SessionRecord): Session {
    return {
      id,
      ...(record.sub === undefined ? {} : { sub: record.sub }),
      ...(record.sid === undefined ? {} : { sid: record.sid }),
      ...(record.claims === undefined ? {} : { claims: record.claims }),
      ...(record.tokens.scope === undefined
        ? {}
        : { scope: record.tokens.scope }),
      createdAt: record.createdAt,
      expiresAt: record.expiresAt,
      dpopBound: record.dpop !== undefined,
      getAccessToken: () => getAccessToken(id),
      fetch: (input, init, fetchOptions) =>
        sessionFetch(id, input, init, fetchOptions),
    };
  }

  async function create(
    login: LoginCallbackResult,
    request?: Request
  ): Promise<SessionStartResult> {
    if (
      typeof login !== 'object' ||
      login === null ||
      typeof login.tokens?.accessToken !== 'string'
    ) {
      throw new TypeError('create takes the result of login.callback');
    }
    // A session id from before the sign-in never survives it: the one the
    // browser holds, possibly planted, is dropped when it is this app's, and
    // the new session gets a new id whatever the browser held.
    const previous = request === undefined ? undefined : idFromRequest(request);
    if (previous !== undefined && (await read(previous)) !== undefined) {
      await store.delete(previous);
    }
    const id = randomToken(32);
    const now = nowSeconds();
    const sub = login.claims?.sub;
    const record = asSessionRecord({
      format: SESSION_RECORD_FORMAT,
      issuer: client.issuer,
      clientId: client.clientId,
      ...(typeof sub === 'string' && sub !== '' ? { sub } : {}),
      ...(login.sid === undefined ? {} : { sid: login.sid }),
      ...(login.claims === undefined ? {} : { claims: login.claims }),
      tokens: tokensOf(login.tokens),
      ...(login.dpopKey === undefined ? {} : { dpop: login.dpopKey }),
      createdAt: now,
      expiresAt: now + ttl,
    });
    if (record === undefined)
      throw new TypeError('the sign-in result cannot start a session');
    await store.set(id, record, ttl);
    // Read after the write, as a logout marks the sid before it looks for
    // sessions: whichever comes first, one of the two sees the other.
    if (
      record.sid !== undefined &&
      (await endedSince(record.sid, login.claims?.iat))
    ) {
      await store.delete(id);
      logger?.warn('qauth session ended', { reason: 'sid_ended' });
      throw new SessionError('session_ended');
    }
    return {
      session: sessionOf(id, record),
      cookie: serializeLoginCookie(cookie, id, ttl),
    };
  }

  async function load(id: string): Promise<Session | undefined> {
    if (typeof id !== 'string') return undefined;
    const record = await read(id);
    return record === undefined ? undefined : sessionOf(id, record);
  }

  async function getAccessToken(session: Session | string): Promise<string> {
    return (await currentRecord(idOf(session))).tokens.accessToken;
  }

  async function logout(
    session: Session | string,
    logoutOptions: LogoutOptions = {}
  ): Promise<LogoutResult> {
    const id = idOf(session);
    const record = typeof id === 'string' ? await read(id) : undefined;
    let revoked = false;
    let url: string | undefined;
    // The URL first: a postLogoutRedirectUri or a state it cannot send throws
    // here, before anything is revoked or dropped.
    try {
      url = await client.endSessionUrl({
        ...(record?.tokens.idToken === undefined
          ? {}
          : { idTokenHint: record.tokens.idToken }),
        ...(logoutOptions.postLogoutRedirectUri === undefined
          ? {}
          : { postLogoutRedirectUri: logoutOptions.postLogoutRedirectUri }),
        ...(logoutOptions.state === undefined
          ? {}
          : { state: logoutOptions.state }),
      });
    } catch (error) {
      if (!(error instanceof LoginError)) throw error;
      logger?.warn('qauth end-session endpoint unavailable at logout', {
        code: error.code,
      });
    }
    try {
      if (record !== undefined) {
        const { refreshToken, accessToken } = record.tokens;
        try {
          // Revoking the refresh token revokes its whole family at QAuth.
          await client.revoke(refreshToken ?? accessToken, {
            tokenTypeHint:
              refreshToken === undefined ? 'access_token' : 'refresh_token',
          });
          revoked = true;
        } catch (error) {
          if (!(error instanceof TokenError)) throw error;
          logger?.warn('qauth revocation failed at logout', {
            code: error.code,
          });
        }
      }
    } finally {
      if (record !== undefined) await store.delete(id);
    }
    const clearCookie = clearLoginCookie(cookie);
    // Without an end-session URL, home: postLogoutRedirectUri is checked
    // against the client's registration only by the server, so it is never
    // followed unchecked.
    const location = url ?? '/';
    return {
      ...(url === undefined ? {} : { url }),
      revoked,
      clearCookie,
      redirect: () =>
        new Response(null, {
          status: 302,
          headers: {
            location,
            'set-cookie': clearCookie,
            'cache-control': 'no-store',
          },
        }),
    };
  }

  /** The store's key of what it remembers of `sid`: a sid is unique per issuer only. */
  const endedKeyOf = async (sid: string): Promise<string> =>
    base64urlEncode(
      await sha256(JSON.stringify([client.issuer, client.clientId, sid]))
    );

  /**
   * Whether `sid` ended at or after `issuedAt`, the `iat` of a sign-in's ID
   * token. A later sign-in under the same sid is a new one: the server may
   * end only this client's part of a session.
   */
  async function endedSince(
    sid: string,
    issuedAt: number | undefined
  ): Promise<boolean> {
    if (store.markEnded === undefined || store.endedAt === undefined)
      return false;
    const at = await store.endedAt(await endedKeyOf(sid));
    return at !== undefined && (issuedAt === undefined || issuedAt <= at);
  }

  /** End the sessions of `sid`, which ended at `at` in Unix seconds, and those still being started. */
  async function endSid(sid: string, at: number): Promise<number> {
    // No record holds a longer sid (asSessionRecord), so none is skipped.
    if (typeof sid !== 'string' || sid === '' || sid.length > MAX_SID_LENGTH)
      return 0;
    let markFailure: unknown;
    if (store.markEnded !== undefined && store.endedAt !== undefined) {
      try {
        await store.markEnded(await endedKeyOf(sid), at, ENDED_SID_SECONDS);
      } catch (error) {
        // A full Redis refuses the mark and still deletes: the live sessions
        // end first, and the failure is reported after.
        markFailure = error;
      }
    }
    // The index is shared by every app of the store: only this issuer's and
    // client's sessions of `sid` end.
    let ended = 0;
    for (const id of await store.findBySid(sid)) {
      if ((await read(id))?.sid !== sid) continue;
      await store.delete(id);
      ended += 1;
    }
    if (markFailure !== undefined) throw markFailure;
    return ended;
  }

  async function backchannelLogout(request: Request): Promise<Response> {
    // §2.5: a form-encoded POST that carries one logout_token.
    const type = request.headers.get('content-type') ?? '';
    if (
      request.method !== 'POST' ||
      type.split(';')[0]?.trim().toLowerCase() !==
        'application/x-www-form-urlencoded'
    ) {
      return plainResponse(400, 'invalid_request');
    }
    let text: string;
    try {
      text = await boundedText(request, MAX_LOGOUT_REQUEST_BYTES);
    } catch {
      return plainResponse(400, 'invalid_request');
    }
    const tokens = new URLSearchParams(text).getAll('logout_token');
    if (tokens.length !== 1) return plainResponse(400, 'invalid_request');
    let claims: LogoutTokenClaims;
    try {
      claims = await client.verifyLogoutToken(tokens[0] as string);
    } catch (error) {
      if (!(error instanceof LogoutTokenError)) throw error;
      // §2.6: a token that fails a check gets 400. Keys that cannot be read
      // say nothing of the token: 503, so the server sends it again.
      return error.status === 400
        ? plainResponse(400, 'invalid_request')
        : plainResponse(503, 'temporarily_unavailable');
    }
    // Sessions are found by sid alone. A token with only a sub, which would
    // end every session of the user (§2.4), is refused: register the client
    // with backchannel_logout_session_required.
    if (claims.sid === undefined) {
      logger?.warn('qauth logout token refused', {
        code: 'logout_token_invalid',
        reason: 'sid',
      });
      return plainResponse(400, 'invalid_request');
    }
    try {
      // The token's own time: the ID tokens it is compared with have the same clock.
      await endSid(claims.sid, claims.iat);
    } catch (error) {
      if (!(error instanceof SessionError)) throw error;
      // The store failed, so sessions may be left: the server sends it again.
      return plainResponse(503, 'temporarily_unavailable');
    }
    return plainResponse(200);
  }

  async function exchangeToken(
    session: Session | string,
    request: Partial<TokenExchangeRequest> = {}
  ): Promise<TokenExchangeResult> {
    const record = await currentRecord(idOf(session));
    return client.exchangeToken(
      {
        ...request,
        subjectToken: request.subjectToken ?? record.tokens.accessToken,
      },
      record.dpop === undefined ? {} : { dpopKey: record.dpop }
    );
  }

  return {
    cookieName,
    create,
    async get(request) {
      const id = idFromRequest(request);
      return id === undefined ? undefined : load(id);
    },
    load,
    getAccessToken,
    logout,
    verifyLogoutToken: (token) => client.verifyLogoutToken(token),
    endSessionBySid: (sid, endedAt = nowSeconds()) => endSid(sid, endedAt),
    backchannelLogout,
    exchangeToken,
    clearCookie: () => clearLoginCookie(cookie),
  };
}
