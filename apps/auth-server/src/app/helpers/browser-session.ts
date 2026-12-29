import type {
  BrowserSession,
  RevokeSessionResult,
  SessionActor,
  SessionAssuranceLevel,
  SessionRevokedReason,
} from '@qauth-labs/fastify-plugin-sessions';
import { eventRequest } from '@qauth-labs/shared-events';
import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';

import { accountCredentialRefusal } from './account-validity';
import { predatesReset } from './password-reset';
import { requestRealm } from './request-realm';
import {
  browserSessionsCookieHeader,
  clearSessionCookie,
  inspectSessionCookie,
  readCookie,
  SESSION_COOKIE_MAX_SESSIONS,
  SESSION_COOKIE_NAME,
  type SessionCookieContents,
} from './session-cookie';
import {
  deleteSessionSideRecord,
  writeSessionSideRecord,
} from './session-side-record';

/** What {@link createBrowserSession} stores for a successful sign-in. */
export interface BrowserSignIn {
  /** The realm the user signed in to: the user's own. */
  realmId: string;
  userId: string;
  /**
   * The identifier of the credential the user signed in with (its
   * `external_sub`), shown on the consent screen. Kept in the side record,
   * not in Postgres.
   */
  identifier?: string;
  /**
   * The eIDAS level of assurance the authentication established (#237);
   * `null` or absent when nothing above `low` was.
   */
  assuranceLevel?: SessionAssuranceLevel | null;
  /**
   * When the sign-in was issued: the time the caller took before it read the
   * account (#748). The session counts from it, so a disablement that commits
   * after that read finds the session issued before it.
   */
  issuedAt?: number;
  /**
   * When the user authenticated, in epoch milliseconds: the sign-in engine's
   * `authTime`, when its last authenticator succeeded. The session's
   * `auth_time`, which `max_age` reads and every code minted under the session
   * carries (#662). Absent, it is now.
   */
  authTime?: number;
  /**
   * The RFC 8176 methods the sign-in proved, such as `["pwd"]`: the engine's
   * `amr`. Every code minted under the session carries them, and its ID
   * token and access tokens assert them (#662). Absent or empty when the
   * sign-in proved no method this server names (a wallet or upstream
   * sign-in): the tokens then carry no `amr`.
   */
  amr?: readonly string[];
  /**
   * The type of the upstream identity provider whose proof signed the person
   * in, such as `oidc_corp`: the engine's `upstream` (#1176). Every code
   * minted under the session carries it, and its ID token and access tokens
   * name it in `qauth_upstream`. Absent for every other sign-in.
   */
  upstream?: string;
  /**
   * That provider's answer alone signed the person in, and did not show that
   * they signed in there just then: the session never counts as a recent
   * sign-in. Absent with an `upstream`, the provider showed it, or a factor
   * of the account was proved beside it.
   */
  silentSignIn?: boolean;
  /**
   * The sign-in took a recovery code in place of a lost factor (#663; ADR-017
   * Decision 8). The session row records it, and the account API's
   * fresh-authentication guard reads it through the access token's `sid` to
   * let the session rebind a factor. Absent, `false`.
   */
  recoveryCodeUsed?: boolean;
  /**
   * The account's new credentials the sign-in bound or proved (#1064; ADR-017
   * Decision 8): the session records them, so removing one while it is new
   * ends the session, and a fresh sign-in that proved a factor only through
   * one of them does not count as the account's strongest factor. Absent,
   * none.
   */
  newCredentialIds?: readonly string[];
}

/**
 * Sign the user in on this browser: a new session through the session service
 * (ADR-019 Decision 3, #488), with the request's address and `User-Agent`.
 * Always a new session with a new `sid`, whatever cookie the browser sent:
 * the session-fixation defence.
 *
 * The address and the `User-Agent` are stored as the sign-in event records
 * them (`eventRequest`): an address in its published form, the header cut to
 * 1024 characters, and neither when it does not qualify.
 *
 * The caller sets the cookie with the returned `sid`.
 */
export async function createBrowserSession(
  fastify: FastifyInstance,
  request: FastifyRequest,
  signIn: BrowserSignIn
): Promise<BrowserSession> {
  const userAgent = request.headers['user-agent'];
  const origin = eventRequest({
    ip: request.ip,
    userAgent: typeof userAgent === 'string' ? userAgent : undefined,
  });
  const session = await fastify.sessionService.create({
    realmId: signIn.realmId,
    userId: signIn.userId,
    authTime: signIn.authTime ?? Date.now(),
    amr: signIn.amr ?? [],
    // Only a sign-in that took a recovery code says so (#663); the column
    // defaults to false for every other.
    ...(signIn.recoveryCodeUsed === true ? { recoveryCodeUsed: true } : {}),
    ...(signIn.newCredentialIds !== undefined &&
    signIn.newCredentialIds.length > 0
      ? { newCredentialIds: signIn.newCredentialIds }
      : {}),
    // Only a sign-in through an upstream provider names one (#1176).
    upstream: signIn.upstream ?? null,
    ...(signIn.upstream === undefined
      ? {}
      : { silentSignIn: signIn.silentSignIn === true }),
    assuranceLevel: signIn.assuranceLevel ?? null,
    ipAddress: origin?.ip ?? null,
    userAgent: origin?.userAgent ?? null,
    issuedAt: signIn.issuedAt,
  });
  if (signIn.identifier !== undefined) {
    await writeSessionSideRecord(fastify, session, {
      identifier: signIn.identifier,
    });
  }
  return session;
}

/**
 * Resolve the currently authenticated browser user from the signed
 * `__Host-qauth_session` cookie, through the session service. Returns `null`
 * when:
 *   - the cookie is absent
 *   - the cookie does not verify with the request's realm's cookie keys
 *     (#493): tampered, signed by a key the realm no longer holds, signed for
 *     another realm, in the format of a release before the realm keys, or
 *     signed with a key this process has not read yet
 *   - the service holds no live session with that `sid` in the request's
 *     realm: never created, revoked, past its absolute end or the realm's idle
 *     limit, or a session of another realm (ADR-019 Decision 1)
 *   - the session's user no longer exists or has been disabled
 *   - the account was disabled after the session began, and enabled again
 *     since (#748): a session nobody used while the account was disabled does
 *     not come back with it
 *   - the session was created no later than the user's last password reset
 *     (the session epoch, #642): the reset ended what the old password opened
 *
 * The caller is responsible for deciding what to do with a null result —
 * e.g. redirect to the login page, or render an error. A cookie that does not
 * verify is cleared as a side-effect so the browser stops sending it; one that
 * names a key this process has not read yet, and may not read again yet, is
 * left for the next request. A signer this process cannot reach is not an
 * invalid cookie: that throws, and the cookie stays. A session whose user is
 * gone or disabled is revoked the same way: disabling an account must end the
 * sign-in it already holds, not only refuse the next one (as every
 * sign-in and token grant already do).
 *
 * The cookie may list the sessions of several accounts (#548). Only the
 * active one is read, and used: the browser acts as it. When it has ended,
 * the browser's other accounts stay: the cookie drops every session that has
 * ended and makes the next live one active ({@link listBrowserAccounts}), and
 * that one is the browser's session. With none left, the cookie is cleared.
 */
export async function resolveBrowserSession(
  fastify: FastifyInstance,
  request: FastifyRequest,
  reply: FastifyReply
): Promise<BrowserSession | null> {
  const raw = readCookie(request, SESSION_COOKIE_NAME);
  if (raw === undefined) return null;
  const realmId = requestRealm(request).id;
  const cookie = await inspectSessionCookie(fastify, realmId, raw);
  if (cookie.contents === null) {
    // A cookie this realm did not sign names nothing: stop the browser
    // sending it. One that names a key this process has not read yet is left.
    if (cookie.clear) clearSessionCookie(reply);
    return null;
  }
  const session = await usableSession(
    fastify,
    realmId,
    cookie.contents.activeSessionId
  );
  if (session !== null) return session;
  if (cookie.contents.sessionIds.length === 1) {
    // Signature was valid but the session is absent — stale cookie.
    clearSessionCookie(reply);
    return null;
  }
  // The active session ended, and the cookie lists others (#548).
  const { active } = await accountsOfCookie(
    fastify,
    realmId,
    cookie.contents,
    reply
  );
  return active === null ? null : usableSession(fastify, realmId, active.sid);
}

/**
 * The live session `sid` of the realm, read as a use of it, while its account
 * may still use it ({@link keepUsableSession}); `null` otherwise.
 */
async function usableSession(
  fastify: FastifyInstance,
  realmId: string,
  sid: string
): Promise<BrowserSession | null> {
  const session = await fastify.sessionService.get({ realmId, sid });
  if (session === null) return null;
  return (await keepUsableSession(fastify, session)) ? session : null;
}

/**
 * Whether the account behind a live session may still use it. One that is
 * gone or disabled, or was disabled after the session began (#748), may not;
 * nor may a session created no later than the user's last password reset
 * (#642). The session is ended, so nothing can keep using it, and the caller
 * treats it as no sign-in: as `account_disabled` (#913) or `reset`, by QAuth
 * itself. An epoch that cannot be read throws: a session is never kept
 * unchecked.
 */
async function keepUsableSession(
  fastify: FastifyInstance,
  session: BrowserSession
): Promise<boolean> {
  const user = await fastify.repositories.users.findById(
    session.realmId,
    session.userId
  );
  let ended: SessionRevokedReason | null = 'account_disabled';
  if (user && accountCredentialRefusal(user, session.createdAt) === null) {
    const lastReset = await fastify.sessionEpochs.lastReset({
      realmId: session.realmId,
      userId: session.userId,
    });
    ended = predatesReset(lastReset, session.createdAt) ? 'reset' : null;
  }
  if (ended === null) return true;
  await endBrowserSession(
    fastify,
    session.realmId,
    session.sid,
    ended,
    SYSTEM_ACTOR,
    session.userId
  );
  return false;
}

/**
 * The browser session `sid` of `realmId`, by its id rather than by the
 * request's cookie, while it is live, belongs to `userId` and its account may
 * still use it ({@link resolveBrowserSession}'s rules); `null` otherwise. For
 * the session an interaction's transaction holds (#628), which the browser's
 * cookie may not name yet: the answer that created it sets that cookie.
 */
export async function liveBrowserSession(
  fastify: FastifyInstance,
  realmId: string,
  sid: string,
  userId: string
): Promise<BrowserSession | null> {
  const session = await fastify.sessionService.get({ realmId, sid });
  if (!session || session.userId !== userId) return null;
  return (await keepUsableSession(fastify, session)) ? session : null;
}

/**
 * Who ends a session whose account is gone or disabled: QAuth itself, on the
 * request that found it so.
 */
const SYSTEM_ACTOR: SessionActor = Object.freeze({ type: 'system' });

/**
 * Revoke one session through the service and drop its side record. The side
 * record is never read for an ended session and expires with it, so a Redis
 * failure there is logged and the outcome still answered (#658): the caller
 * records a sign-out only once it has it.
 *
 * @param userId - the session's owner. Required for a `user` actor: the
 *   service ends only that user's session and answers another's as not found,
 *   whose side record is then left alone too.
 * @returns what the service did: `ended`, `already_ended` or `not_found`
 */
export async function endBrowserSession(
  fastify: FastifyInstance,
  realmId: string,
  sid: string,
  reason: SessionRevokedReason,
  actor: SessionActor,
  userId?: string
): Promise<'ended' | 'already_ended' | 'not_found'> {
  return (
    await revokeBrowserSession(fastify, realmId, sid, reason, actor, userId)
  ).outcome;
}

/**
 * {@link endBrowserSession}, answering what the service did with the session
 * as it ended: for a caller that ends what the session's sign-in opened too
 * (its `authTime`), as the account's session end does (#1110).
 */
export async function revokeBrowserSession(
  fastify: FastifyInstance,
  realmId: string,
  sid: string,
  reason: SessionRevokedReason,
  actor: SessionActor,
  userId?: string
): Promise<RevokeSessionResult> {
  const result = await fastify.sessionService.revoke({
    realmId,
    sid,
    reason,
    actor,
    ...(userId === undefined ? {} : { userId }),
  });
  if (userId !== undefined && result.outcome === 'not_found') return result;
  try {
    await deleteSessionSideRecord(fastify, realmId, sid);
  } catch (error) {
    fastify.log.warn(
      { err: error, realmId },
      'The session is ended, but its side record could not be dropped; it expires with the session'
    );
  }
  return result;
}

/**
 * End every live browser session of `userId` in the realm: "sign out
 * everywhere". The sessions are found and ended in Postgres,
 * in one transaction, by the session service's `revokeAllForUser` (#550), so
 * `/oauth/authorize` shows the login page again on every node once the
 * cache's tombstones are written. Nothing in Redis decides which sessions
 * end: a per-user index of them in Redis, which this used to read, let the
 * sessions it no longer named (an eviction, a restart without persistence, a
 * failover) survive the sign-out (#912).
 *
 * Then, as a cache's tidying, it drops each ended session's side record. It
 * is never read for an ended session and expires with the session, so a Redis
 * failure there is logged and does not stop the logout's later steps (the
 * codes and refresh tokens).
 *
 * Only the sessions this call ends count. One that ended before (signed out,
 * revoked, lapsed) is neither ended again nor tidied, its side record expires
 * on its own, and a cookie that names it is cleared by the next page that
 * reads it.
 *
 * Returns the ids it ended, so the caller can clear the cookie of the request
 * it is handling when that is one of them; other browsers' cookies go stale
 * and are cleared on their next request.
 *
 * @param realmId - the user's realm: a session is only ever ended in it
 * @param ending - why: a sign-out everywhere by default, or the user's
 *   password reset (#642) or change (#844); and, for a change, the session
 *   it was made in, which stays (`exceptSid`)
 */
export async function endBrowserSessions(
  fastify: FastifyInstance,
  realmId: string,
  userId: string,
  ending: {
    readonly reason: Extract<
      SessionRevokedReason,
      'sign_out_everywhere' | 'reset'
    >;
    readonly exceptSid?: string;
  } = { reason: 'sign_out_everywhere' }
): Promise<string[]> {
  const { sessions } = await fastify.sessionService.revokeAllForUser({
    realmId,
    userId,
    reason: ending.reason,
    ...(ending.exceptSid === undefined ? {} : { exceptSid: ending.exceptSid }),
    // The user signs themselves out, or reset their password (#642).
    actor: { type: 'user', id: userId },
  });
  const sids = sessions.map(({ session }) => session.id);
  const tidied = await Promise.allSettled(
    sids.map(async (sid) => deleteSessionSideRecord(fastify, realmId, sid))
  );
  const failed = tidied.filter(
    (result): result is PromiseRejectedResult => result.status === 'rejected'
  );
  const [firstFailure] = failed;
  if (firstFailure !== undefined) {
    fastify.log.warn(
      { err: firstFailure.reason, realmId, failed: failed.length },
      'The sessions are ended, but some of their side records could not be dropped; they expire with the sessions'
    );
  }
  return sids;
}

/*
 * SEVERAL ACCOUNTS ON ONE BROWSER (#548; ADR-019 Decision 3): the session
 * cookie lists up to five sessions of the realm, one per account, the most
 * recently signed in or chosen first, and one of them active, the account the
 * browser acts as. Each session keeps its own `sid`, its own back-channel
 * logout and its own sign-out. The operations below are the only writers of
 * that list.
 */

/** The browser's accounts in one realm, as its session cookie lists them (#548). */
export interface BrowserAccounts {
  /** The realm the cookie is for. */
  readonly realmId: string;
  /**
   * The live sessions the cookie lists, one per account, the most recently
   * signed in or chosen first. Read without counting as a use, so an account
   * the browser lists but does not use still reaches the realm's idle limit.
   */
  readonly sessions: readonly BrowserSession[];
  /**
   * The session the browser acts as: the cookie's active one, or, when that
   * one has ended, the first of the others. `null` when no session is left.
   */
  readonly active: BrowserSession | null;
}

/**
 * The live sessions `contents` lists, in its order, read without a use, each
 * while its account may still use it ({@link keepUsableSession}), and at most
 * one per account (the first): a session that ended, one of another realm or
 * of no browser, and one whose account is gone or disabled are left out. So
 * is one whose read fails, unless `throwOnStoreError` asks for the failure.
 */
async function liveListedSessions(
  fastify: FastifyInstance,
  realmId: string,
  contents: SessionCookieContents,
  options: { readonly throwOnStoreError?: boolean } = {}
): Promise<BrowserSession[]> {
  const throwOnStoreError = options.throwOnStoreError === true;
  const read = await Promise.all(
    contents.sessionIds.map(async (sid) => {
      const session = await fastify.sessionService.get({
        realmId,
        sid,
        touch: false,
        ...(throwOnStoreError ? { throwOnStoreError } : {}),
      });
      if (session === null) return null;
      return (await keepUsableSession(fastify, session)) ? session : null;
    })
  );
  const accounts = new Set<string>();
  const live: BrowserSession[] = [];
  for (const session of read) {
    if (session === null || accounts.has(session.userId)) continue;
    accounts.add(session.userId);
    live.push(session);
  }
  return live;
}

/**
 * Set the session cookie of the realm to list `sessions`, `activeSid` active,
 * or clear it when none is left.
 *
 * @throws the signer's error when the realm's cookie keys cannot be read
 */
async function writeBrowserAccounts(
  fastify: FastifyInstance,
  reply: FastifyReply,
  realmId: string,
  sessions: readonly BrowserSession[],
  activeSid: string | undefined
): Promise<void> {
  if (sessions.length === 0 || activeSid === undefined) {
    clearSessionCookie(reply);
    return;
  }
  reply.header(
    'Set-Cookie',
    await browserSessionsCookieHeader(fastify, {
      realmId,
      sessions,
      activeSessionId: activeSid,
    })
  );
}

/**
 * The accounts a verified cookie lists: its live sessions and the active one.
 * When that differs from what the cookie says (a session dropped, the active
 * one moved), the reply gets the cookie that says it.
 */
async function accountsOfCookie(
  fastify: FastifyInstance,
  realmId: string,
  contents: SessionCookieContents,
  reply: FastifyReply,
  options: { readonly throwOnStoreError?: boolean } = {}
): Promise<BrowserAccounts> {
  const { sessions, active } = await liveAccountsOf(
    fastify,
    realmId,
    contents,
    options
  );
  const unchanged =
    sessions.length === contents.sessionIds.length &&
    active?.sid === contents.activeSessionId;
  if (!unchanged)
    await writeBrowserAccounts(fastify, reply, realmId, sessions, active?.sid);
  return { realmId, sessions, active };
}

/** The live sessions a verified cookie lists, and the active one: the one it names, else the first. */
async function liveAccountsOf(
  fastify: FastifyInstance,
  realmId: string,
  contents: SessionCookieContents,
  options: { readonly throwOnStoreError?: boolean } = {}
): Promise<BrowserAccounts> {
  const sessions = await liveListedSessions(
    fastify,
    realmId,
    contents,
    options
  );
  const active =
    sessions.find((session) => session.sid === contents.activeSessionId) ??
    sessions[0] ??
    null;
  return { realmId, sessions, active };
}

/**
 * Thrown when which accounts the browser holds is not known: its session
 * cookie names a key this process has not read yet (#658). The caller must not
 * take it for a browser with no account.
 */
export class BrowserAccountsUnknownError extends Error {
  override readonly name = 'BrowserAccountsUnknownError';

  constructor() {
    super('the session cookie names a key that is not read yet');
  }
}

/**
 * The browser's accounts in the request's realm, as {@link listBrowserAccounts}
 * finds them, for a request that answers with no cookie: nothing is written,
 * and a cookie that does not verify lists nothing. The account chooser's list
 * (#657) is read so, each time the page reads it. The page takes an empty list
 * for "nobody is signed in here" and leaves the chooser (#658), so a list that
 * could not be read is a failure, never an empty one.
 *
 * @throws {BrowserAccountsUnknownError} when the cookie cannot be checked yet
 * @throws the store's error when a session cannot be read
 * @throws the signer's error when the realm's cookie keys cannot be read
 */
export async function readBrowserAccounts(
  fastify: FastifyInstance,
  request: FastifyRequest
): Promise<BrowserAccounts> {
  const realmId = requestRealm(request).id;
  const raw = readCookie(request, SESSION_COOKIE_NAME);
  if (raw === undefined) return { realmId, sessions: [], active: null };
  const { contents, clear } = await inspectSessionCookie(fastify, realmId, raw);
  if (contents === null) {
    if (!clear) throw new BrowserAccountsUnknownError();
    return { realmId, sessions: [], active: null };
  }
  return liveAccountsOf(fastify, realmId, contents, {
    throwOnStoreError: true,
  });
}

/**
 * The browser's accounts in the request's realm (`listAccounts`, #548): the
 * live sessions its session cookie lists and the active one. Dead and foreign
 * sessions are dropped from the cookie as it is read: one that ended, lapsed,
 * belongs to another realm, or whose account is gone or disabled (that one is
 * ended too, as {@link resolveBrowserSession} ends it). A cookie that does not
 * verify is cleared; one that names a key this process has not read yet lists
 * nothing and is left for the next request.
 *
 * No session is used by reading it: the caller uses the one it goes on with.
 *
 * `strict` is for a listing that decides what a sign-out ends (#658): a
 * session that cannot be read, and a cookie that cannot be checked yet, fail
 * the listing before it writes a cookie, rather than pass for an account that
 * is signed out already.
 *
 * @throws {BrowserAccountsUnknownError} with `strict`, when the cookie cannot
 *   be checked yet
 * @throws the store's error, with `strict`, when a session cannot be read
 * @throws the signer's error when the realm's cookie keys cannot be read
 */
export async function listBrowserAccounts(
  fastify: FastifyInstance,
  request: FastifyRequest,
  reply: FastifyReply,
  options: { readonly strict?: boolean } = {}
): Promise<BrowserAccounts> {
  const strict = options.strict === true;
  const realmId = requestRealm(request).id;
  const raw = readCookie(request, SESSION_COOKIE_NAME);
  if (raw === undefined) return { realmId, sessions: [], active: null };
  const cookie = await inspectSessionCookie(fastify, realmId, raw);
  if (cookie.contents === null) {
    if (cookie.clear) clearSessionCookie(reply);
    else if (strict) throw new BrowserAccountsUnknownError();
    return { realmId, sessions: [], active: null };
  }
  return accountsOfCookie(fastify, realmId, cookie.contents, reply, {
    throwOnStoreError: strict,
  });
}

/**
 * Make `sid`, one of `accounts`' sessions, the one the browser acts as
 * (`selectAccount`, #548): it becomes active and moves to the front of the
 * cookie's list. Nothing is written when it is active and first already.
 *
 * @returns the session, or `null` when `accounts` lists no such session
 * @throws the signer's error when the realm's cookie keys cannot be read
 */
export async function selectBrowserAccount(
  fastify: FastifyInstance,
  reply: FastifyReply,
  accounts: BrowserAccounts,
  sid: string
): Promise<BrowserSession | null> {
  const chosen = accounts.sessions.find((session) => session.sid === sid);
  if (chosen === undefined) return null;
  if (accounts.active?.sid === sid && accounts.sessions[0]?.sid === sid)
    return chosen;
  await writeBrowserAccounts(
    fastify,
    reply,
    accounts.realmId,
    [chosen, ...accounts.sessions.filter((session) => session.sid !== sid)],
    sid
  );
  return chosen;
}

/** Why a sign-in ended one of the browser's other sessions (#548). */
export type DisplacedReason = Extract<
  SessionRevokedReason,
  'reset' | 'browser_limit'
>;

/** What signing a new session in on this browser does to the browser's accounts. */
export interface AccountAddition {
  /** The realm of the new session and of the cookie. */
  readonly realmId: string;
  /** The `Set-Cookie` header listing the new session, active, and the accounts kept. */
  readonly cookie: string;
  /**
   * The sessions the sign-in ends once its cookie is set: the account's own
   * earlier session (`reset`), and, past five accounts, the least recently
   * used one (`browser_limit`).
   */
  readonly displaced: readonly {
    readonly session: BrowserSession;
    readonly reason: DisplacedReason;
  }[];
}

/**
 * Add a session a sign-in just created to the browser's accounts
 * (`addAccount`, #548), without writing anything yet: the caller sets
 * {@link AccountAddition.cookie} with the rest of its answer, then ends what
 * it displaced ({@link endDisplacedSessions}).
 *
 * - The new session leads the list and is active.
 * - A live session of the same account that the browser held is replaced: it
 *   leaves the list and ends with reason `reset`. One account, one session
 *   per browser.
 * - When more than five sessions would be listed, the least recently used of
 *   the others (by the session service's last-seen time, the last listed of
 *   equal ones) leaves the list and ends with reason `browser_limit`, until
 *   five are left.
 * - Sessions that ended, of another realm, or whose account may no longer
 *   use them are dropped, as {@link listBrowserAccounts} drops them.
 *
 * The request's cookie is read with the new session's realm's keys. A cookie
 * that does not verify, or names a key this process has not read yet, lists
 * no account here, and the new cookie replaces it.
 *
 * @throws the signer's error when the realm's cookie keys cannot be read
 */
export async function addBrowserAccount(
  fastify: FastifyInstance,
  request: FastifyRequest,
  session: BrowserSession
): Promise<AccountAddition> {
  const { realmId } = session;
  const raw = readCookie(request, SESSION_COOKIE_NAME);
  const cookie =
    raw === undefined
      ? null
      : await inspectSessionCookie(fastify, realmId, raw);
  const listed =
    cookie === null || cookie.contents === null
      ? []
      : await liveListedSessions(fastify, realmId, cookie.contents);
  const displaced: { session: BrowserSession; reason: DisplacedReason }[] = [];
  const kept: BrowserSession[] = [session];
  for (const other of listed) {
    if (other.sid === session.sid) continue;
    if (other.userId === session.userId)
      displaced.push({ session: other, reason: 'reset' });
    else kept.push(other);
  }
  while (kept.length > SESSION_COOKIE_MAX_SESSIONS) {
    // The new session is never the one pushed out: it is the one in use.
    const leastRecent = kept
      .slice(1)
      .reduce((least, other) =>
        other.lastSeenAt <= least.lastSeenAt ? other : least
      );
    displaced.push({ session: leastRecent, reason: 'browser_limit' });
    kept.splice(kept.indexOf(leastRecent), 1);
  }
  return {
    realmId,
    cookie: await browserSessionsCookieHeader(fastify, {
      realmId,
      sessions: kept,
      activeSessionId: session.sid,
    }),
    displaced,
  };
}

/**
 * End the sessions a sign-in displaced from the browser
 * ({@link AccountAddition.displaced}): the account's earlier session as the
 * user's own (`reset`), a session pushed out by the browser limit as QAuth's
 * (`browser_limit`). Each end queues the back-channel logout of the clients
 * the session served, in the revocation's transaction (#624).
 *
 * After the cookie that no longer lists them is set, so best effort: an end
 * that fails is logged, and the session, which no cookie names any more,
 * ends with its lifetime.
 */
export async function endDisplacedSessions(
  fastify: FastifyInstance,
  addition: AccountAddition
): Promise<void> {
  for (const { session, reason } of addition.displaced) {
    try {
      await endBrowserSession(
        fastify,
        addition.realmId,
        session.sid,
        reason,
        reason === 'reset'
          ? { type: 'user', id: session.userId }
          : SYSTEM_ACTOR,
        session.userId
      );
    } catch (error) {
      fastify.log.warn(
        { err: error, realmId: addition.realmId, reason },
        'A session the sign-in displaced from the browser could not be ended; it ends with its lifetime'
      );
    }
  }
}

/**
 * What {@link forgetBrowserSessions} did with the browser's session cookie.
 */
export interface ForgottenSessions {
  /** The ids of the sessions asked for that the cookie listed. */
  readonly forgotten: string[];
  /**
   * How many live accounts the cookie keeps (#708): `0` when there was no
   * cookie, or one that does not verify, and `undefined` when the cookie names
   * a key not read yet, so what it holds is not known.
   */
  readonly left: number | undefined;
}

/**
 * Drop `sids` from the browser's session cookie and keep its other accounts
 * (#548): for sessions that just ended elsewhere, such as a sign-out
 * everywhere of one account. Every other session that has ended is dropped as
 * well; a cookie left with none is cleared. The cookie is the request's
 * realm's; one that does not verify is cleared, one of a key not read yet is
 * left.
 *
 * Another session whose read fails is dropped as an ended one is, unless
 * `throwOnStoreError` asks for the failure: the cookie then stays as it was.
 *
 * @returns the ids of `sids` the cookie listed, and how many accounts it keeps
 * @throws the signer's error when the realm's cookie keys cannot be read
 * @throws the store's error, with `throwOnStoreError`, when a session cannot
 *   be read
 */
export async function forgetBrowserSessions(
  fastify: FastifyInstance,
  request: FastifyRequest,
  reply: FastifyReply,
  sids: readonly string[],
  options: { readonly throwOnStoreError?: boolean } = {}
): Promise<ForgottenSessions> {
  const realmId = requestRealm(request).id;
  const raw = readCookie(request, SESSION_COOKIE_NAME);
  if (raw === undefined) return { forgotten: [], left: 0 };
  const cookie = await inspectSessionCookie(fastify, realmId, raw);
  if (cookie.contents === null) {
    if (cookie.clear) clearSessionCookie(reply);
    return { forgotten: [], left: cookie.clear ? 0 : undefined };
  }
  const forgotten = cookie.contents.sessionIds.filter((sid) =>
    sids.includes(sid)
  );
  const live = (
    await liveListedSessions(fastify, realmId, cookie.contents, options)
  ).filter((session) => !sids.includes(session.sid));
  const active =
    live.find((session) => session.sid === cookie.contents?.activeSessionId) ??
    live[0];
  const unchanged =
    live.length === cookie.contents.sessionIds.length &&
    active?.sid === cookie.contents.activeSessionId;
  if (!unchanged)
    await writeBrowserAccounts(fastify, reply, realmId, live, active?.sid);
  return { forgotten, left: live.length };
}

/**
 * Sign the browser out of one account (`signOutAccount`, #548): its session
 * `sid` ends as a sign-out by `userId`, its owner, which queues the
 * back-channel logout of the clients it served (#624), and the cookie drops
 * it and keeps the browser's other accounts. When it was the active one, the
 * next listed account becomes active. A session of another user is not
 * ended, nor dropped.
 *
 * The caller records the sign-out (`user.signed_out`). So the cookie is
 * dropped from best effort (#658): when it cannot be read or written after the
 * session ended, or another account's session cannot be read, it stays, and
 * the next page that reads it drops the session, since it ended. So a failed
 * read never costs the browser an account it was not asked to leave.
 *
 * @returns what the session service did with the session
 * @throws the session service's error when the session could not be ended
 */
export async function signOutBrowserAccount(
  fastify: FastifyInstance,
  request: FastifyRequest,
  reply: FastifyReply,
  session: { readonly sid: string; readonly userId: string }
): Promise<'ended' | 'already_ended' | 'not_found'> {
  const realmId = requestRealm(request).id;
  const outcome = await endBrowserSession(
    fastify,
    realmId,
    session.sid,
    'sign_out',
    { type: 'user', id: session.userId },
    session.userId
  );
  if (outcome === 'not_found') return outcome;
  try {
    await forgetBrowserSessions(fastify, request, reply, [session.sid], {
      throwOnStoreError: true,
    });
  } catch (error) {
    fastify.log.warn(
      { err: error, realmId },
      'The session is ended, but the session cookie could not be rewritten; it stays'
    );
  }
  return outcome;
}

/**
 * Thrown by {@link signOutAllBrowserAccounts} when a session of the browser
 * could not be ended (#548), or its cookie could not be checked yet (#708):
 * `ended` lists those that were. The caller must not report the browser
 * signed out of every account.
 */
export class BrowserSignOutIncompleteError extends Error {
  readonly ended: readonly { readonly sid: string; readonly userId: string }[];
  override readonly name = 'BrowserSignOutIncompleteError';

  constructor(
    ended: readonly { readonly sid: string; readonly userId: string }[],
    options?: { readonly cause?: unknown }
  ) {
    super('not every account of the browser could be signed out', options);
    this.ended = ended;
  }
}

/**
 * Sign the browser out of every account it holds in the request's realm
 * (`signOutAllAccounts`, #548): each live session the cookie lists ends as a
 * sign-out by its own account, which queues the back-channel logout of the
 * clients it served (#624), and the cookie is cleared. The accounts' sessions
 * on other browsers stay: this is not "sign out everywhere".
 *
 * The caller records the sign-outs (`user.signed_out`).
 *
 * @returns the sessions it ended, with their accounts
 * @throws {BrowserSignOutIncompleteError} when a session could not be ended:
 *   the others were, and the cookie is left as it was, so a sign-out tried
 *   again finds the rest (the next read drops the ended ones); with none
 *   ended, when the cookie names a key this process has not read yet, so the
 *   accounts it may list are unknown (#708)
 * @throws the signer's error when the realm's cookie keys cannot be read
 */
export async function signOutAllBrowserAccounts(
  fastify: FastifyInstance,
  request: FastifyRequest,
  reply: FastifyReply
): Promise<{ readonly sid: string; readonly userId: string }[]> {
  const realmId = requestRealm(request).id;
  const raw = readCookie(request, SESSION_COOKIE_NAME);
  if (raw === undefined) return [];
  const cookie = await inspectSessionCookie(fastify, realmId, raw);
  if (cookie.contents === null) {
    // A cookie that names a key this process has not read yet may list
    // accounts that would stay signed in: the sign-out fails and keeps it,
    // rather than report the browser signed out of them (#708).
    if (!cookie.clear) throw new BrowserSignOutIncompleteError([]);
    clearSessionCookie(reply);
    return [];
  }
  const ended: { sid: string; userId: string }[] = [];
  let failure: unknown;
  // A session whose read fails is not taken for one already ended: the
  // sign-out fails before it ends anything, and the cookie stays.
  const listed = await liveListedSessions(fastify, realmId, cookie.contents, {
    throwOnStoreError: true,
  });
  for (const session of listed) {
    try {
      const outcome = await endBrowserSession(
        fastify,
        realmId,
        session.sid,
        'sign_out',
        { type: 'user', id: session.userId },
        session.userId
      );
      if (outcome === 'ended')
        ended.push({ sid: session.sid, userId: session.userId });
    } catch (error) {
      // The other accounts still end; this one stays in the cookie.
      failure ??= error;
    }
  }
  if (failure !== undefined)
    throw new BrowserSignOutIncompleteError(ended, { cause: failure });
  clearSessionCookie(reply);
  return ended;
}
