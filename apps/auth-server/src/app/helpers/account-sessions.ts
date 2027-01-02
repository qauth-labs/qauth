import type { TreeRule } from '@qauth-labs/fastify-plugin-db';
import type { ActClaim } from '@qauth-labs/fastify-plugin-jwt';
import {
  InvalidSessionCursorError,
  type SessionKind,
} from '@qauth-labs/fastify-plugin-sessions';
import type { FastifyInstance, FastifyRequest } from 'fastify';

import { InvalidCursorError } from './api-request-errors';
import { endBrowserSessions, revokeBrowserSession } from './browser-session';
import { clientDisplay } from './client-display';
import { emitUserEvent } from './user-events';

/**
 * THE ACCOUNT'S SESSIONS (#1110; ADR-017 Decision 8, ADR-019 Decision 3,
 * ADR-020 §3): the live browser sessions of an account, ending one, and
 * signing out everywhere, as the account API's `account.sessions.*`
 * operations make them for the token's user.
 *
 * - **The list** is the account's live sessions in its realm, most recently
 *   used first, through the session service (`listLiveForUser`): never an
 *   ended one, never another account's.
 * - **Ending one** revokes it through the service, which spends its
 *   unredeemed codes and queues a back-channel logout to every client it
 *   signed in to, in the revocation's transaction (#624), and drops its side
 *   record, so its cookie stops working; then the refresh-token families its
 *   sign-in opened end. A session of another account, or one that has ended,
 *   is `not_found`, untouched.
 * - **Signing out everywhere** ends every session of the account, the
 *   caller's own too unless it asks to keep it, each queuing its back-channel
 *   logouts; then every unredeemed code and every refresh-token family of the
 *   account end (ADR-017 Decision 8).
 * - **The person's agents** go on after either when the person signs out
 *   themselves, and end when the call answers a danger (ADR-014 decision 1,
 *   #1726). Both use the functions below, so the caller says which it is:
 *   `treesAtOwnSignOut` for a sign-out of the person, `end` for anything else.
 *
 * Each records `user.signed_out`: with the `sid` of the one session it
 * ended, and without one when every session of the account ended. A sign-out
 * everywhere that kept a session records one per session it ended instead, so
 * a Shared Signals receiver ends those sessions alone and not the one kept.
 */

/** Whose sessions a call reads or ends, and who asked. */
export interface AccountSessionOwner {
  readonly realmId: string;
  readonly userId: string;
  /**
   * The OAuth client the call came through: the account API's caller. The
   * hosted page is no client, so its events name none.
   */
  readonly clientId?: string | null;
  /**
   * The RFC 8693 `act` claim of a delegated call: the event's actor is the
   * acting client, with the whole chain (ADR-019 Decision 7).
   */
  readonly act?: ActClaim;
}

/** One live session of the account, as the page and the API show it. */
export interface AccountSession {
  readonly sid: string;
  /**
   * A browser's sign-in, or the logout-only session a registration or a
   * password reset left (#1144), or an app's sign-in at the authorization
   * challenge endpoint (#665), which no browser holds.
   */
  readonly kind: SessionKind;
  /** Whether it is the caller's own: the page's browser session, or the token's `sid`. */
  readonly current: boolean;
  readonly createdAt: number;
  readonly lastSeenAt: number;
  readonly userAgent: string | null;
  readonly ipAddress: string | null;
  /**
   * The clients it signed in to, oldest first, each named by the client
   * display rules (#900, #699): never the name a client declared as if the
   * server verified it.
   */
  readonly clients: readonly string[];
}

/** One page of the account's live sessions, and the cursor of the next one. */
export interface AccountSessionPage {
  readonly items: readonly AccountSession[];
  readonly nextCursor: string | null;
}

/**
 * One page of the account's live sessions, most recently used first.
 * `currentSid` names the caller's own session, which the page marks.
 *
 * @throws {InvalidCursorError} for a cursor this list did not issue
 */
export async function pageAccountSessions(
  fastify: FastifyInstance,
  owner: Pick<AccountSessionOwner, 'realmId' | 'userId'>,
  page: {
    readonly limit: number;
    readonly cursor?: string;
    readonly currentSid?: string;
  }
): Promise<AccountSessionPage> {
  let listed: Awaited<
    ReturnType<FastifyInstance['sessionService']['listLiveForUser']>
  >;
  try {
    listed = await fastify.sessionService.listLiveForUser({
      realmId: owner.realmId,
      userId: owner.userId,
      page: {
        limit: page.limit,
        ...(page.cursor === undefined ? {} : { cursor: page.cursor }),
      },
    });
  } catch (error) {
    if (error instanceof InvalidSessionCursorError)
      throw new InvalidCursorError();
    throw error;
  }
  const named = await shownClientNames(fastify, owner.realmId, listed.items);
  return {
    items: listed.items.map((item) => ({
      sid: item.sid,
      kind: item.kind,
      current: page.currentSid !== undefined && item.sid === page.currentSid,
      createdAt: item.createdAt,
      lastSeenAt: item.lastSeenAt,
      userAgent: item.userAgent,
      ipAddress: item.ipAddress,
      clients: item.clients.map(
        (client) => named.get(client.oauthClientId) ?? client.name
      ),
    })),
    nextCursor: listed.nextCursor,
  };
}

/**
 * How a session's client is named where the person reads it: the host the
 * server verified, or "An unverified app", with the name it declared only as
 * what it calls itself (#900, ADR-019 Decision 6).
 */
export function shownClientName(
  display: ReturnType<typeof clientDisplay>
): string {
  if (display.verifiedDomain) return display.verifiedDomain.host;
  return display.declaredName === undefined
    ? 'An unverified app'
    : `An unverified app that calls itself “${display.declaredName}”`;
}

type ListedItem = Awaited<
  ReturnType<FastifyInstance['sessionService']['listLiveForUser']>
>['items'][number];

/** The clients a page of sessions served, by their row id, named by the display rules. */
async function shownClientNames(
  fastify: FastifyInstance,
  realmId: string,
  items: readonly ListedItem[]
): Promise<ReadonlyMap<string, string>> {
  const served = new Map<string, ListedItem['clients'][number]>();
  for (const item of items) {
    for (const client of item.clients) served.set(client.oauthClientId, client);
  }
  const named = new Map<string, string>();
  // One read per client, not per session: a page's sessions share a few.
  for (const [id, record] of served) {
    const client = await fastify.repositories.oauthClients.findById(
      realmId,
      id
    );
    named.set(
      id,
      shownClientName(
        clientDisplay(
          client === undefined
            ? // Deleted since: what the session's record named of it, verified by nothing.
              {
                clientId: record.clientId,
                name: record.name,
                metadata: null,
                dynamicRegisteredAt: null,
                createdAt: null,
              }
            : {
                clientId: client.clientId,
                name: client.name,
                metadata: client.metadata as Record<string, unknown> | null,
                dynamicRegisteredAt: client.dynamicRegisteredAt,
                createdAt: client.createdAt,
                provisionedByOperator: client.provisionedByOperator,
                verifiedDomain: client.verifiedDomain,
              }
        )
      )
    );
  }
  return named;
}

/** The `user.signed_out` event of a sign-out, as the owner's call records it. */
function recordSignedOut(
  request: FastifyRequest,
  owner: AccountSessionOwner,
  sid: string | undefined
): Promise<string> {
  return emitUserEvent(
    request,
    'urn:qauth:event:user.signed_out:v1-rc.0',
    sid === undefined ? {} : { sid },
    {
      realmId: owner.realmId,
      userId: owner.userId,
      clientId: owner.clientId ?? null,
      actor: 'user',
      ...(owner.act === undefined ? {} : { act: owner.act }),
    }
  );
}

/**
 * End one of the account's sessions (`account.sessions.delete`): its cookie
 * stops working, every client it signed in to is queued a back-channel
 * logout by the revocation itself (#624), and the refresh-token families its
 * sign-in opened end, those of Authority Trees as `rule` says. Recorded as
 * `user.signed_out` with its `sid`. A session of another account is
 * `not_found`, untouched. One of the account's that has already ended is
 * `not_found` too, but its families are swept again: a call that ended the
 * session and failed before the sweep leaves them to its retry, which the
 * session service answers `already_ended`.
 */
export async function endAccountSession(
  fastify: FastifyInstance,
  request: FastifyRequest,
  owner: AccountSessionOwner,
  sid: string,
  rule: TreeRule
): Promise<{ readonly kind: 'ended' | 'not_found' }> {
  const { realmId, userId } = owner;
  const result = await revokeBrowserSession(
    fastify,
    realmId,
    sid,
    'sign_out',
    { type: 'user', id: userId },
    userId
  );
  // With `userId` given, the service answers another user's session as not
  // found, so an ended one here is the account's own.
  if (result.outcome === 'not_found') return { kind: 'not_found' };
  // A refresh family names no session: the families its sign-in opened carry
  // its `auth_time` (#662), as a removed new credential finds them (#1064).
  // The revocation spent the session's codes already, so none redeemed
  // after it opens a family this sweep misses. The sweep revokes only live
  // families, so running it again ends nothing twice.
  await fastify.repositories.refreshTokens.revokeFamiliesOfSignIns(
    userId,
    [result.session.authTime],
    'session_ended',
    rule
  );
  // And, for a logout-only session (#1144), the families its codes started,
  // which `session_refresh_families` links to it: a registration's or a
  // reset's codes carry no `auth_time`, so the sweep above cannot find them.
  // An app sign-in's (#665) do, so the sweep above has revoked them already,
  // as it has a browser session's only links, the families the
  // administrative consent started from it (#958).
  await fastify.repositories.refreshTokens.revokeFamiliesOfSession(
    userId,
    result.session.id,
    'session_ended',
    rule
  );
  if (result.outcome === 'already_ended') return { kind: 'not_found' };
  // The stored id, lowercase as the ID tokens' `sid` is, which a Shared
  // Signals receiver matches on.
  await recordSignedOut(request, owner, result.session.id);
  return { kind: 'ended' };
}

/**
 * Sign out everywhere (`account.sessions.endAll`): every session of the
 * account ends but `keepSid`, when the caller asks to keep its own, each
 * client a session signed in to is queued a back-channel logout, and every
 * unredeemed code and refresh-token family of the account ends, the families of
 * Authority Trees as `trees` says. An agent's unredeemed code ends whatever it
 * says: no tree has started from it. Recorded as `user.signed_out` without a
 * `sid`, or, when a session was kept, once per session it ended, with its
 * `sid`. A session is kept only when the one asked for is still live after
 * the sweep: a token may name a session that has ended since, and then every
 * session has ended, as the `sid`-less event says.
 *
 * @returns the ids of the sessions it ended
 */
export async function endAllAccountSessions(
  fastify: FastifyInstance,
  request: FastifyRequest,
  owner: AccountSessionOwner,
  options: TreeRule & { readonly keepSid?: string }
): Promise<readonly string[]> {
  const { realmId, userId } = owner;
  // A logout-only session (#1144) is no caller's own to keep: no browser holds
  // it, and signing out everywhere ends it with its logout tokens, even when
  // the caller's token names it.
  const keepSid =
    options.keepSid === undefined ||
    (await isLogoutOnlySession(fastify, realmId, options.keepSid))
      ? undefined
      : options.keepSid;
  const ended = await endBrowserSessions(fastify, realmId, userId, {
    reason: 'sign_out_everywhere',
    ...(keepSid === undefined ? {} : { exceptSid: keepSid }),
  });
  // Codes first: one redeemed after the sweep below would mint a refresh
  // token that survives it.
  await fastify.repositories.authorizationCodes.invalidateForUser(userId);
  await fastify.repositories.refreshTokens.revokeAllForUser(userId, 'logout', {
    trees: options.trees,
  });
  const kept =
    keepSid !== undefined &&
    (await isLiveSessionOf(fastify, realmId, userId, keepSid));
  if (kept) {
    for (const sid of ended) await recordSignedOut(request, owner, sid);
  } else {
    await recordSignedOut(request, owner, undefined);
  }
  return ended;
}

/** A session id as the tokens carry it: a UUID. */
const SESSION_ID =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** Whether `sid` names a logout-only session of the realm (#1144), whatever its state. */
async function isLogoutOnlySession(
  fastify: FastifyInstance,
  realmId: string,
  sid: string
): Promise<boolean> {
  if (!SESSION_ID.test(sid)) return false;
  const row = await fastify.repositories.sessions.findById(
    realmId,
    sid.toLowerCase()
  );
  return row?.kind !== undefined && row.kind !== 'browser';
}

/** Whether `sid` names a live session of the user in the realm. */
async function isLiveSessionOf(
  fastify: FastifyInstance,
  realmId: string,
  userId: string,
  sid: string
): Promise<boolean> {
  const session = await fastify.sessionService.get({ realmId, sid });
  return session !== null && session.userId === userId;
}
