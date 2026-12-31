import { BadRequestError, NotFoundError } from '@qauth-labs/shared-errors';
import type { EventEnvelope } from '@qauth-labs/shared-events';
import type { FastifyInstance, FastifyRequest } from 'fastify';

import { readPage } from '../api-conventions/cursor';
import type { Page } from '../api-conventions/paging';
import { rfc3339, rfc3339OrNull } from '../api-conventions/time';
import type {
  ClientAccessRevocationRepresentation,
  ClientRefreshFamilyRepresentation,
  ClientSessionRepresentation,
} from '../schemas/client-sessions';
import { joinedNameOf } from './account-name';
import { emitUserEvent, type UserEventOptions } from './user-events';

/**
 * A client's sessions and refresh families (#625, ADR-020 §3): the one
 * service the developer API and the admin API call to list them and to
 * revoke one or all. Who may act on which client is decided here, from the
 * caller it is given: a developer acts only on a client of the realm they
 * own, an admin on any client of the realm the call targets (ADR-019
 * Decision 1). Any other client is 404, as one that does not exist (ADR-012).
 *
 * A session here is a browser session that signed a user in to this client.
 * Ending one ends only the client's part of it: the client is no longer
 * listed as signed in with it, its unredeemed codes from it are spent, the
 * refresh families that sign-in opened for the client are revoked, and the
 * client is told by back-channel logout. The user stays signed in to QAuth
 * and to every other client the session served, so a developer's revocation
 * never reaches past their own client. Revoking all does that for every
 * session and revokes every refresh family of the client: every user of the
 * client must sign in to it again, which is why the admin API makes it a
 * security operation and the developer API asks for a typed confirmation.
 * Each revocation takes the refresh tokens away at once; an access token
 * already issued runs out within its lifetime, as after a consent's
 * revocation.
 *
 * No answer carries a token, a hash, an address, where a session was used
 * from or another client it served: a user is an opaque id and the display
 * name of the profile, which a developer sees only when the user shared
 * their profile with the client (`displayNames`).
 */

type Repositories = FastifyInstance['repositories'];

/** A database transaction, as the event store and the repositories take it. */
type DbTransaction = NonNullable<UserEventOptions['tx']>;

/** A live refresh family of a client, as the repository pages it. */
type ClientRefreshFamily = Awaited<
  ReturnType<Repositories['refreshTokens']['pageLiveFamiliesOfClient']>
>[number];

/** A session as the repository lists it for a client. */
type ListedSession = Awaited<
  ReturnType<Repositories['sessions']['listForClient']>
>[number];

/** Why a client's part of a session ended. */
type ClientSessionEndReason = Parameters<
  Repositories['sessions']['endClientSession']
>[3];

/** The actor of an event an admin's call records. */
type EventActor = NonNullable<EventEnvelope['actor']>;

/** Who acts on a client's sessions: its developer, or an admin of the realm. */
export type ClientSessionsCaller =
  | { readonly kind: 'developer'; readonly developerId: string }
  | { readonly kind: 'admin'; readonly actor: EventActor };

/** The client a call names, and who makes it. */
export interface ClientSessionsTarget {
  /** The realm of the call: the request's for the developer API, the path's for the admin API. */
  readonly realmId: string;
  /** The client's `oauth_clients.id`. */
  readonly clientId: string;
  readonly caller: ClientSessionsCaller;
  /**
   * The transaction to run in: the admin handler's, which its audit row
   * commits with. Without it, a write opens one of its own.
   */
  readonly tx?: DbTransaction;
}

/** The `revoked_reason` of the refresh tokens a revocation here revokes. */
export const CLIENT_ACCESS_REVOKE_REASON = 'client_access_revoked';

/** How many sessions one statement of a revocation of all ends. */
const END_ALL_BATCH = 500;

/** The scope that releases a user's name to a client (OIDC Core §5.4). */
const PROFILE_SCOPE = 'profile';

/** The most an event's count says: its schema's bound. */
const EVENT_COUNT_MAX = 1_000_000;

/** A count as an event carries it: at most {@link EVENT_COUNT_MAX}. */
const eventCount = (n: number): number => Math.min(n, EVENT_COUNT_MAX);

/** The client a target names, as this service needs it. */
interface TargetClient {
  readonly id: string;
  readonly realmId: string;
  readonly clientId: string;
}

/** The session-end reason that names the caller: `admin`, or `client_owner` for a developer. */
function endReasonOf(caller: ClientSessionsCaller): ClientSessionEndReason {
  return caller.kind === 'admin' ? 'admin' : 'client_owner';
}

/**
 * The client the target names, when the caller may act on it: one of the
 * realm, and for a developer one they own. Any other is 404.
 *
 * A revocation passes `lock`: the client's row is then locked
 * `FOR NO KEY UPDATE` until `tx` ends, as the admin API's client operations
 * lock it (`findByIdForAdminUpdate`), before any session, code or token. Two
 * revocations of one client, from either API, so run one after the other
 * instead of locking a session and a code in opposite orders, and the lock
 * still lets a token insert's foreign-key check through.
 *
 * @throws NotFoundError for a client the caller may not act on
 */
async function targetClient(
  fastify: FastifyInstance,
  target: ClientSessionsTarget,
  tx: DbTransaction | undefined,
  lock = false
): Promise<TargetClient> {
  const row =
    lock && tx !== undefined
      ? await fastify.repositories.oauthClients.findByIdForAdminUpdate(
          target.realmId,
          target.clientId,
          tx
        )
      : await fastify.repositories.oauthClients.findById(
          target.realmId,
          target.clientId,
          tx
        );
  if (
    row === undefined ||
    (target.caller.kind === 'developer' &&
      row.developerId !== target.caller.developerId)
  ) {
    throw new NotFoundError('OAuthClient', target.clientId);
  }
  return { id: row.id, realmId: row.realmId, clientId: row.clientId };
}

/**
 * The display names of the users `ids` of the client's realm, by id. An admin
 * sees every user's. A developer sees only the names their users shared with
 * the client: those whose consent to it includes `profile`, the scope that
 * releases the name in a token. Any other user is an id alone.
 */
async function displayNames(
  fastify: FastifyInstance,
  client: TargetClient,
  caller: ClientSessionsCaller,
  ids: readonly string[],
  tx: DbTransaction | undefined
): Promise<ReadonlyMap<string, string | null>> {
  const shown =
    caller.kind === 'admin'
      ? ids
      : await fastify.repositories.oauthConsents.listUsersGranting(
          client.realmId,
          client.id,
          ids,
          PROFILE_SCOPE,
          tx
        );
  const rows = await fastify.repositories.users.findProfileNames(
    client.realmId,
    shown,
    tx
  );
  return new Map(rows.map((row) => [row.id, joinedNameOf(row) ?? null]));
}

/** The event options of a revocation: the client is the subject, the caller the actor. */
function eventOptions(
  client: TargetClient,
  caller: ClientSessionsCaller,
  tx: DbTransaction
): UserEventOptions {
  return caller.kind === 'developer'
    ? {
        tx,
        realmId: client.realmId,
        userId: caller.developerId,
        subject: { type: 'client', id: client.clientId },
        clientId: client.clientId,
        actor: 'user',
      }
    : {
        tx,
        realmId: client.realmId,
        subject: { type: 'client', id: client.clientId },
        actor: caller.actor,
      };
}

/** Run `work` in the target's transaction, or in one of its own. */
function inTransaction<T>(
  fastify: FastifyInstance,
  target: ClientSessionsTarget,
  work: (tx: DbTransaction) => Promise<T>
): Promise<T> {
  return target.tx === undefined
    ? fastify.db.transaction(work)
    : work(target.tx);
}

/**
 * One page of the client's live refresh families, newest first.
 *
 * @throws NotFoundError for a client the caller may not act on
 * @throws InvalidCursorError for a cursor this list did not issue
 */
export async function pageClientRefreshFamilies(
  fastify: FastifyInstance,
  target: ClientSessionsTarget,
  page: {
    readonly list: string;
    readonly limit: number;
    readonly cursor: string | undefined;
  }
): Promise<Page<ClientRefreshFamilyRepresentation>> {
  const client = await targetClient(fastify, target, target.tx);
  const listed = await readPage(
    {
      // Bound to the client: a cursor of another client's list is refused.
      list: `${page.list}.${client.id}.refresh-families`,
      limit: page.limit,
      cursor: page.cursor,
      position: (row: ClientRefreshFamily) => ({
        at: row.createdAt,
        id: row.familyId,
      }),
      item: (row: ClientRefreshFamily) => row,
    },
    (keyset) =>
      fastify.repositories.refreshTokens.pageLiveFamiliesOfClient(
        client.realmId,
        client.id,
        keyset,
        target.tx
      )
  );
  const names = await displayNames(
    fastify,
    client,
    target.caller,
    listed.items.map((row) => row.userId),
    target.tx
  );
  return {
    items: listed.items.map((row) => ({
      familyId: row.familyId,
      user: { id: row.userId, displayName: names.get(row.userId) ?? null },
      scopes: [...row.scopes],
      createdAt: rfc3339(row.createdAt),
      lastUsedAt: rfc3339OrNull(row.lastUsedAt),
      expiresAt: rfc3339(row.expiresAt),
    })),
    nextCursor: listed.nextCursor,
  };
}

/**
 * One page of the sessions that signed a user in to the client and are not
 * revoked, newest first.
 *
 * @throws NotFoundError for a client the caller may not act on
 * @throws InvalidCursorError for a cursor this list did not issue
 */
export async function pageClientSessions(
  fastify: FastifyInstance,
  target: ClientSessionsTarget,
  page: {
    readonly list: string;
    readonly limit: number;
    readonly cursor: string | undefined;
  }
): Promise<Page<ClientSessionRepresentation>> {
  const client = await targetClient(fastify, target, target.tx);
  const listed = await readPage(
    {
      list: `${page.list}.${client.id}.sessions`,
      limit: page.limit,
      cursor: page.cursor,
      position: (row: ListedSession) => ({
        at: row.session.createdAt,
        id: row.session.id,
      }),
      item: (row: ListedSession) => row,
    },
    (keyset) =>
      fastify.repositories.sessions.listForClient(
        client.realmId,
        client.id,
        {
          limit: keyset.limit,
          ...(keyset.after === undefined
            ? {}
            : { after: { createdAt: keyset.after.at, id: keyset.after.id } }),
        },
        target.tx
      )
  );
  const names = await displayNames(
    fastify,
    client,
    target.caller,
    listed.items.map((row) => row.session.userId),
    target.tx
  );
  return {
    items: listed.items.map(({ session, clients }) => {
      // Only this client's own registry row: never the others the session served.
      const own = clients.find((served) => served.oauthClientId === client.id);
      return {
        sessionId: session.id,
        user: {
          id: session.userId,
          displayName: names.get(session.userId) ?? null,
        },
        signedInAt: rfc3339(session.authTime),
        firstSeenAt: rfc3339(own?.firstSeenAt ?? session.createdAt),
        expiresAt: rfc3339(session.expiresAt),
      };
    }),
    nextCursor: listed.nextCursor,
  };
}

/**
 * Revoke one live refresh family of the client: every refresh token of it
 * answers `invalid_grant` from then on. Records `client.access_revoked`.
 *
 * @throws NotFoundError for a client the caller may not act on, and for a
 *   family the client holds no live (unrevoked, unexpired) token of
 */
export async function revokeClientRefreshFamily(
  fastify: FastifyInstance,
  request: FastifyRequest,
  target: ClientSessionsTarget,
  familyId: string
): Promise<string> {
  return inTransaction(fastify, target, async (tx) => {
    const client = await targetClient(fastify, target, tx, true);
    const revoked =
      await fastify.repositories.refreshTokens.revokeFamilyOfClient(
        client.realmId,
        client.id,
        familyId,
        CLIENT_ACCESS_REVOKE_REASON,
        tx
      );
    if (revoked === 0) throw new NotFoundError('RefreshFamily', familyId);
    await emitUserEvent(
      request,
      'urn:qauth:event:client.access_revoked:v1-rc.0',
      {
        target: 'refresh_family',
        refreshFamilyId: familyId,
        revokedRefreshCount: eventCount(revoked),
        endedSessionCount: 0,
      },
      eventOptions(client, target.caller, tx)
    );
    return client.clientId;
  });
}

/**
 * End the client's part of one session: the session no longer signs the user
 * in to the client, its unredeemed codes for the client are spent, the
 * refresh families its sign-in opened for the client are revoked, and the
 * client is told by back-channel logout when it has a
 * `backchannel_logout_uri`. The session stays live for every other client.
 * Records `client.access_revoked`.
 *
 * @throws NotFoundError for a client the caller may not act on, and for a
 *   session that is not live for the client
 */
export async function endClientSession(
  fastify: FastifyInstance,
  request: FastifyRequest,
  target: ClientSessionsTarget,
  sessionId: string
): Promise<string> {
  return inTransaction(fastify, target, async (tx) => {
    const client = await targetClient(fastify, target, tx, true);
    const ended = await fastify.repositories.sessions.endClientSession(
      client.realmId,
      sessionId,
      client.id,
      endReasonOf(target.caller),
      tx
    );
    if (ended === undefined) throw new NotFoundError('Session', sessionId);
    const revoked =
      await fastify.repositories.refreshTokens.revokeClientFamiliesOfSignIn(
        ended.session.userId,
        client.id,
        { sessionId: ended.session.id, authTime: ended.session.authTime },
        CLIENT_ACCESS_REVOKE_REASON,
        tx
      );
    await emitUserEvent(
      request,
      'urn:qauth:event:client.access_revoked:v1-rc.0',
      {
        target: 'session',
        sid: ended.session.id,
        revokedRefreshCount: eventCount(revoked),
        endedSessionCount: 1,
      },
      eventOptions(client, target.caller, tx)
    );
    return client.clientId;
  });
}

/**
 * Whether `typed` confirms a revocation of all of `client`'s access: it is
 * the client's `client_id`, exactly. A developer types it before the
 * developer API revokes everything (#625).
 */
export function confirmsClient(
  client: { readonly clientId: string },
  typed: string
): boolean {
  return typed === client.clientId;
}

/** What a revocation of all of a client's access ended. */
export interface ClientAccessRevocation extends ClientAccessRevocationRepresentation {
  /** How many unredeemed codes it spent, which no answer tells. */
  readonly spentCodes: number;
}

/**
 * Revoke all of the client's access: its unredeemed codes are spent, every
 * refresh family it holds is revoked, and its part of every session is
 * ended, each such client told by back-channel logout. Every user stays
 * signed in to QAuth and to every other client. Records
 * `client.access_revoked`.
 *
 * A developer passes `confirmation`, the client's `client_id` as they typed
 * it; an admin's call is approved instead.
 *
 * @throws NotFoundError for a client the caller may not act on
 * @throws BadRequestError for a developer's confirmation that does not name the client
 */
export async function revokeAllClientAccess(
  fastify: FastifyInstance,
  request: FastifyRequest,
  target: ClientSessionsTarget,
  confirmation?: string
): Promise<ClientAccessRevocation> {
  return inTransaction(fastify, target, async (tx) => {
    const client = await targetClient(fastify, target, tx, true);
    if (
      target.caller.kind === 'developer' &&
      (confirmation === undefined || !confirmsClient(client, confirmation))
    ) {
      throw new BadRequestError(
        "The confirmation does not match the client's client_id: nothing was revoked."
      );
    }
    // Codes first, as clients.disable ends them: none redeemed meanwhile
    // opens a family the revocation misses.
    const spentCodes =
      await fastify.repositories.authorizationCodes.invalidateForClient(
        client.id,
        tx
      );
    const reason = endReasonOf(target.caller);
    let endedSessions = 0;
    let after: string | null = null;
    for (;;) {
      const batch = await fastify.repositories.sessions.endClientSessions(
        client.realmId,
        client.id,
        reason,
        { after, limit: END_ALL_BATCH },
        tx
      );
      endedSessions += batch.ended.length;
      if (batch.selected < END_ALL_BATCH || batch.last === null) break;
      after = batch.last;
    }
    // The client's exclusive token lock last, once the batches have spent
    // every code of the sessions: a redemption of a code minted meanwhile
    // holds that code while it waits for the lock shared, so taking the lock
    // before the batches would leave a batch waiting for that code, and the
    // redemption for the lock. Taken last, it waits for every redemption and
    // rotation in flight to commit, then revokes what they issued too. It is
    // also held only as long as this revocation of the tokens.
    const revokedRefreshTokens =
      await fastify.repositories.refreshTokens.revokeAllForClient(
        client.id,
        CLIENT_ACCESS_REVOKE_REASON,
        tx
      );
    await emitUserEvent(
      request,
      'urn:qauth:event:client.access_revoked:v1-rc.0',
      {
        target: 'all',
        revokedRefreshCount: eventCount(revokedRefreshTokens),
        endedSessionCount: eventCount(endedSessions),
      },
      eventOptions(client, target.caller, tx)
    );
    return { revokedRefreshTokens, endedSessions, spentCodes };
  });
}
