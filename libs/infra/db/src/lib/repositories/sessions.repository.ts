import {
  and,
  asc,
  count,
  desc,
  eq,
  exists,
  getTableColumns,
  gt,
  gte,
  inArray,
  isNotNull,
  isNull,
  lt,
  lte,
  ne,
  or,
  type SQL,
  sql,
  type SQLWrapper,
} from 'drizzle-orm';

import type {
  ClientSessionEndReason,
  Database,
  DbTransaction,
  EndedClientSession,
  EndedClientSessionsBatch,
  EventsRepository,
  ListedSession,
  NewSession,
  RevokedSession,
  RevokedSessionsBatch,
  RevokeSessionFilter,
  Session,
  SessionClient,
  SessionClientDetail,
  SessionListPage,
  SessionLogoutDelivery,
  SessionsRepository,
  UpdateSessionLastSeenOptions,
} from '../../types';
import type { DbClient } from '../db';
import { oauthClients, realms } from '../schema/core';
import type { EventDeliveryStatus } from '../schema/event-deliveries';
import {
  sessionClients,
  type SessionRevokedReason,
  sessions,
} from '../schema/sessions';
import { authorizationCodes } from '../schema/tokens';
import { createEventsRepository } from './events.repository';
import { allowLongStatement, withLongStatement } from './long-statement';
import { returnedRow } from './returned-row';

/**
 * The event a revocation writes for each client to notify by back-channel
 * logout (#624): `user.client_session_ended` of `@qauth-labs/shared-events`.
 */
const CLIENT_SESSION_ENDED_EVENT =
  'urn:qauth:event:user.client_session_ended:v1-rc.0';

/**
 * The most credentials a session names as bound or proved while new (#1064):
 * a sign-in names at most a few, and {@link SessionsRepository.nameNewCredential}
 * adds one a later change made under the session, so the row stays small.
 */
export const SESSION_NEW_CREDENTIALS_MAX = 16;

/**
 * The most sessions {@link SessionsRepository.listLogoutDeliveries} reads the
 * logout notices of in one call (#1510): `session_logout_deliveries`
 * (migration 0127) reads no more, and the longest page of a list is as long.
 */
export const SESSION_LOGOUT_DELIVERIES_MAX = 200;

/** A row of `session_logout_deliveries`, as the driver answers it: a `bigint` as text. */
interface LogoutDeliveryRow extends Record<string, unknown> {
  session_id: string;
  client_id: string;
  queued_at: string;
  status: EventDeliveryStatus | null;
  attempt_count: number | null;
  next_attempt_at: string | null;
  last_status_code: number | null;
  last_error_class: string | null;
  finished_at: string | null;
}

/** Options of {@link createSessionsRepository}. */
export interface SessionsRepositoryOptions {
  /**
   * Where a revocation writes its back-channel logout notices (#624), in its
   * own transaction: the database plugin's event store repository, which
   * hands each event to telemetry once it commits. One without telemetry on
   * `defaultDb` when absent, so no revocation ends a session without its
   * notices.
   */
  readonly events?: Pick<EventsRepository, 'emit'>;
}

/**
 * Factory for the browser sessions repository (ADR-019 Decision 3, issue
 * #468), and of the registry of the clients each session served
 * (`session_clients`, issue #549), with the session lists, the bulk
 * revocations and the purge (issue #550).
 *
 * Every statement but the inserts filters on the realm id it is given, so a
 * session id from one realm never reaches a row of another.
 *
 * @param defaultDb - Database client to use for queries
 * @returns Repository implementing {@link SessionsRepository}
 */
export function createSessionsRepository(
  defaultDb: DbClient,
  options: SessionsRepositoryOptions = {}
): SessionsRepository {
  const events =
    options.events ?? createEventsRepository(defaultDb as Database);

  /**
   * The registry rows of the realm's live sessions (not revoked, before
   * `expires_at`) that `where` selects, oldest first. The join on `sessions`
   * is what confines them to the realm.
   */
  async function registryRows(
    realmId: string,
    where: SQL | undefined,
    tx?: DbClient
  ): Promise<SessionClient[]> {
    const invoker = tx ?? defaultDb;
    return invoker
      .select({
        sessionId: sessionClients.sessionId,
        oauthClientId: sessionClients.oauthClientId,
        firstSeenAt: sessionClients.firstSeenAt,
      })
      .from(sessionClients)
      .innerJoin(sessions, eq(sessions.id, sessionClients.sessionId))
      .where(
        and(
          eq(sessions.realmId, realmId),
          isNull(sessions.revokedAt),
          gt(sessions.expiresAt, Date.now()),
          where
        )
      )
      .orderBy(
        asc(sessionClients.firstSeenAt),
        asc(sessionClients.sessionId),
        asc(sessionClients.oauthClientId)
      );
  }

  /**
   * Run `work` in a READ COMMITTED transaction: a new one, or a savepoint of
   * the caller's `tx` once it is checked to be READ COMMITTED. Only that
   * level gives each statement of a revocation a snapshot taken after the
   * rows were locked (see {@link finishEnded}), so a `tx` at another level is
   * refused before anything is written.
   *
   * A transaction of its own that Postgres aborts as a deadlock is run again,
   * up to {@link DEADLOCK_ATTEMPTS} times: it wrote nothing, so a second run
   * is the same revocation. Revocations lock sessions in id order, so they
   * cannot deadlock among themselves; deleting a client or a realm cascades
   * through `session_clients` in another order and can. In a caller's
   * transaction the error is the caller's.
   *
   * It outwaits a revocation of a whole client or realm that holds the same
   * sessions (`allowLongStatement`): given up, it would leave them live, and
   * a password change goes on without it.
   */
  async function inReadCommitted<T>(
    method: string,
    work: (t: DbClient) => Promise<T>,
    tx?: DbClient
  ): Promise<T> {
    const outwait = async (t: DbClient): Promise<T> => {
      await allowLongStatement(t);
      return work(t);
    };
    if (tx === undefined) {
      for (let attempt = 1; ; attempt++) {
        try {
          return await defaultDb.transaction(outwait, {
            isolationLevel: 'read committed',
          });
        } catch (error) {
          if (attempt >= DEADLOCK_ATTEMPTS || !isDeadlock(error)) throw error;
        }
      }
    }
    const { rows } = await tx.execute<{ level: string }>(
      sql`select current_setting('transaction_isolation') as level`
    );
    const level = rows[0]?.level;
    if (level !== 'read committed') {
      throw new Error(
        `${method} needs a READ COMMITTED transaction, and the caller's runs ${String(level)}`
      );
    }
    return tx.transaction(outwait);
  }

  /**
   * The registry rows of `rows` with their clients' public identity, oldest
   * first. A row whose client is gone, or is not of the session's realm,
   * is left out.
   */
  async function withClientDetails(
    t: DbClient,
    rows: readonly SessionClient[],
    realmOf: ReadonlyMap<string, string>
  ): Promise<ClientDetailWithLogout[]> {
    if (rows.length === 0) return [];
    const ids = [...new Set(rows.map((row) => row.oauthClientId))];
    const clients = await t
      .select({
        id: oauthClients.id,
        realmId: oauthClients.realmId,
        clientId: oauthClients.clientId,
        name: oauthClients.name,
        backchannelLogoutUri: oauthClients.backchannelLogoutUri,
      })
      .from(oauthClients)
      .where(anyOf(oauthClients.id, ids));
    const byId = new Map(clients.map((client) => [client.id, client]));
    return rows
      .flatMap((row) => {
        const client = byId.get(row.oauthClientId);
        if (
          client === undefined ||
          client.realmId !== realmOf.get(row.sessionId)
        )
          return [];
        return [
          {
            detail: {
              ...row,
              clientId: client.clientId,
              clientName: client.name,
            },
            notify: typeof client.backchannelLogoutUri === 'string',
          },
        ];
      })
      .sort(
        ({ detail: a }, { detail: b }) =>
          a.firstSeenAt - b.firstSeenAt ||
          compare(a.sessionId, b.sessionId) ||
          compare(a.oauthClientId, b.oauthClientId)
      );
  }

  /**
   * What follows the `UPDATE` that ended `ended`, in the same transaction:
   * delete and return their registry rows, and spend their unredeemed codes.
   *
   * Separate statements, not CTEs beside the UPDATE: each reads a fresh
   * snapshot, taken after the UPDATE got the rows. A code minted under
   * `recordClient`'s share lock has committed its registry row by then, so the
   * row is seen, deleted and returned rather than outliving the session
   * unnoticed. The codes are spent as a logout spends a user's codes: an ID
   * token redeemed from one would name a session that has ended, and the same
   * fresh snapshot sees every code a `recordClient` committed with its row.
   *
   * Last, the back-channel logout notices (OpenID Connect Back-Channel Logout
   * 1.0, issue #624): one `user.client_session_ended` event per ended session
   * and client it served that has a `backchannel_logout_uri` now, written in
   * this transaction (the outbox of ADR-019 Decision 8). The delivery role
   * sends each client its logout token from it, so a notice commits with the
   * end or not at all, and a node that stops after the commit loses none.
   */
  async function finishEnded(
    t: DbClient,
    ended: readonly Session[],
    at: number
  ): Promise<RevokedSession[]> {
    if (ended.length === 0) return [];
    const ids = ended.map((session) => session.id);
    const only = ids.length === 1 ? ids[0] : undefined;
    const bySession =
      only === undefined
        ? anyOf(sessionClients.sessionId, ids)
        : eq(sessionClients.sessionId, only);
    const removed = await t.delete(sessionClients).where(bySession).returning();
    const clients = await withClientDetails(
      t,
      removed,
      new Map(ended.map((session) => [session.id, session.realmId]))
    );
    await t
      .update(authorizationCodes)
      .set({ used: true, usedAt: at })
      .where(
        and(
          only === undefined
            ? anyOf(authorizationCodes.sessionId, ids)
            : eq(authorizationCodes.sessionId, only),
          eq(authorizationCodes.used, false)
        )
      );
    const sorted = [...ended].sort((a, b) => compare(a.id, b.id));
    const served = clientsBySession(clients);
    for (const session of sorted) {
      for (const { detail, notify } of served.get(session.id) ?? []) {
        if (!notify) continue;
        await events.emit(t as DbTransaction, {
          type: CLIENT_SESSION_ENDED_EVENT,
          realm: session.realmId,
          subject: { type: 'user', id: session.userId },
          client: { id: detail.clientId },
          data: { sid: session.id, reason: session.revokedReason ?? 'unknown' },
        });
      }
    }
    return sorted.map((session) => ({
      session,
      clients: (served.get(session.id) ?? []).map(({ detail }) => detail),
    }));
  }

  /**
   * End the sessions `where` selects that are not yet revoked, with one
   * reason: lock them in id order (at most `limit`), then revoke them and
   * finish as {@link finishEnded}. Locking in one order keeps two bulk
   * revocations from deadlocking on each other's rows. A row another
   * transaction revokes while this one waits is re-checked after the wait
   * and dropped.
   */
  async function endSelected(
    t: DbClient,
    where: SQL | undefined,
    reason: SessionRevokedReason,
    limit?: number
  ): Promise<RevokedSessionsBatch> {
    const at = Date.now();
    const select = t
      .select({ id: sessions.id })
      .from(sessions)
      .where(and(isNull(sessions.revokedAt), where))
      .orderBy(asc(sessions.id))
      .$dynamic();
    const locked = await (
      limit === undefined ? select : select.limit(limit)
    ).for('update');
    const last = locked.at(-1);
    if (last === undefined) return { ended: [], last: null, selected: 0 };
    const ended = await t
      .update(sessions)
      .set({ revokedAt: at, revokedReason: reason })
      .where(
        and(
          anyOf(
            sessions.id,
            locked.map((row) => row.id)
          ),
          isNull(sessions.revokedAt)
        )
      )
      .returning();
    return {
      ended: await finishEnded(t, ended, at),
      last: last.id,
      selected: locked.length,
    };
  }

  /**
   * End one client's part of the realm's unrevoked sessions that `where`
   * selects (#625), at most `limit`, and leave the sessions live: lock the
   * session rows in id order, as {@link endSelected} does, so a code minted
   * under `recordClient`'s share lock has committed its registry row first.
   * The lock is `FOR NO KEY UPDATE`, since no session row changes: it waits
   * for that share lock as `FOR UPDATE` would, but not for the key-share
   * lock a code redemption's foreign-key check takes on the session when it
   * links its new refresh family, which would otherwise deadlock with this
   * end waiting for that redemption's code. Then, each in a fresh snapshot, delete the client's registry rows, spend
   * the client's unredeemed codes of those sessions, and write the client a
   * `user.client_session_ended` notice per session when it has a
   * `backchannel_logout_uri`. A session whose registry no longer holds the
   * client by then is passed over.
   *
   * With `codesToo`, a session is selected too when it is behind an unredeemed
   * code of the client while its registry does not hold the client, such as a
   * device's approved request it has not collected: the code is spent, and the
   * session is among the ended with no `client`, whom no notice is written.
   */
  async function endClientPart(
    t: DbClient,
    realmId: string,
    oauthClientId: string,
    where: SQL | undefined,
    reason: ClientSessionEndReason,
    limit: number,
    codesToo = false
  ): Promise<EndedClientSessionsBatch> {
    const at = Date.now();
    const registered = inArray(
      sessions.id,
      t
        .select({ id: sessionClients.sessionId })
        .from(sessionClients)
        .where(eq(sessionClients.oauthClientId, oauthClientId))
    );
    const holdsCode = exists(
      t
        .select({ one: sql`1` })
        .from(authorizationCodes)
        .where(
          and(
            eq(authorizationCodes.sessionId, sessions.id),
            eq(authorizationCodes.oauthClientId, oauthClientId),
            eq(authorizationCodes.used, false)
          )
        )
    );
    const locked = await t
      .select(getTableColumns(sessions))
      .from(sessions)
      .where(
        and(
          eq(sessions.realmId, realmId),
          isNull(sessions.revokedAt),
          codesToo ? or(registered, holdsCode) : registered,
          where
        )
      )
      .orderBy(asc(sessions.id))
      .limit(limit)
      .for('no key update', { of: sessions });
    const last = locked.at(-1);
    if (last === undefined) return { ended: [], last: null, selected: 0 };
    const ids = locked.map((session) => session.id);
    const removed = await t
      .delete(sessionClients)
      .where(
        and(
          anyOf(sessionClients.sessionId, ids),
          eq(sessionClients.oauthClientId, oauthClientId)
        )
      )
      .returning();
    const spent = await t
      .update(authorizationCodes)
      .set({ used: true, usedAt: at })
      .where(
        and(
          anyOf(authorizationCodes.sessionId, ids),
          eq(authorizationCodes.oauthClientId, oauthClientId),
          eq(authorizationCodes.used, false)
        )
      )
      .returning({ sessionId: authorizationCodes.sessionId });
    const clients = await withClientDetails(
      t,
      removed,
      new Map(locked.map((session) => [session.id, session.realmId]))
    );
    const ended: EndedClientSession[] = [];
    const served = clientsBySession(clients);
    for (const session of locked) {
      const part = served.get(session.id)?.[0];
      if (part === undefined) {
        if (codesToo && spent.some((code) => code.sessionId === session.id)) {
          ended.push({ session, client: null });
        }
        continue;
      }
      if (part.notify) {
        await events.emit(t as DbTransaction, {
          type: CLIENT_SESSION_ENDED_EVENT,
          realm: session.realmId,
          subject: { type: 'user', id: session.userId },
          client: { id: part.detail.clientId },
          data: { sid: session.id, reason },
        });
      }
      ended.push({ session, client: part.detail });
    }
    return { ended, last: last.id, selected: locked.length };
  }

  /**
   * One page of the realm's sessions that `where` selects, newest first, with
   * the clients each one's registry holds. `viaClient` joins the registry
   * first, for a `where` on its client.
   */
  async function listPage(
    realmId: string,
    where: SQL,
    page: SessionListPage,
    viaClient: boolean,
    tx?: DbClient
  ): Promise<ListedSession[]> {
    const invoker = tx ?? defaultDb;
    const after =
      page.after === undefined
        ? undefined
        : or(
            lt(sessions.createdAt, page.after.createdAt),
            and(
              eq(sessions.createdAt, page.after.createdAt),
              lt(sessions.id, page.after.id)
            )
          );
    const base = invoker
      .select(getTableColumns(sessions))
      .from(sessions)
      .$dynamic();
    const rows = await (
      viaClient
        ? base.innerJoin(
            sessionClients,
            eq(sessionClients.sessionId, sessions.id)
          )
        : base
    )
      .where(and(eq(sessions.realmId, realmId), where, after))
      .orderBy(desc(sessions.createdAt), desc(sessions.id))
      .limit(page.limit);
    return withRegistry(invoker, rows);
  }

  /**
   * The rows of a list, each with the clients its registry holds: none for a
   * revoked one.
   */
  async function withRegistry(
    invoker: DbClient,
    rows: Session[]
  ): Promise<ListedSession[]> {
    if (rows.length === 0) return [];
    // A revoked session holds no client. One a previous release revoked
    // during a rolling upgrade may still have registry rows; they are not
    // shown.
    const unrevoked = rows
      .filter((row) => row.revokedAt === null)
      .map((row) => row.id);
    const registry =
      unrevoked.length === 0
        ? []
        : await invoker
            .select()
            .from(sessionClients)
            .where(anyOf(sessionClients.sessionId, unrevoked));
    const clients = await withClientDetails(
      invoker,
      registry,
      new Map(rows.map((row) => [row.id, row.realmId]))
    );
    const served = clientsBySession(clients);
    return rows.map((session) => ({
      session,
      clients: (served.get(session.id) ?? []).map(({ detail }) => detail),
    }));
  }

  return {
    async create(data: NewSession, tx?: DbClient): Promise<Session> {
      const invoker = tx ?? defaultDb;
      // The type already leaves these out; a caller that casts them back in
      // still gets a database id and a live session.
      const rows = await invoker
        .insert(sessions)
        .values({
          ...data,
          id: undefined,
          revokedAt: null,
          revokedReason: null,
        })
        .returning();
      return returnedRow(rows, 'sessions.create');
    },

    async findById(
      realmId: string,
      id: string,
      tx?: DbClient
    ): Promise<Session | undefined> {
      const invoker = tx ?? defaultDb;
      const [session] = await invoker
        .select()
        .from(sessions)
        .where(and(eq(sessions.realmId, realmId), eq(sessions.id, id)))
        .limit(1);
      return session;
    },

    async updateLastSeen(
      realmId: string,
      id: string,
      options: UpdateSessionLastSeenOptions = {},
      tx?: DbClient
    ): Promise<boolean> {
      const invoker = tx ?? defaultDb;
      const now = Date.now();
      const written = await invoker
        .update(sessions)
        .set({ lastSeenAt: now })
        .where(
          and(
            eq(sessions.realmId, realmId),
            eq(sessions.id, id),
            isNull(sessions.revokedAt),
            gt(sessions.expiresAt, now),
            lte(sessions.lastSeenAt, now - (options.minIntervalMs ?? 0))
          )
        )
        .returning({ id: sessions.id });
      return written.length > 0;
    },

    async revoke(
      realmId: string,
      id: string,
      reason: SessionRevokedReason,
      filter: RevokeSessionFilter = {},
      tx?: DbClient
    ): Promise<RevokedSession | undefined> {
      const end = async (t: DbClient): Promise<RevokedSession | undefined> => {
        const at = Date.now();
        const [session] = await t
          .update(sessions)
          .set({ revokedAt: at, revokedReason: reason })
          .where(
            and(
              eq(sessions.realmId, realmId),
              eq(sessions.id, id),
              isNull(sessions.revokedAt),
              filter.userId === undefined
                ? undefined
                : eq(sessions.userId, filter.userId)
            )
          )
          .returning();
        if (session === undefined) return undefined;
        const [ended] = await finishEnded(t, [session], at);
        return ended;
      };
      return inReadCommitted('sessions.revoke', end, tx);
    },

    async listActiveForUser(
      realmId: string,
      userId: string,
      tx?: DbClient
    ): Promise<Session[]> {
      const invoker = tx ?? defaultDb;
      return invoker
        .select()
        .from(sessions)
        .where(
          and(
            eq(sessions.realmId, realmId),
            eq(sessions.userId, userId),
            isNull(sessions.revokedAt),
            gt(sessions.expiresAt, Date.now())
          )
        )
        .orderBy(desc(sessions.createdAt), desc(sessions.id));
    },

    async listNamingCredential(
      realmId: string,
      userId: string,
      credentialId: string,
      tx?: DbClient
    ): Promise<Session[]> {
      return (tx ?? defaultDb)
        .select()
        .from(sessions)
        .where(
          and(
            eq(sessions.realmId, realmId),
            eq(sessions.userId, userId),
            sql`${sessions.newCredentialIds} @> ${JSON.stringify([credentialId])}::jsonb`
          )
        )
        .orderBy(desc(sessions.createdAt), desc(sessions.id));
    },

    async nameNewCredential(
      realmId: string,
      sessionId: string,
      userId: string,
      credentialId: string,
      tx?: DbClient
    ): Promise<boolean> {
      const named = JSON.stringify([credentialId]);
      // One the session names already stays named once: a rebind keeps the
      // credential's id, so the same sign-in may name it again.
      const written = await (tx ?? defaultDb)
        .update(sessions)
        .set({
          newCredentialIds: sql`CASE WHEN ${sessions.newCredentialIds} @> ${named}::jsonb THEN ${sessions.newCredentialIds} ELSE ${sessions.newCredentialIds} || ${named}::jsonb END`,
        })
        .where(
          and(
            eq(sessions.realmId, realmId),
            eq(sessions.id, sessionId),
            eq(sessions.userId, userId),
            sql`(${sessions.newCredentialIds} @> ${named}::jsonb OR jsonb_array_length(${sessions.newCredentialIds}) < ${SESSION_NEW_CREDENTIALS_MAX})`
          )
        )
        .returning({ id: sessions.id });
      return written.length > 0;
    },

    async recordClient(
      realmId: string,
      sessionId: string,
      oauthClientId: string,
      tx: DbTransaction
    ): Promise<boolean> {
      // `FOR SHARE` holds off a concurrent `revoke` (an UPDATE of this row)
      // until `tx` ends, and that revocation then deletes the row written
      // here. One that committed first makes PostgreSQL re-check the WHERE
      // on the new row version, which drops the row: no live session.
      // The join refuses a client of another realm (ADR-019 Decision 1):
      // `session_clients` has no realm of its own.
      const [live] = await tx
        .select({ id: sessions.id })
        .from(sessions)
        .innerJoin(
          oauthClients,
          and(
            eq(oauthClients.id, oauthClientId),
            eq(oauthClients.realmId, sessions.realmId)
          )
        )
        .where(
          and(
            eq(sessions.realmId, realmId),
            eq(sessions.id, sessionId),
            isNull(sessions.revokedAt),
            gt(sessions.expiresAt, Date.now())
          )
        )
        .for('share', { of: sessions });
      if (live === undefined) return false;
      await tx
        .insert(sessionClients)
        .values({ sessionId: live.id, oauthClientId })
        .onConflictDoNothing();
      return true;
    },

    async lockLive(
      realmId: string,
      sessionId: string,
      tx: DbTransaction
    ): Promise<boolean> {
      // As `recordClient`: a revocation waits for `tx`, and one that
      // committed first leaves no row that still matches.
      const [live] = await tx
        .select({ id: sessions.id })
        .from(sessions)
        .where(
          and(
            eq(sessions.realmId, realmId),
            eq(sessions.id, sessionId),
            isNull(sessions.revokedAt),
            gt(sessions.expiresAt, Date.now())
          )
        )
        .for('share');
      return live !== undefined;
    },

    listClientsForSession(
      realmId: string,
      sessionId: string,
      tx?: DbClient
    ): Promise<SessionClient[]> {
      return registryRows(realmId, eq(sessionClients.sessionId, sessionId), tx);
    },

    listClientsForUser(
      realmId: string,
      userId: string,
      tx?: DbClient
    ): Promise<SessionClient[]> {
      return registryRows(realmId, eq(sessions.userId, userId), tx);
    },

    listSessionsForClient(
      realmId: string,
      oauthClientId: string,
      tx?: DbClient
    ): Promise<SessionClient[]> {
      return registryRows(
        realmId,
        eq(sessionClients.oauthClientId, oauthClientId),
        tx
      );
    },

    listForUser(realmId, userId, page, tx) {
      return listPage(realmId, eq(sessions.userId, userId), page, false, tx);
    },

    async listLiveForUser(realmId, userId, page, tx) {
      const invoker = tx ?? defaultDb;
      const after =
        page.after === undefined
          ? undefined
          : or(
              lt(sessions.lastSeenAt, page.after.lastSeenAt),
              and(
                eq(sessions.lastSeenAt, page.after.lastSeenAt),
                lt(sessions.id, page.after.id)
              )
            );
      const rows = await invoker
        .select(getTableColumns(sessions))
        .from(sessions)
        .innerJoin(realms, eq(realms.id, sessions.realmId))
        .where(and(liveSessionsOf(realmId, page, userId), after))
        .orderBy(desc(sessions.lastSeenAt), desc(sessions.id))
        .limit(page.limit);
      return withRegistry(invoker, rows);
    },

    async countLiveForUser(realmId, userId, at, tx) {
      const [row] = await (tx ?? defaultDb)
        .select({ value: count() })
        .from(sessions)
        .innerJoin(realms, eq(realms.id, sessions.realmId))
        .where(liveSessionsOf(realmId, at, userId));
      return row?.value ?? 0;
    },

    async listLiveForRealm(realmId, page, tx) {
      const invoker = tx ?? defaultDb;
      const rows = await invoker
        .select(getTableColumns(sessions))
        .from(sessions)
        .innerJoin(realms, eq(realms.id, sessions.realmId))
        .where(
          and(
            liveSessionsOf(realmId, page),
            page.after === undefined
              ? undefined
              : or(
                  lt(sessions.createdAt, page.after.createdAt),
                  and(
                    eq(sessions.createdAt, page.after.createdAt),
                    lt(sessions.id, page.after.id)
                  )
                )
          )
        )
        .orderBy(desc(sessions.createdAt), desc(sessions.id))
        .limit(page.limit);
      return withRegistry(invoker, rows);
    },

    async listEndedForRealm(realmId, page, tx) {
      return (tx ?? defaultDb)
        .select()
        .from(sessions)
        .where(
          and(
            eq(sessions.realmId, realmId),
            isNotNull(sessions.revokedAt),
            page.after === undefined
              ? undefined
              : or(
                  lt(sessions.revokedAt, page.after.revokedAt),
                  and(
                    eq(sessions.revokedAt, page.after.revokedAt),
                    lt(sessions.id, page.after.id)
                  )
                )
          )
        )
        .orderBy(desc(sessions.revokedAt), desc(sessions.id))
        .limit(page.limit);
    },

    async countLiveForRealm(realmId, at, tx) {
      const [row] = await withLongStatement(defaultDb, tx, (invoker) =>
        invoker
          .select({ value: count() })
          .from(sessions)
          .innerJoin(realms, eq(realms.id, sessions.realmId))
          .where(
            and(
              liveSessionsOf(realmId, at),
              at.activeSince === undefined
                ? undefined
                : gte(sessions.lastSeenAt, at.activeSince)
            )
          )
      );
      return row?.value ?? 0;
    },

    async listLogoutDeliveries(realmId, sessionIds, tx) {
      if (sessionIds.length > SESSION_LOGOUT_DELIVERIES_MAX) {
        throw new RangeError(
          `The logout deliveries of at most ${SESSION_LOGOUT_DELIVERIES_MAX} sessions are read at once`
        );
      }
      if (sessionIds.length === 0) return [];
      const { rows } = await (tx ?? defaultDb).execute<LogoutDeliveryRow>(
        sql`select * from "session_logout_deliveries"(${realmId}::uuid, ${sql.param([...sessionIds])}::uuid[])`
      );
      return rows.map((row): SessionLogoutDelivery => ({
        sessionId: row.session_id,
        clientId: row.client_id,
        queuedAt: Number(row.queued_at),
        delivery:
          row.status === null
            ? null
            : {
                status: row.status,
                attempts: row.attempt_count ?? 0,
                nextAttemptAt: Number(row.next_attempt_at),
                lastStatusCode: row.last_status_code,
                lastErrorClass: row.last_error_class,
                finishedAt:
                  row.finished_at === null ? null : Number(row.finished_at),
              },
      }));
    },

    listForClient(realmId, oauthClientId, page, tx) {
      return listPage(
        realmId,
        and(
          eq(sessionClients.oauthClientId, oauthClientId),
          isNull(sessions.revokedAt)
        ) as SQL,
        page,
        true,
        tx
      );
    },

    async endClientSession(realmId, sessionId, oauthClientId, reason, tx) {
      const batch = await inReadCommitted(
        'sessions.endClientSession',
        (t) =>
          endClientPart(
            t,
            realmId,
            oauthClientId,
            eq(sessions.id, sessionId),
            reason,
            1,
            true
          ),
        tx
      );
      return batch.ended[0];
    },

    endClientSessions(realmId, oauthClientId, reason, batch, tx) {
      return inReadCommitted(
        'sessions.endClientSessions',
        (t) =>
          endClientPart(
            t,
            realmId,
            oauthClientId,
            batch.after === null ? undefined : gt(sessions.id, batch.after),
            reason,
            batch.limit
          ),
        tx
      );
    },

    async revokeForUser(realmId, userId, reason, filter = {}, tx) {
      const batch = await inReadCommitted(
        'sessions.revokeForUser',
        (t) =>
          endSelected(
            t,
            and(
              eq(sessions.realmId, realmId),
              eq(sessions.userId, userId),
              filter.exceptId === undefined
                ? undefined
                : ne(sessions.id, filter.exceptId),
              filter.createdBefore === undefined
                ? undefined
                : lt(sessions.createdAt, filter.createdBefore)
            ),
            reason
          ),
        tx
      );
      return batch.ended;
    },

    revokeRealmBatch(realmId, reason, batch, tx) {
      return inReadCommitted(
        'sessions.revokeRealmBatch',
        (t) =>
          endSelected(
            t,
            and(
              eq(sessions.realmId, realmId),
              batch.after === undefined
                ? undefined
                : gt(sessions.id, batch.after),
              lte(sessions.createdAt, batch.createdThrough),
              batch.activeSince === undefined
                ? undefined
                : gte(sessions.lastSeenAt, batch.activeSince)
            ),
            reason,
            batch.limit
          ),
        tx
      );
    },

    revokeLapsedBatch(batch) {
      // The session service's rules (`sessionEnds`): the absolute end is the
      // stored `expires_at`, or earlier when the realm's current maximum
      // lifespan (SESSION_COOKIE_TTL without one) ends it sooner; the idle end
      // is the stored `last_seen_at` plus the realm's idle limit. Each end is
      // the first moment the session is no longer live.
      const { absoluteEnd, idleEnd } = sessionEndsOf(
        batch.defaultMaxLifespanMs
      );
      // A NULL idle end (no idle limit, or a logout-only session, #1144) is
      // never reached.
      const lapsed = or(
        sql`${absoluteEnd} <= ${batch.now}::bigint`,
        sql`(${idleEnd} IS NOT NULL AND ${idleEnd} <= ${batch.now}::bigint)`
      );
      return inReadCommitted('sessions.revokeLapsedBatch', async (t) => {
        const locked = await t
          .select({ id: sessions.id })
          .from(sessions)
          .innerJoin(realms, eq(realms.id, sessions.realmId))
          .where(
            and(
              isNull(sessions.revokedAt),
              batch.after === undefined
                ? undefined
                : gt(sessions.id, batch.after),
              lapsed
            )
          )
          .orderBy(asc(sessions.id))
          .limit(batch.limit)
          .for('update', { of: sessions });
        const last = locked.at(-1);
        if (last === undefined) return { ended: [], last: null, selected: 0 };
        // The end that came first names the reason; the absolute end wins a
        // tie, and a realm with no idle limit has a NULL idle end, which the
        // comparison leaves to the absolute end. `revoked_at` is the time of
        // the mark: retention counts from it, so a session a shortened
        // lifespan ends now is still listed for the whole retention.
        const ended = await t
          .update(sessions)
          .set({
            revokedAt: batch.now,
            revokedReason: sql`case when ${idleEnd} < ${absoluteEnd} then 'idle' else 'expired' end`,
          })
          .from(realms)
          .where(
            and(
              eq(realms.id, sessions.realmId),
              anyOf(
                sessions.id,
                locked.map((row) => row.id)
              ),
              isNull(sessions.revokedAt),
              lapsed
            )
          )
          .returning(getTableColumns(sessions));
        return {
          ended: await finishEnded(t, ended, batch.now),
          last: last.id,
          selected: locked.length,
        };
      });
    },

    async deleteEnded(batch) {
      // Only a row marked ended: one past its end but never marked waits for
      // the lapsed-ending step, which takes its registry rows and tells the
      // listeners (back-channel logout) first, and its retention counts from
      // that mark.
      const ended = lt(sessions.revokedAt, batch.before);
      const doomed = await defaultDb
        .select({ id: sessions.id })
        .from(sessions)
        .where(
          and(
            batch.after === undefined
              ? undefined
              : gt(sessions.id, batch.after),
            ended
          )
        )
        .orderBy(asc(sessions.id))
        .limit(batch.limit);
      const last = doomed.at(-1);
      if (last === undefined) return { deleted: 0, last: null, selected: 0 };
      // The condition again: a row is deleted only if it still holds when the
      // DELETE reaches it.
      const deleted = await defaultDb
        .delete(sessions)
        .where(
          and(
            anyOf(
              sessions.id,
              doomed.map((row) => row.id)
            ),
            ended
          )
        )
        .returning({ id: sessions.id });
      return {
        deleted: deleted.length,
        last: last.id,
        selected: doomed.length,
      };
    },
  };
}

/**
 * A session's two ends as SQL over `sessions` joined to its realm, by the
 * session service's rules (`sessionEnds`): the absolute end is the stored
 * `expires_at`, or earlier when the realm's current maximum lifespan
 * (`defaultMaxLifespanMs` for a realm without one) ends it sooner; the idle
 * end is the stored `last_seen_at` plus the realm's idle limit, NULL for a
 * realm without one, and NULL for a logout-only session (#1144), which no
 * browser uses and which ends at its absolute end alone. Each end is the first
 * moment the session is no longer live.
 */
function sessionEndsOf(defaultMaxLifespanMs: number): {
  absoluteEnd: SQL;
  idleEnd: SQL;
} {
  return {
    absoluteEnd: sql`least(${sessions.expiresAt}, ${sessions.createdAt} + coalesce(${realms.ssoMaxLifespan} * 1000, ${defaultMaxLifespanMs}::bigint))`,
    idleEnd: sql`(case when ${sessions.kind} = 'browser' then ${sessions.lastSeenAt} + ${realms.ssoIdleTimeout} * 1000 end)`,
  };
}

/**
 * The realm's live sessions at `at.now`, or only those of `userId`, over
 * `sessions` joined to its realm, by the rules `revokeLapsedBatch` ends
 * sessions by: not revoked, before its absolute end and, in a realm with an
 * idle limit, before its idle end.
 */
function liveSessionsOf(
  realmId: string,
  at: { readonly now: number; readonly defaultMaxLifespanMs: number },
  userId?: string
): SQL | undefined {
  const { absoluteEnd, idleEnd } = sessionEndsOf(at.defaultMaxLifespanMs);
  return and(
    eq(sessions.realmId, realmId),
    userId === undefined ? undefined : eq(sessions.userId, userId),
    isNull(sessions.revokedAt),
    sql`${absoluteEnd} > ${at.now}::bigint`,
    // NULL without an idle limit, and for a logout-only session (#1144).
    sql`(${idleEnd} IS NULL OR ${idleEnd} > ${at.now}::bigint)`
  );
}

/** How many times a transaction of its own is run when Postgres aborts it as a deadlock. */
const DEADLOCK_ATTEMPTS = 3;

/**
 * A client a session served, and whether its end is to be told to the client
 * by back-channel logout: it has a `backchannel_logout_uri`.
 */
interface ClientDetailWithLogout {
  readonly detail: SessionClientDetail;
  readonly notify: boolean;
}

/** `clients` by the session they were served in, each session's in the order given. */
function clientsBySession(
  clients: readonly ClientDetailWithLogout[]
): ReadonlyMap<string, readonly ClientDetailWithLogout[]> {
  const bySession = new Map<string, ClientDetailWithLogout[]>();
  for (const client of clients) {
    const served = bySession.get(client.detail.sessionId);
    if (served === undefined) bySession.set(client.detail.sessionId, [client]);
    else served.push(client);
  }
  return bySession;
}

/** Whether `error`, or the driver error drizzle wrapped in it, is a deadlock (40P01). */
function isDeadlock(error: unknown): boolean {
  for (let current: unknown = error, depth = 0; current && depth < 3; depth++) {
    if ((current as { code?: unknown }).code === '40P01') return true;
    current = (current as { cause?: unknown }).cause;
  }
  return false;
}

/**
 * `column = any($1::uuid[])`: the ids as ONE array parameter. `inArray` sends
 * one parameter per id, and the protocol allows at most 65,535, so a user
 * with that many sessions could not be signed out.
 */
function anyOf(column: SQLWrapper, ids: readonly string[]): SQL {
  return sql`${column} = any(${sql.param([...ids])}::uuid[])`;
}

/** Byte order of two ids: the order Postgres sorts `uuid` values in. */
function compare(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}
