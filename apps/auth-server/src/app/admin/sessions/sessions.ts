import type { FastifyInstance } from 'fastify';
import { z } from 'zod';

import { readPage } from '../../api-conventions/cursor';
import type { Page } from '../../api-conventions/paging';
import { pageSchema } from '../../api-conventions/paging';
import { rfc3339, rfc3339OrNull } from '../../api-conventions/time';
import { joinedNameOf } from '../../helpers/account-name';
import type { RealmSessionSettings } from '../../helpers/realm-session-settings';
import type { RealmSignOut } from '../../helpers/realm-sign-out';
import { clientSessionUserSchema } from '../../schemas/client-sessions';
import {
  type AdminUserClient,
  adminUserClientSchema,
  adminUserSessionClientSchema,
  adminUserSessionSchema,
  type DataServer,
  type DataTransaction,
  displayedClient,
  sessionClientsOf,
} from '../users/account-data';
import {
  requesterOf,
  requiredActionRequesterSchema,
} from '../users/required-actions';

/**
 * WHAT THE ADMIN API SHOWS OF A REALM'S SESSIONS (ADR-020 §3 and its
 * Appendix, issue #1510): every session of the realm, live or ended, whoever's
 * it is, and how far a realm-wide sign-out is.
 *
 * Read from Postgres, the sessions' source of truth (ADR-019 Decision 3), in
 * the admin call's transaction. A list of a whole realm says less of a person
 * than a list of one account: the user is an id and a display name, never an
 * address, and where a session was used from is on the account's own list
 * (`users.sessions.list`, `users.read`).
 *
 * An ended session shows where its back-channel logout stands: the clients
 * its end was told to, and each one's delivery. The admin role reads neither
 * the event store nor the delivery queue; a database function answers it for
 * the sessions of a page (migration 0127).
 */

type Sessions = FastifyInstance['repositories']['sessions'];
type LiveRow = Awaited<ReturnType<Sessions['listLiveForRealm']>>[number];
type SessionRow = LiveRow['session'];
type DeliveryRow = Awaited<
  ReturnType<Sessions['listLogoutDeliveries']>
>[number];

/** The sessions `realms.sessions.list` answers. */
export const REALM_SESSION_STATES = ['live', 'ended'] as const;

export type RealmSessionState = (typeof REALM_SESSION_STATES)[number];

const timestamp = z.iso.datetime();

/** Where the back-channel logout of one client of an ended session stands. */
export const adminSessionLogoutDeliverySchema = z
  .object({
    client: adminUserClientSchema,
    status: z.enum(['queued', 'pending', 'delivered', 'failed']).meta({
      description:
        'queued: the logout token is written, and no delivery node took it up yet; it stays so for a client that has no back-channel logout URI any more. pending: it is being delivered, and tried again after a failure. delivered: the client accepted it. failed: given up after the last attempt.',
    }),
    queuedAt: timestamp,
    attempts: z.int().min(0),
    nextAttemptAt: timestamp.nullable().meta({
      description:
        'When the next attempt is due; null while it is queued and once it is over.',
    }),
    lastStatusCode: z.int().nullable().meta({
      description:
        'The HTTP status the client last answered; null when it answered none.',
    }),
    lastError: z.string().nullable().meta({
      description:
        'Why the last attempt failed, as a short class such as timeout.',
    }),
    finishedAt: timestamp
      .nullable()
      .meta({ description: 'When it was delivered or given up.' }),
  })
  .meta({ id: 'AdminSessionLogoutDelivery' });

/** How a session ended. */
export const adminRealmSessionEndSchema = z
  .object({
    at: timestamp,
    reason: z
      .enum([
        'sign_out',
        'sign_out_everywhere',
        'admin',
        'reset',
        'key_retired',
        'browser_limit',
        'idle',
        'expired',
        'account_disabled',
      ])
      .meta({
        description:
          'sign_out: the person signed out. sign_out_everywhere: they signed out of every device. admin: an admin ended it, alone, with the account’s others or with the whole realm’s. reset: the password was reset. key_retired: the key its tokens were signed with was retired in an emergency. browser_limit: a newer sign-in in the browser took its place. idle: it was not used for the realm’s idle limit. expired: it reached its longest lifespan. account_disabled: the account was disabled.',
      }),
    logoutDeliveries: z.array(adminSessionLogoutDeliverySchema).meta({
      description:
        'The clients the end was told to by back-channel logout, and where each delivery stands. A client without a backchannel_logout_uri is told nothing and is not here.',
    }),
  })
  .meta({ id: 'AdminRealmSessionEnd' });

/** One session of a realm, as `realms.sessions.list` pages it. */
export const adminRealmSessionSchema = z
  .object({
    sessionId: adminUserSessionSchema.shape.sessionId,
    state: z.enum(REALM_SESSION_STATES),
    user: clientSessionUserSchema,
    kind: adminUserSessionSchema.shape.kind,
    signedInAt: adminUserSessionSchema.shape.signedInAt,
    createdAt: timestamp,
    lastSeenAt: adminUserSessionSchema.shape.lastSeenAt,
    expiresAt: adminUserSessionSchema.shape.expiresAt,
    clients: z.array(adminUserSessionClientSchema).meta({
      description:
        'The clients a live session signed the user in to, oldest first; empty for an ended one, whose record of them goes with it.',
    }),
    end: adminRealmSessionEndSchema.nullable().meta({
      description: 'When and why it ended; null while it is live.',
    }),
  })
  .meta({ id: 'AdminRealmSession' });

/** What `realms.sessions.list` answers. */
export const adminRealmSessionListSchema = pageSchema(
  adminRealmSessionSchema
).meta({
  id: 'AdminRealmSessionList',
});

/** One realm-wide sign-out, and how far it is. */
export const adminRealmSessionRevocationSchema = z
  .object({
    id: z.uuid(),
    reason: z.enum(['admin', 'key_retired']).meta({
      description:
        'admin: realms.sessions.revokeAll started it. key_retired: keys.retire did, for the sessions the key served.',
    }),
    retiredKid: z.string().nullable().meta({
      description:
        'The kid of the retired key, for key_retired; null otherwise.',
    }),
    activeSince: timestamp.nullable().meta({
      description:
        'Only the sessions, refresh tokens and codes used since this time end; null for every one.',
    }),
    state: z.enum(['running', 'completed']).meta({
      description:
        'running: sessions are still being ended. completed: no session it covers is left. A run whose server stops is taken over by another within two minutes; it never ends half way.',
    }),
    total: z
      .int()
      .min(0)
      .meta({ description: 'The sessions it covered when it started.' }),
    ended: z.int().min(0).meta({
      description:
        'The sessions it ended so far. It may stay below total, when a session ended some other way first.',
    }),
    refreshFamilies: z.int().min(0).meta({
      description:
        'The sign-ins whose refresh tokens it revoked: all of them at once when it started, and those a session opened before it was reached, as it completes.',
    }),
    requestedBy: requiredActionRequesterSchema.meta({
      description: 'The admin who asked for it.',
    }),
    startedAt: timestamp,
    updatedAt: timestamp.meta({ description: 'When it last ended sessions.' }),
    finishedAt: timestamp.nullable(),
  })
  .meta({ id: 'AdminRealmSessionRevocation' });

export type AdminRealmSession = z.infer<typeof adminRealmSessionSchema>;
export type AdminRealmSessionRevocation = z.infer<
  typeof adminRealmSessionRevocationSchema
>;
type AdminSessionLogoutDelivery = z.infer<
  typeof adminSessionLogoutDeliverySchema
>;

/** A sign-out's record, as the admin API shows it. */
export function adminRealmSessionRevocationOf(
  record: RealmSignOut
): AdminRealmSessionRevocation {
  return {
    id: record.id,
    reason: record.reason,
    retiredKid: record.retiredKid,
    activeSince: rfc3339OrNull(record.activeSince),
    state: record.state,
    total: record.total,
    ended: record.ended,
    refreshFamilies: record.families,
    requestedBy: requesterOf(record.requestedBy),
    startedAt: rfc3339(record.createdAt),
    updatedAt: rfc3339(record.updatedAt),
    finishedAt: rfc3339OrNull(record.finishedAt),
  };
}

/** The address of a sign-out, as the answer that started it names it. */
export function revocationLocation(
  realmId: string,
  revocationId: string
): string {
  return `/admin/v1-rc.0/realms/${realmId}/session-revocations/${revocationId}`;
}

/** What a page of the realm's sessions is read by. */
export interface RealmSessionPage {
  readonly state: RealmSessionState;
  readonly limit: number;
  readonly cursor: string | undefined;
  readonly now: number;
  readonly settings: RealmSessionSettings;
}

/** A row of either list, with what each shows beside the session. */
interface ListedRow {
  readonly session: SessionRow;
  readonly clients: LiveRow['clients'];
}

/**
 * One page of the realm's sessions: the live ones by when they began, newest
 * first, or the ended ones by when they ended, the last first.
 */
export async function pageRealmSessions(
  server: DataServer,
  realmId: string,
  page: RealmSessionPage,
  tx: DataTransaction
): Promise<Page<AdminRealmSession>> {
  const live = page.state === 'live';
  const names = new Map<string, string | null>();
  let clients: ReadonlyMap<string, AdminUserClient> = new Map();
  let deliveries: ReadonlyMap<string, readonly AdminSessionLogoutDelivery[]> =
    new Map();
  return readPage(
    {
      // Each list's cursors are its own: they hold a different time.
      list: `admin.realms.${realmId}.sessions.${page.state}`,
      limit: page.limit,
      cursor: page.cursor,
      position: ({ session }: ListedRow) => ({
        at: live ? session.createdAt : (session.revokedAt ?? 0),
        id: session.id,
      }),
      item: ({ session, clients: served }: ListedRow): AdminRealmSession => ({
        sessionId: session.id,
        state: page.state,
        user: {
          id: session.userId,
          displayName: names.get(session.userId) ?? null,
        },
        kind: session.kind,
        signedInAt: rfc3339(session.authTime),
        createdAt: rfc3339(session.createdAt),
        lastSeenAt: rfc3339(session.lastSeenAt),
        expiresAt: rfc3339(session.expiresAt),
        clients: [...served]
          .sort((a, b) => a.firstSeenAt - b.firstSeenAt)
          .map((client) => ({
            ...(clients.get(client.oauthClientId) as AdminUserClient),
            firstSeenAt: rfc3339(client.firstSeenAt),
          })),
        end:
          session.revokedAt === null || session.revokedReason === null
            ? null
            : {
                at: rfc3339(session.revokedAt),
                reason: session.revokedReason,
                logoutDeliveries: [...(deliveries.get(session.id) ?? [])],
              },
      }),
    },
    async (keyset) => {
      const rows = live
        ? await server.repositories.sessions.listLiveForRealm(
            realmId,
            {
              limit: keyset.limit,
              now: page.now,
              defaultMaxLifespanMs:
                page.settings.defaultMaxLifespanSeconds * 1000,
              ...(keyset.after === undefined
                ? {}
                : {
                    after: { createdAt: keyset.after.at, id: keyset.after.id },
                  }),
            },
            tx
          )
        : (
            await server.repositories.sessions.listEndedForRealm(
              realmId,
              {
                limit: keyset.limit,
                ...(keyset.after === undefined
                  ? {}
                  : {
                      after: {
                        revokedAt: keyset.after.at,
                        id: keyset.after.id,
                      },
                    }),
              },
              tx
            )
          ).map((session): ListedRow => ({ session, clients: [] }));
      const shown = rows.slice(0, page.limit);
      const people = [...new Set(shown.map(({ session }) => session.userId))];
      if (people.length > 0) {
        for (const row of await server.repositories.users.findProfileNames(
          realmId,
          people,
          tx
        )) {
          names.set(row.id, joinedNameOf(row) ?? null);
        }
      }
      if (live) clients = await sessionClientsOf(server, realmId, shown, tx);
      else {
        deliveries = await deliveriesOf(
          server,
          realmId,
          shown.map(({ session }) => session.id),
          tx
        );
      }
      return rows;
    }
  );
}

/** The logout deliveries of the named ended sessions, by session. */
async function deliveriesOf(
  server: DataServer,
  realmId: string,
  sessionIds: readonly string[],
  tx: DataTransaction
): Promise<ReadonlyMap<string, readonly AdminSessionLogoutDelivery[]>> {
  if (sessionIds.length === 0) return new Map();
  const rows = await server.repositories.sessions.listLogoutDeliveries(
    realmId,
    sessionIds,
    tx
  );
  const clients = new Map<string, AdminUserClient>();
  // One read per client, not per delivery: a page's sessions share a few.
  for (const clientId of new Set(rows.map((row) => row.clientId))) {
    const client = await server.repositories.oauthClients.findByClientId(
      realmId,
      clientId,
      tx
    );
    clients.set(
      clientId,
      displayedClient(
        client === undefined
          ? // Deleted since: its public id is all that is left of it.
            {
              clientId,
              name: '',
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
    );
  }
  const bySession = new Map<string, AdminSessionLogoutDelivery[]>();
  for (const row of rows) {
    const list = bySession.get(row.sessionId) ?? [];
    list.push(deliveryOf(row, clients.get(row.clientId) as AdminUserClient));
    bySession.set(row.sessionId, list);
  }
  return bySession;
}

function deliveryOf(
  row: DeliveryRow,
  client: AdminUserClient
): AdminSessionLogoutDelivery {
  const { delivery } = row;
  return {
    client,
    status: delivery?.status ?? 'queued',
    queuedAt: rfc3339(row.queuedAt),
    attempts: delivery?.attempts ?? 0,
    nextAttemptAt:
      delivery?.status === 'pending' ? rfc3339(delivery.nextAttemptAt) : null,
    lastStatusCode: delivery?.lastStatusCode ?? null,
    lastError: delivery?.lastErrorClass ?? null,
    finishedAt: rfc3339OrNull(delivery?.finishedAt ?? null),
  };
}
