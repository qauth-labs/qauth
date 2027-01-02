import { tombstoneEndedSessions } from '@qauth-labs/fastify-plugin-sessions';
import { NotFoundError } from '@qauth-labs/shared-errors';
import type { FastifyInstance, FastifyRequest } from 'fastify';
import type { ZodTypeProvider } from 'fastify-type-provider-zod';
import { z } from 'zod';

import { ifMatchHeadersSchema } from '../../api-conventions/conditional-requests';
import { pageQuerySchema, pageSchema } from '../../api-conventions/paging';
import { rfc3339 } from '../../api-conventions/time';
import {
  type AdminOperation,
  operationSchemaExtensions,
} from '../../helpers/admin-operations';
import {
  type BackgroundTasks,
  createBackgroundTasks,
} from '../../helpers/background-tasks';
import { revokeConsentForUser } from '../../helpers/consent-management';
import { sweepAfterSessionsEnded } from '../../helpers/ended-sessions-sweep';
import { deleteSessionSideRecord } from '../../helpers/session-side-record';
import { emitUserEvent } from '../../helpers/user-events';
import { pathIdSchema } from '../path-id';
import {
  ADMIN_SECURITY_SCHEME,
  type AdminChange,
  adminEventActor,
  adminTransaction,
  afterAdminCommit,
  recordAdminChange,
  requestAdminCaller,
} from '../pipeline';
import { lockedAccount } from './account-changes';
import {
  adminUserConsentSchema,
  adminUserExportSchema,
  adminUserLinkedAccountSchema,
  adminUserSessionSchema,
  adminUserSessionsRevocationSchema,
  exportAccount,
  pageAccountConsentsForAdmin,
  pageAccountSessionsForAdmin,
  pageLinkedAccountsForAdmin,
  requireEndableAccount,
} from './account-data';
import { ACCOUNT_DATA_OPERATION_IDS } from './account-data-operations';
import { changeOf } from './credential-routes';

/**
 * THE ROUTES OF THE ADMIN API'S OPERATIONS ON AN ACCOUNT'S SESSIONS,
 * CONSENTS, LINKED ACCOUNTS AND DATA (ADR-020 §3, ADR-019 Decision 3; issue
 * #699), under `/admin/v1-rc.0/realms/{realmId}/users/{userId}`:
 *
 *   GET    …/sessions                — users.sessions.list
 *   DELETE …/sessions/{sessionId}    — users.sessions.delete
 *   POST   …/sessions/revoke-all     — users.sessions.revokeAll, If-Match, an approval
 *   GET    …/consents                — users.consents.list
 *   DELETE …/consents/{consentId}    — users.consents.delete
 *   GET    …/linked-accounts         — users.linkedAccounts.list
 *   GET    …/export                  — users.export
 *
 * An account the realm does not hold, another realm's included, is 404.
 *
 * - **Ending sessions.** A session ends in Postgres, its source of truth
 *   (ADR-019 Decision 3), in the call's audited transaction, through the
 *   sessions repository as every revocation ends one: its registry rows go,
 *   its unredeemed codes are spent, and each client it signed in to with a
 *   back-channel logout URI is queued a logout token (#624), all committing
 *   with the call's audit row and a `user.session_revoked` per session. Once
 *   the transaction committed, the session cache is told: a tombstone over
 *   each ended session, so no node serves one from its cache until the entry
 *   lapses, and the session's side record goes. The admin listener runs no
 *   session service, so it writes them as the service does after its own.
 * - **One session** ends with the refresh tokens its sign-in opened, as the
 *   owner's own end of it does (`account.sessions.delete`, #1110).
 * - **Every session** ends with every refresh token and unredeemed code of
 *   the account, as a sign-out everywhere does (ADR-017 Decision 8).
 * - **A consent** is revoked by the rules the owner's own revocation follows
 *   (`helpers/consent-management.ts`): its client's refresh tokens and codes
 *   for the account end with it, and `consent.revoked` names the admin.
 */

const ACCOUNT_PATH = '/admin/v1-rc.0/realms/:realmId/users/:userId';

const accountParams = z.object({ realmId: pathIdSchema, userId: pathIdSchema });
const sessionParams = accountParams.extend({ sessionId: pathIdSchema });
const consentParams = accountParams.extend({ consentId: pathIdSchema });

const emptyBody = (id: string) =>
  z
    .strictObject({})
    .nullable()
    .optional()
    .meta({ id, description: 'No body, or an empty object.' });

/** The name each list's cursors carry: a cursor of one account's list is refused by another's. */
const listOf = (userId: string, list: string) =>
  `admin.users.${userId}.${list}`;

/** Why an admin ended a session, as the session row and its logout notices keep it. */
const ADMIN_SESSION_REASON = 'admin';

/** Why a single session's sign-in families are revoked, as the owner's own end of it says. */
const SESSION_ENDED_REVOKE_REASON = 'session_ended';

/** Why a sign-out everywhere revokes the account's refresh tokens. */
export const ADMIN_SIGN_OUT_REVOKE_REASON = 'admin_signed_out';

/** The account operations the routes serve, each one the registry holds. */
type AccountDataOperations = Record<
  keyof typeof ACCOUNT_DATA_OPERATION_IDS,
  AdminOperation
>;

/**
 * The operations in the pipeline's registry, or `undefined` when it holds
 * none: a test registry built from fixture operations alone serves none of
 * these routes, and the server's own registry holds them all.
 */
function accountDataOperations(
  fastify: FastifyInstance
): AccountDataOperations | undefined {
  const entries = Object.entries(ACCOUNT_DATA_OPERATION_IDS).map(
    ([key, id]) => [key, fastify.adminApi.registry.get(id)] as const
  );
  const missing = entries.filter(([, operation]) => operation === undefined);
  if (missing.length === entries.length) return undefined;
  if (missing.length > 0) {
    throw new Error(
      `The admin operation registry holds only some operations on an account's sessions and data; it lacks ${missing
        .map(
          ([key]) =>
            ACCOUNT_DATA_OPERATION_IDS[
              key as keyof typeof ACCOUNT_DATA_OPERATION_IDS
            ]
        )
        .join(', ')}`
    );
  }
  return Object.fromEntries(entries) as AccountDataOperations;
}

/**
 * Once the call committed, tell the session cache that `sids` ended: a
 * tombstone over each, and its side record dropped. Neither can undo the end;
 * a failure is logged, and a node then serves a session from its cache at
 * most until the entry lapses.
 */
function forgetEndedSessionsAfterCommit(
  request: FastifyRequest,
  tasks: BackgroundTasks,
  realmId: string,
  sids: readonly string[]
): void {
  if (sids.length === 0) return;
  const server = request.server;
  afterAdminCommit(request, () => {
    tasks.run(async () => {
      const failed = await tombstoneEndedSessions(
        server.redis,
        sids.map((sid) => ({ realmId, sid }))
      );
      await Promise.all(
        sids.map((sid) => deleteSessionSideRecord(server, realmId, sid))
      );
      if (failed > 0)
        throw new Error(`${String(failed)} tombstones were not written`);
    }, 'the session cache was not told of sessions an admin ended');
  });
}

/** The time the reads take as now, and the session lifespan where a realm sets none. */
async function sessionClock(): Promise<{
  now: number;
  defaultMaxLifespanSeconds: number;
}> {
  // Read when a list is made, not when the module loads: the operation
  // registry imports it, and the environment is read and checked at import.
  const { env } = await import('../../../config/env');
  return { now: Date.now(), defaultMaxLifespanSeconds: env.SESSION_COOKIE_TTL };
}

/** Register the routes behind the admin pipeline. */
export function accountDataRoutes(fastify: FastifyInstance): void {
  const operations = accountDataOperations(fastify);
  if (operations === undefined) return;
  const typed = fastify.withTypeProvider<ZodTypeProvider>();
  const tasks = createBackgroundTasks(fastify);
  const common = {
    'x-qauth-stability': 'experimental' as const,
    // A DPoP-bound admin token (#520).
    security: [{ [ADMIN_SECURITY_SCHEME]: [] }],
  };

  typed.get(
    `${ACCOUNT_PATH}/sessions`,
    {
      config: { operation: operations.sessionsList.id },
      schema: {
        ...operationSchemaExtensions(operations.sessionsList),
        ...common,
        summary: "List an account's sessions",
        description:
          "The account's live sessions, most recently used first, one page at a time (#699): a browser's sign-in, or the logout-only session a registration or a password reset left. Each with its sid, when the account signed in and how, when the session was last used and when it ends at the latest, the client address and User-Agent of the sign-in, and the clients it signed in to, each named by the client display rules: what the server verified first, the name a client declared only as declared. Read from Postgres, the sessions' source of truth. 404 for an account the realm does not hold.",
        'x-qauth-errors': [400, 401, 403, 404],
        params: accountParams,
        querystring: pageQuerySchema,
        response: { 200: pageSchema(adminUserSessionSchema) },
      },
    },
    async (request, reply) => {
      const realmId = requestAdminCaller(request).targetRealm.id;
      const { userId } = request.params;
      const page = await pageAccountSessionsForAdmin(
        request.server,
        { realmId, userId },
        {
          list: listOf(userId, 'sessions'),
          limit: request.query.limit,
          cursor: request.query.cursor,
          ...(await sessionClock()),
        },
        adminTransaction(request)
      );
      reply.header('cache-control', 'no-store');
      return page;
    }
  );

  typed.delete(
    `${ACCOUNT_PATH}/sessions/:sessionId`,
    {
      config: { operation: operations.sessionsDelete.id },
      schema: {
        ...operationSchemaExtensions(operations.sessionsDelete),
        ...common,
        summary: 'End one session of an account',
        description:
          "Ends one session of the account (#699): its cookie signs nothing in any longer, its unredeemed authorization codes are spent, the refresh tokens its sign-in opened are revoked, and each client it signed in to with a backchannel_logout_uri is queued a logout token, in the same transaction. The account's other sessions stay. Recorded as user.session_revoked with the reason admin_revoked. A write, which takes one grant of access away, needing users.write. A session that is not the account's, or was ended already, is 404, and so is an account the realm does not hold. An account that holds an admin grant is refused 409: an admin is signed out through users.sessions.revokeAll, which needs an approval. It takes no body, or an empty object.",
        'x-qauth-errors': [400, 401, 403, 404, 409],
        params: sessionParams,
        body: emptyBody('AdminUserSessionDeleteRequest'),
        response: { 204: z.null().meta({ description: 'The session ended.' }) },
      },
    },
    async (request, reply) => {
      const caller = requestAdminCaller(request);
      const realmId = caller.targetRealm.id;
      const { userId, sessionId } = request.params;
      const tx = adminTransaction(request);
      await requireEndableAccount(request.server, realmId, userId, tx);
      // Only this account's session: another's is left as if the realm held none.
      const ended = await request.server.repositories.sessions.revoke(
        realmId,
        sessionId,
        ADMIN_SESSION_REASON,
        { userId },
        tx
      );
      if (ended === undefined) throw new NotFoundError('Session', sessionId);
      // The families its sign-in opened carry its auth_time (#662), and a
      // logout-only session's are linked to it (#1144), as the owner's own
      // end of a session finds them (`helpers/account-sessions.ts`). Unlike
      // that one, an admin's ends the agents too (#1726). The revocation spent
      // the session's codes already.
      await request.server.repositories.refreshTokens.revokeFamiliesOfSignIns(
        userId,
        [ended.session.authTime],
        SESSION_ENDED_REVOKE_REASON,
        { trees: 'end' },
        tx
      );
      await request.server.repositories.refreshTokens.revokeFamiliesOfSession(
        userId,
        ended.session.id,
        SESSION_ENDED_REVOKE_REASON,
        { trees: 'end' },
        tx
      );
      await emitUserEvent(
        request,
        'urn:qauth:event:user.session_revoked:v1-rc.0',
        { sid: ended.session.id, reason: 'admin_revoked' },
        { tx, realmId, userId, actor: adminEventActor(caller) }
      );
      forgetEndedSessionsAfterCommit(request, tasks, realmId, [
        ended.session.id,
      ]);
      recordAdminChange(request, userId, {
        change: {
          before: {
            sessionId: ended.session.id,
            userId,
            kind: ended.session.kind,
            createdAt: rfc3339(ended.session.createdAt),
            clients: ended.clients.map((client) => client.clientId),
          },
          after: null,
        },
        annotations: {},
      } as AdminChange);
      reply.code(204);
      return undefined;
    }
  );

  typed.post(
    `${ACCOUNT_PATH}/sessions/revoke-all`,
    {
      config: { operation: operations.sessionsRevokeAll.id },
      schema: {
        ...operationSchemaExtensions(operations.sessionsRevokeAll),
        ...common,
        summary: 'Sign an account out everywhere',
        description:
          "Ends every session of the account (#699), browser and logout-only alike, each client a session signed in to with a backchannel_logout_uri queued a logout token, and revokes every refresh token and unredeemed authorization code of the account, in one transaction. Each session ended is recorded as user.session_revoked with the reason admin_signed_out. The account stays enabled and keeps its credentials: the person signs in again. A security operation with the effect bulk-revocation (ADR-020 §3): it needs users.security and an approval, filed with approvals.create against the account as it stands; where the realm's mandatory set lists the operation, two admins approve. If-Match names the account's ETag, as users.get answers it (428 without it, 412 when it moved). 404 for an account the realm does not hold. It takes no body, or an empty object.",
        'x-qauth-errors': [400, 401, 403, 404, 412, 428],
        params: accountParams,
        headers: ifMatchHeadersSchema,
        body: emptyBody('AdminUserSessionsRevokeAllRequest'),
        response: { 200: adminUserSessionsRevocationSchema },
      },
    },
    async (request, reply) => {
      const caller = requestAdminCaller(request);
      const context = changeOf(request, operations.sessionsRevokeAll);
      const { realmId, userId, tx } = context;
      // Locked, and the version the call was approved against (412 otherwise).
      await lockedAccount(request, context);
      // Codes first, so none redeemed meanwhile opens a family after the revoke.
      const codes =
        await request.server.repositories.authorizationCodes.invalidateForUser(
          userId,
          tx
        );
      const tokens =
        await request.server.repositories.refreshTokens.revokeAllForUser(
          userId,
          ADMIN_SIGN_OUT_REVOKE_REASON,
          { trees: 'end' },
          tx
        );
      const ended = await request.server.repositories.sessions.revokeForUser(
        realmId,
        userId,
        ADMIN_SESSION_REASON,
        {},
        tx
      );
      const actor = adminEventActor(caller);
      for (const { session } of ended) {
        await emitUserEvent(
          request,
          'urn:qauth:event:user.session_revoked:v1-rc.0',
          { sid: session.id, reason: 'admin_signed_out' },
          { tx, realmId, userId, actor }
        );
      }
      forgetEndedSessionsAfterCommit(
        request,
        tasks,
        realmId,
        ended.map(({ session }) => session.id)
      );
      // The sessions lived on until the commit: what one opened meanwhile is
      // swept once they have ended.
      const server = request.server;
      afterAdminCommit(request, () => {
        tasks.run(
          () =>
            sweepAfterSessionsEnded(
              server,
              userId,
              ADMIN_SIGN_OUT_REVOKE_REASON
            ),
          'what the sessions an admin ended opened meanwhile was not ended'
        );
      });
      recordAdminChange(
        request,
        userId,
        {
          change: {
            before: {
              userId,
              sessions: ended.map(({ session }) => session.id),
            },
            after: { userId, sessions: [] },
          },
          annotations: {},
        } as AdminChange,
        // No event of a session tells that codes and tokens ended too, and an
        // account with no live session may still have held some.
        codes + tokens > 0
          ? { hidden: ['issuedTokens'], ownEventsArePartial: true }
          : {}
      );
      reply.header('cache-control', 'no-store');
      return { endedSessions: ended.length };
    }
  );

  typed.get(
    `${ACCOUNT_PATH}/consents`,
    {
      config: { operation: operations.consentsList.id },
      schema: {
        ...operationSchemaExtensions(operations.consentsList),
        ...common,
        summary: "List an account's consents",
        description:
          "The account's active consents, one page at a time, by when each was first given, newest first (#699): each one's client, named by the client display rules (what the server verified first, the name a client declared only as declared), the scopes granted, per resource too, and when it was last given. 404 for an account the realm does not hold.",
        'x-qauth-errors': [400, 401, 403, 404],
        params: accountParams,
        querystring: pageQuerySchema,
        response: { 200: pageSchema(adminUserConsentSchema) },
      },
    },
    async (request, reply) => {
      const realmId = requestAdminCaller(request).targetRealm.id;
      const { userId } = request.params;
      const page = await pageAccountConsentsForAdmin(
        request.server,
        { realmId, userId },
        {
          list: listOf(userId, 'consents'),
          limit: request.query.limit,
          cursor: request.query.cursor,
        },
        adminTransaction(request)
      );
      reply.header('cache-control', 'no-store');
      return page;
    }
  );

  typed.delete(
    `${ACCOUNT_PATH}/consents/:consentId`,
    {
      config: { operation: operations.consentsDelete.id },
      schema: {
        ...operationSchemaExtensions(operations.consentsDelete),
        ...common,
        summary: 'Revoke one consent of an account',
        description:
          "Revokes one of the account's consents (#699): the client's unredeemed authorization codes and refresh tokens for the account are revoked in the same transaction, and the client asks for consent again at its next authorization request. Recorded as consent.revoked, with the admin as its actor. A write, which takes one grant of access away, needing users.write. A consent that is not the account's, or is no longer active, is 404, and so is an account the realm does not hold. An account that holds an admin grant is refused 409, as its sessions are. It takes no body, or an empty object.",
        'x-qauth-errors': [400, 401, 403, 404, 409],
        params: consentParams,
        body: emptyBody('AdminUserConsentDeleteRequest'),
        response: {
          204: z.null().meta({ description: 'The consent is revoked.' }),
        },
      },
    },
    async (request, reply) => {
      const caller = requestAdminCaller(request);
      const realmId = caller.targetRealm.id;
      const { userId, consentId } = request.params;
      const tx = adminTransaction(request);
      await requireEndableAccount(request.server, realmId, userId, tx);
      const revoked = await revokeConsentForUser(
        request.server,
        request,
        realmId,
        userId,
        consentId,
        { tx, actor: adminEventActor(caller) }
      );
      recordAdminChange(request, userId, {
        change: {
          before: {
            consentId: revoked.id,
            userId,
            clientId: revoked.clientClientId,
            scopes: revoked.scopes,
          },
          after: null,
        },
        annotations: {},
      } as AdminChange);
      reply.code(204);
      return undefined;
    }
  );

  typed.get(
    `${ACCOUNT_PATH}/linked-accounts`,
    {
      config: { operation: operations.linkedAccountsList.id },
      schema: {
        ...operationSchemaExtensions(operations.linkedAccountsList),
        ...common,
        summary: "List an account's linked accounts",
        description:
          "The account's upstream identities and wallet bindings, by id, one page at a time (#699): each one's provider and its name, whether it is the account's primary identity, and when it was linked. Read only: users.linkedAccounts.delete unlinks one, and no operation links one. 404 for an account the realm does not hold.",
        'x-qauth-errors': [400, 401, 403, 404],
        params: accountParams,
        querystring: pageQuerySchema,
        response: { 200: pageSchema(adminUserLinkedAccountSchema) },
      },
    },
    async (request, reply) => {
      const realmId = requestAdminCaller(request).targetRealm.id;
      const { userId } = request.params;
      const page = await pageLinkedAccountsForAdmin(
        request.server,
        { realmId, userId },
        {
          list: listOf(userId, 'linkedAccounts'),
          limit: request.query.limit,
          cursor: request.query.cursor,
        },
        adminTransaction(request)
      );
      reply.header('cache-control', 'no-store');
      return page;
    }
  );

  typed.get(
    `${ACCOUNT_PATH}/export`,
    {
      config: { operation: operations.export.id },
      schema: {
        ...operationSchemaExtensions(operations.export),
        ...common,
        summary: "Export an account's data",
        description:
          "One account's data as one JSON document (#699), the stand-in for a person's own download of their data until the account console has one (ADR-020 §3): the account with its profile, its attributes, its credentials, its invitation and its recovery codes as users.get shows them, its active consents and its linked accounts. It holds no secret value: no password hash, no one-time password secret, no key, no recovery code and no link; the admin API reads none of them. 404 for an account the realm does not hold.",
        'x-qauth-errors': [400, 401, 403, 404],
        params: accountParams,
        response: { 200: adminUserExportSchema },
      },
    },
    async (request, reply) => {
      const realmId = requestAdminCaller(request).targetRealm.id;
      const document = await exportAccount(
        request.server,
        { realmId, userId: request.params.userId },
        adminTransaction(request),
        Date.now()
      );
      reply.header('cache-control', 'no-store');
      return document;
    }
  );
}
