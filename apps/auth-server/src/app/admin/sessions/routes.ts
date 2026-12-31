import { NotFoundError } from '@qauth-labs/shared-errors';
import type { FastifyInstance } from 'fastify';
import type { ZodTypeProvider } from 'fastify-type-provider-zod';
import { z } from 'zod';

import { pageQuerySchema } from '../../api-conventions/paging';
import {
  type AdminOperation,
  operationSchemaExtensions,
} from '../../helpers/admin-operations';
import { realmSessionSettings } from '../../helpers/realm-session-settings';
import { pathIdSchema } from '../path-id';
import {
  ADMIN_SECURITY_SCHEME,
  type AdminChange,
  adminEventActor,
  adminTransaction,
  recordAdminChange,
  requestAdminCaller,
} from '../pipeline';
import { REALM_SESSION_OPERATION_IDS } from './operations';
import {
  adminRealmSessionListSchema,
  adminRealmSessionRevocationOf,
  adminRealmSessionRevocationSchema,
  pageRealmSessions,
  REALM_SESSION_STATES,
  revocationLocation,
} from './sessions';
import { createSignOutRunner, startRealmSignOut } from './sign-out';

/**
 * THE ROUTES OF THE OPERATIONS ON A REALM'S SESSIONS (ADR-019 Decisions 3 and
 * 7, ADR-020 §3; issue #1510), under `/admin/v1-rc.0/realms/{realmId}`:
 *
 *   GET  …/sessions                              — realms.sessions.list
 *   POST …/sessions/revoke-all                   — realms.sessions.revokeAll, an approval
 *   GET  …/session-revocations/{revocationId}    — realms.sessionRevocations.get
 *
 * A sign-out of a whole realm runs in two parts (`helpers/realm-sign-out.ts`):
 * the refresh tokens and unredeemed codes go in the call's audited
 * transaction, and the sessions end after it, in batches, on this process or
 * on the node that takes a stopped run over. The call answers 202 with the
 * record, whose address `Location` names.
 */

const REALM_PATH = '/admin/v1-rc.0/realms/:realmId';

const realmParams = z.object({ realmId: pathIdSchema });
const revocationParams = realmParams.extend({ revocationId: pathIdSchema });

const listQuery = pageQuerySchema.extend({
  state: z.enum(REALM_SESSION_STATES).default('live').meta({
    description:
      'live: the sessions someone is signed in with, the newest first. ended: those that ended, the last to end first, until SESSION_RETENTION_DAYS removes them.',
  }),
});

const revokeAllBody = z
  .strictObject({
    activeSince: z.iso
      .datetime()
      .refine(
        (value) => Date.parse(value) <= Date.now(),
        'The time must not be in the future'
      )
      .optional()
      .meta({
        description:
          'End only the sessions, refresh tokens and codes used at or after this time. Without it, every one.',
      }),
  })
  .nullable()
  .optional()
  .meta({
    id: 'AdminRealmSessionsRevokeAllRequest',
    description:
      'The bound of the sign-out; no body or an empty object signs everyone out.',
  });

/** The operations the routes serve, each one the registry holds. */
type RealmSessionOperations = Record<
  keyof typeof REALM_SESSION_OPERATION_IDS,
  AdminOperation
>;

/**
 * The operations in the pipeline's registry, or `undefined` when it holds
 * none: a test registry built from fixture operations alone serves none of
 * these routes, and the server's own registry holds them all.
 */
function realmSessionOperations(
  fastify: FastifyInstance
): RealmSessionOperations | undefined {
  const entries = Object.entries(REALM_SESSION_OPERATION_IDS).map(
    ([key, id]) => [key, fastify.adminApi.registry.get(id)] as const
  );
  const held = entries.filter(([, operation]) => operation !== undefined);
  if (held.length === 0) return undefined;
  if (held.length < entries.length) {
    throw new Error(
      "The admin operation registry holds only some operations on a realm's sessions"
    );
  }
  return Object.fromEntries(entries) as RealmSessionOperations;
}

/** Register the routes behind the admin pipeline. */
export async function realmSessionRoutes(
  fastify: FastifyInstance
): Promise<void> {
  const operations = realmSessionOperations(fastify);
  if (operations === undefined) return;
  const typed = fastify.withTypeProvider<ZodTypeProvider>();
  const run = createSignOutRunner(fastify);
  const common = {
    'x-qauth-stability': 'experimental' as const,
    // A DPoP-bound admin token (#520).
    security: [{ [ADMIN_SECURITY_SCHEME]: [] }],
  };

  typed.get(
    `${REALM_PATH}/sessions`,
    {
      config: { operation: operations.list.id },
      schema: {
        ...operationSchemaExtensions(operations.list),
        ...common,
        summary: "List a realm's sessions",
        description:
          "Every session of the realm, one page at a time (#1510): the live ones, the newest first, or with state=ended those that ended, the last to end first, until their retention removes them. Each with its sid, its user (an id and the profile's display name, never an address), when the user signed in, when it was last used and when it ends at the latest. A live one names the clients it signed in to, by the client display rules. An ended one says when and why it ended, and which clients its end was told to by back-channel logout, with the state of each delivery. Where a session was used from is in users.sessions.list. Read from Postgres, the sessions' source of truth.",
        'x-qauth-errors': [400, 401, 403, 404],
        params: realmParams,
        querystring: listQuery,
        response: { 200: adminRealmSessionListSchema },
      },
    },
    async (request, reply) => {
      const page = await pageRealmSessions(
        request.server,
        requestAdminCaller(request).targetRealm.id,
        {
          state: request.query.state,
          limit: request.query.limit,
          cursor: request.query.cursor,
          now: Date.now(),
          settings: await realmSessionSettings(),
        },
        adminTransaction(request)
      );
      reply.header('cache-control', 'no-store');
      return page;
    }
  );

  typed.post(
    `${REALM_PATH}/sessions/revoke-all`,
    {
      config: { operation: operations.revokeAll.id },
      schema: {
        ...operationSchemaExtensions(operations.revokeAll),
        ...common,
        summary: 'Sign a whole realm out',
        description:
          "Signs the realm out (#1510), or, with activeSince, everything used in it since that time. In the call's transaction every refresh token it covers is revoked and every unredeemed authorization code spent. The sessions end after it, in batches, each client a session signed in to with a backchannel_logout_uri queued a logout token as the session ends; a device approved in one of them collects no tokens. Each session ended is recorded as user.session_revoked with the reason realm_signed_out. The call answers 202 with the sign-out and its address in Location, where realms.sessionRevocations.get reads how far it is. A run whose server stops is taken over by another. A session created more than a few seconds after the call is not ended. Access tokens issued before stay valid until they expire. The admin who calls is signed out too when their account is in the realm. A security operation with the effect bulk-revocation (ADR-019 Decision 7): it needs realms.sessions.security and an approval, filed with approvals.create for exactly this bound; where the realm's mandatory set lists it, or lists users.sessions.revokeAll or clients.sessions.revokeAll, two admins approve.",
        'x-qauth-errors': [400, 401, 403, 404],
        params: realmParams,
        body: revokeAllBody,
        response: { 202: adminRealmSessionRevocationSchema },
      },
    },
    async (request, reply) => {
      const caller = requestAdminCaller(request);
      const realmId = caller.targetRealm.id;
      const activeSince = request.body?.activeSince;
      const started = await startRealmSignOut(
        request.server,
        {
          realmId,
          reason: 'admin',
          activeSince:
            activeSince === undefined ? null : Date.parse(activeSince),
          requestedBy: adminEventActor(caller),
        },
        await realmSessionSettings(),
        adminTransaction(request)
      );
      run(request, started);
      const answer = adminRealmSessionRevocationOf(started);
      recordAdminChange(request, realmId, {
        change: {
          before: null,
          after: {
            revocationId: answer.id,
            activeSince: answer.activeSince,
            sessions: answer.total,
            refreshFamilies: answer.refreshFamilies,
          },
        },
        annotations: {},
      } as AdminChange);
      reply.code(202);
      reply.header('location', revocationLocation(realmId, started.id));
      reply.header('cache-control', 'no-store');
      return answer;
    }
  );

  typed.get(
    `${REALM_PATH}/session-revocations/:revocationId`,
    {
      config: { operation: operations.revocationGet.id },
      schema: {
        ...operationSchemaExtensions(operations.revocationGet),
        ...common,
        summary: 'Read a realm-wide sign-out',
        description:
          'How far a sign-out of the realm is (#1510), started by realms.sessions.revokeAll or by keys.retire: whether it runs or completed, the sessions it covered when it started and has ended so far, the refresh-token families it revoked, its bound, and who asked for it. A sign-out the realm does not hold, another realm’s included, is 404.',
        'x-qauth-errors': [400, 401, 403, 404],
        params: revocationParams,
        response: { 200: adminRealmSessionRevocationSchema },
      },
    },
    async (request, reply) => {
      const { revocationId } = request.params;
      const record =
        await request.server.repositories.realmSessionRevocations.find(
          requestAdminCaller(request).targetRealm.id,
          revocationId,
          adminTransaction(request)
        );
      if (record === undefined)
        throw new NotFoundError('SessionRevocation', revocationId);
      reply.header('cache-control', 'no-store');
      return adminRealmSessionRevocationOf(record);
    }
  );
}
