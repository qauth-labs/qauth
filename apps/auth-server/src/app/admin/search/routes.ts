import { TooManyRequestsError } from '@qauth-labs/shared-errors';
import type { FastifyPluginAsync } from 'fastify';
import type { ZodTypeProvider } from 'fastify-type-provider-zod';
import { z } from 'zod';

import { env } from '../../../config/env';
import { operationSchemaExtensions } from '../../helpers/admin-operations';
import { adminTokenInspectRateLimitKey } from '../../helpers/realm-rate-limit';
import {
  adminSearch,
  adminSearchResultSchema,
  searchQuerySchema,
} from '../../helpers/search';
import {
  inspectRealmToken,
  inspectTokenRequestSchema,
  tokenInspectionBody,
  tokenInspectionSchema,
} from '../../helpers/token-inspection';
import { pathIdSchema } from '../path-id';
import {
  ADMIN_SECURITY_SCHEME,
  adminTransaction,
  requestAdminCaller,
} from '../pipeline';
import { SEARCH_OPERATION_IDS } from './operations';

/**
 * THE SEARCH BOX'S AND THE TOKEN INSPECTOR'S ROUTES OF THE ADMIN API (#607).
 *
 *   GET  /admin/v1-rc.0/realms/{realmId}/search          — search.run
 *   POST /admin/v1-rc.0/realms/{realmId}/tokens/inspect  — tokens.inspect
 *
 * The admin pipeline decides who may call them and counts each caller's
 * calls, as every admin call's; the inspector counts each caller's
 * inspections too (`TOKEN_INSPECT_RATE_LIMIT`), in its route's `preHandler`,
 * before the transaction opens. Both read in the call's transaction and
 * answer `no-store`.
 *
 * The pasted token rides in the request body, which no log line and no audit
 * row holds; the search's query rides in the URL, whose `q` every logged line
 * censors, and is refused when it is a token. Neither is stored.
 */

const SEARCH_PATH = '/admin/v1-rc.0/realms/:realmId/search';
const INSPECT_PATH = '/admin/v1-rc.0/realms/:realmId/tokens/inspect';

const realmParams = z.object({ realmId: pathIdSchema });

/** What the inspector answers for a token the realm did not issue: that, and nothing of it. */
const notIssuedByRealmSchema = z
  .object({ issuedByRealm: z.literal(false) })
  .meta({
    id: 'TokenNotIssuedByRealm',
    description:
      'The realm did not issue the token: its signature verifies with none of the realm’s keys, its issuer is not the realm’s, or it is no JWT. Nothing of what it claims is answered.',
  });

/** Register the search box's and the token inspector's routes behind the admin pipeline. */
export const searchRoutes: FastifyPluginAsync = async (fastify) => {
  const typed = fastify.withTypeProvider<ZodTypeProvider>();
  const search = fastify.adminApi.registry.get(SEARCH_OPERATION_IDS.run);
  const inspect = fastify.adminApi.registry.get(
    SEARCH_OPERATION_IDS.inspectToken
  );
  const common = {
    'x-qauth-stability': 'experimental' as const,
    // A DPoP-bound admin token (#520).
    security: [{ [ADMIN_SECURITY_SCHEME]: [] }],
  };

  if (search !== undefined) {
    typed.get(
      SEARCH_PATH,
      {
        config: { operation: search.id },
        schema: {
          ...operationSchemaExtensions(search),
          ...common,
          summary: 'Search the realm',
          description:
            'Finds, for one query, the realm’s accounts by part of a name, an address or a whole id; its clients by part of a client_id or name; the session whose sid the query is; and the revoked access token whose jti it is. The answer is in groups, each holding at most `limit` results. A sid or a jti is matched whole. Only a revoked access token is found by its jti: the server stores no other. A query that is a JWT is refused (400): tokens.inspect reads a token. It needs users.read; the clients’ and tokens’ groups also need clients.read, and are absent without it.',
          'x-qauth-errors': [400, 401, 403, 404],
          params: realmParams,
          querystring: searchQuerySchema,
          response: { 200: adminSearchResultSchema },
        },
      },
      async (request, reply) => {
        const caller = requestAdminCaller(request);
        reply.header('cache-control', 'no-store');
        return adminSearch(
          request.server,
          caller.targetRealm,
          request.query,
          { includeClients: caller.permissions.has('clients.read') },
          adminTransaction(request)
        );
      }
    );
  }

  if (inspect !== undefined) {
    // Per caller, whichever realm they inspect in. None where no rate limiter
    // is registered.
    const inspections =
      typeof fastify.createRateLimit === 'function'
        ? fastify.createRateLimit({
            max: env.TOKEN_INSPECT_RATE_LIMIT,
            timeWindow: env.TOKEN_INSPECT_RATE_WINDOW * 1000,
            keyGenerator: adminTokenInspectRateLimitKey,
          })
        : undefined;

    typed.post(
      INSPECT_PATH,
      {
        config: { operation: inspect.id },
        // After the pipeline's stages and before its transaction: a refused
        // inspection reads nothing.
        preHandler: async (request, reply) => {
          if (inspections === undefined) return;
          const count = await inspections(request);
          if (!count.isAllowed && count.isExceeded) {
            reply.header('retry-after', String(count.ttlInSeconds));
            throw new TooManyRequestsError();
          }
        },
        schema: {
          ...operationSchemaExtensions(inspect),
          ...common,
          summary: 'Inspect a token',
          description:
            'Reads a JWT the realm issued: the realm key whose signature verifies and that key’s state, the token’s type, subject, client, audience, scopes, jti, sid, issue and expiry, and whether it, its session or its key was revoked. Every key of the realm is tried, a retired one included, and an expired token is read too: this is a report, and no endpoint takes a token because it was read here. A token the realm did not issue, a forgery or no JWT at all is answered `{ "issuedByRealm": false }` and nothing more. The token is never logged, stored or answered. Each caller’s inspections are counted (TOKEN_INSPECT_RATE_LIMIT). It needs clients.read.',
          'x-qauth-errors': [400, 401, 403, 404],
          params: realmParams,
          body: inspectTokenRequestSchema,
          response: {
            200: z.union([tokenInspectionSchema, notIssuedByRealmSchema]),
          },
        },
      },
      async (request, reply) => {
        const realm = requestAdminCaller(request).targetRealm;
        reply.header('cache-control', 'no-store');
        const inspection = await inspectRealmToken(
          request.server,
          realm,
          request.body.token,
          {
            tx: adminTransaction(request),
          }
        );
        return inspection === null
          ? { issuedByRealm: false as const }
          : tokenInspectionBody(inspection);
      }
    );
  }
};
