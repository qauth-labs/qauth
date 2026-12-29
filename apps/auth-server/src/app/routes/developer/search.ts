import { NotFoundError, TooManyRequestsError } from '@qauth-labs/shared-errors';
import type { FastifyInstance } from 'fastify';
import type { ZodTypeProvider } from 'fastify-type-provider-zod';

import { env } from '../../../config/env';
import { familyTokenSecurity } from '../../api-conventions/family-documents';
import { MIN_RESPONSE_TIME_MS } from '../../constants/security';
import { requireDeveloperId } from '../../helpers/developer-clients';
import { familyOperation } from '../../helpers/family-token';
import { requestRealm } from '../../helpers/request-realm';
import {
  developerSearch,
  developerSearchResultSchema,
  searchQuerySchema,
} from '../../helpers/search';
import { ensureMinimumResponseTime } from '../../helpers/timing';
import {
  inspectRealmToken,
  inspectTokenRequestSchema,
  tokenInspectionBody,
  tokenInspectionSchema,
} from '../../helpers/token-inspection';

/**
 * The developer API's search box and token inspector (#607, ADR-020 §5
 * criterion 3):
 *
 *   GET  /search          — the caller's clients, their sessions and revoked tokens, for one query
 *   POST /tokens/inspect  — what a pasted token of one of the caller's clients is
 *
 * The developer portal's command palette and token inspector call them.
 * Only the caller's own clients are searched and inspected: another
 * developer's client, its sessions and its tokens are as absent as ones that
 * do not exist (ADR-012). The token inspector answers one 404 for a token of
 * another developer's client, a token the realm did not issue and a string
 * that is no token, in at least `MIN_RESPONSE_TIME_MS.TOKEN_INSPECT`, so it
 * tells a developer nothing about a token that is not theirs, not even
 * whether it is real.
 *
 * The pasted token rides in the request body, which no log line holds; it is
 * never stored or answered. Each developer's inspections are counted
 * (`TOKEN_INSPECT_RATE_LIMIT` over `TOKEN_INSPECT_RATE_WINDOW`).
 */

const TAGS = ['Developer API'];

/** The bucket key of each developer's inspections, set once the token is checked. */
const developerBuckets = new WeakMap<object, string>();

/**
 * The bucket key of the inspections of one developer: the realm and the
 * developer's user id, whatever address they call from.
 *
 * @throws {Error} before the handler read the token's subject
 */
function inspectDeveloperRateLimitKey(request: object): string {
  const key = developerBuckets.get(request);
  if (key === undefined)
    throw new Error('the developer of the token inspection is not known');
  return key;
}

/** The one answer for a token that is not a token of the caller's clients. */
function notACallerToken(): NotFoundError {
  const error = new NotFoundError('Token', 'inspected');
  error.message = 'This realm issued no such token to one of your clients.';
  return error;
}

export function registerDeveloperSearchRoutes(fastify: FastifyInstance): void {
  const typed = fastify.withTypeProvider<ZodTypeProvider>();
  // Both read; they change nothing (#933).
  const search = familyOperation(
    'developer',
    { operationClass: 'read', permission: 'search.read' },
    { subjects: ['user'] }
  );
  const inspect = familyOperation(
    'developer',
    { operationClass: 'read', permission: 'clients.tokens.read' },
    { subjects: ['user'] }
  );
  // Per realm and developer. None where no rate limiter is registered
  // (RATE_LIMIT_ENABLED=false).
  const inspectionsByDeveloper =
    typeof fastify.createRateLimit === 'function'
      ? fastify.createRateLimit({
          max: env.TOKEN_INSPECT_RATE_LIMIT,
          timeWindow: env.TOKEN_INSPECT_RATE_WINDOW * 1000,
          keyGenerator: inspectDeveloperRateLimitKey,
        })
      : undefined;

  typed.get(
    '/search',
    {
      preValidation: search.guard,
      schema: {
        operationId: 'developer.search.run',
        description:
          "Find, for one query, the token's developer's own clients by part of a client_id or name; the live session whose sid the query is, when it signed a user in to one of them; and the revoked access token whose jti the query is, when one of them was issued it. The answer is in groups, each holding at most `limit` results. A sid or a jti is matched whole. Another developer's client, session or token is never found. A query that is a JWT is refused (400): `POST /tokens/inspect` reads a token.",
        tags: TAGS,
        security: familyTokenSecurity(),
        'x-qauth-stability': 'stable',
        ...search.schema,
        'x-qauth-errors': [400, 401, 403],
        querystring: searchQuerySchema,
        response: { 200: developerSearchResultSchema },
      },
      config: { surface: 'api' },
    },
    async (request, reply) => {
      const developerId = requireDeveloperId(request);
      const realm = requestRealm(request);
      reply.header('Cache-Control', 'no-store');
      return reply.send(
        await developerSearch(fastify, realm, developerId, request.query)
      );
    }
  );

  typed.post(
    '/tokens/inspect',
    {
      preValidation: inspect.guard,
      schema: {
        operationId: 'developer.tokens.inspect',
        description:
          "Read a JWT this realm issued to one of the token's developer's clients: the realm key whose signature verifies and that key's state, the token's type, subject, client, audience, scopes, jti, sid, issue and expiry, and whether it, its session or its key was revoked. An expired token, and one signed by a key since retired, is read too: this is a report, and no endpoint takes a token because it was read here. A token of another developer's client, a token the realm did not issue and a string that is no token are one answer, 404, and nothing of the token is answered. The token is never logged, stored or answered. Each developer's inspections are counted.",
        tags: TAGS,
        security: familyTokenSecurity(),
        'x-qauth-stability': 'stable',
        ...inspect.schema,
        'x-qauth-errors': [400, 401, 403, 404, 429],
        body: inspectTokenRequestSchema,
        response: { 200: tokenInspectionSchema },
      },
      config: { surface: 'api' },
    },
    async (request, reply) => {
      const startedAt = Date.now();
      const developerId = requireDeveloperId(request);
      const realm = requestRealm(request);
      reply.header('Cache-Control', 'no-store');
      if (inspectionsByDeveloper !== undefined) {
        developerBuckets.set(
          request,
          `token-inspect:developer:${realm.id}:${developerId}`
        );
        const count = await inspectionsByDeveloper(request);
        if (!count.isAllowed && count.isExceeded) {
          reply.header('retry-after', String(count.ttlInSeconds));
          throw new TooManyRequestsError();
        }
      }
      // Every answer, a refusal or a failure included, takes at least the
      // minimum: the 404s are not told apart by how far the check got.
      // The token's client is checked before its revocation state is read: a
      // token of another developer's client reads neither the denylist nor its
      // session, so no failure of either tells it from a forgery.
      let inspection: Awaited<ReturnType<typeof inspectRealmToken>>;
      try {
        inspection = await inspectRealmToken(
          fastify,
          realm,
          request.body.token,
          {
            admit: async (clientId) => {
              if (clientId === null) return false;
              const client =
                await fastify.repositories.oauthClients.findByClientId(
                  realm.id,
                  clientId
                );
              return client !== undefined && client.developerId === developerId;
            },
          }
        );
      } finally {
        await ensureMinimumResponseTime(
          startedAt,
          MIN_RESPONSE_TIME_MS.TOKEN_INSPECT
        );
      }
      if (inspection === null) throw notACallerToken();
      return reply.send(tokenInspectionBody(inspection));
    }
  );
}
