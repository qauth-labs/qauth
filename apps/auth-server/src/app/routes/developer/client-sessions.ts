import type { FastifyInstance, FastifyRequest } from 'fastify';
import type { ZodTypeProvider } from 'fastify-type-provider-zod';
import { z } from 'zod';

import { familyTokenSecurity } from '../../api-conventions/family-documents';
import { pageQuerySchema, pageSchema } from '../../api-conventions/paging';
import {
  type ClientSessionsTarget,
  endClientSession,
  pageClientRefreshFamilies,
  pageClientSessions,
  revokeAllClientAccess,
  revokeClientRefreshFamily,
} from '../../helpers/client-sessions';
import { requireDeveloperId } from '../../helpers/developer-clients';
import { familyOperation } from '../../helpers/family-token';
import { requestRealm } from '../../helpers/request-realm';
import {
  clientAccessRevocationSchema,
  clientRefreshFamilySchema,
  clientSessionSchema,
} from '../../schemas/client-sessions';

/**
 * The developer API's view of a client's sessions and refresh families
 * (#625, ADR-020 §3), under a client the developer owns:
 *
 *   GET    /clients/{clientId}/refresh-families             — list the live ones
 *   DELETE /clients/{clientId}/refresh-families/{familyId}  — revoke one
 *   GET    /clients/{clientId}/sessions                     — list the live ones
 *   DELETE /clients/{clientId}/sessions/{sessionId}         — end the client's part of one
 *   POST   /clients/{clientId}/sessions/revoke-all          — revoke all, with a typed confirmation
 *
 * A client owned by another developer is 404 (ADR-012). The service
 * (`helpers/client-sessions.ts`) decides who may act on which client, and is
 * the admin API's too. A user is shown by id and, when they shared their
 * profile with the client, display name, never by address; no answer
 * carries a token or a hash.
 */

const clientParamsSchema = z.object({ clientId: z.uuid() });
const familyParamsSchema = z.object({ clientId: z.uuid(), familyId: z.uuid() });
const sessionParamsSchema = z.object({
  clientId: z.uuid(),
  sessionId: z.uuid(),
});

/** The body of a revocation of all: the client's `client_id`, typed by the developer. */
const revokeAllRequestSchema = z.strictObject({
  confirm: z
    .string()
    .min(1)
    .max(2048)
    .describe(
      "The client's `client_id`, as the developer typed it to confirm: anything else is 400, and nothing is revoked."
    ),
});

/** The cursors of this API's lists carry this name, the client's id and the list. */
const LIST = 'developer.clients';

const TAGS = ['Developer API'];

export function registerDeveloperClientSessionRoutes(
  fastify: FastifyInstance
): void {
  // Each operation needs the developer scope of its class (#933).
  const readSessions = familyOperation(
    'developer',
    { operationClass: 'read', permission: 'clients.sessions.read' },
    { subjects: ['user'] }
  );
  const writeSessions = familyOperation(
    'developer',
    { operationClass: 'write', permission: 'clients.sessions.write' },
    { subjects: ['user'] }
  );
  const typed = fastify.withTypeProvider<ZodTypeProvider>();

  /** The client a request names, as the developer who sent it acts on it. */
  const targetOf = (
    request: FastifyRequest,
    clientId: string
  ): ClientSessionsTarget => ({
    realmId: requestRealm(request).id,
    clientId,
    caller: { kind: 'developer', developerId: requireDeveloperId(request) },
  });

  typed.get(
    '/clients/:clientId/refresh-families',
    {
      preValidation: readSessions.guard,
      schema: {
        operationId: 'developer.clients.refreshFamilies.list',
        description:
          "List the live refresh families of one of the token's developer's clients, newest first, one page at a time: each one's id, its user (an opaque id, and the profile's display name when the user shared their profile with the client), its scopes, when it started, when the client last refreshed it and when its refresh token expires. Never a token's value or its hash. A client of another developer is 404.",
        tags: TAGS,
        security: familyTokenSecurity(),
        'x-qauth-stability': 'stable',
        ...readSessions.schema,
        'x-qauth-errors': [400, 401, 403, 404],
        params: clientParamsSchema,
        querystring: pageQuerySchema,
        response: { 200: pageSchema(clientRefreshFamilySchema) },
      },
      config: { surface: 'api' },
    },
    async (request, reply) => {
      const page = await pageClientRefreshFamilies(
        fastify,
        targetOf(request, request.params.clientId),
        { list: LIST, limit: request.query.limit, cursor: request.query.cursor }
      );
      reply.header('Cache-Control', 'no-store');
      return reply.send(page);
    }
  );

  typed.delete(
    '/clients/:clientId/refresh-families/:familyId',
    {
      preValidation: writeSessions.guard,
      schema: {
        operationId: 'developer.clients.refreshFamilies.delete',
        description:
          "Revoke one refresh family of one of the token's developer's clients: each of its refresh tokens answers `invalid_grant` from then on. The user stays signed in to QAuth and to other clients. A family the client holds no live (unrevoked, unexpired) token of, and a client of another developer, are 404.",
        tags: TAGS,
        security: familyTokenSecurity(),
        'x-qauth-stability': 'stable',
        ...writeSessions.schema,
        'x-qauth-errors': [400, 401, 403, 404],
        params: familyParamsSchema,
        response: { 204: z.null() },
      },
      config: { surface: 'api' },
    },
    async (request, reply) => {
      await revokeClientRefreshFamily(
        fastify,
        request,
        targetOf(request, request.params.clientId),
        request.params.familyId
      );
      reply.code(204);
      return reply.send(null);
    }
  );

  typed.get(
    '/clients/:clientId/sessions',
    {
      preValidation: readSessions.guard,
      schema: {
        operationId: 'developer.clients.sessions.list',
        description:
          "List the browser sessions that signed a user in to one of the token's developer's clients and are not revoked, newest first, one page at a time: each one's id (the `sid` of the client's ID tokens), its user (an opaque id, and the profile's display name when the user shared their profile with the client), when the user signed in, when the session first signed them in to the client and when it ends. Never where it was used from, nor the other clients it served. A client of another developer is 404.",
        tags: TAGS,
        security: familyTokenSecurity(),
        'x-qauth-stability': 'stable',
        ...readSessions.schema,
        'x-qauth-errors': [400, 401, 403, 404],
        params: clientParamsSchema,
        querystring: pageQuerySchema,
        response: { 200: pageSchema(clientSessionSchema) },
      },
      config: { surface: 'api' },
    },
    async (request, reply) => {
      const page = await pageClientSessions(
        fastify,
        targetOf(request, request.params.clientId),
        {
          list: LIST,
          limit: request.query.limit,
          cursor: request.query.cursor,
        }
      );
      reply.header('Cache-Control', 'no-store');
      return reply.send(page);
    }
  );

  typed.delete(
    '/clients/:clientId/sessions/:sessionId',
    {
      preValidation: writeSessions.guard,
      schema: {
        operationId: 'developer.clients.sessions.delete',
        description:
          "End one session's part for one of the token's developer's clients: the session no longer signs the user in to the client, its unredeemed authorization codes for the client are spent, the refresh families its sign-in opened for the client are revoked, and the client is sent a back-channel logout token when it registered a `backchannel_logout_uri`. The user stays signed in to QAuth and to every other client. A session that is not live for the client, and a client of another developer, are 404.",
        tags: TAGS,
        security: familyTokenSecurity(),
        'x-qauth-stability': 'stable',
        ...writeSessions.schema,
        'x-qauth-errors': [400, 401, 403, 404],
        params: sessionParamsSchema,
        response: { 204: z.null() },
      },
      config: { surface: 'api' },
    },
    async (request, reply) => {
      await endClientSession(
        fastify,
        request,
        targetOf(request, request.params.clientId),
        request.params.sessionId
      );
      reply.code(204);
      return reply.send(null);
    }
  );

  typed.post(
    '/clients/:clientId/sessions/revoke-all',
    {
      preValidation: writeSessions.guard,
      schema: {
        operationId: 'developer.clients.sessions.revokeAll',
        description:
          "Revoke all access users granted one of the token's developer's clients: every refresh family it holds is revoked, its unredeemed authorization codes are spent, and its part of every session ends, each session's end sent to the client by back-channel logout when it registered a `backchannel_logout_uri`. Every user of the client must sign in to it again; they stay signed in to QAuth and to other clients. The body's `confirm` is the client's `client_id`, typed by the developer: anything else is 400, and nothing is revoked. A client of another developer is 404.",
        tags: TAGS,
        security: familyTokenSecurity(),
        'x-qauth-stability': 'stable',
        ...writeSessions.schema,
        'x-qauth-errors': [400, 401, 403, 404],
        params: clientParamsSchema,
        body: revokeAllRequestSchema,
        response: { 200: clientAccessRevocationSchema },
      },
      config: { surface: 'api' },
    },
    async (request, reply) => {
      const { spentCodes: _spentCodes, ...revoked } =
        await revokeAllClientAccess(
          fastify,
          request,
          targetOf(request, request.params.clientId),
          request.body.confirm
        );
      reply.header('Cache-Control', 'no-store');
      return reply.send(revoked);
    }
  );
}
