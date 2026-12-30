import type { FastifyInstance } from 'fastify';
import type { ZodTypeProvider } from 'fastify-type-provider-zod';
import { z } from 'zod';

import { env } from '../../../config/env';
import { readPage } from '../../api-conventions/cursor';
import { familyTokenSecurity } from '../../api-conventions/family-documents';
import { pageQuerySchema, pageSchema } from '../../api-conventions/paging';
import {
  type ClientSecretRow,
  toClientSecretRepresentation,
} from '../../helpers/client-secrets';
import {
  addDeveloperClientSecret,
  retireDeveloperClientSecret,
} from '../../helpers/developer-client-secrets';
import {
  requireDeveloperId,
  resolveOwnedClient,
} from '../../helpers/developer-clients';
import { familyOperation } from '../../helpers/family-token';
import { realmRateLimitKey } from '../../helpers/realm-rate-limit';
import {
  addClientSecretRequestSchema,
  clientSecretSchema,
} from '../../schemas/client-secrets';

/**
 * The developer API's client secrets (#606, ADR-020 §3), under a client the
 * developer owns:
 *
 *   GET    /clients/{clientId}/secrets             — list, masked
 *   POST   /clients/{clientId}/secrets             — add one; 409 when two are held
 *   DELETE /clients/{clientId}/secrets/{secretId}  — retire one; 409 for the last
 *
 * A client holds one or two secrets, and either authenticates it, so a secret
 * rotates with no downtime: add a new one, move every deployment to it, watch
 * the old one's `lastUsedAt` stop, then retire it. A client owned by another
 * developer, and a secret of another client, are 404.
 */

const clientParamsSchema = z.object({ clientId: z.uuid() });
const secretParamsSchema = z.object({ clientId: z.uuid(), secretId: z.uuid() });

const TAGS = ['Developer API'];

/** The answer of an add: the secret's fields and, this once, its value. */
const addedDeveloperClientSecretSchema = clientSecretSchema.extend({
  client_secret: z
    .string()
    .describe('The new secret. In this answer once, and never again.'),
});

export function registerDeveloperClientSecretRoutes(
  fastify: FastifyInstance
): void {
  // Each operation needs the developer scope of its class (#933).
  const readSecrets = familyOperation(
    'developer',
    { operationClass: 'read', permission: 'clients.secrets.read' },
    { subjects: ['user'] }
  );
  const writeSecrets = familyOperation(
    'developer',
    { operationClass: 'write', permission: 'clients.secrets.write' },
    { subjects: ['user'] }
  );
  const typed = fastify.withTypeProvider<ZodTypeProvider>();

  typed.get(
    '/clients/:clientId/secrets',
    {
      preValidation: readSecrets.guard,
      schema: {
        operationId: 'developer.clients.secrets.list',
        description:
          "List the secrets of one of the token's developer's clients, newest first, one page at a time: an id, a label, when it was added and when it last authenticated the client. Never a secret's value or its hash. A client holds at most two. A client of another developer is 404.",
        tags: TAGS,
        security: familyTokenSecurity(),
        'x-qauth-stability': 'stable',
        ...readSecrets.schema,
        'x-qauth-errors': [400, 401, 403, 404],
        params: clientParamsSchema,
        querystring: pageQuerySchema,
        response: { 200: pageSchema(clientSecretSchema) },
      },
      config: { surface: 'api' },
    },
    async (request, reply) => {
      const developerId = requireDeveloperId(request);
      const client = await resolveOwnedClient(
        fastify,
        request,
        developerId,
        request.params.clientId
      );
      const page = await readPage(
        {
          // Bound to the client: a cursor of another client's list is refused.
          list: `developer.clients.${client.id}.secrets`,
          limit: request.query.limit,
          cursor: request.query.cursor,
          position: (row: ClientSecretRow) => ({
            at: row.createdAt,
            id: row.id,
          }),
          item: toClientSecretRepresentation,
        },
        (keyset) =>
          fastify.repositories.oauthClientSecrets.pageByClient(
            client.realmId,
            client.id,
            keyset
          )
      );
      reply.header('Cache-Control', 'no-store');
      return reply.send(page);
    }
  );

  typed.post(
    '/clients/:clientId/secrets',
    {
      preValidation: writeSecrets.guard,
      schema: {
        operationId: 'developer.clients.secrets.create',
        description:
          "Add a secret to one of the token's developer's confidential clients. It authenticates the client beside the one it has, until one of them is retired. The value is in this answer once and never again. A client that holds two secrets already is 409: retire one first. A client that takes no secret (`none`, `private_key_jwt`) is 400. A client of another developer is 404.",
        tags: TAGS,
        security: familyTokenSecurity(),
        'x-qauth-stability': 'stable',
        ...writeSecrets.schema,
        'x-qauth-errors': [400, 401, 403, 404, 409],
        params: clientParamsSchema,
        body: addClientSecretRequestSchema.nullish(),
        response: { 201: addedDeveloperClientSecretSchema },
      },
      config: {
        surface: 'api',
        // Adding runs an argon2id hash on every call: capped per address,
        // as a client's creation is.
        rateLimit: {
          max: env.REGISTER_CLIENT_RATE_LIMIT,
          timeWindow: env.REGISTER_CLIENT_RATE_WINDOW * 1000,
          keyGenerator: realmRateLimitKey,
        },
      },
    },
    async (request, reply) => {
      const developerId = requireDeveloperId(request);
      const { secret, plaintext } = await addDeveloperClientSecret(
        fastify,
        request,
        developerId,
        request.params.clientId,
        request.body?.label
      );
      // The value is carried once: MUST NOT be cached.
      reply.header('Cache-Control', 'no-store').header('Pragma', 'no-cache');
      return reply.code(201).send({
        ...toClientSecretRepresentation(secret),
        client_secret: plaintext,
      });
    }
  );

  typed.delete(
    '/clients/:clientId/secrets/:secretId',
    {
      preValidation: writeSecrets.guard,
      schema: {
        operationId: 'developer.clients.secrets.delete',
        description:
          "Retire one secret of one of the token's developer's clients. It stops authenticating the client at once, and is gone: a retired secret is not listed. The client's only secret is 409: add another first. A client or secret of another developer is 404.",
        tags: TAGS,
        security: familyTokenSecurity(),
        'x-qauth-stability': 'stable',
        ...writeSecrets.schema,
        'x-qauth-errors': [400, 401, 403, 404, 409],
        params: secretParamsSchema,
        response: { 204: z.null() },
      },
      config: { surface: 'api' },
    },
    async (request, reply) => {
      const developerId = requireDeveloperId(request);
      await retireDeveloperClientSecret(
        fastify,
        request,
        developerId,
        request.params.clientId,
        request.params.secretId
      );
      reply.code(204);
      return reply.send(null);
    }
  );
}
