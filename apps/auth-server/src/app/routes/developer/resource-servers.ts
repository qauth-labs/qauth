import { isDeepStrictEqual } from 'node:util';

import {
  ForbiddenError,
  NotFoundError,
  PreconditionFailedError,
} from '@qauth-labs/shared-errors';
import {
  PROTECTED_RESOURCE_LIMITS,
  PROTECTED_RESOURCE_STATUSES,
  protectedResourceNameSchema,
  protectedResourceScopesSchema,
  protectedResourceStatusSchema,
} from '@qauth-labs/shared-validation';
import type { FastifyInstance, FastifyRequest } from 'fastify';
import type { ZodTypeProvider } from 'fastify-type-provider-zod';
import { z } from 'zod';

import {
  entityTagOf,
  entityTagValue,
  ifMatchAllows,
  ifMatchHeadersSchema,
  MERGE_PATCH_MEDIA_TYPE,
  requireIfMatch,
  requireMergePatch,
} from '../../api-conventions/conditional-requests';
import { readPage } from '../../api-conventions/cursor';
import { API_FAMILY_PREFIXES } from '../../api-conventions/families';
import { familyTokenSecurity } from '../../api-conventions/family-documents';
import { pageQuerySchema, pageSchema } from '../../api-conventions/paging';
import { rfc3339 } from '../../api-conventions/time';
import { requireDeveloperId } from '../../helpers/developer-clients';
import { familyOperation } from '../../helpers/family-token';
import { type RealmRow, requestRealm } from '../../helpers/request-realm';
import {
  assertApprovable,
  assertDeveloperResourceIndicator,
  assertIndicatorUnused,
  assertPendingRoom,
  assertScopesUnused,
  disabledByAdmin,
  indicatorTaken,
  MAX_PENDING_RESOURCE_SERVERS_PER_REALM,
  MAX_RESOURCE_SERVERS_PER_DEVELOPER,
  resourceServerApprovalRequired,
  statusAfterDeveloperChange,
  statusOfNewRegistration,
} from '../../helpers/resource-server-registration';

/**
 * The developer API's resource servers (#605; ADR-020 §3, ADR-012):
 * `/developer/v1-rc.1/resource-servers`. A developer registers the MCP server
 * (or any API) their tokens are for as a protected resource of the realm.
 *
 *   GET    /resource-servers        — list the developer's own, a page at a time
 *   POST   /resource-servers        — register one
 *   GET    /resource-servers/{id}   — read one, with its ETag
 *   PATCH  /resource-servers/{id}   — change its name or scopes, If-Match required
 *   DELETE /resource-servers/{id}   — delete it
 *
 * A developer sees only their own: every read and write names the owner
 * (`owner_user_id = $developer`, never `OR … IS NULL`), so another
 * developer's resource server, and one an operator registered, is 404 as one
 * that does not exist. The rules of a registration and of its status are
 * `helpers/resource-server-registration.ts`'s.
 */

/** The tag every operation of the developer API carries. */
const TAGS = ['Developer API'];

/** The cursors of the list carry this name. */
const RESOURCE_SERVER_LIST = 'developer.resourceServers';

/** The entity a missing resource server is named as. */
const RESOURCE_SERVER_ENTITY = 'ResourceServer';

/** RFC 9562: the form of a developer's account id, the owner of their rows. */
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

const resourceServerParamsSchema = z.object({ resourceServerId: z.uuid() });

/** One scope of a resource server, as the developer API shows it. */
const developerResourceServerScopeSchema = z
  .object({
    scope: z
      .string()
      .meta({ description: 'The scope value a client asks for.' }),
    text: z.record(z.string(), z.string()).meta({
      description:
        'The consent text the consent step shows for the scope, by BCP 47 locale; en is always among them.',
    }),
    sensitive: z
      .boolean()
      .meta({ description: 'Whether the consent step marks it sensitive.' }),
  })
  .meta({ id: 'DeveloperResourceServerScope' });

/** The resource server representation. */
export const developerResourceServerSchema = z
  .object({
    id: z.uuid().meta({
      description: 'The id the developer API names the resource server by.',
    }),
    resource: z.string().meta({
      description:
        'The resource indicator (RFC 8707): the URL clients name as `resource`, and the `aud` of the tokens issued for it. It never changes.',
    }),
    name: z.string().nullable().meta({
      description:
        'The name the developer portal shows; null only when an administrator removed it.',
    }),
    scopes: z.array(developerResourceServerScopeSchema).meta({
      description:
        'The scopes the resource server defines: each is granted only when an authorization request names this resource, with the user’s consent.',
    }),
    status: protectedResourceStatusSchema.meta({
      description:
        'pending: waiting for an administrator; approved: in force; rejected: an administrator did not approve it; disabled: an administrator turned it off. Only an approved resource server is in force. A token request that names a disabled one, or one an administrator approved before, is refused (invalid_target); one never approved is treated as a URL no one registered.',
    }),
    createdAt: z.iso.datetime(),
    updatedAt: z.iso.datetime(),
  })
  .meta({ id: 'DeveloperResourceServer' });

/** A resource server, as the developer API shows it. */
type DeveloperResourceServer = z.infer<typeof developerResourceServerSchema>;

/** The body of a registration. */
const createRequestSchema = z
  .strictObject({
    resource: z
      .string()
      .min(1)
      .max(PROTECTED_RESOURCE_LIMITS.resourceMaxLength)
      .meta({
        description:
          'The resource indicator: an https URL with no fragment, unique in the realm; in a development realm, an http URL of a loopback host (localhost, 127.0.0.1, ::1) too.',
      }),
    name: protectedResourceNameSchema.meta({
      description:
        'The name the developer portal shows, at most 200 characters.',
    }),
    scopes: protectedResourceScopesSchema.meta({
      description:
        'The scopes it defines, each with its consent text by BCP 47 locale (en always among them) and whether it is sensitive. None of QAuth’s own (openid, profile, email, offline_access, agent:*, qauth:*).',
    }),
  })
  .meta({ id: 'DeveloperResourceServerCreateRequest' });

/** The body of a change: a JSON Merge Patch (RFC 7396) of its name and scopes. */
const patchSchema = z
  .strictObject({
    name: protectedResourceNameSchema.optional(),
    scopes: protectedResourceScopesSchema.optional(),
  })
  .meta({ id: 'DeveloperResourceServerPatch' });

/** `scopes`, each with every member present: plain copies, never the body's or the row's own objects. */
function normalisedScopes(
  scopes: readonly {
    readonly scope: string;
    readonly text: Readonly<Record<string, string>>;
    readonly sensitive?: boolean;
  }[]
): DeveloperResourceServer['scopes'] {
  return scopes.map((entry) => ({
    scope: entry.scope,
    text: { ...entry.text },
    sensitive: entry.sensitive === true,
  }));
}

/** One `protected_resources` row, as the repository returns it. */
type ResourceServerRow = NonNullable<
  Awaited<
    ReturnType<
      FastifyInstance['repositories']['protectedResources']['findById']
    >
  >
>;

/** A stored status: one the column takes, and `disabled` for anything else. */
function statusOf(value: unknown): DeveloperResourceServer['status'] {
  return (
    PROTECTED_RESOURCE_STATUSES.find((status) => status === value) ?? 'disabled'
  );
}

/** The representation of a stored resource server: plain copies, never the row's own objects. */
export function toDeveloperResourceServer(
  row: ResourceServerRow
): DeveloperResourceServer {
  return {
    id: row.id,
    resource: row.resource,
    name: row.name,
    scopes: normalisedScopes(row.scopes),
    status: statusOf(row.status),
    createdAt: rfc3339(row.createdAt),
    updatedAt: rfc3339(row.updatedAt),
  };
}

/** The resource server's `ETag`: the strong tag of its representation. */
export function developerResourceServerEntityTag(
  server: DeveloperResourceServer
): string {
  return entityTagOf(server);
}

/**
 * The developer's account id, the owner of their resource servers. A token
 * of the developer family is a person's (`subjects: ['user']`), whose `sub`
 * is the id of their account; anything else owns nothing.
 */
function requireOwnerId(request: FastifyRequest): string {
  const developerId = requireDeveloperId(request);
  if (!UUID.test(developerId)) {
    throw new ForbiddenError('Only a person registers a resource server');
  }
  return developerId;
}

/** The realm row as it stands in `tx`: the policy a write reads is the current one. */
async function currentRealm(
  fastify: FastifyInstance,
  realm: RealmRow,
  tx: Parameters<FastifyInstance['repositories']['realms']['findById']>[1]
): Promise<RealmRow> {
  return (await fastify.repositories.realms.findById(realm.id, tx)) ?? realm;
}

export function registerDeveloperResourceServerRoutes(
  fastify: FastifyInstance
): void {
  const readResourceServers = familyOperation(
    'developer',
    { operationClass: 'read', permission: 'resourceServers.read' },
    { subjects: ['user'] }
  );
  const writeResourceServers = familyOperation(
    'developer',
    { operationClass: 'write', permission: 'resourceServers.write' },
    { subjects: ['user'] }
  );
  const typed = fastify.withTypeProvider<ZodTypeProvider>();

  typed.get(
    '/resource-servers',
    {
      preValidation: readResourceServers.guard,
      schema: {
        operationId: 'developer.resourceServers.list',
        description:
          "List the resource servers the token's developer registered, newest first, one page at a time, each with its status. One another developer or an operator registered is never listed (ADR-012).",
        tags: TAGS,
        security: familyTokenSecurity(),
        'x-qauth-stability': 'stable',
        ...readResourceServers.schema,
        'x-qauth-errors': [400, 401, 403],
        querystring: pageQuerySchema,
        response: { 200: pageSchema(developerResourceServerSchema) },
      },
      config: { surface: 'api' },
    },
    async (request, reply) => {
      const developerId = requireOwnerId(request);
      const realmId = requestRealm(request).id;
      // `owner_user_id = $1`, never `OR owner_user_id IS NULL`: the equality
      // is the only tenant boundary on the table (ADR-012).
      const page = await readPage(
        {
          list: RESOURCE_SERVER_LIST,
          limit: request.query.limit,
          cursor: request.query.cursor,
          position: (row: ResourceServerRow) => ({
            at: row.createdAt,
            id: row.id,
          }),
          item: toDeveloperResourceServer,
        },
        (keyset) =>
          fastify.repositories.protectedResources.pageByOwner(
            realmId,
            developerId,
            keyset
          )
      );
      reply.header('Cache-Control', 'no-store');
      return reply.send(page);
    }
  );

  typed.post(
    '/resource-servers',
    {
      preValidation: writeResourceServers.guard,
      schema: {
        operationId: 'developer.resourceServers.create',
        description: `Register a resource server owned by the token's developer: its resource indicator, its name and the scopes it defines, each with its consent texts. Its scopes are open to every client of the realm. While the realm asks for an administrator's approval (resourceServers.approvalRequired, on by default) it starts pending, and binds none of its scopes until an administrator approves it: until then a token for its URL is issued as for a URL no one registered; the developer is told by mail. Otherwise it is approved at once. An indicator that is not an https URL (or, in a development realm, an http URL of a loopback host), that has a fragment or a trailing slash, or that is the realm's issuer or an endpoint under it, is 422; one the realm already registered, or that a client the developer does not own names as an audience, an ID-JAG target or its client_id, is 409. A scope the realm already holds (in its scope catalog, defined by a resource server the developer does not own, or listed by a client the developer does not own) is 422. A developer registers at most ${MAX_RESOURCE_SERVERS_PER_DEVELOPER} resource servers, and a realm holds at most ${MAX_PENDING_RESOURCE_SERVERS_PER_REALM} pending ones (403).`,
        tags: TAGS,
        security: familyTokenSecurity(),
        'x-qauth-stability': 'stable',
        ...writeResourceServers.schema,
        'x-qauth-errors': [400, 401, 403, 409, 422],
        body: createRequestSchema,
        response: { 201: developerResourceServerSchema },
      },
      config: { surface: 'api' },
    },
    async (request, reply) => {
      const developerId = requireOwnerId(request);
      const realm = requestRealm(request);
      const { resource, name, scopes } = request.body;
      const row = await fastify.db.transaction(async (tx) => {
        const current = await currentRealm(fastify, realm, tx);
        assertDeveloperResourceIndicator(current, resource);
        const normalised = normalisedScopes(scopes);
        assertApprovable({ resource, name, scopes: normalised });
        const owned =
          await fastify.repositories.protectedResources.countByOwner(
            realm.id,
            developerId,
            tx
          );
        if (owned >= MAX_RESOURCE_SERVERS_PER_DEVELOPER) {
          throw new ForbiddenError(
            `Resource server limit reached: a developer registers at most ${MAX_RESOURCE_SERVERS_PER_DEVELOPER} resource servers`
          );
        }
        const status = statusOfNewRegistration(
          resourceServerApprovalRequired(fastify, current)
        );
        if (status === 'pending') {
          await assertPendingRoom(fastify.repositories, realm.id, tx);
        }
        await assertIndicatorUnused(
          fastify.repositories,
          realm.id,
          developerId,
          resource,
          tx
        );
        await assertScopesUnused(
          fastify.repositories,
          realm.id,
          developerId,
          normalised,
          new Set(normalised.map((entry) => entry.scope)),
          tx
        );
        const created = await fastify.repositories.protectedResources.create(
          realm.id,
          resource,
          {
            scopes: normalised,
            anyClient: true,
            clientIds: [],
            accessTokenSigningAlg: null,
            name,
            status,
            ownerUserId: developerId,
          },
          tx
        );
        if (created === undefined) throw indicatorTaken();
        return created;
      });
      const representation = toDeveloperResourceServer(row);
      reply
        .header('Cache-Control', 'no-store')
        .header('ETag', developerResourceServerEntityTag(representation))
        .header(
          'Location',
          `${API_FAMILY_PREFIXES.developer}/resource-servers/${row.id}`
        );
      return reply.code(201).send(representation);
    }
  );

  typed.get(
    '/resource-servers/:resourceServerId',
    {
      preValidation: readResourceServers.guard,
      schema: {
        operationId: 'developer.resourceServers.get',
        description:
          "Read one of the token's developer's resource servers, with its status and its ETag. One that does not exist, another developer's and an operator's are 404 (ADR-012).",
        tags: TAGS,
        security: familyTokenSecurity(),
        'x-qauth-stability': 'stable',
        ...readResourceServers.schema,
        'x-qauth-errors': [400, 401, 403, 404],
        params: resourceServerParamsSchema,
        response: { 200: developerResourceServerSchema },
      },
      config: { surface: 'api' },
    },
    async (request, reply) => {
      const developerId = requireOwnerId(request);
      const { resourceServerId } = request.params;
      const row = await fastify.repositories.protectedResources.findOwned(
        requestRealm(request).id,
        developerId,
        resourceServerId
      );
      if (row === undefined)
        throw new NotFoundError(RESOURCE_SERVER_ENTITY, resourceServerId);
      const representation = toDeveloperResourceServer(row);
      reply
        .header('Cache-Control', 'no-store')
        .header('ETag', developerResourceServerEntityTag(representation));
      return reply.send(representation);
    }
  );

  typed.patch(
    '/resource-servers/:resourceServerId',
    {
      // The token first, then the media type and `If-Match`, as a client's.
      preValidation: [
        writeResourceServers.guard,
        requireMergePatch,
        requireIfMatch,
      ],
      schema: {
        operationId: 'developer.resourceServers.update',
        description:
          "Change the name or the scopes of one of the token's developer's resource servers with a JSON Merge Patch (RFC 7396); scopes replace the stored ones whole. If-Match names its current ETag: 428 without it, 412 when it changed since. While the realm asks for an administrator's approval, a change that grants more (a scope added, a consent text changed, a sensitive flag cleared) returns an approved resource server to pending, and a change of a pending or rejected one submits it again; otherwise it is approved. A scope it adds that the realm already holds (in its scope catalog, defined by a resource server the developer does not own, or listed by a client the developer does not own) is 422. One an administrator disabled is 403. Another developer's is 404.",
        tags: TAGS,
        security: familyTokenSecurity(),
        'x-qauth-stability': 'stable',
        ...writeResourceServers.schema,
        'x-qauth-errors': [400, 401, 403, 404, 412, 415, 422, 428],
        consumes: [MERGE_PATCH_MEDIA_TYPE],
        params: resourceServerParamsSchema,
        headers: ifMatchHeadersSchema,
        body: patchSchema,
        response: { 200: developerResourceServerSchema },
      },
      config: { surface: 'api' },
    },
    async (request, reply) => {
      const developerId = requireOwnerId(request);
      const realm = requestRealm(request);
      const { resourceServerId } = request.params;
      const patch = request.body;
      // Read, compare and write under the row's lock, so no other change
      // lands between the version `If-Match` names and this write.
      const row = await fastify.db.transaction(async (tx) => {
        const existing =
          await fastify.repositories.protectedResources.findOwned(
            realm.id,
            developerId,
            resourceServerId,
            tx,
            { forUpdate: true }
          );
        if (existing === undefined) {
          throw new NotFoundError(RESOURCE_SERVER_ENTITY, resourceServerId);
        }
        const current = toDeveloperResourceServer(existing);
        if (
          !ifMatchAllows(
            request.headers['if-match'],
            entityTagValue(developerResourceServerEntityTag(current))
          )
        ) {
          throw new PreconditionFailedError();
        }
        if (current.status === 'disabled') throw disabledByAdmin();
        const name = patch.name ?? existing.name;
        const scopes =
          patch.scopes === undefined
            ? current.scopes
            : normalisedScopes(patch.scopes);
        if (name === existing.name && isDeepStrictEqual(scopes, current.scopes))
          return existing;
        assertApprovable({ resource: existing.resource, name, scopes });
        const before = new Set(current.scopes.map((entry) => entry.scope));
        await assertScopesUnused(
          fastify.repositories,
          realm.id,
          developerId,
          scopes,
          new Set(
            scopes
              .map((entry) => entry.scope)
              .filter((scope) => !before.has(scope))
          ),
          tx
        );
        const status = statusAfterDeveloperChange(
          current.status,
          { before: current.scopes, after: scopes },
          resourceServerApprovalRequired(
            fastify,
            await currentRealm(fastify, realm, tx)
          )
        );
        const updated = await fastify.repositories.protectedResources.update(
          realm.id,
          existing.id,
          {
            scopes,
            anyClient: existing.anyClient,
            clientIds: existing.clientIds,
            accessTokenSigningAlg: existing.accessTokenSigningAlg,
            name,
            status,
          },
          existing.version,
          tx
        );
        if (updated === undefined) throw new PreconditionFailedError();
        return updated;
      });
      const representation = toDeveloperResourceServer(row);
      reply
        .header('Cache-Control', 'no-store')
        .header('ETag', developerResourceServerEntityTag(representation));
      return reply.send(representation);
    }
  );

  typed.delete(
    '/resource-servers/:resourceServerId',
    {
      preValidation: writeResourceServers.guard,
      schema: {
        operationId: 'developer.resourceServers.delete',
        description:
          "Delete one of the token's developer's resource servers: no token names it any longer, and its scopes are no longer bound to it. Tokens already issued keep what they carry until they expire. One an administrator disabled is 403. Another developer's is 404.",
        tags: TAGS,
        security: familyTokenSecurity(),
        'x-qauth-stability': 'stable',
        ...writeResourceServers.schema,
        'x-qauth-errors': [400, 401, 403, 404],
        params: resourceServerParamsSchema,
        response: { 204: z.null() },
      },
      config: { surface: 'api' },
    },
    async (request, reply) => {
      const developerId = requireOwnerId(request);
      const realmId = requestRealm(request).id;
      const { resourceServerId } = request.params;
      await fastify.db.transaction(async (tx) => {
        const existing =
          await fastify.repositories.protectedResources.findOwned(
            realmId,
            developerId,
            resourceServerId,
            tx,
            { forUpdate: true }
          );
        if (existing === undefined) {
          throw new NotFoundError(RESOURCE_SERVER_ENTITY, resourceServerId);
        }
        if (statusOf(existing.status) === 'disabled') throw disabledByAdmin();
        const removed = await fastify.repositories.protectedResources.delete(
          realmId,
          existing.id,
          existing.version,
          tx
        );
        if (!removed)
          throw new NotFoundError(RESOURCE_SERVER_ENTITY, resourceServerId);
      });
      reply.code(204);
      return reply.send(null);
    }
  );
}
