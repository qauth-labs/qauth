import { isDeepStrictEqual } from 'node:util';

import { checkTokenMapper } from '@qauth-labs/shared-claim-mappers';
import {
  NotFoundError,
  PreconditionFailedError,
  UniqueConstraintError,
} from '@qauth-labs/shared-errors';
import type {
  FastifyInstance,
  FastifyPluginAsync,
  FastifyRequest,
} from 'fastify';
import type { ZodTypeProvider } from 'fastify-type-provider-zod';
import { z } from 'zod';

import {
  ifMatchHeadersSchema,
  MERGE_PATCH_MEDIA_TYPE,
  requireMergePatch,
} from '../../api-conventions/conditional-requests';
import { readPage } from '../../api-conventions/cursor';
import { pageQuerySchema, pageSchema } from '../../api-conventions/paging';
import {
  type AdminOperation,
  operationSchemaExtensions,
} from '../../helpers/admin-operations';
import { UnprocessableContentError } from '../../helpers/api-request-errors';
import { applyMappersFor } from '../../helpers/token-claims';
import { requestClassification } from '../../plugins/admin-operations';
import { emitAdminChangeEvent } from '../change-event';
import { pathIdSchema } from '../path-id';
import {
  ADMIN_SECURITY_SCHEME,
  type AdminChange,
  adminTransaction,
  recordAdminChange,
  requestAdminCaller,
} from '../pipeline';
import { mapperCreateLines } from './approval-lines';
import {
  assertMapperDefinition,
  assertMapperUpdate,
  definitionProblem,
  MAPPER_CHANGE_REFUSED_MESSAGE,
  MAPPER_OPERATION_IDS,
  readMapperState,
} from './operations';
import {
  type AdminTokenMapper,
  adminTokenMapperOf,
  adminTokenMapperSchema,
  adminTokenMapperVersion,
  type MapperAttachment,
  mapperClientIdSchema,
  mapperDryRunSchema,
  mapperNameSchema,
  mapperScopeSchema,
  tokenMapperDefinitionSchema,
  type TokenMapperRecord,
} from './representation';

/**
 * THE TOKEN MAPPER ROUTES OF THE ADMIN API (ADR-020 §2 E, issue #704):
 *
 *   GET    /admin/v1-rc.0/realms/{realmId}/mappers?client_id=…|scope=…   — mappers.list
 *   POST   /admin/v1-rc.0/realms/{realmId}/mappers                        — mappers.create
 *   POST   /admin/v1-rc.0/realms/{realmId}/mappers/dry-run                — mappers.dryRun
 *   GET    /admin/v1-rc.0/realms/{realmId}/mappers/{mapperId}             — mappers.get, with its ETag
 *   PATCH  /admin/v1-rc.0/realms/{realmId}/mappers/{mapperId}             — mappers.update,
 *                                                                          a JSON Merge Patch, If-Match required
 *   DELETE /admin/v1-rc.0/realms/{realmId}/mappers/{mapperId}             — mappers.delete, If-Match required
 *
 * A mapper is attached to a client of the realm, named by its `client_id`,
 * or to a scope of its catalog, named by its value. A mapper, a client or a
 * scope of another realm is 404, as one that does not exist. A name its
 * client or scope already holds is 409 (`already_exists`).
 *
 * A mapper's document is checked twice before it is stored: by the body
 * schema, with the mapper language's own check (`checkTokenMapper`), so a
 * claim the server sets itself is refused (400) before an approval is filed
 * for it, whoever calls; and by the repository, against the resources the
 * realm registered and approved, in the handler's transaction (422).
 *
 * Every handler that writes reads the mapper again in its transaction and
 * writes only while it is the version the call was classified and approved
 * against (412 otherwise). The call's audit row and its
 * `admin.change_applied` event record the change, before and after, and
 * commit with it.
 */

const MAPPERS_PATH = '/admin/v1-rc.0/realms/:realmId/mappers';
const MAPPER_PATH = `${MAPPERS_PATH}/:mapperId`;

/** The cursors of a mapper list carry this name. */
const MAPPER_LIST = 'admin.mappers';

/** The unique index a second mapper of one name on a client or a scope meets. */
const MAPPER_NAME_CONSTRAINT = 'token_mappers_attachment_name';

/** What an admin event names a mapper as. */
const MAPPER_TARGET_TYPE = 'token_mapper';

const realmParams = z.object({ realmId: pathIdSchema });
const mapperParams = z.object({
  realmId: pathIdSchema,
  mapperId: pathIdSchema,
});

/** A JSON Pointer as a Zod issue path. */
const pathOf = (pointer: string): (string | number)[] =>
  pointer === ''
    ? []
    : pointer
        .slice(1)
        .split('/')
        .map((part) => (/^\d+$/.test(part) ? Number(part) : part));

/**
 * The problems of the mapper language a body schema refuses: every problem
 * `checkTokenMapper` finds, but whether an audience mapper's resource is one
 * the realm registered and approved, which only the realm's registry says.
 * The handler, or the update's state check, checks that against it.
 */
function addDefinitionIssues(
  definition: unknown,
  context: z.RefinementCtx
): void {
  const check = checkTokenMapper(definition, {
    registeredResources: ANY_RESOURCE,
  });
  if (check.ok) return;
  for (const problem of check.problems) {
    const shown = definitionProblem(problem);
    context.addIssue({
      code: 'custom',
      message: `${problem.code}: ${shown.message}`,
      path: pathOf(shown.pointer),
    });
  }
}

/**
 * A registry that holds every resource: the body schema leaves whether a
 * resource is registered to the realm's registry, read in the handler's
 * transaction.
 */
const ANY_RESOURCE: ReadonlySet<string> = new (class extends Set<string> {
  override has(): boolean {
    return true;
  }
})();

const clientIdDescription =
  'The client_id of the client of the realm the mapper is attached to: it applies to every token of the client that names an account. Exactly one of client_id and scope.';
const scopeDescription =
  'The scope of the realm’s catalog the mapper is attached to: it applies only to a token the scope is granted to, of any client. Exactly one of client_id and scope.';

/** The list's query: a page, and the client or the scope whose mappers it lists. */
const listQuery = pageQuerySchema
  .extend({
    client_id: mapperClientIdSchema
      .optional()
      .meta({ description: clientIdDescription }),
    scope: mapperScopeSchema.optional().meta({ description: scopeDescription }),
  })
  .superRefine((query, context) => {
    if ((query.client_id === undefined) === (query.scope === undefined)) {
      context.addIssue({
        code: 'custom',
        message: 'names exactly one of client_id and scope',
        path: [],
      });
    }
  });

/**
 * The body of an addition: what the mapper is attached to, its name and its
 * document. The document is checked by the mapper language, so a mapper that
 * writes a claim the server sets itself is refused here (400), and an
 * addition an approver could not be shown in full too. One instance, so the
 * document holds it once.
 */
export const mapperCreateBodySchema = z
  .strictObject({
    client_id: mapperClientIdSchema
      .optional()
      .meta({ description: clientIdDescription }),
    scope: mapperScopeSchema.optional().meta({ description: scopeDescription }),
    name: mapperNameSchema,
    definition: tokenMapperDefinitionSchema,
  })
  .superRefine((body, context) => {
    if ((body.client_id === undefined) === (body.scope === undefined)) {
      context.addIssue({
        code: 'custom',
        message: 'names exactly one of client_id and scope',
        path: [],
      });
    }
    addDefinitionIssues(body.definition, context);
    for (const problem of mapperCreateLines(body).problems) {
      context.addIssue({
        code: 'custom',
        message: problem.message,
        path: pathOf(problem.pointer),
      });
    }
  })
  .meta({ id: 'AdminTokenMapperCreateRequest' });

/**
 * The body of an update: a JSON Merge Patch (RFC 7396). `name` and
 * `definition` replace the stored value whole, and have no default to be
 * removed to (`null`, 422). `client_id` and `scope` may be named only as they
 * are stored: what a mapper is attached to never changes (422). No other
 * member (400).
 */
export const mapperPatchBodySchema = z
  .strictObject({
    client_id: mapperClientIdSchema.nullable().optional(),
    scope: mapperScopeSchema.nullable().optional(),
    name: mapperNameSchema.nullable().optional(),
    definition: tokenMapperDefinitionSchema.nullable().optional(),
  })
  .superRefine((body, context) => {
    if (body.definition !== undefined && body.definition !== null) {
      addDefinitionIssues(body.definition, context);
    }
  })
  .meta({ id: 'AdminTokenMapperPatch' });

/** The body of a dry run: the account, and the mapper's document. */
export const mapperDryRunBodySchema = z
  .strictObject({
    userId: z.uuid().meta({
      description:
        'The account of the realm the mapper is run for: its attributes, roles and groups are read as a token’s would be.',
    }),
    definition: tokenMapperDefinitionSchema,
  })
  .superRefine((body, context) => {
    addDefinitionIssues(body.definition, context);
  })
  .meta({ id: 'AdminTokenMapperDryRunRequest' });

/**
 * No body, or an empty object. A call that sends no body reaches the handler
 * with `null` (Fastify), as the approval it carries files it (`null` too).
 */
const deleteBody = z.strictObject({}).nullable().optional().meta({
  id: 'AdminTokenMapperDeleteRequest',
  description: 'No body, or an empty object.',
});

const mapperPageSchema = pageSchema(adminTokenMapperSchema).meta({
  id: 'AdminTokenMapperPage',
});

/** The `ETag` of a mapper. */
const etagOf = (mapper: AdminTokenMapper): string =>
  `"${adminTokenMapperVersion(mapper)}"`;

/** A client or a scope of the realm, by its natural key, as the repository attaches a mapper. */
interface ResolvedAttachment {
  readonly natural: MapperAttachment;
  readonly stored:
    | { readonly oauthClientId: string }
    | { readonly realmScopeId: string };
}

/**
 * The client or the scope a request names, in the realm.
 *
 * @throws NotFoundError when the realm holds no such client or scope: one of
 *   another realm is not found either
 */
async function resolveAttachment(
  request: FastifyRequest,
  realmId: string,
  named: {
    readonly client_id?: string | undefined;
    readonly scope?: string | undefined;
  }
): Promise<ResolvedAttachment> {
  const tx = adminTransaction(request);
  if (named.client_id !== undefined) {
    const client =
      await request.server.repositories.oauthClients.findByClientId(
        realmId,
        named.client_id,
        tx
      );
    if (client === undefined)
      throw new NotFoundError('Client', named.client_id);
    return {
      natural: { client_id: client.clientId, scope: null },
      stored: { oauthClientId: client.id },
    };
  }
  const scope =
    named.scope === undefined
      ? undefined
      : await request.server.repositories.realmScopes.findByScope(
          realmId,
          named.scope,
          tx
        );
  if (scope === undefined)
    throw new NotFoundError('Scope', String(named.scope));
  return {
    natural: { client_id: null, scope: scope.scope },
    stored: { realmScopeId: scope.id },
  };
}

/**
 * The mapper as the call was classified, and approved, against: read again in
 * the call's transaction. A change in between is 412.
 */
async function classifiedMapper(
  request: FastifyRequest,
  operationId: string,
  realmId: string,
  mapperId: string
): Promise<AdminTokenMapper> {
  const state = await readMapperState(
    request.server,
    realmId,
    mapperId,
    adminTransaction(request)
  );
  if (
    adminTokenMapperVersion(state) !==
    requestClassification(request).stateVersion
  ) {
    throw new PreconditionFailedError({ operation: operationId });
  }
  return state;
}

/**
 * A write the repository refused, as the admin API answers it: a document it
 * refuses (an audience the realm has not registered and approved) 422, a
 * name taken 409, a full client or scope 422, a mapper gone or moved on 412.
 */
function refusedWrite(
  result: {
    readonly reason: string;
    readonly problems: readonly {
      path: readonly (string | number)[];
      code: string;
      message: string;
    }[];
  },
  operationId: string
): Error {
  switch (result.reason) {
    case 'invalid':
      return new UnprocessableContentError(
        result.problems.map((problem) =>
          problem.path[0] === 'name'
            ? { pointer: '/name', message: `name ${problem.message}` }
            : definitionProblem({
                ...problem,
                path:
                  problem.path[0] === 'definition'
                    ? problem.path.slice(1)
                    : problem.path,
              } as Parameters<typeof definitionProblem>[0])
        ),
        MAPPER_CHANGE_REFUSED_MESSAGE
      );
    case 'name_taken':
      return new UniqueConstraintError(MAPPER_NAME_CONSTRAINT);
    case 'limit_reached':
      return new UnprocessableContentError(
        [
          {
            pointer: '',
            message:
              'the client or the scope holds the most mappers one holds: remove one before adding another',
          },
        ],
        MAPPER_CHANGE_REFUSED_MESSAGE
      );
    default:
      return new PreconditionFailedError({ operation: operationId });
  }
}

/** Record a change: its `admin.change_applied` event, then the call's audit row diff. */
async function recordMapperChange(
  request: FastifyRequest,
  operationId: string,
  mapperId: string,
  before: AdminTokenMapper | null,
  after: AdminTokenMapper | null
): Promise<void> {
  await emitAdminChangeEvent(request, {
    operation: operationId,
    target: { type: MAPPER_TARGET_TYPE, id: mapperId },
    before,
    after,
  });
  recordAdminChange(request, {
    change: { before, after },
    annotations: {},
  } as AdminChange);
}

/** The mapper operations, by their key in {@link MAPPER_OPERATION_IDS}. */
type MapperOperations = Record<
  keyof typeof MAPPER_OPERATION_IDS,
  AdminOperation
>;

/**
 * The mapper operations in the pipeline's registry, or `undefined` when it
 * holds none: a test registry built from fixture operations alone serves no
 * mapper route, and the server's own registry (`OPERATION_REGISTRY`) holds
 * them all.
 *
 * @throws {Error} when it holds some and not the others
 */
function mapperOperations(
  fastify: FastifyInstance
): MapperOperations | undefined {
  const entries = Object.entries(MAPPER_OPERATION_IDS).map(
    ([key, id]) => [key, fastify.adminApi.registry.get(id)] as const
  );
  const missing = entries.filter(([, operation]) => operation === undefined);
  if (missing.length === entries.length) return undefined;
  if (missing.length > 0) {
    throw new Error(
      `The admin operation registry holds only some mapper operations; it lacks ${missing
        .map(
          ([key]) =>
            MAPPER_OPERATION_IDS[key as keyof typeof MAPPER_OPERATION_IDS]
        )
        .join(', ')}`
    );
  }
  return Object.fromEntries(entries) as MapperOperations;
}

/** Register the token mapper routes behind the admin pipeline. */
export const mapperRoutes: FastifyPluginAsync = async (fastify) => {
  const typed = fastify.withTypeProvider<ZodTypeProvider>();
  const operations = mapperOperations(fastify);
  if (operations === undefined) return;
  const common = {
    'x-qauth-stability': 'experimental' as const,
    // A DPoP-bound admin token (#520).
    security: [{ [ADMIN_SECURITY_SCHEME]: [] }],
  };

  typed.get(
    MAPPERS_PATH,
    {
      config: { operation: operations.list.id },
      schema: {
        ...operationSchemaExtensions(operations.list),
        ...common,
        summary: 'List the token mappers of a client or a scope',
        description:
          'The mappers of the client the client_id names, or of the catalog scope the scope names (exactly one), in the order the claim step applies them, one page at a time. A client or a scope the realm does not hold is 404.',
        'x-qauth-errors': [400, 401, 403, 404],
        params: realmParams,
        querystring: listQuery,
        response: { 200: mapperPageSchema },
      },
    },
    async (request, reply) => {
      const realmId = requestAdminCaller(request).targetRealm.id;
      const tx = adminTransaction(request);
      const { limit, cursor } = request.query;
      const attachment = await resolveAttachment(
        request,
        realmId,
        request.query
      );
      const page = await readPage(
        {
          list: MAPPER_LIST,
          limit,
          cursor,
          position: (row: TokenMapperRecord) => ({
            at: row.createdAt,
            id: row.id,
          }),
          item: (row: TokenMapperRecord) =>
            adminTokenMapperOf(row, attachment.natural),
        },
        (keyset) =>
          request.server.repositories.tokenMappers.pageByAttachment(
            realmId,
            attachment.stored,
            keyset,
            tx
          )
      );
      reply.header('cache-control', 'no-store');
      return page;
    }
  );

  typed.get(
    MAPPER_PATH,
    {
      config: { operation: operations.get.id },
      schema: {
        ...operationSchemaExtensions(operations.get),
        ...common,
        summary: 'Read a token mapper',
        description:
          'The ETag is the version of the mapper: an update and a deletion name it in If-Match.',
        'x-qauth-errors': [400, 401, 403, 404],
        params: mapperParams,
        response: { 200: adminTokenMapperSchema },
      },
    },
    async (request, reply) => {
      const mapper = await readMapperState(
        request.server,
        requestAdminCaller(request).targetRealm.id,
        request.params.mapperId,
        adminTransaction(request)
      );
      reply.header('etag', etagOf(mapper)).header('cache-control', 'no-store');
      return mapper;
    }
  );

  typed.post(
    MAPPERS_PATH,
    {
      config: { operation: operations.create.id },
      schema: {
        ...operationSchemaExtensions(operations.create),
        ...common,
        summary: 'Add a token mapper',
        description:
          'Attaches a mapper to a client of the realm (client_id) or to a scope of its catalog (scope): an attribute, role, group, constant or audience mapper, under a name unique among the mappers of its client or scope. A mapper that writes a claim the server sets itself, compared without case, _ or -, is refused (400), as is any other fault the mapper language finds; an audience mapper for a resource the realm has not registered and approved is 422. A security operation: it needs mappers.security and an approval, filed with approvals.create for this body; an addition an approver could not be shown in full is refused (400). A client or a scope the realm does not hold is 404, a name taken 409, and a client or scope that holds 50 mappers 422.',
        'x-qauth-errors': [400, 401, 403, 404, 409, 422],
        params: realmParams,
        body: mapperCreateBodySchema,
        response: { 201: adminTokenMapperSchema },
      },
    },
    async (request, reply) => {
      const realm = requestAdminCaller(request).targetRealm;
      const tx = adminTransaction(request);
      const attachment = await resolveAttachment(
        request,
        realm.id,
        request.body
      );
      const result = await request.server.repositories.tokenMappers.create(
        realm.id,
        attachment.stored,
        { name: request.body.name, definition: request.body.definition },
        tx
      );
      if (!result.ok) throw refusedWrite(result, operations.create.id);
      const created = adminTokenMapperOf(result.mapper, attachment.natural);
      await recordMapperChange(
        request,
        operations.create.id,
        created.id,
        null,
        created
      );
      reply
        .code(201)
        .header('etag', etagOf(created))
        .header(
          'location',
          `/admin/v1-rc.0/realms/${realm.id}/mappers/${created.id}`
        )
        .header('cache-control', 'no-store');
      return created;
    }
  );

  typed.post(
    `${MAPPERS_PATH}/dry-run`,
    {
      config: { operation: operations.dryRun.id },
      schema: {
        ...operationSchemaExtensions(operations.dryRun),
        ...common,
        summary: 'Dry-run a token mapper for an account',
        description:
          'Runs one mapper’s document for an account of the realm through the claim step itself: the claims it would add to the access token, the ID token and the userinfo response, and for an audience mapper the resource it names, when the realm registered and approved it. It answers claims only, never a token, signs nothing and writes nothing. A real token gets a claim only where the server and the mappers that apply before it set none, and an access token gets the resource only where it fits the token’s client, algorithm and scopes, which the dry run, naming no client, does not apply. The document is refused as a save refuses it (400, and 422 for an audience the realm has not registered and approved); an account the realm does not hold is 404. It can show the account’s attributes, roles and groups, so it needs users.read, roles.read and groups.read beside mappers.read.',
        'x-qauth-errors': [400, 401, 403, 404, 422],
        params: realmParams,
        body: mapperDryRunBodySchema,
        response: { 200: mapperDryRunSchema },
      },
    },
    async (request, reply) => {
      const realmId = requestAdminCaller(request).targetRealm.id;
      const tx = adminTransaction(request);
      const { userId, definition } = request.body;
      const account = await request.server.repositories.users.findById(
        realmId,
        userId,
        tx
      );
      if (account === undefined) throw new NotFoundError('User', userId);
      assertMapperDefinition(
        definition,
        await request.server.repositories.tokenMappers.registeredResources(
          realmId,
          tx
        )
      );
      const { output } = await applyMappersFor(request.server, {
        realmId,
        userId: account.id,
        mappers: [{ id: 'dry-run', definition }],
        tx,
      });
      reply.header('cache-control', 'no-store');
      return {
        accessToken: output.claims.access_token,
        idToken: output.claims.id_token,
        userinfo: output.claims.userinfo,
        audiences: [...output.audiences],
      };
    }
  );

  typed.patch(
    MAPPER_PATH,
    {
      config: { operation: operations.update.id },
      // After the pipeline's stages: a route of the admin listener has no
      // early hook of its own.
      preHandler: requireMergePatch,
      schema: {
        ...operationSchemaExtensions(operations.update),
        ...common,
        summary: 'Change a token mapper',
        description:
          'A JSON Merge Patch (RFC 7396) of the mapper: name and definition, when named, replace the stored value whole; null removes neither (422). What the mapper is attached to never changes (422). A document the mapper language refuses is 400, and one that names a resource the realm has not registered and approved 422. A security operation: it needs mappers.security and an approval, and a change an approver could not be shown in full is refused (422). If-Match names the ETag of the mapper (428 without it, 412 when it moved). A name its client or scope already holds is 409.',
        'x-qauth-errors': [400, 401, 403, 404, 409, 412, 415, 422, 428],
        consumes: [MERGE_PATCH_MEDIA_TYPE],
        params: mapperParams,
        headers: ifMatchHeadersSchema,
        body: mapperPatchBodySchema,
        response: { 200: adminTokenMapperSchema },
      },
    },
    async (request, reply) => {
      const realmId = requestAdminCaller(request).targetRealm.id;
      const tx = adminTransaction(request);
      const state = await classifiedMapper(
        request,
        operations.update.id,
        realmId,
        request.params.mapperId
      );
      const settings = assertMapperUpdate(
        state,
        request.body,
        await request.server.repositories.tokenMappers.registeredResources(
          realmId,
          tx
        )
      );
      let after = state;
      if (
        !isDeepStrictEqual(
          { name: state.name, definition: state.definition },
          settings
        )
      ) {
        const result = await request.server.repositories.tokenMappers.update(
          realmId,
          state.id,
          settings,
          state.version,
          tx
        );
        if (!result.ok) throw refusedWrite(result, operations.update.id);
        after = adminTokenMapperOf(result.mapper, {
          client_id: state.client_id,
          scope: state.scope,
        } as MapperAttachment);
      }
      await recordMapperChange(
        request,
        operations.update.id,
        state.id,
        state,
        after
      );
      reply.header('etag', etagOf(after)).header('cache-control', 'no-store');
      return after;
    }
  );

  typed.delete(
    MAPPER_PATH,
    {
      config: { operation: operations.delete.id },
      schema: {
        ...operationSchemaExtensions(operations.delete),
        ...common,
        summary: 'Remove a token mapper',
        description:
          'Removes the mapper: tokens issued from now on no longer carry what it wrote, and tokens already issued keep it until they expire. A security operation: it needs mappers.security and an approval, filed against the mapper as it stands; If-Match names its ETag (428 without it, 412 when it moved).',
        'x-qauth-errors': [400, 401, 403, 404, 412, 428],
        params: mapperParams,
        headers: ifMatchHeadersSchema,
        // No body; an approval binds the request as it is sent, so one that
        // sends `{}` is approved only as filed with `{}`.
        body: deleteBody,
        response: {
          204: z.null().meta({ description: 'The mapper is removed.' }),
        },
      },
    },
    async (request, reply) => {
      const realmId = requestAdminCaller(request).targetRealm.id;
      const state = await classifiedMapper(
        request,
        operations.delete.id,
        realmId,
        request.params.mapperId
      );
      const removed = await request.server.repositories.tokenMappers.delete(
        realmId,
        state.id,
        state.version,
        adminTransaction(request)
      );
      if (!removed)
        throw new PreconditionFailedError({ operation: operations.delete.id });
      await recordMapperChange(
        request,
        operations.delete.id,
        state.id,
        state,
        null
      );
      reply.code(204);
      return undefined;
    }
  );
};
