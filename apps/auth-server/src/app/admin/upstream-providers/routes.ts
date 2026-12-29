import { isDeepStrictEqual } from 'node:util';

import type {
  UpstreamProviderMapperRecord,
  UpstreamProviderMapperWriteResult,
} from '@qauth-labs/fastify-plugin-db';
import { checkUpstreamClaimMapper } from '@qauth-labs/shared-claim-mappers';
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
import { upstreamMapperCreateLines } from './approval-lines';
import {
  assertUpstreamMapperUpdate,
  profileFieldNames,
  readUpstreamMapperState,
  resolveUpstreamProvider,
  UPSTREAM_MAPPER_OPERATION_IDS,
  UPSTREAM_MAPPER_REFUSED_MESSAGE,
  UPSTREAM_PROVIDER_ENTITY,
  upstreamDefinitionProblem,
} from './operations';
import {
  type AdminUpstreamMapper,
  adminUpstreamMapperOf,
  adminUpstreamMapperSchema,
  adminUpstreamMapperVersion,
  upstreamMapperDefinitionSchema,
  upstreamMapperNameSchema,
  upstreamProviderTypeSchema,
} from './representation';

/**
 * THE IDENTITY-PROVIDER MAPPER ROUTES OF THE ADMIN API (ADR-020 §2 E, issue
 * #713), under `/admin/v1-rc.0/realms/{realmId}/upstream-providers/{provider}`:
 *
 *   GET    …/mappers              — upstreamProviders.mappers.list
 *   POST   …/mappers              — upstreamProviders.mappers.create
 *   GET    …/mappers/{mapperId}   — upstreamProviders.mappers.get, with its ETag
 *   PATCH  …/mappers/{mapperId}   — upstreamProviders.mappers.update,
 *                                   a JSON Merge Patch, If-Match required
 *   DELETE …/mappers/{mapperId}   — upstreamProviders.mappers.delete, If-Match required
 *
 * `{provider}` is the type of a generic OpenID Connect provider of the realm,
 * or of an installed plugin the realm holds a state of. A provider or a
 * mapper of another realm is 404, as one that does not exist. A name its
 * provider already holds is 409 (`already_exists`).
 *
 * A mapper's document is checked twice before it is stored: by the body
 * schema, with the mapper language's own check, so an attribute no mapper
 * writes is refused (400) before an approval is filed for it, whoever calls;
 * and by the repository, against the fields of the realm's user profile
 * schema read in the handler's transaction (422).
 *
 * Every handler that writes reads the mapper again in its transaction and
 * writes only while it is the version the call was classified and approved
 * against (412 otherwise). The call's audit row and its
 * `admin.change_applied` event record the change, before and after, and
 * commit with it.
 */

const MAPPERS_PATH =
  '/admin/v1-rc.0/realms/:realmId/upstream-providers/:provider/mappers';
const MAPPER_PATH = `${MAPPERS_PATH}/:mapperId`;

/** The cursors of a mapper list carry this name. */
const MAPPER_LIST = 'admin.upstreamProviders.mappers';

/** The unique index a second mapper of one name on a provider meets. */
const MAPPER_NAME_CONSTRAINT = 'upstream_provider_mappers_name';

/** What an admin event names a mapper as. */
const MAPPER_TARGET_TYPE = 'upstream_provider_mapper';

const providerParams = z.object({
  realmId: pathIdSchema,
  provider: upstreamProviderTypeSchema,
});
const mapperParams = providerParams.extend({ mapperId: pathIdSchema });

/** A JSON Pointer as a Zod issue path. */
const pathOf = (pointer: string): (string | number)[] =>
  pointer
    .slice(1)
    .split('/')
    .map((part) => (/^\d+$/.test(part) ? Number(part) : part));

/**
 * The problems of the mapper language a body schema refuses: every one but
 * whether the attribute is a field of the realm's user profile schema, which
 * the handler, or the update's state check, reads.
 */
function addDefinitionIssues(
  definition: unknown,
  context: z.RefinementCtx
): void {
  const check = checkUpstreamClaimMapper(definition);
  if (check.ok) return;
  for (const problem of check.problems) {
    const shown = upstreamDefinitionProblem(problem);
    context.addIssue({
      code: 'custom',
      message: `${problem.code}: ${shown.message}`,
      path: pathOf(shown.pointer),
    });
  }
}

/**
 * The body of an addition: the mapper's name and its document. A mapper that
 * writes an identifier, a role, a group or a verified flag is refused here
 * (400), and an addition an approver could not be shown in full too. One
 * instance, so the document holds it once.
 */
export const upstreamMapperCreateBodySchema = z
  .strictObject({
    name: upstreamMapperNameSchema,
    definition: upstreamMapperDefinitionSchema,
  })
  .superRefine((body, context) => {
    addDefinitionIssues(body.definition, context);
    for (const problem of upstreamMapperCreateLines(body).problems) {
      context.addIssue({
        code: 'custom',
        message: problem.message,
        path: pathOf(problem.pointer),
      });
    }
  })
  .meta({ id: 'AdminUpstreamProviderMapperCreateRequest' });

/**
 * The body of an update: a JSON Merge Patch (RFC 7396). `name` and
 * `definition` replace the stored value whole, and have no default to be
 * removed to (`null`, 422). No other member (400).
 */
export const upstreamMapperPatchBodySchema = z
  .strictObject({
    name: upstreamMapperNameSchema.nullable().optional(),
    definition: upstreamMapperDefinitionSchema.nullable().optional(),
  })
  .superRefine((body, context) => {
    if (body.definition !== undefined && body.definition !== null) {
      addDefinitionIssues(body.definition, context);
    }
  })
  .meta({ id: 'AdminUpstreamProviderMapperPatch' });

/**
 * No body, or an empty object. A call that sends no body reaches the handler
 * with `null` (Fastify), as the approval it carries files it (`null` too).
 */
const deleteBody = z.strictObject({}).nullable().optional().meta({
  id: 'AdminUpstreamProviderMapperDeleteRequest',
  description: 'No body, or an empty object.',
});

const mapperPageSchema = pageSchema(adminUpstreamMapperSchema).meta({
  id: 'AdminUpstreamProviderMapperPage',
});

/** The `ETag` of a mapper. */
const etagOf = (mapper: AdminUpstreamMapper): string =>
  `"${adminUpstreamMapperVersion(mapper)}"`;

/**
 * The mapper as the call was classified, and approved, against: read again in
 * the call's transaction. A change in between is 412.
 */
async function classifiedMapper(
  request: FastifyRequest,
  operationId: string,
  params: { readonly provider: string; readonly mapperId: string }
): Promise<AdminUpstreamMapper> {
  const state = await readUpstreamMapperState(
    request.server,
    requestAdminCaller(request).targetRealm.id,
    params.provider,
    params.mapperId,
    adminTransaction(request)
  );
  if (
    adminUpstreamMapperVersion(state) !==
    requestClassification(request).stateVersion
  ) {
    throw new PreconditionFailedError({ operation: operationId });
  }
  return state;
}

/**
 * A write the repository refused, as the admin API answers it: a document it
 * refuses (an attribute the realm's profile schema does not hold) 422, a name
 * taken 409, a full provider 422, and what `gone` says of a row that is no
 * longer there.
 */
function refusedWrite(
  result: Extract<UpstreamProviderMapperWriteResult, { ok: false }>,
  gone: Error
): Error {
  switch (result.reason) {
    case 'invalid':
      return new UnprocessableContentError(
        result.problems.map((problem) =>
          problem.path[0] === 'name'
            ? { pointer: '/name', message: `name ${problem.message}` }
            : upstreamDefinitionProblem({
                ...problem,
                path: problem.path.slice(1),
              })
        ),
        UPSTREAM_MAPPER_REFUSED_MESSAGE
      );
    case 'name_taken':
      return new UniqueConstraintError(MAPPER_NAME_CONSTRAINT);
    case 'limit_reached':
      return new UnprocessableContentError(
        [
          {
            pointer: '',
            message:
              'the provider holds the most mappers one holds: remove one before adding another',
          },
        ],
        UPSTREAM_MAPPER_REFUSED_MESSAGE
      );
    case 'not_found':
      return gone;
  }
}

/** Record a change: its `admin.change_applied` event, then the call's audit row diff. */
async function recordMapperChange(
  request: FastifyRequest,
  operationId: string,
  mapperId: string,
  before: AdminUpstreamMapper | null,
  after: AdminUpstreamMapper | null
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

/** The operations, by their key in {@link UPSTREAM_MAPPER_OPERATION_IDS}. */
type MapperOperations = Record<
  keyof typeof UPSTREAM_MAPPER_OPERATION_IDS,
  AdminOperation
>;

/**
 * The operations in the pipeline's registry, or `undefined` when it holds
 * none: a test registry built from fixture operations alone serves no mapper
 * route, and the server's own registry (`OPERATION_REGISTRY`) holds them all.
 *
 * @throws {Error} when it holds some and not the others
 */
function mapperOperations(
  fastify: FastifyInstance
): MapperOperations | undefined {
  const entries = Object.entries(UPSTREAM_MAPPER_OPERATION_IDS).map(
    ([key, id]) => [key, id, fastify.adminApi.registry.get(id)] as const
  );
  const missing = entries.filter(([, , operation]) => operation === undefined);
  if (missing.length === entries.length) return undefined;
  if (missing.length > 0) {
    throw new Error(
      `The admin operation registry holds only some identity-provider mapper operations; it lacks ${missing
        .map(([, id]) => id)
        .join(', ')}`
    );
  }
  return Object.fromEntries(
    entries.map(([key, , operation]) => [key, operation])
  ) as MapperOperations;
}

/** Register the identity-provider mapper routes behind the admin pipeline. */
export const upstreamProviderMapperRoutes: FastifyPluginAsync = async (
  fastify
) => {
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
        summary: 'List the mappers of an upstream provider',
        description:
          'The mappers of the provider, in the order the sign-in applies them, one page at a time. Where two write one attribute, the first that gives a value the attribute takes wins. The default mappers, which every provider has for the attributes its own mappers do not name, are not listed. A provider the realm does not have is 404.',
        'x-qauth-errors': [400, 401, 403, 404],
        params: providerParams,
        querystring: pageQuerySchema,
        response: { 200: mapperPageSchema },
      },
    },
    async (request, reply) => {
      const realmId = requestAdminCaller(request).targetRealm.id;
      const tx = adminTransaction(request);
      const { limit, cursor } = request.query;
      const type = request.params.provider;
      const provider = await resolveUpstreamProvider(
        request.server,
        realmId,
        type,
        tx
      );
      const page = await readPage(
        {
          list: MAPPER_LIST,
          limit,
          cursor,
          position: (row: UpstreamProviderMapperRecord) => ({
            at: row.createdAt,
            id: row.id,
          }),
          item: (row: UpstreamProviderMapperRecord) =>
            adminUpstreamMapperOf(row, type),
        },
        (keyset) =>
          request.server.repositories.upstreamProviderMappers.pageByProvider(
            realmId,
            provider,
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
        summary: 'Read a mapper of an upstream provider',
        description:
          'The ETag is the version of the mapper: an update and a deletion name it in If-Match.',
        'x-qauth-errors': [400, 401, 403, 404],
        params: mapperParams,
        response: { 200: adminUpstreamMapperSchema },
      },
    },
    async (request, reply) => {
      const mapper = await readUpstreamMapperState(
        request.server,
        requestAdminCaller(request).targetRealm.id,
        request.params.provider,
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
        summary: 'Add a mapper to an upstream provider',
        description:
          'Copies one claim the provider sends into one attribute of the account at each sign-in through it, under the provider’s type as its source and never verified. The attribute is a field of the realm’s user profile schema: one the schema does not hold is 422, and an identifier such as sub or email, a role, a group or a verified flag, compared without case, _ or -, is refused (400), as is any other fault the mapper language finds. A security operation: it needs upstreamProviders.mappers.security and an approval, filed with approvals.create for this body; an addition an approver could not be shown in full is refused (400). A provider the realm does not have is 404, a name the provider’s mappers hold 409, and a provider that holds 50 mappers 422.',
        'x-qauth-errors': [400, 401, 403, 404, 409, 422],
        params: providerParams,
        body: upstreamMapperCreateBodySchema,
        response: { 201: adminUpstreamMapperSchema },
      },
    },
    async (request, reply) => {
      const realm = requestAdminCaller(request).targetRealm;
      const tx = adminTransaction(request);
      const type = request.params.provider;
      const provider = await resolveUpstreamProvider(
        request.server,
        realm.id,
        type,
        tx
      );
      const result =
        await request.server.repositories.upstreamProviderMappers.create(
          realm.id,
          provider,
          { name: request.body.name, definition: request.body.definition },
          await profileFieldNames(request.server, realm.id, tx),
          tx
        );
      if (!result.ok) {
        throw refusedWrite(
          result,
          new NotFoundError(UPSTREAM_PROVIDER_ENTITY, type)
        );
      }
      const created = adminUpstreamMapperOf(result.mapper, type);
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
          `/admin/v1-rc.0/realms/${realm.id}/upstream-providers/${type}/mappers/${created.id}`
        )
        .header('cache-control', 'no-store');
      return created;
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
        summary: 'Change a mapper of an upstream provider',
        description:
          'A JSON Merge Patch (RFC 7396) of the mapper: name and definition, when named, replace the stored value whole; null removes neither (422). Its provider never changes. A document the mapper language refuses is 400, and one whose attribute the realm’s user profile schema does not hold 422. Values already stored on accounts stay. A security operation: it needs upstreamProviders.mappers.security and an approval, and a change an approver could not be shown in full is refused (422). If-Match names the ETag of the mapper (428 without it, 412 when it moved). A name another mapper of the provider holds is 409.',
        'x-qauth-errors': [400, 401, 403, 404, 409, 412, 415, 422, 428],
        consumes: [MERGE_PATCH_MEDIA_TYPE],
        params: mapperParams,
        headers: ifMatchHeadersSchema,
        body: upstreamMapperPatchBodySchema,
        response: { 200: adminUpstreamMapperSchema },
      },
    },
    async (request, reply) => {
      const realmId = requestAdminCaller(request).targetRealm.id;
      const tx = adminTransaction(request);
      const type = request.params.provider;
      const state = await classifiedMapper(
        request,
        operations.update.id,
        request.params
      );
      const fields = await profileFieldNames(request.server, realmId, tx);
      const settings = assertUpstreamMapperUpdate(state, request.body, fields);
      let after = state;
      if (
        !isDeepStrictEqual(
          { name: state.name, definition: state.definition },
          settings
        )
      ) {
        const result =
          await request.server.repositories.upstreamProviderMappers.update(
            realmId,
            await resolveUpstreamProvider(request.server, realmId, type, tx),
            state.id,
            settings,
            fields,
            state.version,
            tx
          );
        if (!result.ok) {
          throw refusedWrite(
            result,
            new PreconditionFailedError({ operation: operations.update.id })
          );
        }
        after = adminUpstreamMapperOf(result.mapper, type);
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
        summary: 'Remove a mapper of an upstream provider',
        description:
          'Removes the mapper: later sign-ins through the provider no longer write its attribute, unless a default mapper does, and values already stored stay on their accounts. A security operation: it needs upstreamProviders.mappers.security and an approval, filed against the mapper as it stands; If-Match names its ETag (428 without it, 412 when it moved).',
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
      const tx = adminTransaction(request);
      const state = await classifiedMapper(
        request,
        operations.delete.id,
        request.params
      );
      const removed =
        await request.server.repositories.upstreamProviderMappers.delete(
          realmId,
          await resolveUpstreamProvider(
            request.server,
            realmId,
            request.params.provider,
            tx
          ),
          state.id,
          state.version,
          tx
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
