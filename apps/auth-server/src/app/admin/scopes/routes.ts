import { isDeepStrictEqual } from 'node:util';

import {
  NotFoundError,
  PreconditionFailedError,
  UniqueConstraintError,
} from '@qauth-labs/shared-errors';
import {
  ANY_CLIENT,
  catalogScopeClientsSchema,
  catalogScopeNameSchema,
  catalogScopeTextSchema,
  SCOPE_CATALOG_LIMITS,
} from '@qauth-labs/shared-validation';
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
import { requestClassification } from '../../plugins/admin-operations';
import { eligibleApproverCount } from '../approvals/eligibility';
import { callerAccount } from '../approvals/standing';
import { requestApprovalRequirement } from '../approvals/two-admin';
import { changePreview, changePreviewSchema } from '../change-preview';
import { pathIdSchema } from '../path-id';
import {
  ADMIN_SECURITY_SCHEME,
  type AdminChange,
  adminTransaction,
  recordAdminChange,
  requestAdminCaller,
} from '../pipeline';
import { CREATE_HEADER_LINES, scopeCreateLines } from './approval-lines';
import {
  assertScopeDeletable,
  assertScopeUpdate,
  readScopeState,
  SCOPE_ENTITY,
  SCOPE_OPERATION_IDS,
  type ScopeSettings,
} from './operations';
import { previewScopePatch } from './preview';
import {
  type AdminScope,
  adminScopeOf,
  adminScopeSchema,
  adminScopeVersion,
  type RealmScopeRecord,
} from './representation';

/**
 * THE SCOPE CATALOG ROUTES OF THE ADMIN API (ADR-020 §3, issue #702):
 *
 *   GET    /admin/v1-rc.0/realms/{realmId}/scopes                     — scopes.list
 *   POST   /admin/v1-rc.0/realms/{realmId}/scopes                     — scopes.create
 *   GET    /admin/v1-rc.0/realms/{realmId}/scopes/{scopeId}           — scopes.get, with its ETag
 *   PATCH  /admin/v1-rc.0/realms/{realmId}/scopes/{scopeId}           — scopes.update,
 *                                                                       a JSON Merge Patch, If-Match required
 *   POST   /admin/v1-rc.0/realms/{realmId}/scopes/{scopeId}/preview   — scopes.preview,
 *                                                                       the same patch, nothing written
 *   DELETE /admin/v1-rc.0/realms/{realmId}/scopes/{scopeId}           — scopes.delete, If-Match required
 *
 * `{scopeId}` is the row's `id`, a UUID: a scope value may hold `/` and `:`.
 * A scope of another realm is 404, as one that does not exist. An addition
 * of a value the catalog already holds is 409 (`already_exists`).
 *
 * Every handler that writes reads the scope again under `FOR NO KEY UPDATE`
 * in its transaction and writes only while it is the version the call was
 * classified and approved against (412 otherwise). The call's audit row and
 * its `admin.change_applied` event record the change, before and after, and
 * commit with it.
 */

const SCOPES_PATH = '/admin/v1-rc.0/realms/:realmId/scopes';
const SCOPE_PATH = `${SCOPES_PATH}/:scopeId`;

/** The cursors of the admin scope list carry this name. */
const SCOPE_LIST = 'admin.scopes';

/** The unique constraint a second entry of one scope value in a realm's catalog meets. */
const REALM_SCOPE_CONSTRAINT = 'realm_scopes_realm_scope';

const realmParams = z.object({ realmId: pathIdSchema });
const scopeParams = z.object({ realmId: pathIdSchema, scopeId: pathIdSchema });

/** A JSON Pointer of the lines' problems as a Zod issue path. */
const pathOf = (pointer: string): (string | number)[] =>
  pointer === ''
    ? []
    : pointer
        .slice(1)
        .split('/')
        .map((part) => (/^\d+$/.test(part) ? Number(part) : part));

const sensitiveDescription =
  'Whether the realm flags the scope as sensitive: the consent step marks it. Left out, false.';

/**
 * The body of an addition: the scope value, its consent text by locale, its
 * sensitive flag and the clients it is open to, by the rules the realm file
 * keeps too (`@qauth-labs/shared-validation`). The value is none of QAuth's
 * own scopes and no `qauth:` one, and holds no `*`, `{` or `}`: there are no
 * parameterized scopes. An addition is a security operation: its approver is
 * shown every value whole (`./approval-lines.ts`), so one that would not fit
 * is refused here, before it is filed. One instance, so the document holds it
 * once.
 */
export const scopeCreateBodySchema = z
  .strictObject({
    scope: catalogScopeNameSchema,
    text: catalogScopeTextSchema,
    sensitive: z
      .boolean()
      .optional()
      .meta({ description: sensitiveDescription }),
    clients: catalogScopeClientsSchema,
  })
  .superRefine((body, context) => {
    for (const problem of scopeCreateLines(body, CREATE_HEADER_LINES)
      .problems) {
      context.addIssue({
        code: 'custom',
        message: problem.message,
        path: pathOf(problem.pointer),
      });
    }
  })
  .meta({ id: 'AdminScopeCreateRequest' });

/**
 * The body of an update and of its preview: a JSON Merge Patch (RFC 7396).
 * `text` and `clients` replace the stored value whole, and have no default to
 * be removed to (`null`, 422). `sensitive` sets the flag, `null` its default.
 * `scope` may be named only as it is stored: the value never changes (422).
 * A system scope takes a change of its text alone (422). No other member
 * (400). One instance for the patch and its preview.
 */
export const scopePatchBodySchema = z
  .strictObject({
    scope: z
      .string()
      .max(SCOPE_CATALOG_LIMITS.scopeMaxLength)
      .nullable()
      .optional(),
    text: catalogScopeTextSchema.nullable().optional(),
    sensitive: z
      .boolean()
      .nullable()
      .optional()
      .meta({ description: sensitiveDescription }),
    clients: catalogScopeClientsSchema.nullable().optional(),
  })
  .meta({ id: 'AdminScopePatch' });

/**
 * No body, or an empty object. A call that sends no body reaches the handler
 * with `null` (Fastify), as the approval it carries files it (`null` too).
 */
const deleteBody = z.strictObject({}).nullable().optional().meta({
  id: 'AdminScopeDeleteRequest',
  description: 'No body, or an empty object.',
});

const scopePageSchema = pageSchema(adminScopeSchema).meta({
  id: 'AdminScopePage',
});

/** The `ETag` of a scope. */
const etagOf = (scope: AdminScope): string => `"${adminScopeVersion(scope)}"`;

/** The columns of `realm_scopes` that `settings` are stored in. */
function columnsOf(settings: ScopeSettings) {
  return {
    text: settings.text,
    sensitive: settings.sensitive,
    anyClient: settings.clients === ANY_CLIENT,
    clientIds: settings.clients === ANY_CLIENT ? [] : settings.clients,
  };
}

/**
 * The scope as the call was classified, and approved, against: read again
 * under the lock in the call's transaction. A change in between is 412.
 */
async function classifiedScope(
  request: FastifyRequest,
  operationId: string,
  realmId: string,
  scopeId: string
): Promise<{ readonly row: RealmScopeRecord; readonly state: AdminScope }> {
  const row = await request.server.repositories.realmScopes.findByIdForUpdate(
    realmId,
    scopeId,
    adminTransaction(request)
  );
  if (row === undefined) throw new NotFoundError(SCOPE_ENTITY, scopeId);
  const state = adminScopeOf(row);
  if (
    adminScopeVersion(state) !== requestClassification(request).stateVersion
  ) {
    throw new PreconditionFailedError({ operation: operationId });
  }
  return { row, state };
}

/** The scope operations, by their key in {@link SCOPE_OPERATION_IDS}. */
type ScopeOperations = Record<keyof typeof SCOPE_OPERATION_IDS, AdminOperation>;

/**
 * The scope operations in the pipeline's registry, or `undefined` when it
 * holds none: a test registry built from fixture operations alone serves no
 * scope route, and the server's own registry (`OPERATION_REGISTRY`) holds
 * them all.
 *
 * @throws {Error} when it holds some and not the others
 */
function scopeOperations(
  fastify: FastifyInstance
): ScopeOperations | undefined {
  const entries = Object.entries(SCOPE_OPERATION_IDS).map(
    ([key, id]) => [key, fastify.adminApi.registry.get(id)] as const
  );
  const missing = entries.filter(([, operation]) => operation === undefined);
  if (missing.length === entries.length) return undefined;
  if (missing.length > 0) {
    throw new Error(
      `The admin operation registry holds only some scope operations; it lacks ${missing
        .map(
          ([key]) =>
            SCOPE_OPERATION_IDS[key as keyof typeof SCOPE_OPERATION_IDS]
        )
        .join(', ')}`
    );
  }
  return Object.fromEntries(entries) as ScopeOperations;
}

/** Register the scope catalog routes behind the admin pipeline. */
export const scopeRoutes: FastifyPluginAsync = async (fastify) => {
  const typed = fastify.withTypeProvider<ZodTypeProvider>();
  const operations = scopeOperations(fastify);
  if (operations === undefined) return;
  const common = {
    'x-qauth-stability': 'experimental' as const,
    // A DPoP-bound admin token (#520).
    security: [{ [ADMIN_SECURITY_SCHEME]: [] }],
  };

  typed.get(
    SCOPES_PATH,
    {
      config: { operation: operations.list.id },
      schema: {
        ...operationSchemaExtensions(operations.list),
        ...common,
        summary: 'List the scopes of a realm’s catalog',
        description:
          'Every scope of the realm’s catalog, the system scopes among them, newest first, one page at a time, each with its consent texts by locale, whether it is sensitive and the clients it is open to.',
        'x-qauth-errors': [400, 401, 403, 404],
        params: realmParams,
        querystring: pageQuerySchema,
        response: { 200: scopePageSchema },
      },
    },
    async (request, reply) => {
      const realmId = requestAdminCaller(request).targetRealm.id;
      const tx = adminTransaction(request);
      const { limit, cursor } = request.query;
      const page = await readPage(
        {
          list: SCOPE_LIST,
          limit,
          cursor,
          position: (row: RealmScopeRecord) => ({
            at: row.createdAt,
            id: row.id,
          }),
          item: adminScopeOf,
        },
        (keyset) =>
          request.server.repositories.realmScopes.pageByRealm(
            realmId,
            keyset,
            tx
          )
      );
      reply.header('cache-control', 'no-store');
      return page;
    }
  );

  typed.get(
    SCOPE_PATH,
    {
      config: { operation: operations.get.id },
      schema: {
        ...operationSchemaExtensions(operations.get),
        ...common,
        summary: 'Read a scope of the catalog',
        description:
          'The ETag is the version of the scope: an update and a deletion name it in If-Match.',
        'x-qauth-errors': [400, 401, 403, 404],
        params: scopeParams,
        response: { 200: adminScopeSchema },
      },
    },
    async (request, reply) => {
      const scope = await readScopeState(
        request.server,
        requestAdminCaller(request).targetRealm.id,
        request.params.scopeId,
        adminTransaction(request)
      );
      reply.header('etag', etagOf(scope)).header('cache-control', 'no-store');
      return scope;
    }
  );

  typed.post(
    SCOPES_PATH,
    {
      config: { operation: operations.create.id },
      schema: {
        ...operationSchemaExtensions(operations.create),
        ...common,
        summary: 'Add a scope to the catalog',
        description:
          'Adds a scope to the realm’s catalog: its value, matched exactly (none of QAuth’s own scopes, no qauth: scope, and no *, { or }: there are no parameterized scopes), its consent text by BCP 47 locale (en always among them, shown when no other locale matches), whether it is sensitive, and the clients it is open to, any_client or a list of client_ids. A client then gets the scope only when it is open to it and the client’s own scopes list holds it. A security operation: it needs scopes.security and an approval, filed with approvals.create for this body; an addition an approver could not be shown in full is refused (400). A value the catalog already holds is 409.',
        'x-qauth-errors': [400, 401, 403, 404, 409],
        params: realmParams,
        body: scopeCreateBodySchema,
        response: { 201: adminScopeSchema },
      },
    },
    async (request, reply) => {
      const realm = requestAdminCaller(request).targetRealm;
      const { scope, text, sensitive, clients } = request.body;
      const row = await request.server.repositories.realmScopes.create(
        realm.id,
        scope,
        columnsOf({
          text: { ...text },
          sensitive: sensitive === true,
          clients,
        }),
        adminTransaction(request)
      );
      if (row === undefined)
        throw new UniqueConstraintError(REALM_SCOPE_CONSTRAINT);
      const created = adminScopeOf(row);
      recordAdminChange(request, row.id, {
        change: { before: null, after: created },
        annotations: {},
      } as AdminChange);
      reply
        .code(201)
        .header('etag', etagOf(created))
        .header(
          'location',
          `/admin/v1-rc.0/realms/${realm.id}/scopes/${row.id}`
        )
        .header('cache-control', 'no-store');
      return created;
    }
  );

  typed.patch(
    SCOPE_PATH,
    {
      config: { operation: operations.update.id },
      // After the pipeline's stages: a route of the admin listener has no
      // early hook of its own.
      preHandler: requireMergePatch,
      schema: {
        ...operationSchemaExtensions(operations.update),
        ...common,
        summary: 'Change a scope of the catalog',
        description:
          'A JSON Merge Patch (RFC 7396) of the scope: text and clients, when named, replace the stored value whole; null removes neither (422). sensitive sets the flag, null its default, false. The scope value never changes (422). A system scope keeps its meaning: only its text changes, and a patch that flags it sensitive or narrows its clients is refused (422). Every change is a security operation, a narrowing too: it needs scopes.security and an approval, and a change an approver could not be shown in full is refused (422). If-Match names the ETag of the scope (428 without it, 412 when it moved).',
        'x-qauth-errors': [400, 401, 403, 404, 412, 415, 422, 428],
        consumes: [MERGE_PATCH_MEDIA_TYPE],
        params: scopeParams,
        headers: ifMatchHeadersSchema,
        body: scopePatchBodySchema,
        response: { 200: adminScopeSchema },
      },
    },
    async (request, reply) => {
      const realmId = requestAdminCaller(request).targetRealm.id;
      const { row, state } = await classifiedScope(
        request,
        operations.update.id,
        realmId,
        request.params.scopeId
      );
      const settings = assertScopeUpdate(state, request.body);
      let after = state;
      if (
        !isDeepStrictEqual(
          {
            text: state.text,
            sensitive: state.sensitive,
            clients: state.clients,
          },
          settings
        )
      ) {
        const updated = await request.server.repositories.realmScopes.update(
          realmId,
          row.id,
          columnsOf(settings),
          row.version,
          adminTransaction(request)
        );
        if (updated === undefined) {
          throw new PreconditionFailedError({
            operation: operations.update.id,
          });
        }
        after = adminScopeOf(updated);
      }
      recordAdminChange(request, row.id, {
        change: { before: state, after },
        annotations: {},
      } as AdminChange);
      reply.header('etag', etagOf(after)).header('cache-control', 'no-store');
      return after;
    }
  );

  typed.post(
    `${SCOPE_PATH}/preview`,
    {
      config: { operation: operations.preview.id },
      // After the pipeline's stages, as the patch's.
      preHandler: requireMergePatch,
      schema: {
        ...operationSchemaExtensions(operations.preview),
        ...common,
        summary: 'Preview a change of a scope of the catalog',
        description:
          'Takes the JSON Merge Patch scopes.update takes and answers what it would change and need, without saving it: the consent texts, whether the scope is sensitive and the clients it is open to, each before and after, tightening, loosening or neutral; for the whole patch, its class and scopes, that it needs an approval, whether a second admin is recommended or mandatory, how many other admins could approve it, and the scope’s current ETag, which the save names in If-Match. It is refused as the save is (400, 415, 422). It writes nothing and needs only scopes.read.',
        'x-qauth-errors': [400, 401, 403, 404, 415, 422],
        consumes: [MERGE_PATCH_MEDIA_TYPE],
        params: scopeParams,
        body: scopePatchBodySchema,
        response: { 200: changePreviewSchema },
      },
    },
    async (request) => {
      const caller = requestAdminCaller(request);
      const realmId = caller.targetRealm.id;
      const tx = adminTransaction(request);
      const state = await readScopeState(
        request.server,
        realmId,
        request.params.scopeId,
        tx
      );
      // Refused as the save is.
      assertScopeUpdate(state, request.body);
      const { registry } = request.server.adminApi;
      const preview = previewScopePatch(
        registry,
        { realmId, scopeId: request.params.scopeId },
        request.body,
        state
      );
      const approval =
        preview.classification.class === 'security'
          ? {
              twoAdmin: requestApprovalRequirement(request.server, {
                operation: operations.update,
                realm: caller.targetRealm,
                body: request.body,
              }).twoAdmin,
              eligibleApprovers: await eligibleApproverCount(request.server, {
                targetRealm: caller.targetRealm,
                requester: callerAccount(caller),
                callerRealm: caller.issuerRealm,
                tx,
              }),
            }
          : null;
      return changePreview(
        {
          etag: etagOf(state),
          classification: preview.classification,
          changes: preview.changes,
          approval,
        },
        registry.permissions
      );
    }
  );

  typed.delete(
    SCOPE_PATH,
    {
      config: { operation: operations.delete.id },
      schema: {
        ...operationSchemaExtensions(operations.delete),
        ...common,
        summary: 'Remove a scope from the catalog',
        description:
          'Removes the scope from the realm’s catalog: it no longer narrows who gets the scope, so every client whose own scopes list holds it may get it again, and the consent step shows its value in place of a text. A system scope is never removed (422). Tokens already issued keep what they carry until they expire. A security operation: it needs scopes.security and an approval, filed against the scope as it stands; If-Match names its ETag (428 without it, 412 when it moved).',
        'x-qauth-errors': [400, 401, 403, 404, 412, 422, 428],
        params: scopeParams,
        headers: ifMatchHeadersSchema,
        // No body; an approval binds the request as it is sent, so one that
        // sends `{}` is approved only as filed with `{}`.
        body: deleteBody,
        response: {
          204: z
            .null()
            .meta({ description: 'The scope is removed from the catalog.' }),
        },
      },
    },
    async (request, reply) => {
      const realmId = requestAdminCaller(request).targetRealm.id;
      const { row, state } = await classifiedScope(
        request,
        operations.delete.id,
        realmId,
        request.params.scopeId
      );
      assertScopeDeletable(state);
      const removed = await request.server.repositories.realmScopes.delete(
        realmId,
        row.id,
        row.version,
        adminTransaction(request)
      );
      if (!removed)
        throw new PreconditionFailedError({ operation: operations.delete.id });
      recordAdminChange(request, row.id, {
        change: { before: state, after: null },
        annotations: {},
      } as AdminChange);
      reply.code(204);
      return undefined;
    }
  );
};
