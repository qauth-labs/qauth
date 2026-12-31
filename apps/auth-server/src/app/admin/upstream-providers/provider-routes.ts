import type { UpstreamIconProvider } from '@qauth-labs/fastify-plugin-db';
import {
  checkUpstreamOidcProvider,
  sealUpstreamClientSecret,
  storeUpstreamOidcSettings,
  UpstreamOidcConfigError,
  type UpstreamOidcSettings,
  upstreamOidcSettingsOf,
  type UpstreamProviderCheck,
  UpstreamProviderCheckBusyError,
} from '@qauth-labs/fastify-plugin-federation';
import {
  BadRequestError,
  PreconditionFailedError,
  TemporarilyUnavailableError,
  UniqueConstraintError,
} from '@qauth-labs/shared-errors';
import { boundedArray } from '@qauth-labs/shared-validation';
import type {
  FastifyInstance,
  FastifyPluginAsync,
  FastifyReply,
  FastifyRequest,
} from 'fastify';
import type { ZodTypeProvider } from 'fastify-type-provider-zod';
import { z } from 'zod';

import {
  ifMatchHeadersSchema,
  MERGE_PATCH_MEDIA_TYPE,
  requireMergePatch,
} from '../../api-conventions/conditional-requests';
import { pageQuerySchema, pageSchema } from '../../api-conventions/paging';
import { rfc3339 } from '../../api-conventions/time';
import {
  type AdminOperation,
  operationSchemaExtensions,
} from '../../helpers/admin-operations';
import {
  InvalidCursorError,
  UnprocessableContentError,
} from '../../helpers/api-request-errors';
import { AUTH_METHOD_PLUGIN_SEAL_CALLER } from '../../helpers/auth-method-plugins';
import { emitUserEvent } from '../../helpers/user-events';
import { requestClassification } from '../../plugins/admin-operations';
import { emitAdminChangeEvent } from '../change-event';
import { pathIdSchema } from '../path-id';
import {
  ADMIN_SECURITY_SCHEME,
  type AdminChange,
  adminEventActor,
  adminTransaction,
  recordAdminChange,
  requestAdminCaller,
} from '../pipeline';
import { disabledPluginState, enabledPluginState } from '../plugins/state';
import { openRequestSealedValue } from '../secrets/sealed-values';
import {
  assertProviderAddresses,
  assertProviderCanBeEnabled,
  findProvider,
  listProviders,
  MAX_GENERIC_PROVIDERS,
  providerDetail,
  type StoredProvider,
  UPSTREAM_PROVIDER_OPERATION_IDS,
} from './provider-operations';
import {
  type AdminUpstreamProvider,
  type AdminUpstreamProviderDetail,
  adminUpstreamProviderDetailSchema,
  adminUpstreamProviderSchema,
  adminUpstreamProviderVersion,
  MAX_PROVIDER_ORDER,
  providerOrderVersion,
} from './provider-representation';
import {
  assertProviderOrder,
  assertProviderUpdate,
  createdSettingsOf,
  iconChangeOf,
  PROVIDER_REFUSED_MESSAGE,
  providerCreateBodySchema,
  type ProviderIconChange,
  providerPatchBodySchema,
} from './provider-settings';
import { upstreamProviderTypeSchema } from './representation';

/**
 * THE UPSTREAM PROVIDER ROUTES OF THE ADMIN API (ADR-020 §3, issue #714),
 * under `/admin/v1-rc.0/realms/{realmId}/upstream-providers`:
 *
 *   GET    …                       — upstreamProviders.list, with the order's ETag
 *   POST   …                       — upstreamProviders.create
 *   PUT    …/order                 — upstreamProviders.reorder, If-Match required
 *   GET    …/{provider}            — upstreamProviders.get, with its ETag
 *   PATCH  …/{provider}            — upstreamProviders.update,
 *                                    a JSON Merge Patch, If-Match required
 *   DELETE …/{provider}            — upstreamProviders.delete, If-Match required
 *   POST   …/{provider}/enable     — upstreamProviders.enable, If-Match required
 *   POST   …/{provider}/disable    — upstreamProviders.disable, If-Match required
 *   POST   …/{provider}/test       — upstreamProviders.test
 *
 * Every handler that writes reads the provider again in its transaction and
 * writes only while it is the version the call was classified and approved
 * against (412 otherwise). A write that ends the provider's trust takes the
 * trust's lock before it reads (`lockTrust`), so no sign-in in progress
 * writes a link under it afterwards. The call's audit row and its
 * `admin.change_applied` event record the change, before and after, and
 * commit with it: they say that a client secret changed, never a value, and
 * name an icon by its digest.
 */

const PROVIDERS_PATH = '/admin/v1-rc.0/realms/:realmId/upstream-providers';
const PROVIDER_PATH = `${PROVIDERS_PATH}/:provider`;

/** The cursors of the provider list carry this name. */
const PROVIDER_LIST = 'admin.upstreamProviders';

/** What an admin event names a provider as. */
const PROVIDER_TARGET_TYPE = 'upstream_provider';

/** The unique index a second provider of one alias meets. */
const PROVIDER_ALIAS_CONSTRAINT =
  'idx_realm_upstream_providers_realm_type_unique';

const realmParams = z.object({ realmId: pathIdSchema });
const providerParams = realmParams.extend({
  provider: upstreamProviderTypeSchema,
});

/**
 * No body, or an empty object. A call that sends no body reaches the handler
 * with `null` (Fastify), as the approval it carries files it (`null` too).
 */
const emptyBody = (id: string) =>
  z
    .strictObject({})
    .nullable()
    .optional()
    .meta({ id, description: 'No body, or an empty object.' });

const orderBodySchema = z
  .strictObject({
    providers: boundedArray(
      z.array(upstreamProviderTypeSchema).min(1),
      128
    ).meta({
      description:
        'Every provider of the realm once, by its type, in the new order.',
    }),
  })
  .meta({ id: 'AdminUpstreamProviderOrder' });

const providerPageSchema = pageSchema(adminUpstreamProviderSchema).meta({
  id: 'AdminUpstreamProviderPage',
});

const providerOrderResultSchema = z
  .object({ providers: z.array(adminUpstreamProviderSchema) })
  .meta({ id: 'AdminUpstreamProviderOrderResult' });

/** What `upstreamProviders.test` found. */
const providerTestSchema = z
  .object({
    ok: z.boolean().meta({ description: 'Whether every check passed.' }),
    finding: z
      .enum([
        'invalid_config',
        'address_refused',
        'host_unreachable',
        'discovery_failed',
        'issuer_mismatch',
        'invalid_document',
      ])
      .nullable()
      .meta({
        description:
          'The first check that failed, or null. invalid_config: the stored settings do not parse. address_refused: a host is or resolves to an address that is not public. host_unreachable: a host does not resolve or did not answer. discovery_failed: the issuer’s host answered with no discovery document. issuer_mismatch: the document names another issuer. invalid_document: the document lacks an endpoint, or does not support how the provider is set up.',
      }),
    target: z
      .enum(['issuer', 'authorization', 'token', 'jwks', 'userinfo'])
      .nullable()
      .meta({ description: 'The address the finding is about, or null.' }),
    detail: z
      .string()
      .nullable()
      .meta({ description: 'The finding in a sentence, or null.' }),
    endpoints: z
      .object({
        source: z.enum(['discovery', 'manual']),
        authorization: z.string(),
        token: z.string(),
        jwks: z.string(),
        userinfo: z.string().nullable(),
      })
      .nullable()
      .meta({
        description:
          'The endpoints a sign-in would use, when every check passed.',
      }),
    checkedAt: z.iso.datetime(),
  })
  .meta({ id: 'AdminUpstreamProviderTest' });

type ProviderTest = z.infer<typeof providerTestSchema>;

/** The `ETag` of a provider. */
const etagOf = (provider: AdminUpstreamProvider): string =>
  `"${adminUpstreamProviderVersion(provider)}"`;

/** Answer a provider with its `ETag`. */
function answer(
  reply: FastifyReply,
  provider: AdminUpstreamProviderDetail
): AdminUpstreamProviderDetail {
  reply.header('etag', etagOf(provider)).header('cache-control', 'no-store');
  return provider;
}

/** The key a provider's icon and mappers are stored under. */
const iconProviderOf = (provider: StoredProvider): UpstreamIconProvider =>
  provider.kind === 'oidc'
    ? { providerType: provider.row.type }
    : { pluginId: provider.plugin.id };

/**
 * The provider as the call was classified, and approved, against: read again
 * in the call's transaction. A change in between is 412.
 */
async function classifiedProvider(
  request: FastifyRequest,
  operationId: string,
  type: string
): Promise<{
  readonly provider: StoredProvider;
  readonly state: AdminUpstreamProviderDetail;
}> {
  const realm = requestAdminCaller(request).targetRealm;
  const tx = adminTransaction(request);
  const provider = await findProvider(request.server, realm, type, tx);
  if (
    adminUpstreamProviderVersion(provider.shown) !==
    requestClassification(request).stateVersion
  ) {
    throw new PreconditionFailedError({ operation: operationId });
  }
  return {
    provider,
    state: await providerDetail(request.server, realm.id, provider, tx),
  };
}

/** What the record of a change says beside the provider. */
interface ChangeNotes {
  /** Whether the change sets a client secret. */
  readonly clientSecretChanged?: boolean;
  /** How many accounts it unlinked. */
  readonly credentialsUnlinked?: number;
}

/** A provider as the audit log and the event record it. */
const recorded = (
  provider: AdminUpstreamProvider,
  notes: ChangeNotes = {}
) => ({
  ...(JSON.parse(JSON.stringify(provider)) as AdminUpstreamProvider),
  ...(notes.clientSecretChanged === true ? { clientSecretChanged: true } : {}),
  ...(notes.credentialsUnlinked === undefined
    ? {}
    : { credentialsUnlinked: notes.credentialsUnlinked }),
});

/** Record a change: its `admin.change_applied` event, then the call's audit row diff. */
async function recordProviderChange(
  request: FastifyRequest,
  operationId: string,
  target: string,
  before: object | null,
  after: object | null
): Promise<void> {
  await emitAdminChangeEvent(request, {
    operation: operationId,
    target: { type: PROVIDER_TARGET_TYPE, id: target },
    before,
    after,
  });
  recordAdminChange(request, {
    change: { before, after },
    annotations: {},
  } as AdminChange);
}

/**
 * End every link to the provider in the call's transaction, each with its
 * account's `user.upstream_unlinked`. The caller holds the trust's lock.
 *
 * @returns how many it ended
 */
async function endLinks(
  request: FastifyRequest,
  type: string
): Promise<number> {
  const caller = requestAdminCaller(request);
  const realmId = caller.targetRealm.id;
  const tx = adminTransaction(request);
  const ended =
    await request.server.repositories.realmUpstreamProviders.endLinks(
      realmId,
      type,
      tx
    );
  const actor = adminEventActor(caller);
  for (const { userId, credentialId } of ended) {
    await emitUserEvent(
      request,
      'urn:qauth:event:user.upstream_unlinked:v1-rc.0',
      { provider: type, credentialId },
      { tx, realmId, userId, actor }
    );
  }
  return ended.length;
}

/**
 * The settings as they are stored: with the client secret the request
 * carries, opened for this operation and sealed again for the realm, the
 * provider and where it is sent, or with the one `previous` holds.
 */
async function storedConfig(
  request: FastifyRequest,
  type: string,
  settings: UpstreamOidcSettings,
  sealedSecret: string | undefined,
  previous: unknown
): Promise<Record<string, unknown>> {
  const stored = storeUpstreamOidcSettings(settings, previous);
  if (sealedSecret === undefined) return { ...stored };
  const clientSecret = await openRequestSealedValue(
    request,
    '/clientSecret',
    sealedSecret,
    'clientSecret'
  );
  try {
    return {
      ...(await sealUpstreamClientSecret(
        request.server.signer,
        {
          realmId: requestAdminCaller(request).targetRealm.id,
          providerId: type,
          caller: AUTH_METHOD_PLUGIN_SEAL_CALLER,
        },
        stored,
        clientSecret
      )),
    };
  } catch (error) {
    if (!(error instanceof UpstreamOidcConfigError)) throw error;
    throw new BadRequestError(
      'clientSecret is not a client secret: 1 to 1024 characters, with no control character'
    );
  }
}

/** The settings a row holds, or `undefined` for ones this server cannot read, whose secret goes with them. */
function readableConfig(config: unknown): unknown {
  try {
    upstreamOidcSettingsOf(config);
    return config;
  } catch (error) {
    if (error instanceof UpstreamOidcConfigError) return undefined;
    throw error;
  }
}

/** Store the picture of a changed icon, or drop the one the provider had. */
async function storeIcon(
  request: FastifyRequest,
  provider: UpstreamIconProvider,
  icon: ProviderIconChange
): Promise<void> {
  const realmId = requestAdminCaller(request).targetRealm.id;
  const icons = request.server.repositories.upstreamProviderIcons;
  const tx = adminTransaction(request);
  if (icon.image === undefined) await icons.delete(realmId, provider, tx);
  else await icons.put(realmId, provider, icon.image, tx);
}

/** The position after which a page of the list starts, from its cursor. */
function pageStart(
  providers: readonly StoredProvider[],
  cursor: string | undefined
): number {
  if (cursor === undefined) return 0;
  let after: unknown;
  try {
    if (!/^[A-Za-z0-9_-]+$/.test(cursor)) throw new Error('not base64url');
    after = JSON.parse(Buffer.from(cursor, 'base64url').toString('utf8'));
  } catch {
    throw new InvalidCursorError();
  }
  const { l, i } = (after ?? {}) as { l?: unknown; i?: unknown };
  const index = providers.findIndex(({ shown }) => shown.provider === i);
  if (l !== PROVIDER_LIST || index < 0) throw new InvalidCursorError();
  return index + 1;
}

/** Each call's test, made before its transaction and answered by its handler. */
const tests = new WeakMap<FastifyRequest, ProviderTest>();

/** What a check of the library's says, in the API's form. */
function testOf(check: UpstreamProviderCheck): ProviderTest {
  const checkedAt = rfc3339(Date.now());
  if (!check.ok) {
    const { finding, target, detail } = check;
    return { ok: false, finding, target, detail, endpoints: null, checkedAt };
  }
  const { metadata } = check;
  return {
    ok: true,
    finding: null,
    target: null,
    detail: null,
    endpoints: {
      source:
        metadata.endpointSource === 'remote_document' ? 'discovery' : 'manual',
      authorization: metadata.authorizationEndpoint,
      token: metadata.tokenEndpoint,
      jwks: metadata.jwksUri,
      userinfo: metadata.userinfoEndpoint ?? null,
    },
    checkedAt,
  };
}

/**
 * Test the provider the path names. Its stored settings alone, so nobody
 * makes this server call an address no approval put there; and before the
 * handler's transaction, which must not wait on another host.
 */
async function testProvider(request: FastifyRequest): Promise<void> {
  const realm = requestAdminCaller(request).targetRealm;
  const { provider: type } = request.params as { provider: string };
  const provider = await findProvider(request.server, realm, type);
  if (provider.kind === 'plugin') {
    throw new UnprocessableContentError(
      [
        {
          pointer: '',
          message:
            'the provider is a plugin, which alone knows the addresses it calls: test it with a sign-in',
        },
      ],
      'The upstream provider cannot be tested.'
    );
  }
  let settings: unknown = {};
  try {
    settings = upstreamOidcSettingsOf(provider.row.config);
  } catch (error) {
    // Settings nobody can read are the check's first finding.
    if (!(error instanceof UpstreamOidcConfigError)) throw error;
  }
  try {
    tests.set(
      request,
      testOf(
        await checkUpstreamOidcProvider(
          request.server.egress,
          realm.name,
          settings
        )
      )
    );
  } catch (error) {
    if (!(error instanceof UpstreamProviderCheckBusyError)) throw error;
    throw new TemporarilyUnavailableError(5, {
      operation: UPSTREAM_PROVIDER_OPERATION_IDS.test,
    });
  }
}

/** The operations, by their key in {@link UPSTREAM_PROVIDER_OPERATION_IDS}. */
type ProviderOperations = Record<
  keyof typeof UPSTREAM_PROVIDER_OPERATION_IDS,
  AdminOperation
>;

/**
 * The operations in the pipeline's registry, or `undefined` when it holds
 * none: a test registry built from fixture operations alone serves no
 * provider route, and the server's own registry (`OPERATION_REGISTRY`) holds
 * them all.
 *
 * @throws {Error} when it holds some and not the others
 */
function providerOperations(
  fastify: FastifyInstance
): ProviderOperations | undefined {
  const entries = Object.entries(UPSTREAM_PROVIDER_OPERATION_IDS).map(
    ([key, id]) => [key, id, fastify.adminApi.registry.get(id)] as const
  );
  const missing = entries.filter(([, , operation]) => operation === undefined);
  if (missing.length === entries.length) return undefined;
  if (missing.length > 0) {
    throw new Error(
      `The admin operation registry holds only some upstream provider operations; it lacks ${missing
        .map(([, id]) => id)
        .join(', ')}`
    );
  }
  return Object.fromEntries(
    entries.map(([key, , operation]) => [key, operation])
  ) as ProviderOperations;
}

/** Register the upstream provider routes behind the admin pipeline. */
export const upstreamProviderRoutes: FastifyPluginAsync = async (fastify) => {
  const typed = fastify.withTypeProvider<ZodTypeProvider>();
  const operations = providerOperations(fastify);
  if (operations === undefined) return;
  const common = {
    'x-qauth-stability': 'experimental' as const,
    // A DPoP-bound admin token (#520).
    security: [{ [ADMIN_SECURITY_SCHEME]: [] }],
  };

  typed.get(
    PROVIDERS_PATH,
    {
      config: { operation: operations.list.id },
      schema: {
        ...operationSchemaExtensions(operations.list),
        ...common,
        summary: 'List the upstream identity providers of a realm',
        description:
          'The generic OpenID Connect providers of the realm and the installed plugins it has configured, on or off, hidden or not, in the order the sign-in page shows them. The ETag is the version of the whole order, which upstreamProviders.reorder names in If-Match.',
        'x-qauth-errors': [400, 401, 403, 404],
        params: realmParams,
        querystring: pageQuerySchema,
        response: { 200: providerPageSchema },
      },
    },
    async (request, reply) => {
      const providers = await listProviders(
        request.server,
        requestAdminCaller(request).targetRealm,
        adminTransaction(request)
      );
      const start = pageStart(providers, request.query.cursor);
      const page = providers.slice(start, start + request.query.limit);
      const last = page.at(-1);
      reply
        .header(
          'etag',
          `"${providerOrderVersion(providers.map(({ shown }) => shown))}"`
        )
        .header('cache-control', 'no-store');
      return {
        items: page.map(({ shown }) => shown),
        nextCursor:
          last !== undefined && start + page.length < providers.length
            ? Buffer.from(
                JSON.stringify({ l: PROVIDER_LIST, i: last.shown.provider }),
                'utf8'
              ).toString('base64url')
            : null,
      };
    }
  );

  typed.get(
    PROVIDER_PATH,
    {
      config: { operation: operations.get.id },
      schema: {
        ...operationSchemaExtensions(operations.get),
        ...common,
        summary: 'Read an upstream identity provider',
        description:
          'The provider with its redirect URI, the one to register at the provider, and how many accounts are linked to it. The client secret is never shown, only whether one is set. The ETag is the version of the provider: a change of it names it in If-Match.',
        'x-qauth-errors': [400, 401, 403, 404],
        params: providerParams,
        response: { 200: adminUpstreamProviderDetailSchema },
      },
    },
    async (request, reply) => {
      const realm = requestAdminCaller(request).targetRealm;
      const tx = adminTransaction(request);
      const provider = await findProvider(
        request.server,
        realm,
        request.params.provider,
        tx
      );
      return answer(
        reply,
        await providerDetail(request.server, realm.id, provider, tx)
      );
    }
  );

  typed.post(
    PROVIDERS_PATH,
    {
      config: { operation: operations.create.id },
      // Before the handler's transaction: the check waits on the DNS of hosts
      // the admin names, and holds no database connection while it does.
      preHandler: async (request) => {
        const settings = createdSettingsOf(
          request.body as z.infer<typeof providerCreateBodySchema>
        );
        const { targetRealm } = requestAdminCaller(request);
        await assertProviderAddresses(
          request.server,
          settings,
          null,
          targetRealm.name
        );
      },
      schema: {
        ...operationSchemaExtensions(operations.create),
        ...common,
        summary: 'Add an upstream OpenID Connect provider',
        description: `Adds a generic OpenID Connect provider: on and last in the list unless the body says otherwise. clientSecret is sealed with secrets.seal first, and is required by the two methods that send one (400). Each address must name a host that resolves only to public addresses, unless the deployment egress allowlist opens it for the realm (422); nothing is fetched, which upstreamProviders.test does. An icon is a built-in one or a PNG, which the server re-encodes; anything else is refused (400). A security operation: it needs upstreamProviders.security and an approval, filed with approvals.create for this body. An alias the realm holds is 409, and an alias accounts are still linked under, or a realm that holds ${MAX_GENERIC_PROVIDERS} generic providers, 422. An AuthMethod plugin is no body here: plugins.update configures it, and it is then a provider of the realm.`,
        'x-qauth-errors': [400, 401, 403, 404, 409, 422, 503],
        params: realmParams,
        body: providerCreateBodySchema,
        response: { 201: adminUpstreamProviderDetailSchema },
      },
    },
    async (request, reply) => {
      const realm = requestAdminCaller(request).targetRealm;
      const { body } = request;
      const type = `oidc_${body.alias}`;
      const settings = createdSettingsOf(body);

      const tx = adminTransaction(request);
      const providers = request.server.repositories.realmUpstreamProviders;
      const held = await listProviders(request.server, realm, tx);
      if (held.some(({ shown }) => shown.provider === type)) {
        throw new UniqueConstraintError(PROVIDER_ALIAS_CONSTRAINT);
      }
      if (
        held.filter(({ kind }) => kind === 'oidc').length >=
        MAX_GENERIC_PROVIDERS
      ) {
        throw new UnprocessableContentError(
          [
            {
              pointer: '',
              message: `the realm holds the most providers one holds, ${MAX_GENERIC_PROVIDERS}: remove one before adding another`,
            },
          ],
          PROVIDER_REFUSED_MESSAGE
        );
      }
      // A deletion ends the provider's links. Ones that outlived a provider
      // removed another way must not become the new one's.
      if ((await providers.countLinks(realm.id, type, tx)) > 0) {
        throw new UnprocessableContentError(
          [
            {
              pointer: '/alias',
              message:
                'accounts are still linked under this alias to a provider the realm no longer has: choose another alias',
            },
          ],
          PROVIDER_REFUSED_MESSAGE
        );
      }
      const icon = iconChangeOf(body.icon ?? null);
      const last = held.reduce(
        (order, { shown }) => Math.max(order, shown.order),
        -1
      );
      const row = await providers.create(
        {
          realmId: realm.id,
          type,
          displayName: body.displayName,
          displayOrder: body.order ?? Math.min(last + 1, MAX_PROVIDER_ORDER),
          hidden: body.hidden,
          enabled: body.enabled,
          marksVerified: body.marksVerified,
          config: await storedConfig(
            request,
            type,
            settings,
            body.clientSecret?.sealed,
            undefined
          ),
          ...icon.columns,
        },
        tx
      );
      if (icon.image !== undefined)
        await storeIcon(request, { providerType: row.type }, icon);
      const created = await providerDetail(
        request.server,
        realm.id,
        await findProvider(request.server, realm, type, tx),
        tx
      );
      await recordProviderChange(
        request,
        operations.create.id,
        type,
        null,
        recorded(created, {
          clientSecretChanged: body.clientSecret !== undefined,
        })
      );
      reply
        .code(201)
        .header(
          'location',
          `/admin/v1-rc.0/realms/${realm.id}/upstream-providers/${type}`
        );
      return answer(reply, created);
    }
  );

  typed.put(
    `${PROVIDERS_PATH}/order`,
    {
      config: { operation: operations.reorder.id },
      schema: {
        ...operationSchemaExtensions(operations.reorder),
        ...common,
        summary: 'Set the order of the upstream identity providers',
        description:
          'Sets the place of every provider of the realm, as the sign-in page lists them: the body names each once, generic ones and plugins, hidden and turned off ones too (422 otherwise). A security operation: it needs upstreamProviders.security and an approval. If-Match names the ETag of the list (428 without it, 412 when the order moved).',
        'x-qauth-errors': [400, 401, 403, 404, 412, 422, 428],
        params: realmParams,
        headers: ifMatchHeadersSchema,
        body: orderBodySchema,
        response: { 200: providerOrderResultSchema },
      },
    },
    async (request, reply) => {
      const realm = requestAdminCaller(request).targetRealm;
      const tx = adminTransaction(request);
      const moved = () =>
        new PreconditionFailedError({ operation: operations.reorder.id });
      const before = await listProviders(request.server, realm, tx);
      const shownBefore = before.map(({ shown }) => shown);
      if (
        providerOrderVersion(shownBefore) !==
        requestClassification(request).stateVersion
      ) {
        throw moved();
      }
      const places = new Map(
        assertProviderOrder(shownBefore, request.body).map(
          ({ provider, order }) => [provider, order]
        )
      );
      // By type, whatever the order asked for: two calls lock rows alike.
      const byType = [...before].sort((left, right) =>
        left.shown.provider < right.shown.provider ? -1 : 1
      );
      for (const provider of byType) {
        const displayOrder = places.get(provider.shown.provider);
        if (displayOrder === undefined || displayOrder === provider.shown.order)
          continue;
        const written =
          provider.kind === 'oidc'
            ? await request.server.repositories.realmUpstreamProviders.update(
                realm.id,
                provider.row.type,
                { displayOrder },
                { expectedVersion: provider.row.version },
                tx
              )
            : await request.server.repositories.realmAuthMethodPlugins.updateDisplay(
                realm.id,
                provider.plugin.id,
                { displayOrder },
                provider.row.version,
                tx
              );
        if (written === undefined) throw moved();
      }
      const after = (await listProviders(request.server, realm, tx)).map(
        ({ shown }) => shown
      );
      const order = (providers: readonly AdminUpstreamProvider[]) => ({
        providers: providers.map(({ provider }) => provider),
      });
      await recordProviderChange(
        request,
        operations.reorder.id,
        'order',
        order(shownBefore),
        order(after)
      );
      reply
        .header('etag', `"${providerOrderVersion(after)}"`)
        .header('cache-control', 'no-store');
      return { providers: after };
    }
  );

  typed.patch(
    PROVIDER_PATH,
    {
      config: { operation: operations.update.id },
      // After the pipeline's stages: a route of the admin listener has no
      // early hook of its own.
      preHandler: requireMergePatch,
      schema: {
        ...operationSchemaExtensions(operations.update),
        ...common,
        summary: 'Change an upstream identity provider',
        description:
          'A JSON Merge Patch (RFC 7396) of the provider: its name, icon, place, visibility and verified switch, and a generic provider’s oidc settings, whose members are patched one by one; endpoints null returns it to discovery. The alias never changes, and upstreamProviders.enable and .disable turn it on and off. While accounts are linked to the provider, a change of its issuer, of its key set or token endpoint set by hand, or between discovery and endpoints set by hand is refused (422) unless unlinkCredentials is true: the same change then ends every link. A new issuer, or a new token endpoint set by hand, needs clientSecret again (422): the stored secret is never sent to it. A new address is checked as at creation (422). A plugin’s config and secrets are plugins.update’s (422). A security operation: it needs upstreamProviders.security and an approval. If-Match names the ETag of the provider (428 without it, 412 when it moved).',
        'x-qauth-errors': [400, 401, 403, 404, 412, 415, 422, 428, 503],
        consumes: [MERGE_PATCH_MEDIA_TYPE],
        params: providerParams,
        headers: ifMatchHeadersSchema,
        body: providerPatchBodySchema,
        response: { 200: adminUpstreamProviderDetailSchema },
      },
    },
    async (request, reply) => {
      const operationId = operations.update.id;
      const realm = requestAdminCaller(request).targetRealm;
      const tx = adminTransaction(request);
      const type = request.params.provider;
      // Before any row is locked, and before the links are counted: a sign-in
      // that is writing one ends first, and is counted.
      if (request.body.oidc !== undefined) {
        await request.server.repositories.realmUpstreamProviders.lockTrust(
          realm.id,
          type,
          'change',
          tx
        );
      }
      const { provider, state } = await classifiedProvider(
        request,
        operationId,
        type
      );
      const update = assertProviderUpdate(state, request.body);
      // The state read of this call checked each new address, against the
      // version the handler just found again, and outside the transaction.
      const unlinked = update.trustChanges
        ? await endLinks(request, type)
        : undefined;
      const display = {
        ...(update.displayName === undefined
          ? {}
          : { displayName: update.displayName }),
        displayOrder: update.order,
        hidden: update.hidden,
        marksVerified: update.marksVerified,
        ...(update.icon === undefined ? {} : update.icon.columns),
      };
      const written =
        provider.kind === 'plugin'
          ? await request.server.repositories.realmAuthMethodPlugins.updateDisplay(
              realm.id,
              provider.plugin.id,
              display,
              provider.row.version,
              tx
            )
          : await request.server.repositories.realmUpstreamProviders.update(
              realm.id,
              type,
              {
                ...display,
                // A generic provider's name is never removed (422 above).
                displayName: update.displayName ?? provider.row.displayName,
                ...(update.settings === undefined
                  ? {}
                  : {
                      config: await storedConfig(
                        request,
                        type,
                        update.settings,
                        update.sealedSecret,
                        readableConfig(provider.row.config)
                      ),
                    }),
              },
              { expectedVersion: provider.row.version },
              tx
            );
      if (written === undefined)
        throw new PreconditionFailedError({ operation: operationId });
      if (update.icon !== undefined) {
        await storeIcon(request, iconProviderOf(provider), update.icon);
      }
      const after = await providerDetail(
        request.server,
        realm.id,
        await findProvider(request.server, realm, type, tx),
        tx
      );
      await recordProviderChange(
        request,
        operationId,
        type,
        recorded(state),
        recorded(after, {
          clientSecretChanged: update.sealedSecret !== undefined,
          credentialsUnlinked: unlinked,
        })
      );
      return answer(reply, after);
    }
  );

  /** Turn the provider of the path on or off, and answer it. */
  async function turn(
    request: FastifyRequest<{ Params: { provider: string } }>,
    reply: FastifyReply,
    operationId: string,
    enabled: boolean
  ): Promise<AdminUpstreamProviderDetail> {
    const realm = requestAdminCaller(request).targetRealm;
    const tx = adminTransaction(request);
    const type = request.params.provider;
    const { provider, state } = await classifiedProvider(
      request,
      operationId,
      type
    );
    if (enabled) assertProviderCanBeEnabled(state);
    if (state.enabled === enabled) return answer(reply, state);
    let written: unknown;
    if (provider.kind === 'oidc') {
      written = await request.server.repositories.realmUpstreamProviders.update(
        realm.id,
        type,
        { enabled },
        { expectedVersion: provider.row.version },
        tx
      );
    } else {
      const next = enabled
        ? await enabledPluginState(
            request.server,
            provider.plugin,
            realm.id,
            provider.row
          )
        : disabledPluginState(provider.plugin, provider.row);
      written =
        next === undefined
          ? undefined
          : await request.server.repositories.realmAuthMethodPlugins.save(
              realm.id,
              provider.plugin.id,
              next,
              provider.row.version,
              tx
            );
    }
    if (written === undefined)
      throw new PreconditionFailedError({ operation: operationId });
    const after = await providerDetail(
      request.server,
      realm.id,
      await findProvider(request.server, realm, type, tx),
      tx
    );
    await recordProviderChange(
      request,
      operationId,
      type,
      recorded(state),
      recorded(after)
    );
    return answer(reply, after);
  }

  typed.post(
    `${PROVIDER_PATH}/enable`,
    {
      config: { operation: operations.enable.id },
      schema: {
        ...operationSchemaExtensions(operations.enable),
        ...common,
        summary: 'Turn on an upstream identity provider',
        description:
          'People can sign in through the provider from now on, and the sign-in page lists it unless it is hidden. A generic provider that authenticates with a client secret and holds none is 422, and a plugin whose config its schema refuses 400. A security operation: it needs upstreamProviders.security and an approval. If-Match names the ETag of the provider (428 without it, 412 when it moved).',
        'x-qauth-errors': [400, 401, 403, 404, 412, 422, 428, 503],
        params: providerParams,
        headers: ifMatchHeadersSchema,
        body: emptyBody('AdminUpstreamProviderEnableRequest'),
        response: { 200: adminUpstreamProviderDetailSchema },
      },
    },
    (request, reply) => turn(request, reply, operations.enable.id, true)
  );

  typed.post(
    `${PROVIDER_PATH}/disable`,
    {
      config: { operation: operations.disable.id },
      schema: {
        ...operationSchemaExtensions(operations.disable),
        ...common,
        summary: 'Turn off an upstream identity provider',
        description:
          'Nobody signs in through the provider until it is turned on again, a person who is at the provider now included. A sign-in the provider already proved goes on to its end. The accounts linked to it stay linked, and sessions already open stay open: end them with the account operations. A security operation: it needs upstreamProviders.security and an approval. If-Match names the ETag of the provider (428 without it, 412 when it moved).',
        'x-qauth-errors': [400, 401, 403, 404, 412, 428],
        params: providerParams,
        headers: ifMatchHeadersSchema,
        body: emptyBody('AdminUpstreamProviderDisableRequest'),
        response: { 200: adminUpstreamProviderDetailSchema },
      },
    },
    (request, reply) => turn(request, reply, operations.disable.id, false)
  );

  typed.post(
    `${PROVIDER_PATH}/test`,
    {
      config: { operation: operations.test.id },
      // After the pipeline's stages and before its transaction: the check
      // holds no database connection while it waits on the provider's host.
      preHandler: testProvider,
      schema: {
        ...operationSchemaExtensions(operations.test),
        ...common,
        summary: 'Test an upstream OpenID Connect provider',
        description:
          'Reads the stored provider’s discovery document through the egress client, checks it, and checks that the host of each endpoint is one the server may call. It answers the first finding, with the address it is about. It calls no endpoint of the provider but the document, sends no secret, signs nobody in and changes nothing, so it does not say whether the client id and secret are right: a sign-in does. A plugin is 422. It needs upstreamProviders.read. 503 while the server makes the most calls it makes at once.',
        'x-qauth-errors': [400, 401, 403, 404, 422, 503],
        params: providerParams,
        body: emptyBody('AdminUpstreamProviderTestRequest'),
        response: { 200: providerTestSchema },
      },
    },
    async (request, reply) => {
      reply.header('cache-control', 'no-store');
      const test = tests.get(request);
      if (test === undefined)
        throw new Error('The test of the upstream provider did not run');
      return test;
    }
  );

  typed.delete(
    PROVIDER_PATH,
    {
      config: { operation: operations.delete.id },
      schema: {
        ...operationSchemaExtensions(operations.delete),
        ...common,
        summary: 'Remove an upstream identity provider',
        description:
          'Removes the provider with its settings, its client secret, its claim mappers and its icon, and ends the link of every account to it, so a later provider of the same alias signs none of them in. An account with no other way to sign in cannot sign in until an admin sends it a link. The values the provider stored on accounts and the sessions already open stay. A plugin stays installed: plugins.update configures it anew. A security operation: it needs upstreamProviders.security and an approval. If-Match names the ETag of the provider (428 without it, 412 when it moved).',
        'x-qauth-errors': [400, 401, 403, 404, 412, 428],
        params: providerParams,
        headers: ifMatchHeadersSchema,
        // No body; an approval binds the request as it is sent, so one that
        // sends `{}` is approved only as filed with `{}`.
        body: emptyBody('AdminUpstreamProviderDeleteRequest'),
        response: {
          204: z.null().meta({ description: 'The provider is removed.' }),
        },
      },
    },
    async (request, reply) => {
      const operationId = operations.delete.id;
      const realmId = requestAdminCaller(request).targetRealm.id;
      const tx = adminTransaction(request);
      const type = request.params.provider;
      // Before any row is locked: a sign-in that is writing a link ends
      // first, and its link ends here.
      await request.server.repositories.realmUpstreamProviders.lockTrust(
        realmId,
        type,
        'change',
        tx
      );
      const { provider, state } = await classifiedProvider(
        request,
        operationId,
        type
      );
      // While the provider is there: the database ends the links of a
      // provider the realm has, and of nothing else.
      const unlinked = await endLinks(request, type);
      const deleted =
        provider.kind === 'oidc'
          ? await request.server.repositories.realmUpstreamProviders.delete(
              realmId,
              type,
              { expectedVersion: provider.row.version },
              tx
            )
          : await request.server.repositories.realmAuthMethodPlugins.delete(
              realmId,
              provider.plugin.id,
              provider.row.version,
              tx
            );
      if (!deleted)
        throw new PreconditionFailedError({ operation: operationId });
      await recordProviderChange(
        request,
        operationId,
        type,
        recorded(state, { credentialsUnlinked: unlinked }),
        null
      );
      reply.code(204);
      return undefined;
    }
  );
};
