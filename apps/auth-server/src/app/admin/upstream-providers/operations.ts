import type { UpstreamMapperProvider } from '@qauth-labs/fastify-plugin-db';
import { UPSTREAM_OIDC_TYPE_PATTERN } from '@qauth-labs/fastify-plugin-federation';
import {
  checkUpstreamClaimMapper,
  type UpstreamClaimMapperProblem,
} from '@qauth-labs/shared-claim-mappers';
import { NotFoundError } from '@qauth-labs/shared-errors';
import type { FastifyInstance, FastifyRequest } from 'fastify';

import type {
  AdminOperationDefinition,
  ClassifyInput,
  RenderedField,
  RenderedOperation,
  RenderInput,
} from '../../helpers/admin-operations';
import { UnprocessableContentError } from '../../helpers/api-request-errors';
import { authMethodPluginStateMismatch } from '../../helpers/auth-method-plugins';
import { profileFieldsOf } from '../../helpers/user-profile';
import type { MapperLineProblem, MapperLines } from '../mappers/approval-lines';
import {
  upstreamMapperChangeLines,
  upstreamMapperCreateLines,
  upstreamMapperDeleteLines,
  upstreamProviderLine,
} from './approval-lines';
import {
  type AdminUpstreamMapper,
  adminUpstreamMapperOf,
  adminUpstreamMapperVersion,
} from './representation';

/**
 * THE IDENTITY-PROVIDER MAPPER OPERATIONS OF THE ADMIN API (ADR-020 §2 E,
 * ADR-019 Decision 7, issue #713): list and read the claim mappers of one
 * upstream provider of a realm, add one, change it and remove it. The
 * operations on the provider itself are in `./provider-operations.ts` (#714).
 *
 * A mapper decides which claims of an upstream provider become data of the
 * accounts that sign in through it, so adding, changing and removing one are
 * security operations with the effect `credential-path`, reserved in
 * `admin-operations-reserved.ts`: every request needs
 * `upstreamProviders.mappers.security`, so `qauth:admin:security`, and an
 * approval. `qauth:admin:write` reaches none of them, whatever role holds it.
 *
 * - `upstreamProviders.mappers.list` and `.get` are reads
 *   (`upstreamProviders.mappers.read`).
 * - `.update` takes a JSON Merge Patch: `name` and `definition` replace the
 *   stored value whole. The provider a mapper belongs to never changes.
 * - `.update` and `.delete` read the mapper (`loadState`): its row version is
 *   its `ETag`, which the request names in `If-Match`, and an approval
 *   approves the request against that version only. A mapper of another
 *   provider or another realm is 404, as one that does not exist.
 *
 * A mapper's document is checked by the mapper language
 * (`checkUpstreamClaimMapper`): one that writes an identifier, a role, a
 * group or a verified flag is refused wherever it comes from, before an
 * approval is filed, and the repository checks it again before it writes,
 * against the fields of the realm's user profile schema. Every value an
 * approver is shown is shown whole (`./approval-lines.ts`).
 */

/** The ids of the identity-provider mapper operations. */
export const UPSTREAM_MAPPER_OPERATION_IDS = Object.freeze({
  list: 'upstreamProviders.mappers.list',
  get: 'upstreamProviders.mappers.get',
  create: 'upstreamProviders.mappers.create',
  update: 'upstreamProviders.mappers.update',
  delete: 'upstreamProviders.mappers.delete',
} as const);

/** What the state reads: the repositories, the plugins' manifests (#950) and the realm's policies. */
type StateServer = Pick<
  FastifyInstance,
  'repositories' | 'authMethodPluginDescriptions' | 'policyStore'
>;
type Transaction = Parameters<
  FastifyInstance['repositories']['upstreamProviderMappers']['listByProvider']
>[2];

/** RFC 9562: the form of the id the admin API names a mapper by. */
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** The entity a missing provider is named as. */
export const UPSTREAM_PROVIDER_ENTITY = 'Upstream provider';

/** The entity a missing mapper is named as. */
export const UPSTREAM_MAPPER_ENTITY = 'Upstream provider mapper';

/**
 * The provider of type `type` in the realm, as its mappers are stored with
 * it: a generic OpenID Connect provider by its type, or an installed plugin
 * by its id, once the realm holds a state this plugin wrote (#949). Switched
 * on or off: a provider is mapped before it is offered.
 *
 * @throws NotFoundError when the realm has no such provider
 */
export async function resolveUpstreamProvider(
  server: StateServer,
  realmId: string,
  type: string,
  tx?: Transaction
): Promise<UpstreamMapperProvider> {
  if (UPSTREAM_OIDC_TYPE_PATTERN.test(type)) {
    const row = await server.repositories.realmUpstreamProviders.find(
      realmId,
      type,
      tx
    );
    if (row === undefined)
      throw new NotFoundError(UPSTREAM_PROVIDER_ENTITY, type);
    return { providerType: row.type };
  }
  const plugin = server.authMethodPluginDescriptions.installed.find(
    (installed) => installed.type === type
  );
  const state =
    plugin === undefined
      ? undefined
      : await server.repositories.realmAuthMethodPlugins.find(
          realmId,
          plugin.id,
          tx
        );
  if (
    plugin === undefined ||
    state === undefined ||
    authMethodPluginStateMismatch(plugin, state) !== null
  ) {
    throw new NotFoundError(UPSTREAM_PROVIDER_ENTITY, type);
  }
  return { pluginId: plugin.id };
}

/** The names of the realm's profile fields: the attributes a mapper may write. */
export async function profileFieldNames(
  server: Pick<FastifyInstance, 'policyStore'>,
  realmId: string,
  tx?: Transaction
): Promise<ReadonlySet<string>> {
  return new Set(
    (await profileFieldsOf(server, realmId, tx)).map((field) => field.name)
  );
}

/**
 * The mapper `id` of the provider of type `type`, as the admin API shows it.
 *
 * @throws NotFoundError when the realm has no such provider, or the provider
 *   no such mapper
 */
export async function readUpstreamMapperState(
  server: StateServer,
  realmId: string,
  type: string,
  id: string,
  tx?: Transaction
): Promise<AdminUpstreamMapper> {
  const provider = await resolveUpstreamProvider(server, realmId, type, tx);
  const row = UUID.test(id)
    ? await server.repositories.upstreamProviderMappers.findById(
        realmId,
        provider,
        id,
        tx
      )
    : undefined;
  if (row === undefined) throw new NotFoundError(UPSTREAM_MAPPER_ENTITY, id);
  return adminUpstreamMapperOf(row, type);
}

/** What a mapper's write sets: its name and its document. */
export interface UpstreamMapperSettings {
  readonly name: string;
  readonly definition: unknown;
}

/**
 * The settings `body`, a JSON Merge Patch (RFC 7396) of the mapper `state`,
 * gives it: `name` and `definition`, when the patch names them, replace the
 * stored value whole; a member it leaves out is kept.
 */
export function applyUpstreamMapperPatch(
  state: AdminUpstreamMapper,
  body: unknown
): UpstreamMapperSettings {
  const patch = (typeof body === 'object' && body !== null ? body : {}) as {
    name?: string | null;
    definition?: unknown;
  };
  return {
    name: typeof patch.name === 'string' ? patch.name : state.name,
    definition: structuredClone(patch.definition ?? state.definition),
  };
}

/** A problem of the mapper language, as a JSON Pointer under `/definition`. */
export function upstreamDefinitionProblem(
  problem: Pick<UpstreamClaimMapperProblem, 'path' | 'message'>
): MapperLineProblem {
  const pointer = problem.path.map((part) => `/${String(part)}`).join('');
  return {
    pointer: `/definition${pointer}`,
    message: `definition${pointer.replaceAll('/', '.')} ${problem.message}`,
  };
}

/** The message of a refused change of a mapper. */
export const UPSTREAM_MAPPER_REFUSED_MESSAGE =
  'The change of the identity-provider mapper was refused.';

/** The message of a change too large to show an approver in full. */
const NOT_SHOWN_MESSAGE =
  'The change cannot be shown to an approver in full: shorten the value.';

/**
 * Refuse a patch of `state` that `upstreamProviders.mappers.update` refuses:
 * one that removes a required member, sets a document the mapper language
 * refuses against the realm's profile fields, or that an approver could not
 * be shown in full.
 *
 * @throws UnprocessableContentError naming each refused member
 */
export function assertUpstreamMapperUpdate(
  state: AdminUpstreamMapper,
  body: unknown,
  profileFields: ReadonlySet<string>
): UpstreamMapperSettings {
  const patch = (
    typeof body === 'object' && body !== null ? body : {}
  ) as Record<string, unknown>;
  const removed = ['name', 'definition'].filter(
    (member) => Object.hasOwn(patch, member) && patch[member] === null
  );
  if (removed.length > 0) {
    throw new UnprocessableContentError(
      removed.map((member) => ({
        pointer: `/${member}`,
        message: `${member} is required and has no default`,
      })),
      UPSTREAM_MAPPER_REFUSED_MESSAGE
    );
  }
  const settings = applyUpstreamMapperPatch(state, body);
  const check = checkUpstreamClaimMapper(settings.definition, {
    profileFields,
  });
  if (!check.ok) {
    throw new UnprocessableContentError(
      check.problems.map(upstreamDefinitionProblem),
      UPSTREAM_MAPPER_REFUSED_MESSAGE
    );
  }
  const shown = upstreamMapperChangeLines(state, settings).problems;
  if (shown.length > 0)
    throw new UnprocessableContentError(shown, NOT_SHOWN_MESSAGE);
  return settings;
}

/** The realm the authority stage resolved, read off the pipeline's state. */
function pipelineRealmId(request: FastifyRequest, operationId: string): string {
  // Not through the pipeline module, which imports the registry.
  const caller = request.adminPipeline?.authority;
  if (caller === undefined) {
    throw new Error(
      `${operationId} reads its mapper only behind the admin pipeline`
    );
  }
  return caller.targetRealm.id;
}

/** The mapper the request's path names, in the caller's realm. */
async function mapperOfRequest(
  request: FastifyRequest,
  input: ClassifyInput,
  operationId: string
): Promise<AdminUpstreamMapper> {
  const realmId = pipelineRealmId(request, operationId);
  const { provider, mapperId } = (input.params ?? {}) as {
    provider?: unknown;
    mapperId?: unknown;
  };
  if (typeof provider !== 'string') {
    throw new NotFoundError(UPSTREAM_PROVIDER_ENTITY, String(provider));
  }
  if (typeof mapperId !== 'string') {
    throw new NotFoundError(UPSTREAM_MAPPER_ENTITY, String(mapperId));
  }
  // Inside a handler, the
  // read takes the handler's transaction (#887).
  return readUpstreamMapperState(
    request.server,
    realmId,
    provider,
    mapperId,
    request.adminPipeline?.transaction
  );
}

/**
 * The update's `loadState`: the mapper the path names, once the patch is
 * checked against it and the realm's profile fields. A patch that removes a
 * required member, sets a document the mapper language refuses, or could not
 * be shown an approver in full is refused with 422 before it is filed for an
 * approval.
 */
async function loadUpdateState(
  request: FastifyRequest,
  input: ClassifyInput
): Promise<AdminUpstreamMapper> {
  const state = await mapperOfRequest(
    request,
    input,
    UPSTREAM_MAPPER_OPERATION_IDS.update
  );
  const fields = await profileFieldNames(
    request.server,
    pipelineRealmId(request, UPSTREAM_MAPPER_OPERATION_IDS.update),
    request.adminPipeline?.transaction
  );
  assertUpstreamMapperUpdate(state, input.body, fields);
  return state;
}

/** The deletion's `loadState`: the mapper the path names. */
async function loadDeleteState(
  request: FastifyRequest,
  input: ClassifyInput
): Promise<AdminUpstreamMapper> {
  return mapperOfRequest(request, input, UPSTREAM_MAPPER_OPERATION_IDS.delete);
}

/** The version of a mapper state, as `stateVersion` gives it. */
const mapperStateVersion = (state: unknown): string =>
  adminUpstreamMapperVersion(state as AdminUpstreamMapper);

/**
 * The lines a change shows, or an error: the body schema refuses an addition
 * that cannot be shown in full, and the state check an update, before either
 * is filed, so a renderer meets none.
 */
function shownLines(lines: MapperLines): readonly RenderedField[] {
  if (lines.problems.length > 0) {
    throw new Error(
      lines.problems.map((problem) => problem.message).join('; ')
    );
  }
  return lines.fields;
}

/** What a mapper does, in one line an approver reads first. */
const EFFECT =
  'From an account’s next sign-in through the provider on, the value the provider sends is stored in the attribute, under the provider’s own source and never as verified. Where another mapper of the provider writes the same attribute, the one added first that gives a value wins; a default mapper of the attribute stops applying. It replaces no value of the person, an admin or another provider, signs nobody in, and gives no role or group.';

/** The mapper an approver is shown of an addition, each value whole. */
function renderCreate(input: RenderInput): RenderedOperation {
  const { provider } = (input.params ?? {}) as { provider?: unknown };
  return {
    title:
      'Add an identity-provider mapper: a claim of the provider stored on its accounts',
    fields: [
      { label: 'effect', value: EFFECT },
      upstreamProviderLine(provider),
      ...shownLines(upstreamMapperCreateLines(input.body)),
    ],
  };
}

/**
 * What an approver is shown of an update: the mapper as it stood when the
 * approval was filed (`RenderInput.state`) beside what the patch makes it,
 * each line whole.
 */
function renderUpdate(input: RenderInput): RenderedOperation {
  const state = input.state as AdminUpstreamMapper | undefined;
  if (state === undefined) {
    throw new Error(
      'A mapper update is shown against the mapper it was filed against'
    );
  }
  return {
    title:
      'Change an identity-provider mapper: what it reads, what it writes, or its name',
    fields: [
      { label: 'effect', value: EFFECT },
      upstreamProviderLine(state.provider),
      ...shownLines(
        upstreamMapperChangeLines(
          state,
          applyUpstreamMapperPatch(state, input.body)
        )
      ),
    ],
  };
}

/** What an approver is shown of a deletion: the mapper, as it stood. */
function renderDelete(input: RenderInput): RenderedOperation {
  const state = input.state as AdminUpstreamMapper | undefined;
  if (state === undefined) {
    throw new Error(
      'A deletion is shown against the mapper it was filed against'
    );
  }
  return {
    title: 'Remove an identity-provider mapper',
    fields: [
      upstreamProviderLine(state.provider),
      ...upstreamMapperDeleteLines(state),
      {
        label: 'effect',
        value:
          'The next sign-ins through the provider no longer write the attribute, unless a default mapper does. Values already stored stay on their accounts.',
      },
    ],
  };
}

/** The definitions, for `ADMIN_OPERATIONS` (`helpers/admin-operations.ts`). */
export const UPSTREAM_MAPPER_OPERATION_DEFINITIONS: readonly AdminOperationDefinition[] =
  Object.freeze([
    {
      id: UPSTREAM_MAPPER_OPERATION_IDS.list,
      class: 'read',
      effects: [],
      permissions: ['upstreamProviders.mappers.read'],
      description:
        'List the claim mappers of an upstream provider of the realm, in the order they apply, one page at a time.',
    },
    {
      id: UPSTREAM_MAPPER_OPERATION_IDS.get,
      class: 'read',
      effects: [],
      permissions: ['upstreamProviders.mappers.read'],
      description:
        'Read a claim mapper of an upstream provider of the realm: its name, its document and its ETag.',
    },
    {
      id: UPSTREAM_MAPPER_OPERATION_IDS.create,
      class: 'security',
      changes: 'upstream_provider_mapper',
      effects: ['credential-path'],
      permissions: ['upstreamProviders.mappers.security'],
      description:
        "Add a mapper to an upstream provider of the realm: a claim the provider sends, copied at each sign-in into an attribute of the realm's user profile schema, never an identifier, a role, a group or a verified flag.",
      render: renderCreate,
    },
    {
      id: UPSTREAM_MAPPER_OPERATION_IDS.update,
      class: 'security',
      changes: 'upstream_provider_mapper',
      effects: ['credential-path'],
      permissions: ['upstreamProviders.mappers.security'],
      description:
        'Change a mapper of an upstream provider, its name or its document, with a JSON Merge Patch against the version it names; its provider never changes.',
      loadState: loadUpdateState,
      stateVersion: mapperStateVersion,
      render: renderUpdate,
    } as AdminOperationDefinition,
    {
      id: UPSTREAM_MAPPER_OPERATION_IDS.delete,
      class: 'security',
      changes: 'upstream_provider_mapper',
      effects: ['credential-path'],
      permissions: ['upstreamProviders.mappers.security'],
      description:
        'Remove a mapper of an upstream provider against the version it names.',
      loadState: loadDeleteState,
      stateVersion: mapperStateVersion,
      render: renderDelete,
    } as AdminOperationDefinition,
  ]);
