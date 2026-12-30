import {
  checkTokenMapper,
  type TokenMapperProblem,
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
import {
  mapperChangeLines,
  mapperCreateLines,
  mapperDeleteLines,
  type MapperLineProblem,
  type MapperLines,
} from './approval-lines';
import {
  type AdminTokenMapper,
  adminTokenMapperOf,
  adminTokenMapperVersion,
  type MapperAttachment,
  type TokenMapperRecord,
} from './representation';

/**
 * THE TOKEN MAPPER OPERATIONS OF THE ADMIN API (ADR-020 §2 E, ADR-019
 * Decision 7, issue #704): list and read the mappers of a client or a scope
 * of the catalog, add one, change it, remove it, and dry-run one for an
 * account of the realm.
 *
 * A mapper decides what a token asserts (#703): its claims reach every token
 * of its client, or every token its scope is granted to. So adding,
 * changing and removing one are security operations with the effect
 * `token-content`, reserved in `admin-operations-reserved.ts`: every request
 * needs `mappers.security`, so `qauth:admin:security`, and an approval.
 * `qauth:admin:write` reaches none of them, whatever role holds it.
 *
 * - `mappers.list` and `mappers.get` are reads (`mappers.read`).
 * - `mappers.dryRun` is a read too: it runs one mapper's document against
 *   one account of the realm, through the claim step's own engine
 *   (`applyMappersFor`), and answers the claims it gives, never a token. It
 *   can show the account's attributes, its roles and its groups, so it needs
 *   what reading each of them needs: `users.read`, `roles.read` and
 *   `groups.read` beside `mappers.read`, whatever type the mapper is.
 * - `mappers.update` takes a JSON Merge Patch: `name` and `definition`
 *   replace the stored value whole. What a mapper is attached to never
 *   changes (422): another client or scope takes another mapper.
 * - `mappers.update` and `mappers.delete` read the mapper (`loadState`): its
 *   row version is its `ETag`, which the request names in `If-Match`, and an
 *   approval approves the request against that version only. A mapper of
 *   another realm is 404, as one that does not exist.
 *
 * A mapper's document is checked by the mapper language
 * (`checkTokenMapper`): a mapper that writes a claim the server sets itself
 * is refused wherever it comes from, before an approval is filed, and the
 * repository checks it again before it writes. Every value an approver is
 * shown is shown whole (`./approval-lines.ts`).
 */

/** The ids of the token mapper operations. */
export const MAPPER_OPERATION_IDS = Object.freeze({
  list: 'mappers.list',
  get: 'mappers.get',
  create: 'mappers.create',
  update: 'mappers.update',
  delete: 'mappers.delete',
  dryRun: 'mappers.dryRun',
} as const);

/** The repositories the state reads, with the transaction they read in. */
type StateServer = Pick<FastifyInstance, 'repositories'>;
type Transaction = Parameters<
  FastifyInstance['repositories']['tokenMappers']['findById']
>[2];

/** RFC 9562: the form of the id the admin API names a mapper by. */
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** The entity a missing mapper is named as. */
export const MAPPER_ENTITY = 'Token mapper';

/**
 * What a stored mapper is attached to, by its natural key, read in `tx`: the
 * client's `client_id` or the scope's value. `undefined` when the row names
 * neither in its realm, which its foreign keys rule out.
 */
export async function attachmentOfRow(
  server: StateServer,
  row: TokenMapperRecord,
  tx?: Transaction
): Promise<MapperAttachment | undefined> {
  if (row.oauthClientId !== null) {
    const client = await server.repositories.oauthClients.findById(
      row.realmId,
      row.oauthClientId,
      tx
    );
    return client === undefined
      ? undefined
      : { client_id: client.clientId, scope: null };
  }
  if (row.realmScopeId !== null) {
    const scope = await server.repositories.realmScopes.findById(
      row.realmId,
      row.realmScopeId,
      tx
    );
    return scope === undefined
      ? undefined
      : { client_id: null, scope: scope.scope };
  }
  return undefined;
}

/**
 * The mapper `id` of the realm, as the admin API shows it, read in `tx` when
 * given.
 *
 * @throws NotFoundError when the realm has no such mapper: one of another
 *   realm is not found either
 */
export async function readMapperState(
  server: StateServer,
  realmId: string,
  id: string,
  tx?: Transaction
): Promise<AdminTokenMapper> {
  if (!UUID.test(id)) throw new NotFoundError(MAPPER_ENTITY, id);
  const row = await server.repositories.tokenMappers.findById(realmId, id, tx);
  if (row === undefined) throw new NotFoundError(MAPPER_ENTITY, id);
  const attachment = await attachmentOfRow(server, row, tx);
  if (attachment === undefined) throw new NotFoundError(MAPPER_ENTITY, id);
  return adminTokenMapperOf(row, attachment);
}

/** What a mapper's write sets: its name and its document. */
export interface MapperSettings {
  readonly name: string;
  readonly definition: unknown;
}

/**
 * The settings `body`, a JSON Merge Patch (RFC 7396) of the mapper `state`,
 * gives it: `name` and `definition`, when the patch names them, replace the
 * stored value whole; a member it leaves out is kept. The body is the one the
 * route's schema parsed; {@link assertMapperUpdate} refuses what it cannot
 * apply.
 */
export function applyMapperPatch(
  state: AdminTokenMapper,
  body: unknown
): MapperSettings {
  const patch = (typeof body === 'object' && body !== null ? body : {}) as {
    name?: string | null;
    definition?: unknown;
  };
  return {
    name: typeof patch.name === 'string' ? patch.name : state.name,
    definition: structuredClone(
      patch.definition === undefined || patch.definition === null
        ? state.definition
        : patch.definition
    ),
  };
}

/**
 * What is wrong with `body` as a patch of `state`, each as a JSON Pointer
 * into the body and a message: empty when nothing is. What a mapper is
 * attached to never changes, and `name` and `definition` have no default to
 * remove them to.
 */
export function mapperPatchProblems(
  state: AdminTokenMapper,
  body: unknown
): MapperLineProblem[] {
  const patch = (
    typeof body === 'object' && body !== null ? body : {}
  ) as Record<string, unknown>;
  const problems: MapperLineProblem[] = [];
  for (const member of ['client_id', 'scope'] as const) {
    if (
      Object.hasOwn(patch, member) &&
      patch[member] !== null &&
      patch[member] !== undefined &&
      patch[member] !== state[member]
    ) {
      problems.push({
        pointer: `/${member}`,
        message:
          'what a mapper is attached to never changes: add a mapper to the other client or scope, and delete this one',
      });
    }
    if (
      Object.hasOwn(patch, member) &&
      patch[member] === null &&
      state[member] !== null
    ) {
      problems.push({
        pointer: `/${member}`,
        message:
          'what a mapper is attached to never changes, and is never removed',
      });
    }
  }
  for (const name of ['name', 'definition']) {
    if (Object.hasOwn(patch, name) && patch[name] === null) {
      problems.push({
        pointer: `/${name}`,
        message: `${name} is required and has no default`,
      });
    }
  }
  return problems;
}

/** A problem of the mapper language, as a JSON Pointer under `/definition`. */
export function definitionProblem(
  problem: TokenMapperProblem
): MapperLineProblem {
  const pointer = problem.path.map((part) => `/${String(part)}`).join('');
  return {
    pointer: `/definition${pointer}`,
    message: `definition${pointer.replaceAll('/', '.')} ${problem.message}`,
  };
}

/** The message of a refused change of a mapper. */
export const MAPPER_CHANGE_REFUSED_MESSAGE =
  'The token mapper change was refused.';

/** The message of a change too large to show an approver in full. */
export const MAPPER_NOT_SHOWN_MESSAGE =
  'The change cannot be shown to an approver in full: shorten the value.';

/**
 * Refuse a document the mapper language refuses, checked against the
 * resources the realm registered and approved: a reserved claim, an audience
 * the realm has not registered, any other fault.
 *
 * @throws UnprocessableContentError naming each problem under `/definition`
 */
export function assertMapperDefinition(
  definition: unknown,
  registeredResources: ReadonlySet<string>
): void {
  const check = checkTokenMapper(definition, { registeredResources });
  if (!check.ok) {
    throw new UnprocessableContentError(
      check.problems.map(definitionProblem),
      MAPPER_CHANGE_REFUSED_MESSAGE
    );
  }
}

/**
 * Refuse a patch of `state` that `mappers.update` refuses: one that moves the
 * mapper, removes a required member, sets a document the mapper language
 * refuses against the realm's registered resources, or that an approver
 * could not be shown in full.
 *
 * @throws UnprocessableContentError naming each refused member
 */
export function assertMapperUpdate(
  state: AdminTokenMapper,
  body: unknown,
  registeredResources: ReadonlySet<string>
): MapperSettings {
  const problems = mapperPatchProblems(state, body);
  if (problems.length > 0) {
    throw new UnprocessableContentError(
      problems,
      MAPPER_CHANGE_REFUSED_MESSAGE
    );
  }
  const settings = applyMapperPatch(state, body);
  assertMapperDefinition(settings.definition, registeredResources);
  const shown = mapperChangeLines(state, settings).problems;
  if (shown.length > 0)
    throw new UnprocessableContentError(shown, MAPPER_NOT_SHOWN_MESSAGE);
  return settings;
}

/** The caller the authority stage resolved, read off the pipeline's state. */
function pipelineCaller(request: FastifyRequest, operationId: string) {
  // Not through the pipeline module, which imports the registry.
  const caller = request.adminPipeline?.authority;
  if (caller === undefined) {
    throw new Error(
      `${operationId} reads its mapper only behind the admin pipeline`
    );
  }
  return caller;
}

/** The mapper the request's path names, in the caller's realm. */
async function mapperOfRequest(
  request: FastifyRequest,
  input: ClassifyInput,
  operationId: string
): Promise<AdminTokenMapper> {
  const caller = pipelineCaller(request, operationId);
  const { mapperId } = (input.params ?? {}) as { mapperId?: unknown };
  if (typeof mapperId !== 'string')
    throw new NotFoundError(MAPPER_ENTITY, String(mapperId));
  // Inside a handler, the
  // read takes the handler's transaction (#887).
  return readMapperState(
    request.server,
    caller.targetRealm.id,
    mapperId,
    request.adminPipeline?.transaction
  );
}

/**
 * `mappers.update`'s `loadState`: the mapper the path names, once the patch
 * is checked against it and the realm's registered resources. A patch that
 * moves the mapper, removes a required member, sets a document the mapper
 * language refuses, or could not be shown an approver in full is refused
 * with 422 before it is filed for an approval.
 */
async function loadMapperUpdateState(
  request: FastifyRequest,
  input: ClassifyInput
): Promise<AdminTokenMapper> {
  const state = await mapperOfRequest(
    request,
    input,
    MAPPER_OPERATION_IDS.update
  );
  const registered =
    await request.server.repositories.tokenMappers.registeredResources(
      pipelineCaller(request, MAPPER_OPERATION_IDS.update).targetRealm.id,
      request.adminPipeline?.transaction
    );
  assertMapperUpdate(state, input.body, registered);
  return state;
}

/** `mappers.delete`'s `loadState`: the mapper the path names. */
async function loadMapperDeleteState(
  request: FastifyRequest,
  input: ClassifyInput
): Promise<AdminTokenMapper> {
  return mapperOfRequest(request, input, MAPPER_OPERATION_IDS.delete);
}

/** The version of a mapper state, as `stateVersion` gives it. */
const mapperStateVersion = (state: unknown): string =>
  adminTokenMapperVersion(state as AdminTokenMapper);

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
  'What the mapper writes reaches the tokens issued from now on: a client’s mapper every token of the client that names an account, a scope’s every token the scope is granted to. Tokens already issued keep what they carry until they expire.';

/** The mapper an approver is shown of an addition, each value whole. */
function renderMapperCreate(input: RenderInput): RenderedOperation {
  return {
    title:
      'Add a token mapper: a claim or an audience every matching token gets',
    fields: [
      { label: 'effect', value: EFFECT },
      ...shownLines(mapperCreateLines(input.body)),
    ],
  };
}

/**
 * What an approver is shown of an update: the mapper as it stood when the
 * approval was filed (`RenderInput.state`) beside what the patch makes it,
 * each line whole.
 */
function renderMapperUpdate(input: RenderInput): RenderedOperation {
  const state = input.state as AdminTokenMapper | undefined;
  if (state === undefined) {
    throw new Error(
      'A mapper update is shown against the mapper it was filed against'
    );
  }
  return {
    title: 'Change a token mapper: what it writes, where, or its name',
    fields: [
      { label: 'effect', value: EFFECT },
      ...shownLines(
        mapperChangeLines(state, applyMapperPatch(state, input.body))
      ),
    ],
  };
}

/** What an approver is shown of a deletion: the mapper, as it stood. */
function renderMapperDelete(input: RenderInput): RenderedOperation {
  const state = input.state as AdminTokenMapper | undefined;
  if (state === undefined) {
    throw new Error(
      'A deletion is shown against the mapper it was filed against'
    );
  }
  return {
    title: 'Remove a token mapper',
    fields: [
      ...mapperDeleteLines(state),
      {
        label: 'effect',
        value:
          'Tokens issued from now on no longer carry what the mapper wrote. Tokens already issued keep it until they expire.',
      },
    ],
  };
}

/** The definitions, for `ADMIN_OPERATIONS` (`helpers/admin-operations.ts`). */
export const MAPPER_OPERATION_DEFINITIONS: readonly AdminOperationDefinition[] =
  Object.freeze([
    {
      id: MAPPER_OPERATION_IDS.list,
      class: 'read',
      effects: [],
      permissions: ['mappers.read'],
      description:
        'List the token mappers of a client of the realm or of a scope of its catalog, in the order they apply, one page at a time.',
    },
    {
      id: MAPPER_OPERATION_IDS.get,
      class: 'read',
      effects: [],
      permissions: ['mappers.read'],
      description:
        'Read a token mapper of the realm: what it is attached to, its name, its document and its ETag.',
    },
    {
      id: MAPPER_OPERATION_IDS.create,
      class: 'security',
      changes: 'token_mapper',
      effects: ['token-content'],
      permissions: ['mappers.security'],
      description:
        'Add a token mapper to a client of the realm or to a scope of its catalog: an attribute, role, group, constant or audience mapper, which never writes a claim the server sets itself.',
      render: renderMapperCreate,
    },
    {
      id: MAPPER_OPERATION_IDS.update,
      class: 'security',
      changes: 'token_mapper',
      effects: ['token-content'],
      permissions: ['mappers.security'],
      description:
        'Change a token mapper, its name or its document, with a JSON Merge Patch against the version it names; what it is attached to never changes.',
      loadState: loadMapperUpdateState,
      stateVersion: mapperStateVersion,
      render: renderMapperUpdate,
    } as AdminOperationDefinition,
    {
      id: MAPPER_OPERATION_IDS.delete,
      class: 'security',
      changes: 'token_mapper',
      effects: ['token-content'],
      permissions: ['mappers.security'],
      description: 'Remove a token mapper against the version it names.',
      loadState: loadMapperDeleteState,
      stateVersion: mapperStateVersion,
      render: renderMapperDelete,
    } as AdminOperationDefinition,
    {
      id: MAPPER_OPERATION_IDS.dryRun,
      class: 'read',
      effects: [],
      permissions: ['mappers.read', 'users.read', 'roles.read', 'groups.read'],
      description:
        'Dry-run a token mapper’s document for an account of the realm: the claims it would add to its access token, its ID token and its userinfo response, and the resource an audience mapper would add, read through the claim step itself; claims only, never a token, and nothing is written.',
    },
  ]);
