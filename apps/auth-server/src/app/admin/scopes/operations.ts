import { NotFoundError } from '@qauth-labs/shared-errors';
import { ANY_CLIENT } from '@qauth-labs/shared-validation';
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
  CREATE_HEADER_LINES,
  scopeChangeLines,
  scopeCreateLines,
  scopeDeleteLines,
  type ScopeLineProblem,
  type ScopeLines,
  UPDATE_HEADER_LINES,
} from './approval-lines';
import {
  type AdminScope,
  adminScopeOf,
  adminScopeVersion,
} from './representation';

/**
 * THE SCOPE CATALOG OPERATIONS OF THE ADMIN API (ADR-020 §3, ADR-019
 * Decision 7, issue #702): list and read the scopes of a realm's catalog, add
 * one, change it, preview a change, and remove it.
 *
 * The catalog decides what a token asserts: a scope of the catalog is granted
 * only to a client it is open to, and only when the client's own scopes list
 * holds it too (`helpers/scope-catalog.ts`); its consent text is what the
 * user is shown and consents to. So adding a scope, changing its text, its
 * sensitive flag or the clients it is open to, and removing it are security
 * operations with the effect `token-content`, reserved in
 * `admin-operations-reserved.ts`: every request needs `scopes.security`, so
 * `qauth:admin:security`, and an approval, a narrowing too.
 * `qauth:admin:write` reaches none of them.
 *
 * - `scopes.list`, `scopes.get` and `scopes.preview` are reads
 *   (`scopes.read`). The preview answers what the patch `scopes.update`
 *   takes would change and need, and writes nothing.
 * - `scopes.update` takes a JSON Merge Patch: `text` and `clients` replace
 *   the stored value whole, and `sensitive` sets the flag (`null`, its
 *   default, `false`). The scope value never changes (422): another value is
 *   another scope.
 * - A system scope (`openid`, `profile`, `email`, `offline_access`, the
 *   agent modes) keeps its meaning: a change of it may set only its text, and
 *   one that flags it sensitive or narrows the clients it is open to is
 *   refused (422). It is never deleted (422).
 * - `scopes.update` and `scopes.delete` read the scope (`loadState`): its row
 *   version is its `ETag`, which the request names in `If-Match`, and an
 *   approval approves the request against that version only. A scope of
 *   another realm is 404, as one that does not exist.
 *
 * Every value an approver is shown is shown whole (`./approval-lines.ts`): a
 * change that cannot be is refused with 422 before it is filed.
 */

/** The ids of the scope catalog operations. */
export const SCOPE_OPERATION_IDS = Object.freeze({
  list: 'scopes.list',
  get: 'scopes.get',
  create: 'scopes.create',
  update: 'scopes.update',
  preview: 'scopes.preview',
  delete: 'scopes.delete',
} as const);

/** The repositories the state reads, with the transaction they read in. */
type StateServer = Pick<FastifyInstance, 'repositories'>;
type Transaction = Parameters<
  FastifyInstance['repositories']['realmScopes']['findById']
>[2];

/** RFC 9562: the form of the id the admin API names a scope by. */
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** The entity a missing scope is named as. */
export const SCOPE_ENTITY = 'Scope';

/**
 * The scope `id` of the realm's catalog, as the admin API shows it, read in
 * `tx` when given.
 *
 * @throws NotFoundError when the realm's catalog has no such scope: one of
 *   another realm is not found either
 */
export async function readScopeState(
  server: StateServer,
  realmId: string,
  id: string,
  tx?: Transaction
): Promise<AdminScope> {
  if (!UUID.test(id)) throw new NotFoundError(SCOPE_ENTITY, id);
  const row = await server.repositories.realmScopes.findById(realmId, id, tx);
  if (row === undefined) throw new NotFoundError(SCOPE_ENTITY, id);
  return adminScopeOf(row);
}

/** What a scope's write sets: its consent texts, its sensitive flag and the clients it is open to. */
export interface ScopeSettings {
  readonly text: AdminScope['text'];
  readonly sensitive: boolean;
  readonly clients: AdminScope['clients'];
}

/** `clients`, a copy of a list. */
const copiedClients = (clients: AdminScope['clients']): AdminScope['clients'] =>
  Array.isArray(clients) ? [...clients] : clients;

/**
 * The settings `body`, a JSON Merge Patch (RFC 7396) of the scope `state`,
 * gives it: `text` and `clients`, when the patch names them, replace the
 * stored value whole; `sensitive` sets the flag, and `null` its default,
 * `false`; a member it leaves out is kept. The body is the one the route's
 * schema parsed; {@link assertScopePatch} refuses what it cannot apply.
 */
export function applyScopePatch(
  state: AdminScope,
  body: unknown
): ScopeSettings {
  const patch = (typeof body === 'object' && body !== null ? body : {}) as {
    text?: AdminScope['text'] | null;
    sensitive?: boolean | null;
    clients?: AdminScope['clients'] | null;
  };
  return {
    text: {
      ...(patch.text === undefined || patch.text === null
        ? state.text
        : patch.text),
    },
    sensitive:
      patch.sensitive === undefined
        ? state.sensitive
        : patch.sensitive === true,
    clients: copiedClients(
      patch.clients === undefined || patch.clients === null
        ? state.clients
        : patch.clients
    ),
  };
}

/**
 * What is wrong with `body` as a patch of `state`, each as a JSON Pointer
 * into the body and a message: empty when nothing is. The scope value never
 * changes, `text` and `clients` have no default to remove them to, and a
 * system scope keeps its meaning: never sensitive, open to every client.
 */
export function scopePatchProblems(
  state: AdminScope,
  body: unknown
): ScopeLineProblem[] {
  const patch = (
    typeof body === 'object' && body !== null ? body : {}
  ) as Record<string, unknown>;
  const problems: ScopeLineProblem[] = [];
  if (Object.hasOwn(patch, 'scope') && patch['scope'] !== state.scope) {
    problems.push({
      pointer: '/scope',
      message:
        'scope is the scope value, which never changes: add a scope for the other value, and delete this one',
    });
  }
  for (const name of ['text', 'clients']) {
    if (Object.hasOwn(patch, name) && patch[name] === null) {
      problems.push({
        pointer: `/${name}`,
        message: `${name} is required and has no default`,
      });
    }
  }
  if (state.system) {
    if (patch['sensitive'] === true) {
      problems.push({
        pointer: '/sensitive',
        message: `${state.scope} is a system scope, which keeps its meaning: it is never sensitive, and only its consent text changes`,
      });
    }
    if (
      Object.hasOwn(patch, 'clients') &&
      patch['clients'] !== null &&
      patch['clients'] !== ANY_CLIENT
    ) {
      problems.push({
        pointer: '/clients',
        message: `${state.scope} is a system scope, which keeps its meaning: it is open to every client whose own scopes list it, and only its consent text changes`,
      });
    }
  }
  return problems;
}

/** The message of a refused change of a scope. */
export const SCOPE_CHANGE_REFUSED_MESSAGE = 'The scope change was refused.';

/** The message of a change too large to show an approver in full. */
export const SCOPE_NOT_SHOWN_MESSAGE =
  'The change cannot be shown to an approver in full: file it as smaller changes.';

/** The message of a refused deletion of a system scope. */
export const SYSTEM_SCOPE_KEPT_MESSAGE = 'A system scope cannot be deleted.';

/**
 * Refuse a patch of `state` that `scopes.update` refuses: one that changes
 * the scope value, removes a required member, changes a system scope's
 * meaning, or that an approver could not be shown in full. Its preview
 * refuses the same.
 *
 * @throws UnprocessableContentError naming each refused member
 */
export function assertScopeUpdate(
  state: AdminScope,
  body: unknown
): ScopeSettings {
  const problems = scopePatchProblems(state, body);
  if (problems.length > 0)
    throw new UnprocessableContentError(problems, SCOPE_CHANGE_REFUSED_MESSAGE);
  const settings = applyScopePatch(state, body);
  const shown = scopeChangeLines(state, settings, UPDATE_HEADER_LINES).problems;
  if (shown.length > 0)
    throw new UnprocessableContentError(shown, SCOPE_NOT_SHOWN_MESSAGE);
  return settings;
}

/**
 * Refuse the deletion of a system scope: every catalog holds QAuth's own
 * scopes, which keep their meaning.
 *
 * @throws UnprocessableContentError naming the scope
 */
export function assertScopeDeletable(state: AdminScope): void {
  if (!state.system) return;
  throw new UnprocessableContentError(
    [
      {
        pointer: '',
        message: `${state.scope} is a system scope: every catalog holds it, and it is never deleted. Change its consent text instead.`,
      },
    ],
    SYSTEM_SCOPE_KEPT_MESSAGE
  );
}

/** The caller the authority stage resolved, read off the pipeline's state. */
function pipelineCaller(request: FastifyRequest, operationId: string) {
  // Not through the pipeline module, which imports the registry.
  const caller = request.adminPipeline?.authority;
  if (caller === undefined) {
    throw new Error(
      `${operationId} reads its scope only behind the admin pipeline`
    );
  }
  return caller;
}

/** The scope the request's path names, in the caller's realm. */
async function scopeOfRequest(
  request: FastifyRequest,
  input: ClassifyInput,
  operationId: string
): Promise<AdminScope> {
  const caller = pipelineCaller(request, operationId);
  const { scopeId } = (input.params ?? {}) as { scopeId?: unknown };
  if (typeof scopeId !== 'string')
    throw new NotFoundError(SCOPE_ENTITY, String(scopeId));
  // Inside a handler, the
  // read takes the handler's transaction (#887).
  return readScopeState(
    request.server,
    caller.targetRealm.id,
    scopeId,
    request.adminPipeline?.transaction
  );
}

/**
 * `scopes.update`'s `loadState`: the scope the path names, once the patch is
 * checked against it. A patch that changes the scope value, removes a
 * required member, changes a system scope's meaning, or could not be shown an
 * approver in full is refused with 422 before it is filed for an approval.
 */
async function loadScopeUpdateState(
  request: FastifyRequest,
  input: ClassifyInput
): Promise<AdminScope> {
  const state = await scopeOfRequest(
    request,
    input,
    SCOPE_OPERATION_IDS.update
  );
  assertScopeUpdate(state, input.body);
  return state;
}

/**
 * `scopes.delete`'s `loadState`: the scope the path names. A system scope is
 * refused with 422 before a deletion of it is filed for an approval.
 */
async function loadScopeDeleteState(
  request: FastifyRequest,
  input: ClassifyInput
): Promise<AdminScope> {
  const state = await scopeOfRequest(
    request,
    input,
    SCOPE_OPERATION_IDS.delete
  );
  assertScopeDeletable(state);
  return state;
}

/** The version of a scope state, as `stateVersion` gives it. */
const scopeStateVersion = (state: unknown): string =>
  adminScopeVersion(state as AdminScope);

/**
 * The lines a change shows, or an error: the state check refuses a change
 * that cannot be shown in full before it is filed, and the body schema an
 * addition, so a renderer meets none.
 */
function shownLines(lines: ScopeLines): readonly RenderedField[] {
  if (lines.problems.length > 0) {
    throw new Error(
      lines.problems.map((problem) => problem.message).join('; ')
    );
  }
  return lines.fields;
}

/** The scope an approver is shown of an addition, each value whole. */
function renderScopeCreate(input: RenderInput): RenderedOperation {
  return {
    title: 'Add a scope to the catalog',
    fields: [
      {
        label: 'effect',
        value:
          'The realm grants the scope only to a client it is open to whose own scopes list it; the user consents to it, shown the text of their locale, English when there is none.',
      },
      ...shownLines(scopeCreateLines(input.body, CREATE_HEADER_LINES)),
    ],
  };
}

/**
 * What an approver is shown of an update: the scope, and what the patch
 * changes against it as it stood when the approval was filed
 * (`RenderInput.state`): its sensitive flag and each consent text beside the
 * value it replaces, each client removed or added. Every value is shown whole.
 */
function renderScopeUpdate(input: RenderInput): RenderedOperation {
  const state = input.state as AdminScope | undefined;
  if (state === undefined) {
    throw new Error(
      'A scope update is shown against the scope it was filed against'
    );
  }
  return {
    title:
      'Change a scope of the catalog: its consent text, whether it is sensitive, or the clients it is open to',
    fields: shownLines(
      scopeChangeLines(
        state,
        applyScopePatch(state, input.body),
        UPDATE_HEADER_LINES
      )
    ),
  };
}

/** What an approver is shown of a deletion: the scope, as it stood. */
function renderScopeDelete(input: RenderInput): RenderedOperation {
  const state = input.state as AdminScope | undefined;
  if (state === undefined) {
    throw new Error(
      'A deletion is shown against the scope it was filed against'
    );
  }
  return {
    title: 'Remove a scope from the catalog',
    fields: [
      ...scopeDeleteLines(state),
      {
        label: 'effect',
        value:
          'The catalog no longer narrows the scope: every client whose own scopes list it may get it again, and the consent step shows its value in place of a text. Tokens already issued keep what they carry until they expire.',
      },
    ],
  };
}

/** The definitions, for `ADMIN_OPERATIONS` (`helpers/admin-operations.ts`). */
export const SCOPE_OPERATION_DEFINITIONS: readonly AdminOperationDefinition[] =
  Object.freeze([
    {
      id: SCOPE_OPERATION_IDS.list,
      class: 'read',
      effects: [],
      permissions: ['scopes.read'],
      description:
        'List the scopes of a realm’s catalog, newest first, one page at a time, each with its consent texts, whether it is sensitive, the clients it is open to and whether it is a system scope.',
    },
    {
      id: SCOPE_OPERATION_IDS.get,
      class: 'read',
      effects: [],
      permissions: ['scopes.read'],
      description:
        'Read a scope of a realm’s catalog, with its consent texts, whether it is sensitive, the clients it is open to, and its ETag.',
    },
    {
      id: SCOPE_OPERATION_IDS.create,
      class: 'security',
      changes: 'scope',
      effects: ['token-content'],
      permissions: ['scopes.security'],
      description:
        'Add a scope to a realm’s catalog: its value, matched exactly, its consent text by locale (en always among them), whether it is sensitive, and the clients it is open to, any client of the realm or the listed client_ids; a client gets it only when its own scopes list it too.',
      render: renderScopeCreate,
    },
    {
      id: SCOPE_OPERATION_IDS.update,
      class: 'security',
      changes: 'scope',
      effects: ['token-content'],
      permissions: ['scopes.security'],
      description:
        'Change a scope of the catalog, its consent texts, whether it is sensitive or the clients it is open to, with a JSON Merge Patch against the version it names; a system scope’s text alone changes, and the scope value never does.',
      loadState: loadScopeUpdateState,
      stateVersion: scopeStateVersion,
      render: renderScopeUpdate,
    } as AdminOperationDefinition,
    {
      id: SCOPE_OPERATION_IDS.preview,
      class: 'read',
      effects: [],
      permissions: ['scopes.read'],
      description:
        'Preview a change of a scope of the catalog: what the patch scopes.update takes would change, its consent texts, whether it is sensitive and the clients it is open to, each before and after with its direction, and what the save would need, its approval included; it writes nothing.',
    },
    {
      id: SCOPE_OPERATION_IDS.delete,
      class: 'security',
      changes: 'scope',
      effects: ['token-content'],
      permissions: ['scopes.security'],
      description:
        'Remove a scope from the catalog against the version it names; a system scope is never removed.',
      loadState: loadScopeDeleteState,
      stateVersion: scopeStateVersion,
      render: renderScopeDelete,
    } as AdminOperationDefinition,
  ]);
