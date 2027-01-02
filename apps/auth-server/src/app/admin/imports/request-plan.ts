import { PolicySchemaVersionError } from '@qauth-labs/fastify-plugin-realm-policy';
import { type RealmFile, safeParseRealmFile } from '@qauth-labs/realm-file';
import { TemporarilyUnavailableError } from '@qauth-labs/shared-errors';
import type { FastifyRequest } from 'fastify';

import {
  UnprocessableContentError,
  type UnprocessableField,
} from '../../helpers/api-request-errors';
import { withNodesEnding } from '../agent-nodes-ending';
import { withBoundAgentTypes } from './client-fields';
import { FILE_SOURCE, type ImportPlan, planImport, withheldFile } from './plan';
import {
  PROMOTION_REFUSED_MESSAGE,
  promotionRefusal,
  promotionSandbox,
  promotionSelection,
  type PromotionSourceBody,
  type ReservedClientIds,
  SANDBOX_SOURCE,
  sandboxRealmFile,
} from './promotion';
import {
  ImportPlanError,
  type ImportPlanIssue,
  type ImportState,
} from './section';
import {
  type ImportReadTransaction,
  readImportState,
  TooManyClientsError,
} from './state';

/**
 * THE PLAN AN IMPORT REQUEST ASKS FOR (issues #518 and #531): its realm file
 * parsed, the realm read, and the plan made, each refusal answered as the
 * admin API answers it. The dry run (`realms.imports.plan`) answers the plan;
 * the apply (`realms.imports.apply`) reads it before it is classified, and
 * again in its transaction before it writes.
 *
 * A body carries a realm file (`file`), or names the realm's paired sandbox
 * as its source (`source`, a promotion, #555, `./promotion.ts`): the
 * sandbox's own realm file is planned then, its environment-bound values
 * withheld unless selected, and a refusal of it points under `/source`.
 *
 * Kept apart from the routes, which import the pipeline: the apply's
 * definition reads it, and the operation registry imports that definition.
 */

/** What a refused file is answered with. */
export const REALM_FILE_REFUSED_MESSAGE =
  'The realm file cannot be imported into this realm.';

/** The members of an import request the plan reads: a file, or a promotion's source. */
export interface ImportRequestBody {
  readonly file?: unknown;
  readonly source?: PromotionSourceBody;
  readonly prune?: boolean;
}

/** An issue of the file as a field of the body. */
export const fieldOf = (issue: ImportPlanIssue): UnprocessableField => ({
  pointer: `/file${issue.pointer}`,
  message: issue.message,
});

/**
 * The most entries a file may list, all its sections together, and the most
 * changes a plan may hold, in one import request. A file is parsed and planned
 * in one go on the thread that answers every other request, and the plan is
 * kept whole in the audit log.
 */
export const MAX_IMPORT_ENTRIES = 5_000;

/**
 * The most items the lists inside a file's entries may hold, all together: a
 * redirect URI, a scope, a role, and the texts of a scope by locale. Each is
 * checked on its own, so a few entries with very long lists cost as much as
 * many entries. Far more than an import
 * of {@link MAX_IMPORT_ENTRIES} entries that fits in a request body holds.
 */
export const MAX_IMPORT_ITEMS = 20_000;

/**
 * More members than any object of the format has but one keyed by locale: an
 * object with more is counted as a list of them.
 */
const MAX_FIXED_MEMBERS = 100;

/**
 * Whether the lists inside the entries of `file` hold more than
 * {@link MAX_IMPORT_ITEMS} items. A loop, not a recursion, that stops there.
 */
function holdsTooManyItems(file: unknown): boolean {
  if (typeof file !== 'object' || file === null) return false;
  const pending: unknown[] = Object.values(file).flatMap((section): unknown[] =>
    Array.isArray(section) ? section : [section]
  );
  let items = 0;
  while (pending.length > 0) {
    const value = pending.pop();
    if (typeof value !== 'object' || value === null) continue;
    if (Array.isArray(value)) {
      items += value.length;
    } else {
      const members = Object.keys(value).length;
      if (members > MAX_FIXED_MEMBERS) items += members;
      const { text } = value as { readonly text?: unknown };
      if (typeof text === 'object' && text !== null)
        items += Object.keys(text).length;
    }
    if (items > MAX_IMPORT_ITEMS) return true;
    for (const member of Object.values(value)) pending.push(member);
  }
  return false;
}

/** How many entries the sections of `file` list together, before it is parsed. */
function entriesOf(file: unknown): number {
  if (typeof file !== 'object' || file === null) return 0;
  return Object.values(file).reduce<number>(
    (count, section) => count + (Array.isArray(section) ? section.length : 0),
    0
  );
}

/**
 * `plan`, when it is no larger than one request may make.
 *
 * @throws UnprocessableContentError otherwise
 */
export function boundedPlan(plan: ImportPlan): ImportPlan {
  if (plan.changes.length > MAX_IMPORT_ENTRIES) {
    throw new UnprocessableContentError(
      [
        {
          pointer: '',
          message: `the import makes ${plan.changes.length} changes, more than the ${MAX_IMPORT_ENTRIES} one import makes: import it in smaller parts`,
        },
      ],
      REALM_FILE_REFUSED_MESSAGE
    );
  }
  return plan;
}

/**
 * The realm file of `body`, parsed.
 *
 * @throws UnprocessableContentError naming the members the format refuses, or
 *   for a file of more than {@link MAX_IMPORT_ENTRIES} entries, or of more
 *   than {@link MAX_IMPORT_ITEMS} items in their lists
 */
export function parsedFileOf(body: ImportRequestBody): RealmFile {
  const entries = entriesOf(body.file);
  if (entries > MAX_IMPORT_ENTRIES) {
    throw new UnprocessableContentError(
      [
        {
          pointer: '/file',
          message: `the file lists ${entries} entries, more than the ${MAX_IMPORT_ENTRIES} one import takes: import it in smaller files`,
        },
      ],
      REALM_FILE_REFUSED_MESSAGE
    );
  }
  if (holdsTooManyItems(body.file)) {
    throw new UnprocessableContentError(
      [
        {
          pointer: '/file',
          message: `the lists inside the file's entries hold more than the ${MAX_IMPORT_ITEMS} items one import takes: import it in smaller files`,
        },
      ],
      REALM_FILE_REFUSED_MESSAGE
    );
  }
  const parsed = safeParseRealmFile(body.file);
  if (!parsed.success) {
    throw new UnprocessableContentError(
      parsed.issues.map(fieldOf),
      REALM_FILE_REFUSED_MESSAGE
    );
  }
  return parsed.file;
}

/** The realm an import targets, as the authority stage resolved it. */
export interface ImportRealm {
  readonly id: string;
  readonly name: string;
}

/** What {@link planOfRequest} answers. */
export interface RequestPlan {
  /**
   * The file the plan was made from: the request's, with the defaults this
   * deployment adds (`withBoundAgentTypes`), or for a promotion the
   * sandbox's with each withheld value as the realm holds it, which is what
   * the apply writes and its client checks read.
   */
  readonly file: RealmFile;
  readonly state: ImportState;
  readonly plan: ImportPlan;
  /**
   * `error` as the request reads it: a 422's pointers into `/file` moved
   * under `/source` for a promotion; any other error, and any error of an
   * import of a file, as it is.
   */
  readonly refusal: (error: unknown) => unknown;
  /** What a refusal of the file, or of the sandbox a promotion reads, is answered with. */
  readonly refusedMessage: string;
}

/** What {@link planOfRequest} takes beside the request. */
export interface PlanOfRequestOptions {
  readonly operationId: string;
  readonly tx: ImportReadTransaction;
  /**
   * The plan is the apply's, made again: a promotion's selection of a path
   * the plan no longer offers is left to the digest check (409), not refused.
   */
  readonly applying?: boolean;
}

/** A refusal as an import of a file answers it. */
const asItIs = (error: unknown): unknown => error;

/** The realm's state, read in `tx`, each refusal answered as the admin API answers it. */
async function stateOf(
  request: FastifyRequest,
  realm: ImportRealm,
  reserved: ReservedClientIds,
  options: { readonly operationId: string; readonly tx: ImportReadTransaction },
  pointer: string
): Promise<ImportState> {
  try {
    return await readImportState(request.server, realm, reserved, options.tx);
  } catch (error) {
    if (error instanceof PolicySchemaVersionError && error.reason === 'newer') {
      // A later release's policies, during a rolling upgrade: a node of
      // that release plans the import.
      throw new TemporarilyUnavailableError(30, {
        operation: options.operationId,
      });
    }
    if (error instanceof TooManyClientsError) {
      // The realm's fault, not the file's.
      throw new UnprocessableContentError(
        [{ pointer, message: error.message }],
        'This realm holds more clients than an import plans.'
      );
    }
    throw error;
  }
}

/** The realm file of `body` ({@link parsedFileOf}), with what this deployment writes where it is silent. */
async function plannedFileOf(body: ImportRequestBody): Promise<RealmFile> {
  const file = parsedFileOf(body);
  // Imported here as in `reservedClientIds`.
  const { env } = await import('../../../config/env');
  return env.AUTHORITY_TREE_ENABLED ? withBoundAgentTypes(file) : file;
}

/** The ids of clients the server keeps, which no realm file creates. */
async function reservedClientIds(): Promise<ReservedClientIds> {
  // Imported here, not with the module: they read the environment, and
  // the unit tests import the routes without one.
  const [{ systemClientId }, { isCimdClientId }] = await Promise.all([
    import('../../helpers/oauth-client'),
    import('../../helpers/cimd'),
  ]);
  return { systemClientId: systemClientId(), isCimdClientId };
}

/**
 * The plan of promoting the paired sandbox `source` names into `realm`
 * (#555): the sandbox exported as `realms.export` writes it, planned against
 * the realm with every environment-bound value it does not select withheld.
 */
async function promotionPlanOf(
  request: FastifyRequest,
  realm: ImportRealm,
  source: PromotionSourceBody,
  prune: boolean,
  options: PlanOfRequestOptions
): Promise<RequestPlan> {
  const sandbox = await promotionSandbox(request, realm, source, options.tx);
  const reserved = await reservedClientIds();
  // The sandbox first: a caller allowed to export it learns nothing of it
  // that realms.export would not answer.
  let file: RealmFile;
  try {
    file = await sandboxRealmFile(request, sandbox, reserved, options.tx);
  } catch (error) {
    if (error instanceof TooManyClientsError) {
      throw new UnprocessableContentError(
        [
          {
            pointer: '/source/realmId',
            message: `the sandbox: ${error.message}`,
          },
        ],
        PROMOTION_REFUSED_MESSAGE
      );
    }
    if (error instanceof PolicySchemaVersionError && error.reason === 'newer') {
      throw new TemporarilyUnavailableError(30, {
        operation: options.operationId,
      });
    }
    throw error;
  }
  const state = await stateOf(request, realm, reserved, options, '');
  const fileRefusal = (planned: RealmFile) => (error: unknown) =>
    promotionRefusal(
      error instanceof ImportPlanError
        ? new UnprocessableContentError(
            error.issues.map(fieldOf),
            PROMOTION_REFUSED_MESSAGE
          )
        : error,
      planned
    );
  let selection: ReturnType<typeof promotionSelection>;
  try {
    selection = promotionSelection(state, file, source.select ?? [], {
      prune,
      applying: options.applying,
    });
  } catch (error) {
    throw fileRefusal(file)(error);
  }
  const withheld = new Set(selection.withheld.map((entry) => entry.path));
  const planned = withheldFile(state, file, withheld, { prune });
  const refusal = fileRefusal(planned);
  try {
    const plan = boundedPlan(
      planImport(state, file, {
        prune,
        permissions: request.server.adminApi.registry.permissions,
        source: {
          type: SANDBOX_SOURCE,
          realmId: sandbox.id,
          select: selection.select,
        },
        withheld: selection.withheld,
      })
    );
    return {
      file: planned,
      state,
      plan,
      refusal,
      refusedMessage: PROMOTION_REFUSED_MESSAGE,
    };
  } catch (error) {
    throw refusal(error);
  }
}

/**
 * The plan of importing `body`'s file into `realm`, read in `tx`.
 *
 * @throws UnprocessableContentError (422) for a file the format refuses, one
 *   the import cannot plan against the realm, and a realm with more clients
 *   than an import reads
 * @throws TemporarilyUnavailableError (503) for policies a later release
 *   wrote, during a rolling upgrade
 * @throws UnprocessableContentError (422) for a promotion whose source is
 *   not the realm's paired sandbox, or selects a path it would not withhold
 * @throws ForbiddenError (403) for a promotion by a caller who may not
 *   export the sandbox
 */
export async function planOfRequest(
  request: FastifyRequest,
  realm: ImportRealm,
  body: ImportRequestBody,
  options: PlanOfRequestOptions
): Promise<RequestPlan> {
  const prune = body.prune ?? false;
  const planned =
    body.source === undefined
      ? await filePlanOf(request, realm, body, prune, options)
      : await promotionPlanOf(request, realm, body.source, prune, options);
  return {
    ...planned,
    plan: await withNodesEnding(
      request.server.repositories.agentTokenLedger,
      planned.plan,
      planned.state.clients,
      options.tx
    ),
  };
}

/** The plan of importing the realm file `body` carries into `realm`. */
async function filePlanOf(
  request: FastifyRequest,
  realm: ImportRealm,
  body: ImportRequestBody,
  prune: boolean,
  options: PlanOfRequestOptions
): Promise<RequestPlan> {
  const file = await plannedFileOf(body);
  // The realm's fault, not the file's: the pointer names the whole request.
  const state = await stateOf(
    request,
    realm,
    await reservedClientIds(),
    options,
    ''
  );
  try {
    const plan = boundedPlan(
      planImport(state, file, {
        prune,
        permissions: request.server.adminApi.registry.permissions,
        source: FILE_SOURCE,
      })
    );
    return {
      file,
      state,
      plan,
      refusal: asItIs,
      refusedMessage: REALM_FILE_REFUSED_MESSAGE,
    };
  } catch (error) {
    if (error instanceof ImportPlanError) {
      throw new UnprocessableContentError(
        error.issues.map(fieldOf),
        REALM_FILE_REFUSED_MESSAGE
      );
    }
    throw error;
  }
}
