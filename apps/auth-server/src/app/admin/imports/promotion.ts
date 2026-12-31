import { hasUrlCredentials, type RealmFile } from '@qauth-labs/realm-file';
import { ForbiddenError } from '@qauth-labs/shared-errors';
import type { FastifyRequest } from 'fastify';

import {
  UnprocessableContentError,
  type UnprocessableField,
} from '../../helpers/api-request-errors';
import type { RealmRow } from '../../helpers/request-realm';
import { exportRealmFile, RealmFileExportError } from '../exports/realm-file';
import { environmentBoundPaths } from './plan';
import {
  type EnvironmentBoundPath,
  type ImportState,
  promotionPath,
} from './section';
import { type ImportReadTransaction, readImportState } from './state';

/**
 * THE PROMOTION OF A SANDBOX'S CONFIGURATION TO ITS LIVE REALM (ADR-019
 * Decision 11, ADR-020 §4, issue #555): an import into the live realm whose
 * source is the live realm's paired sandbox, not a file of the request.
 *
 *   POST /admin/v1-rc.0/realms/{liveRealmId}/imports
 *     { "mode": "dry-run", "source": { "type": "sandbox", "realmId": …, "select": [paths] } }
 *
 * - **Only the paired sandbox.** The source names the sandbox realm, which
 *   must be the one paired with the realm the import targets (`sandboxOf`):
 *   any other realm is refused (422), and so is a realm with no sandbox.
 * - **Allowed to export it.** The caller needs `realms.export` on the
 *   sandbox, as its grants and its token's scopes give it there; the import
 *   itself is authorized on the live realm as any import is.
 * - **The sandbox's realm file.** The sandbox is read and exported as
 *   `realms.export` writes it (CFG-08): its policies with no secret, the
 *   clients its operator manages and its identity providers among them. No
 *   secret value is read, so none is copied; the plan's `secretsToSet` names
 *   the live realm's own, and those a promoted provider needs.
 * - **Environment-bound values withheld.** Each section declares the values
 *   that describe the environment (`environmentBoundPaths`): the plan treats
 *   every one the admin does not select as unchanged, lists it in `withheld`
 *   with its reason, and marks a change that carries a selected one. A path
 *   `select` names must be one of them: anything else is refused (422).
 *
 * Users, sessions and keys are in no realm file, so a promotion never moves
 * them. The withheld list is a safety default, not a security boundary: an
 * admin allowed to import could send the same values in a file, and the
 * import's own authorization is the gate for both.
 */

/** The type of a promotion's source. */
export const SANDBOX_SOURCE = 'sandbox';

/** The most paths one promotion selects. */
export const MAX_SELECTED_PATHS = 500;

/** The longest promotion path a selection names. */
export const MAX_PROMOTION_PATH_LENGTH = 4096;

/** The permission a promotion needs on the sandbox it reads: the export's. */
export const SANDBOX_EXPORT_PERMISSION = 'realms.export';

/** What a promotion's source is refused with. */
export const PROMOTION_REFUSED_MESSAGE =
  "The sandbox's configuration cannot be promoted into this realm.";

/** The `source` member of a promotion's body. */
export interface PromotionSourceBody {
  readonly type: typeof SANDBOX_SOURCE;
  /** The sandbox realm: the paired sandbox of the realm the import targets. */
  readonly realmId: string;
  /** The environment-bound values to promote, by promotion path. */
  readonly select?: readonly string[];
}

/**
 * The paired sandbox of the realm `live` that `source` names, once the
 * caller of `request` may export it, read in `tx`.
 *
 * @throws UnprocessableContentError (422) when `source.realmId` is not the
 *   live realm's paired sandbox, or the live realm has none
 * @throws ForbiddenError (403) when the caller lacks `realms.export` on the
 *   sandbox
 */
export async function promotionSandbox(
  request: FastifyRequest,
  live: { readonly id: string },
  source: PromotionSourceBody,
  tx: ImportReadTransaction
): Promise<RealmRow> {
  const sandbox = await request.server.repositories.realms.findSandboxOf(
    live.id,
    tx
  );
  // The pairing is the live realm's own, which realms.read shows (`sandbox`):
  // the answer names no other realm, whether or not the named one exists.
  if (
    sandbox === undefined ||
    sandbox.id.toLowerCase() !== source.realmId.toLowerCase()
  ) {
    throw new UnprocessableContentError(
      [
        {
          pointer: '/source/realmId',
          message:
            'names no sandbox realm paired with this realm: a promotion reads only the paired sandbox of the realm it imports into',
        },
      ],
      PROMOTION_REFUSED_MESSAGE
    );
  }
  const caller = request.adminPipeline?.authority;
  if (caller === undefined) {
    throw new Error(
      'A promotion reads its sandbox only behind the admin pipeline'
    );
  }
  // Imported here, not with the module: the operation registry imports this
  // module through the apply's definition, and the authority stage imports
  // the registry's catalog.
  const { callerPermissionsOnRealm } =
    await import('../../helpers/admin-authority');
  const permissions = await callerPermissionsOnRealm(
    request.server,
    caller,
    sandbox,
    request.jwtPayload?.scope,
    { tx, registry: request.server.adminApi.registry.permissions }
  );
  if (!permissions.has(SANDBOX_EXPORT_PERMISSION)) {
    throw new ForbiddenError(
      'The caller may not export the sandbox realm a promotion reads: it needs realms.export on the sandbox'
    );
  }
  return sandbox;
}

/** What the reads of a realm's state take beside the realm: the ids the server keeps. */
export type ReservedClientIds = Parameters<typeof readImportState>[2];

/**
 * A pointer of the sandbox's export, which counts its clients in the order
 * `clients` holds them, as a promotion's request reads it: under `/source`,
 * a client named by its `client_id`, unless that is a URL with a user name
 * or password, which no pointer quotes.
 */
export function sandboxPointer(
  pointer: string,
  clients: readonly { readonly client_id: unknown }[]
): string {
  const client = /^\/clients\/(\d+)(\/.*)?$/u.exec(pointer);
  const clientId =
    client === null ? undefined : clients[Number(client[1])]?.client_id;
  if (
    client !== null &&
    typeof clientId === 'string' &&
    !hasUrlCredentials(clientId)
  ) {
    return `/source${promotionPath('clients', clientId)}${client[2] ?? ''}`;
  }
  return `/source${pointer}`;
}

/**
 * The sandbox's realm file, as `realms.export` writes it (CFG-08): read in
 * `tx`, through the format, never with a secret.
 *
 * @throws UnprocessableContentError (422) when the sandbox holds a value no
 *   realm file can hold, naming each item under `/source`, a client by its
 *   `client_id`
 * @throws TooManyClientsError when the sandbox holds more clients than an
 *   import reads
 */
export async function sandboxRealmFile(
  request: FastifyRequest,
  sandbox: { readonly id: string; readonly name: string },
  reserved: ReservedClientIds,
  tx: ImportReadTransaction
): Promise<RealmFile> {
  const state = await readImportState(request.server, sandbox, reserved, tx);
  try {
    return exportRealmFile(state);
  } catch (error) {
    if (error instanceof RealmFileExportError) {
      throw new UnprocessableContentError(
        error.issues.map((issue) => ({
          pointer: sandboxPointer(issue.pointer, state.clients),
          message: `the sandbox's ${issue.message}`,
        })),
        PROMOTION_REFUSED_MESSAGE
      );
    }
    throw error;
  }
}

/** What a promotion withholds, and the paths it promotes although they are environment-bound. */
export interface PromotionSelection {
  readonly withheld: readonly EnvironmentBoundPath[];
  readonly select: readonly string[];
}

/**
 * The environment-bound values of the sandbox's `file` against the live
 * realm `state`, split by `select`: those it names are promoted, every other
 * one is withheld.
 *
 * A dry run refuses a path `select` names that is none of them. An apply
 * (`options.applying`) leaves it out instead: the dry run it repeats offered
 * the path, so the sandbox or the realm moved since, and the plan it makes
 * then differs from the one the request names, which answers 409
 * `plan_changed` as any plan that moved does.
 *
 * @throws UnprocessableContentError (422) naming each entry of `select` that
 *   is not one of them, under `/source/select`, unless applying
 * @throws ImportPlanError when the file cannot be planned against the realm
 */
export function promotionSelection(
  state: ImportState,
  file: RealmFile,
  select: readonly string[],
  options: { readonly prune: boolean; readonly applying?: boolean }
): PromotionSelection {
  const bound = environmentBoundPaths(state, file, options);
  const paths = new Set(bound.map((entry) => entry.path));
  const refused: UnprocessableField[] = [];
  select.forEach((path, index) => {
    if (!paths.has(path) && options.applying !== true) {
      refused.push({
        pointer: `/source/select/${index}`,
        message:
          'names no environment-bound value of the sandbox that this promotion would change: select only a path the plan lists in withheld',
      });
    }
  });
  if (refused.length > 0)
    throw new UnprocessableContentError(refused, PROMOTION_REFUSED_MESSAGE);
  const selected = new Set(select);
  return {
    withheld: bound.filter((entry) => !selected.has(entry.path)),
    select: bound
      .filter((entry) => selected.has(entry.path))
      .map((entry) => entry.path),
  };
}

/**
 * A pointer of a refusal of the file a promotion planned, as the promotion's
 * request reads it: under `/source` (the sandbox's realm file stands where an
 * import's `/file` would), a client named by its `client_id` and a resource
 * by its indicator, as a promotion path names them, since the plan's file
 * leaves out what is withheld and may hold the rest in another order than the
 * sandbox's export. Any other pointer is kept.
 */
export function promotionPointer(pointer: string, planned: RealmFile): string {
  if (pointer !== '/file' && !pointer.startsWith('/file/')) return pointer;
  const rest = pointer.slice('/file'.length);
  const client = /^\/clients\/(\d+)(\/.*)?$/u.exec(rest);
  if (client !== null) {
    const entry = planned.clients?.[Number(client[1])];
    if (entry !== undefined) {
      return `/source${promotionPath('clients', entry.client_id)}${client[2] ?? ''}`;
    }
  }
  const resource = /^\/resources\/(\d+)(\/.*)?$/u.exec(rest);
  if (resource !== null) {
    const entry = planned.resources?.[Number(resource[1])];
    if (entry !== undefined) {
      return `/source${promotionPath('resources', entry.resource)}${resource[2] ?? ''}`;
    }
  }
  return `/source${rest}`;
}

/** `error` with each pointer of a 422 as {@link promotionPointer} gives it; any other error as it is. */
export function promotionRefusal(error: unknown, planned: RealmFile): unknown {
  if (!(error instanceof UnprocessableContentError)) return error;
  return new UnprocessableContentError(
    error.fields.map((field) => ({
      ...field,
      pointer: promotionPointer(field.pointer, planned),
    })),
    error.message
  );
}
