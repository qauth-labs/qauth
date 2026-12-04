import { PolicySchemaVersionError } from '@qauth-labs/fastify-plugin-realm-policy';
import { type RealmFile, safeParseRealmFile } from '@qauth-labs/realm-file';
import { TemporarilyUnavailableError } from '@qauth-labs/shared-errors';
import type { FastifyRequest } from 'fastify';

import {
  UnprocessableContentError,
  type UnprocessableField,
} from '../../helpers/api-request-errors';
import { type ImportPlan, planImport } from './plan';
import { ImportPlanError, type ImportPlanIssue, type ImportState } from './section';
import { type ImportReadTransaction, readImportState, TooManyClientsError } from './state';

/**
 * THE PLAN AN IMPORT REQUEST ASKS FOR (issues #518 and #531): its realm file
 * parsed, the realm read, and the plan made, each refusal answered as the
 * admin API answers it. The dry run (`realms.imports.plan`) answers the plan;
 * the apply (`realms.imports.apply`) reads it before it is classified, and
 * again in its transaction before it writes.
 *
 * Kept apart from the routes, which import the pipeline: the apply's
 * definition reads it, and the operation registry imports that definition.
 */

/** What a refused file is answered with. */
export const REALM_FILE_REFUSED_MESSAGE = 'The realm file cannot be imported into this realm.';

/** The members of an import request the plan reads. */
export interface ImportRequestBody {
  readonly file: unknown;
  readonly prune?: boolean;
}

/** An issue of the file as a field of the body. */
export const fieldOf = (issue: ImportPlanIssue): UnprocessableField => ({
  pointer: `/file${issue.pointer}`,
  message: issue.message,
});

/**
 * The realm file of `body`, parsed.
 *
 * @throws UnprocessableContentError naming each member the format refuses
 */
export function parsedFileOf(body: ImportRequestBody): RealmFile {
  const parsed = safeParseRealmFile(body.file);
  if (!parsed.success) {
    throw new UnprocessableContentError(parsed.issues.map(fieldOf), REALM_FILE_REFUSED_MESSAGE);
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
  readonly file: RealmFile;
  readonly state: ImportState;
  readonly plan: ImportPlan;
}

/**
 * The plan of importing `body`'s file into `realm`, read in `tx`.
 *
 * @throws UnprocessableContentError (422) for a file the format refuses, one
 *   the import cannot plan against the realm, and a realm with more clients
 *   than an import reads
 * @throws TemporarilyUnavailableError (503) for policies a later release
 *   wrote, during a rolling upgrade
 */
export async function planOfRequest(
  request: FastifyRequest,
  realm: ImportRealm,
  body: ImportRequestBody,
  options: { readonly operationId: string; readonly tx: ImportReadTransaction }
): Promise<RequestPlan> {
  const file = parsedFileOf(body);
  // Imported here, not with the module: they read the environment, and
  // the unit tests import the routes without one.
  const [{ systemClientId }, { isCimdClientId }] = await Promise.all([
    import('../../helpers/oauth-client'),
    import('../../helpers/cimd'),
  ]);
  let state: ImportState;
  try {
    state = await readImportState(
      request.server,
      realm,
      { systemClientId: systemClientId(), isCimdClientId },
      options.tx
    );
  } catch (error) {
    if (error instanceof PolicySchemaVersionError && error.reason === 'newer') {
      // A later release's policies, during a rolling upgrade: a node of
      // that release plans the import.
      throw new TemporarilyUnavailableError(30, { operation: options.operationId });
    }
    if (error instanceof TooManyClientsError) {
      // The realm's fault, not the file's: the pointer names the whole request.
      throw new UnprocessableContentError(
        [{ pointer: '', message: error.message }],
        'This realm holds more clients than an import plans.'
      );
    }
    throw error;
  }
  try {
    const plan = planImport(state, file, {
      prune: body.prune ?? false,
      permissions: request.server.adminApi.registry.permissions,
    });
    return { file, state, plan };
  } catch (error) {
    if (error instanceof ImportPlanError) {
      throw new UnprocessableContentError(error.issues.map(fieldOf), REALM_FILE_REFUSED_MESSAGE);
    }
    throw error;
  }
}
