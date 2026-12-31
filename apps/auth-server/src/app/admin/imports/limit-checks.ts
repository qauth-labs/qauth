import type { RealmFile } from '@qauth-labs/realm-file';
import type { FastifyInstance, FastifyRequest } from 'fastify';

import {
  UnprocessableContentError,
  type UnprocessableField,
} from '../../helpers/api-request-errors';
import { realmHoldsActiveTokenKey } from '../../helpers/token-signing-key';
import { PATCHABLE_CLIENT_FIELDS } from '../clients/fields';
import { clientValueProblems } from '../clients/values';
import { missingAccessTokenKeyProblem } from '../resource-servers/operations';
import {
  adminMembersOf,
  filePointersOf,
  writtenClients,
} from './client-checks';
import { adminViewOf, storedClientOf } from './client-fields';
import type { ImportPlan } from './plan';
import type { RequestPlan } from './request-plan';
import type { ResourceChangeMember } from './resources-section';

/**
 * THE LIMITS OF THE SINGLE OPERATIONS THAT A PLAN IS HELD TO (ADR-019 Decision
 * 11, issue #1851): the values `clients.create` and `clients.update` take of a
 * client, and the active key `resourceServers.create` and `.update` need for
 * the algorithm of a resource's access tokens. An import that breaks one could
 * store a scope no request can name, or a resource that never gets a token.
 *
 * - The realm file's schema has neither rule: the seed command on the host
 *   reads the same schema, and is not bound by what the admin API refuses.
 * - Only what the import writes is checked: a client it creates, the members
 *   of a client it changes, a resource it registers, and one whose algorithm
 *   it changes. An item it leaves as it is may break a rule that came later.
 * - The dry run refuses what the apply would. The apply checks when it is
 *   filed and again in its transaction, as the single operations do, since the
 *   realm's key may have gone meanwhile.
 *
 * Each problem is a JSON Pointer into the request's body.
 */

/** What the value rules of a client refuse of the clients `plan` creates or changes. */
export function importedClientValueProblems(
  file: RealmFile,
  plan: Pick<ImportPlan, 'changes'>
): UnprocessableField[] {
  const { created, changed } = writtenClients(plan);
  return (file.clients ?? []).flatMap((entry, index) => {
    const paths = changed.get(entry.client_id);
    if (!created.has(entry.client_id) && paths === undefined) return [];
    const named =
      paths === undefined ? PATCHABLE_CLIENT_FIELDS : adminMembersOf(paths);
    const pointerOf = filePointersOf(entry, index);
    return clientValueProblems(adminViewOf(storedClientOf(entry)), named).map(
      ({ pointer, message }) => ({ pointer: pointerOf(pointer), message })
    );
  });
}

/** The member of a resource that a change of its access tokens' algorithm names. */
const ALGORITHM_MEMBER: ResourceChangeMember = 'access_token_signing_alg';

/**
 * The resources `plan` registers, or whose algorithm it changes, that ask for
 * an algorithm the realm holds no active key of.
 */
export async function importedResourceKeyProblems(
  server: Pick<FastifyInstance, 'signer' | 'jwtUtils'>,
  realmId: string,
  file: RealmFile,
  plan: Pick<ImportPlan, 'changes'>
): Promise<UnprocessableField[]> {
  const written = new Set(
    plan.changes
      .filter(
        ({ section, op, path }) =>
          section === 'resources' &&
          (op === 'create' || (op === 'update' && path === ALGORITHM_MEMBER))
      )
      .map(({ key }) => key)
  );
  const held = new Map<string, boolean>();
  const problems: UnprocessableField[] = [];
  for (const [index, entry] of (file.resources ?? []).entries()) {
    const algorithm = entry.access_token_signing_alg;
    if (algorithm === undefined || !written.has(entry.resource)) continue;
    let holds = held.get(algorithm);
    if (holds === undefined) {
      holds = await realmHoldsActiveTokenKey(server, realmId, algorithm);
      held.set(algorithm, holds);
    }
    if (holds) continue;
    problems.push({
      pointer: `/file/resources/${index}/${ALGORITHM_MEMBER}`,
      message: missingAccessTokenKeyProblem(algorithm).message,
    });
  }
  return problems;
}

/** What the limits of the single operations refuse of a planned import: empty when nothing. */
export async function importLimitProblems(
  request: FastifyRequest,
  realmId: string,
  { file, plan }: Pick<RequestPlan, 'file' | 'plan'>
): Promise<UnprocessableField[]> {
  return [
    ...importedClientValueProblems(file, plan),
    ...(await importedResourceKeyProblems(request.server, realmId, file, plan)),
  ];
}

/**
 * Refuse a planned import that breaks a limit of the single operations.
 *
 * @throws UnprocessableContentError (422) naming every value at fault
 */
export async function assertImportLimits(
  request: FastifyRequest,
  realmId: string,
  planned: RequestPlan
): Promise<void> {
  const problems = await importLimitProblems(request, realmId, planned);
  if (problems.length > 0) {
    throw planned.refusal(
      new UnprocessableContentError(problems, planned.refusedMessage)
    );
  }
}
