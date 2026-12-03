import type { RealmFile } from '@qauth-labs/realm-file';
import type { FastifyRequest } from 'fastify';

import type { UnprocessableField } from '../../helpers/api-request-errors';
import type { RealmRow } from '../../helpers/request-realm';
import { clientCheckContext, clientSettingsProblems } from '../clients/operations';
import {
  adminViewOf,
  IMPORT_CLIENT_FIELDS,
  type ImportClientField,
  type ImportClientFieldName,
  storedClientOf,
} from './client-fields';
import type { ImportPlan } from './plan';

/**
 * THE CLIENT CHECKS OF AN IMPORT (ADR-019 Decision 11, issue #531): a client
 * an import creates or changes passes the checks the admin API's
 * `clients.create` and `clients.update` make (`clientSettingsProblems`), so an
 * import writes no client those operations would refuse: a redirect URI the
 * deployment does not allow, a key set and a key set URL together, a grant
 * without the response type it needs, first-party trust its rules refuse. A
 * created client is checked whole; a changed one on the members the plan
 * changes and the rules across them, as an update is, so a stored value an
 * earlier release allowed does not block an unrelated change.
 */

/** A realm-file member by the admin representation's member it maps to. */
const MEMBER_OF_ADMIN = new Map(
  (Object.entries(IMPORT_CLIENT_FIELDS) as [ImportClientFieldName, ImportClientField][]).flatMap(
    ([name, field]) => (field.admin === undefined ? [] : [[field.admin as string, name] as const])
  )
);

/** A pointer into the admin representation as one into the file's client entry at `index`. */
function filePointerOf(pointer: string, index: number): string {
  const entry = `/file/clients/${index}`;
  const [, member, ...rest] = pointer.split('/');
  const name = member === undefined ? undefined : MEMBER_OF_ADMIN.get(member);
  return name === undefined ? entry : [entry, name, ...rest].join('/');
}

/**
 * What the admin API's client checks refuse of the clients `plan` creates or
 * changes, each a JSON Pointer into the request's body: empty when nothing.
 */
export async function importedClientProblems(
  request: FastifyRequest,
  realm: RealmRow,
  file: RealmFile,
  plan: ImportPlan
): Promise<UnprocessableField[]> {
  const entries = file.clients ?? [];
  const changed = new Map<string, Set<string>>();
  const created = new Set<string>();
  for (const change of plan.changes) {
    if (change.section !== 'clients' || change.key === null) continue;
    if (change.op === 'create') created.add(change.key);
    if (change.op !== 'update') continue;
    const admin = (IMPORT_CLIENT_FIELDS[change.path as ImportClientFieldName] as
      | ImportClientField
      | undefined)?.admin;
    const names = changed.get(change.key) ?? new Set<string>();
    if (admin !== undefined) names.add(admin);
    changed.set(change.key, names);
  }
  if (created.size === 0 && changed.size === 0) return [];

  const context = await clientCheckContext(request, realm);
  const problems: UnprocessableField[] = [];
  entries.forEach((entry, index) => {
    const isNew = created.has(entry.client_id);
    const named = changed.get(entry.client_id);
    if (!isNew && named === undefined) return;
    const applied = {
      client: adminViewOf(storedClientOf(entry)),
      named: named ?? new Set<string>(),
      problems: [],
    };
    for (const problem of clientSettingsProblems(applied, context, isNew)) {
      problems.push({ pointer: filePointerOf(problem.pointer, index), message: problem.message });
    }
  });
  return problems;
}
