import { isDeepStrictEqual } from 'node:util';

import type { RealmFile, RealmFileClient } from '@qauth-labs/realm-file';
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
    const admin = (
      IMPORT_CLIENT_FIELDS[change.path as ImportClientFieldName] as ImportClientField | undefined
    )?.admin;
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

/**
 * The members of a client no admin operation writes yet: the audience, the
 * ID-JAG targets, the passkey origins, the hosted flows and the registration
 * challenge. The seed manifest sets them on the host.
 */
export const UNWRITABLE_CLIENT_MEMBERS: readonly ImportClientFieldName[] = Object.freeze(
  (Object.entries(IMPORT_CLIENT_FIELDS) as [ImportClientFieldName, ImportClientField][])
    .filter(([, field]) => field.admin === undefined)
    .map(([name]) => name)
);

/** What a change of a member no admin operation writes is refused with. */
export const unwritableMemberMessage = (member: string): string =>
  `no admin operation sets ${member} yet, so an import through the admin API does not either: the seed manifest sets it on the host`;

/** The stored value of `member` of `entry` when the file leaves the member out. */
function defaultOf(entry: RealmFileClient, member: ImportClientFieldName): unknown {
  const without: Record<string, unknown> = { ...entry };
  delete without[member];
  return (IMPORT_CLIENT_FIELDS[member] as ImportClientField).stored(
    without as unknown as RealmFileClient
  );
}

/**
 * What an import through the admin API refuses of `plan` because no single
 * operation would allow it (ADR-019 Decision 11: the import grants no
 * authority the single operations would not): a change of a member no admin
 * operation writes, and a created client that holds one at any value but its
 * default. Each is a JSON Pointer into the request's body; empty when
 * nothing. A host tool that applies a plan (`applyPlan`) is not bound by it.
 */
export function unwritableMemberProblems(file: RealmFile, plan: ImportPlan): UnprocessableField[] {
  const entries = file.clients ?? [];
  const indexOf = new Map(entries.map((entry, index) => [entry.client_id, index]));
  const unwritable = new Set<string>(UNWRITABLE_CLIENT_MEMBERS);
  const problems: UnprocessableField[] = [];
  for (const change of plan.changes) {
    if (change.section !== 'clients' || change.key === null) continue;
    const index = indexOf.get(change.key);
    if (index === undefined) continue;
    const entry = entries[index];
    const members =
      change.op === 'update'
        ? unwritable.has(change.path)
          ? [change.path as ImportClientFieldName]
          : []
        : change.op === 'create'
          ? UNWRITABLE_CLIENT_MEMBERS.filter(
              (member) =>
                !isDeepStrictEqual(
                  (IMPORT_CLIENT_FIELDS[member] as ImportClientField).stored(entry),
                  defaultOf(entry, member)
                )
            )
          : [];
    for (const member of members) {
      problems.push({
        pointer: `/file/clients/${index}/${member}`,
        message: unwritableMemberMessage(member),
      });
    }
  }
  return problems;
}
