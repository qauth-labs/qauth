import {
  type RealmFile,
  type RealmFileRole,
  realmFileRoleSchema,
  roleKeyOf,
} from '@qauth-labs/realm-file';

import {
  defineSection,
  type ImportChangeDraft,
  ImportPlanError,
  type ImportPlanIssue,
  type ImportSectionContext,
  type ImportSectionDiff,
  type ImportState,
  type RealmOnlyItem,
  realmOnlyItems,
} from './section';

/**
 * THE `roles` SECTION OF AN IMPORT (ADR-020 §2 D, issue #1324): the realm's
 * roles, realm roles and client roles, matched by their key: a realm role by
 * its name, a client role by its client's `client_id` and its name
 * (`roleKeyOf`, `<client_id>/<name>`).
 *
 * - A role the file lists and the realm does not is created: a write, as
 *   `roles.create` is. A role no account holds asserts nothing.
 * - A role both hold whose description differs is changed: a security
 *   change with the effect `token-content`, as `roles.update` is.
 * - A role the realm holds and the file leaves out stays, unless the import
 *   prunes: then it is deleted with every assignment of it, a security
 *   change with the effect `token-content`, as `roles.delete` is. A file
 *   without a `roles` section deletes none.
 * - A file names a role by its key, so a renamed role is one role deleted
 *   (with its assignments, when the import prunes) and another created.
 * - A client role names a client of the realm, or one the file's `clients`
 *   section creates; another `client_id` cannot be planned. A client the
 *   import deletes takes its roles with it: the client's deletion is the
 *   change, so its roles are no change of their own, and the file may not
 *   list one.
 *
 * Which account holds a role is never in a file, and nothing here changes it
 * except a role's deletion. A role holds no value of the environment the
 * realm runs in: a promotion withholds none of it.
 */

/** Strings in UTF-16 code unit order. */
const byCodeUnit = (a: string, b: string): number =>
  a < b ? -1 : a > b ? 1 : 0;

/** A role as the plan compares it: its key's members and its description, nothing left out. */
export interface StoredRole {
  readonly role: string;
  readonly client_id: string | null;
  readonly description: string | null;
}

/** A role of a file or of the state, as the plan compares it. */
export function storedRoleOf(entry: RealmFileRole): StoredRole {
  return {
    role: entry.role,
    client_id: entry.client_id ?? null,
    description: entry.description ?? null,
  };
}

/** The key of a role the plan compares. */
export const storedRoleKey = (role: StoredRole): string =>
  roleKeyOf({
    role: role.role,
    ...(role.client_id === null ? {} : { client_id: role.client_id }),
  });

/**
 * The `client_id`s of the managed clients a pruning import deletes: those
 * the realm holds and the file's `clients` section leaves out. None when
 * the import does not prune or the file has no `clients` section.
 */
export function clientsDeletedBy(
  state: ImportState,
  file: RealmFile,
  prune: boolean
): Set<string> {
  if (!prune || file.clients === undefined) return new Set();
  const listed = new Set(file.clients.map((entry) => entry.client_id));
  return new Set(
    state.clients
      .map((entry) => entry.client_id)
      .filter((clientId) => !listed.has(clientId))
  );
}

/**
 * The `client_id`s a client role may name once the import's clients are
 * applied: each client of the realm the operator manages and each the file
 * creates, less those the import deletes. A client no realm file names (a
 * developer's, a self-registered or CIMD client, the system client, a
 * service account's) holds no role, as `roles.create` refuses one: deleted
 * outside the admin API, it would take its roles and their assignments
 * with it unaudited.
 */
export function roleClientsAfter(
  state: ImportState,
  file: RealmFile,
  prune: boolean
): Set<string> {
  const deleted = clientsDeletedBy(state, file, prune);
  const clients = new Set<string>([
    ...state.clients.map((entry) => entry.client_id),
    ...(file.clients ?? []).map((entry) => entry.client_id),
  ]);
  for (const clientId of deleted) clients.delete(clientId);
  return clients;
}

/**
 * The keys of the roles the realm holds once the import's roles are
 * applied: each role the file lists, and, when the file has no `roles`
 * section or the import does not prune, each the realm holds; never one
 * whose client the import deletes.
 */
export function roleKeysAfter(
  state: ImportState,
  file: RealmFile,
  prune: boolean
): Set<string> {
  const deleted = clientsDeletedBy(state, file, prune);
  const keys = new Set<string>();
  const keepsStored = file.roles === undefined || !prune;
  if (keepsStored) {
    for (const entry of state.roles) {
      if (entry.client_id === undefined || !deleted.has(entry.client_id)) {
        keys.add(roleKeyOf(entry));
      }
    }
  }
  for (const entry of file.roles ?? []) keys.add(roleKeyOf(entry));
  return keys;
}

/**
 * The roles of the realm that the file's `roles` leaves out, but none of a
 * client its `clients` leaves out: such a client takes its roles with it.
 */
function rolesOnlyInRealm({
  state,
  file,
}: Pick<ImportSectionContext, 'state' | 'file'>): RealmOnlyItem[] {
  if (file.roles === undefined) return [];
  const clients = clientsDeletedBy(state, file, true);
  return realmOnlyItems(
    state.roles.filter(
      (entry) => entry.client_id === undefined || !clients.has(entry.client_id)
    ),
    file.roles,
    roleKeyOf
  );
}

function diffRoleSection(context: ImportSectionContext): ImportSectionDiff {
  const { state, file, prune } = context;
  if (file.roles === undefined) return { changes: [] };
  const clients = roleClientsAfter(state, file, prune);
  const deletedClients = clientsDeletedBy(state, file, prune);
  const issues: ImportPlanIssue[] = [];
  file.roles.forEach((entry, index) => {
    if (entry.client_id === undefined || clients.has(entry.client_id)) return;
    const unmanaged = state.unmanagedClients.get(entry.client_id);
    issues.push({
      pointer: `/roles/${index}/client_id`,
      message: deletedClients.has(entry.client_id)
        ? 'names a client the import deletes, which takes its roles with it'
        : unmanaged !== undefined
          ? `names ${unmanaged}: a client role belongs to a client the operator manages, as a realm file names it`
          : 'names no client of the realm, and the file creates none of this client_id',
    });
  });
  if (issues.length > 0) throw new ImportPlanError(issues);

  const current = new Map(
    state.roles.map((entry) => [roleKeyOf(entry), storedRoleOf(entry)] as const)
  );
  const wanted = new Map(
    file.roles.map((entry) => [roleKeyOf(entry), storedRoleOf(entry)])
  );
  const keys = [
    ...wanted.keys(),
    // A client the import deletes takes its roles: no change of their own.
    ...(prune ? rolesOnlyInRealm(context).map(({ key }) => key) : []),
  ].sort(byCodeUnit);
  const changes: ImportChangeDraft[] = [];
  for (const key of keys) {
    const before = current.get(key);
    const after = wanted.get(key);
    if (after !== undefined && before === undefined) {
      changes.push({
        key,
        path: '',
        op: 'create',
        before: null,
        after,
        // A role no account holds asserts nothing.
        direction: 'neutral',
        class: 'write',
        effects: [],
        secret: false,
        environmentBound: false,
        needsSecret: false,
      });
    } else if (after === undefined && before !== undefined) {
      changes.push({
        key,
        path: '',
        op: 'delete',
        before,
        after: null,
        direction: 'tightening',
        class: 'security',
        effects: ['token-content'],
        secret: false,
        environmentBound: false,
        needsSecret: false,
      });
    } else if (after !== undefined && before !== undefined) {
      if (before.description !== after.description) {
        changes.push({
          key,
          path: 'description',
          op: 'update',
          before: before.description,
          after: after.description,
          direction: 'neutral',
          class: 'security',
          effects: ['token-content'],
          secret: false,
          environmentBound: false,
          needsSecret: false,
        });
      }
    }
  }
  return { changes };
}

/** The `roles` section. */
export const ROLES_SECTION = defineSection({
  name: 'roles',
  schema: () => realmFileRoleSchema,
  naturalKey: 'role',
  diff: diffRoleSection,
  onlyInRealm: rolesOnlyInRealm,
  export: (state) => state.roles.map((entry) => structuredClone(entry)),
  // As the role operations need them: `roles.write` to create one,
  // `roles.security` to change or delete one.
  permissionsFor: (change) =>
    change.op === 'create' ? ['roles.write'] : ['roles.security'],
  environmentBound: () => [],
  withhold: ({ file }) => file.roles?.map((entry) => structuredClone(entry)),
});
