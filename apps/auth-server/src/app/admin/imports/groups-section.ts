import { isDeepStrictEqual } from 'node:util';

import {
  type RealmFileGroup,
  realmFileGroupSchema,
  roleKeyOf,
} from '@qauth-labs/realm-file';

import type { ChangeDirection } from '../change-preview';
import { roleKeysAfter } from './roles-section';
import {
  defineSection,
  type ImportChangeDraft,
  ImportPlanError,
  type ImportPlanIssue,
  type ImportSectionContext,
  type ImportSectionDiff,
  type RealmOnlyItem,
  realmOnlyItems,
} from './section';

/**
 * THE `groups` SECTION OF AN IMPORT (ADR-020 §2 D, issue #1324): the realm's
 * flat groups, matched by name. Every change of a group is a security change
 * with the effect `token-content`, as the group operations are: a group's
 * roles are its members' roles, its attributes may reach their tokens, and a
 * default group is joined by every account created after it.
 *
 * - A group the file lists and the realm does not is created, with its
 *   roles, as `groups.create` and `groups.roles.assign` are.
 * - A group both hold is compared member by member: its `description`,
 *   `default`, `attributes` (a change replaces the set whole) and `roles`
 *   (a change adds and removes roles, `groups.roles.assign` and
 *   `groups.roles.remove`).
 * - A group the realm holds and the file leaves out stays, unless the import
 *   prunes: then it is deleted, its memberships with it, as `groups.delete`
 *   is. A file without a `groups` section deletes none.
 * - A file names a group by its name, so a renamed group is one group
 *   deleted (with its memberships, when the import prunes) and another
 *   created.
 * - Each role a group carries is a role of the realm once the import's roles
 *   are applied: one the realm keeps, or one the `roles` section creates.
 *   Another cannot be planned.
 *
 * A group's members are never in a file, and nothing here changes them
 * except a group's deletion. A group holds no value of the environment the
 * realm runs in: a promotion withholds none of it.
 */

/** Strings in UTF-16 code unit order. */
const byCodeUnit = (a: string, b: string): number =>
  a < b ? -1 : a > b ? 1 : 0;

/** A role a group carries, as the plan compares it. */
export interface StoredGroupRole {
  readonly role: string;
  readonly client_id?: string;
}

/** A group as the plan compares it: every member, a default filled. */
export interface StoredGroup {
  readonly group: string;
  readonly description: string | null;
  readonly default: boolean;
  readonly attributes: Readonly<Record<string, string>>;
  /** By role key. */
  readonly roles: readonly StoredGroupRole[];
}

/** The members of a group a change names by its path. */
export const GROUP_CHANGE_MEMBERS = Object.freeze([
  'description',
  'default',
  'attributes',
  'roles',
] as const);

export type GroupChangeMember = (typeof GROUP_CHANGE_MEMBERS)[number];

/** A group of a file or of the state, as the plan compares it. */
export function storedGroupOf(entry: RealmFileGroup): StoredGroup {
  const attributes = entry.attributes ?? {};
  return {
    group: entry.group,
    description: entry.description ?? null,
    default: entry.default ?? false,
    attributes: Object.fromEntries(
      Object.entries(attributes).sort(([a], [b]) => byCodeUnit(a, b))
    ),
    roles: [...(entry.roles ?? [])]
      .map((role) => ({
        role: role.role,
        ...(role.client_id === undefined ? {} : { client_id: role.client_id }),
      }))
      .sort((a, b) => byCodeUnit(roleKeyOf(a), roleKeyOf(b))),
  };
}

/** The keys of the roles of a group's `roles`. */
export const groupRoleKeys = (roles: unknown): string[] =>
  Array.isArray(roles)
    ? (roles as StoredGroupRole[]).map((role) => roleKeyOf(role))
    : [];

/** Which way a change of a group's member moves. */
function memberDirection(
  member: GroupChangeMember,
  before: StoredGroup,
  after: StoredGroup
): ChangeDirection {
  switch (member) {
    case 'description':
      return 'neutral';
    case 'default':
      // Every account created from now on joins it, or none does.
      return after.default ? 'loosening' : 'tightening';
    case 'roles': {
      const had = new Set(groupRoleKeys(before.roles));
      // A role added is one more every member holds.
      return groupRoleKeys(after.roles).some((key) => !had.has(key))
        ? 'loosening'
        : 'tightening';
    }
    case 'attributes':
      // A mapper may carry an attribute into the members' tokens: what a
      // change of one means is not known here, so it counts as loosening.
      return 'loosening';
  }
}

/** The change a group's member makes, from `before` to `after`. */
function memberChange(
  key: string,
  member: GroupChangeMember,
  before: StoredGroup,
  after: StoredGroup
): ImportChangeDraft {
  return {
    key,
    path: member,
    op: 'update',
    before: structuredClone(before[member]),
    after: structuredClone(after[member]),
    direction: memberDirection(member, before, after),
    class: 'security',
    effects: ['token-content'],
    secret: false,
    environmentBound: false,
    needsSecret: false,
  };
}

/**
 * The changes of the group `key` that both the realm and the file hold,
 * from `before` to `after`: one per changed member, in
 * {@link GROUP_CHANGE_MEMBERS} order.
 */
export function groupUpdateDrafts(
  key: string,
  before: StoredGroup,
  after: StoredGroup
): ImportChangeDraft[] {
  return GROUP_CHANGE_MEMBERS.filter(
    (member) => !isDeepStrictEqual(before[member], after[member])
  ).map((member) => memberChange(key, member, before, after));
}

/** The groups of the realm that the file's `groups` leaves out. */
function groupsOnlyInRealm({
  state,
  file,
}: Pick<ImportSectionContext, 'state' | 'file'>): RealmOnlyItem[] {
  if (file.groups === undefined) return [];
  return realmOnlyItems(state.groups, file.groups, (entry) => entry.group);
}

function diffGroupSection(context: ImportSectionContext): ImportSectionDiff {
  const { state, file, prune } = context;
  if (file.groups === undefined) return { changes: [] };
  const roles = roleKeysAfter(state, file, prune);
  const issues: ImportPlanIssue[] = [];
  file.groups.forEach((entry, index) => {
    (entry.roles ?? []).forEach((role, roleIndex) => {
      if (roles.has(roleKeyOf(role))) return;
      issues.push({
        pointer: `/groups/${index}/roles/${roleIndex}`,
        message:
          'names a role the realm will not hold: none of the realm the import keeps, and none the roles section creates',
      });
    });
  });
  if (issues.length > 0) throw new ImportPlanError(issues);

  const current = new Map(
    state.groups.map((entry) => [entry.group, storedGroupOf(entry)])
  );
  const wanted = new Map(
    file.groups.map((entry) => [entry.group, storedGroupOf(entry)])
  );
  const keys = [
    ...wanted.keys(),
    ...(prune ? groupsOnlyInRealm(context).map(({ key }) => key) : []),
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
        // A group no account belongs to changes no token, unless every new
        // account joins it.
        direction: after.default ? 'loosening' : 'neutral',
        class: 'security',
        effects: ['token-content'],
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
      changes.push(...groupUpdateDrafts(key, before, after));
    }
  }
  return { changes };
}

/** The `groups` section. */
export const GROUPS_SECTION = defineSection({
  name: 'groups',
  schema: () => realmFileGroupSchema,
  naturalKey: 'group',
  diff: diffGroupSection,
  onlyInRealm: groupsOnlyInRealm,
  export: (state) => state.groups.map((entry) => structuredClone(entry)),
  // Every group change is a security change of the group operations.
  permissionsFor: () => ['groups.security'],
  environmentBound: () => [],
  withhold: ({ file }) => file.groups?.map((entry) => structuredClone(entry)),
});
