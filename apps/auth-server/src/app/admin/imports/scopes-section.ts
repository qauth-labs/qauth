import { isDeepStrictEqual } from 'node:util';

import {
  type RealmFileScope,
  realmFileScopeSchema,
} from '@qauth-labs/realm-file';
import {
  ANY_CLIENT,
  isSystemScope,
  systemScope,
} from '@qauth-labs/shared-validation';

import type { ChangeDirection } from '../change-preview';
import { clientsDirection } from '../resource-servers/preview';
import {
  defineSection,
  type ImportChangeDraft,
  type ImportSectionContext,
  type ImportSectionDiff,
  type ImportState,
  type RealmOnlyItem,
  realmOnlyItems,
} from './section';

/**
 * THE `scopes` SECTION OF AN IMPORT (ADR-020 §3, issue #702): the realm's
 * scope catalog, matched by scope value. Every change of it is a security
 * change with the effect `token-content`, as the scope operations are: the
 * catalog decides which client gets a scope, and its text is what a user
 * consents to.
 *
 * - A scope the file lists and the catalog does not hold is added, as
 *   `scopes.create` is.
 * - A scope both hold is compared member by member: its `text` (a change
 *   replaces the texts whole), `sensitive`, and `clients` (`any_client` or
 *   the listed `client_id`s, a set), as `scopes.update` changes them.
 * - A scope the catalog holds and the file leaves out stays, unless the
 *   import prunes: then it is removed, as `scopes.delete` is. A file without
 *   a `scopes` section removes none.
 * - A system scope (`openid`, `profile`, `email`, `offline_access`, the
 *   agent modes) is in every catalog and keeps its meaning: the file may
 *   list one to set its text, the format refuses one listed as sensitive or
 *   open to some clients only, and one the file leaves out keeps its text,
 *   whether or not the import prunes. It is never removed.
 * - A file names a scope by its value, so a renamed scope is one scope
 *   removed (when the import prunes) and another added.
 *
 * The export lists every scope of the catalog but a system scope whose text
 * is the one QAuth ships, which a file leaves out: an export of a realm that
 * never changed its catalog writes an empty section. A scope holds no value
 * of the environment the realm runs in: a promotion withholds none of it.
 */

/** Strings in UTF-16 code unit order. */
const byCodeUnit = (a: string, b: string): number =>
  a < b ? -1 : a > b ? 1 : 0;

/** A scope as the plan compares it: every member, each default filled, a client list sorted. */
export interface StoredScope {
  readonly scope: string;
  readonly text: Readonly<Record<string, string>>;
  readonly sensitive: boolean;
  readonly clients: typeof ANY_CLIENT | readonly string[];
}

/** The members of a scope a change names by its path. */
export const SCOPE_CHANGE_MEMBERS = Object.freeze([
  'text',
  'sensitive',
  'clients',
] as const);

export type ScopeChangeMember = (typeof SCOPE_CHANGE_MEMBERS)[number];

/** A scope of a file or of the state, as the plan compares it. */
export function storedScopeOf(entry: RealmFileScope): StoredScope {
  const clients = entry.clients ?? ANY_CLIENT;
  return {
    scope: entry.scope,
    text: Object.fromEntries(
      Object.entries(entry.text).sort(([a], [b]) => byCodeUnit(a, b))
    ),
    sensitive: entry.sensitive === true,
    clients:
      clients === ANY_CLIENT
        ? ANY_CLIENT
        : [...new Set(clients)].sort(byCodeUnit),
  };
}

/** Whether `entry` is a system scope at the text QAuth ships, which a file leaves out. */
function isShippedSystemScope(entry: StoredScope): boolean {
  const shipped = systemScope(entry.scope);
  return (
    shipped !== undefined &&
    isDeepStrictEqual(storedScopeOf({ ...shipped }).text, entry.text)
  );
}

/** Which way a change of a member of a scope moves. */
function directionOf(
  member: ScopeChangeMember,
  before: StoredScope,
  after: StoredScope
): ChangeDirection {
  if (member === 'text') return 'loosening';
  if (member === 'sensitive')
    return after.sensitive ? 'tightening' : 'loosening';
  return clientsDirection(
    before.clients === ANY_CLIENT ? ANY_CLIENT : [...before.clients],
    after.clients === ANY_CLIENT ? ANY_CLIENT : [...after.clients]
  );
}

/** A security change of the catalog, with the effect the scope operations declare. */
const securityChange = (
  draft: Pick<
    ImportChangeDraft,
    'key' | 'path' | 'op' | 'before' | 'after' | 'direction'
  >
): ImportChangeDraft => ({
  ...draft,
  class: 'security',
  effects: ['token-content'],
  secret: false,
  environmentBound: false,
  needsSecret: false,
});

/**
 * The changes of one scope both hold, member by member, in
 * {@link SCOPE_CHANGE_MEMBERS}' order.
 */
export function scopeUpdateDrafts(
  before: StoredScope,
  after: StoredScope
): ImportChangeDraft[] {
  return SCOPE_CHANGE_MEMBERS.filter(
    (member) => !isDeepStrictEqual(before[member], after[member])
  ).map((member) =>
    securityChange({
      key: before.scope,
      path: member,
      op: 'update',
      before: before[member],
      after: after[member],
      direction: directionOf(member, before, after),
    })
  );
}

/**
 * The scopes of the catalog that the file's `scopes` leaves out. Never a
 * system scope: one the file leaves out keeps its text, and none is removed.
 */
function scopesOnlyInRealm({
  state,
  file,
}: Pick<ImportSectionContext, 'state' | 'file'>): RealmOnlyItem[] {
  if (file.scopes === undefined) return [];
  return realmOnlyItems(
    state.scopes.filter((entry) => !isSystemScope(entry.scope)),
    file.scopes,
    (entry) => entry.scope
  );
}

function diffScopeSection(context: ImportSectionContext): ImportSectionDiff {
  const { state, file, prune } = context;
  if (file.scopes === undefined) return { changes: [] };
  const current = new Map(
    state.scopes.map((entry) => [entry.scope, storedScopeOf(entry)])
  );
  const wanted = new Map(
    file.scopes.map((entry) => [entry.scope, storedScopeOf(entry)])
  );
  const keys = [
    ...wanted.keys(),
    ...(prune ? scopesOnlyInRealm(context).map(({ key }) => key) : []),
  ].sort(byCodeUnit);
  const changes: ImportChangeDraft[] = [];
  for (const key of keys) {
    const before = current.get(key);
    const after = wanted.get(key);
    if (after !== undefined && before === undefined) {
      changes.push(
        securityChange({
          key,
          path: '',
          op: 'create',
          before: null,
          after,
          direction: 'loosening',
        })
      );
    } else if (after === undefined && before !== undefined) {
      changes.push(
        securityChange({
          key,
          path: '',
          op: 'delete',
          before,
          after: null,
          direction: 'loosening',
        })
      );
    } else if (after !== undefined && before !== undefined) {
      changes.push(...scopeUpdateDrafts(before, after));
    }
  }
  return { changes };
}

/**
 * The `scopes` value of a file that describes `state`: every scope of the
 * catalog, by value, but a system scope at the text QAuth ships.
 */
function exportScopes(state: ImportState): RealmFileScope[] {
  return state.scopes
    .map(storedScopeOf)
    .filter((entry) => !isShippedSystemScope(entry))
    .map((entry) => ({
      scope: entry.scope,
      text: { ...entry.text },
      sensitive: entry.sensitive,
      clients: entry.clients === ANY_CLIENT ? ANY_CLIENT : [...entry.clients],
    }));
}

/** The `scopes` section. */
export const SCOPES_SECTION = defineSection({
  name: 'scopes',
  schema: () => realmFileScopeSchema,
  naturalKey: 'scope',
  diff: diffScopeSection,
  onlyInRealm: scopesOnlyInRealm,
  export: exportScopes,
  // As the scope operations need them: every change of the catalog is a
  // security operation.
  permissionsFor: () => ['scopes.security'],
  environmentBound: () => [],
  withhold: ({ file }) => file.scopes?.map((entry) => structuredClone(entry)),
});
