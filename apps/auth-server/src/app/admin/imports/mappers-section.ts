import { isDeepStrictEqual } from 'node:util';

import {
  mapperKeyOf,
  type RealmFile,
  type RealmFileMapper,
  realmFileMapperSchema,
} from '@qauth-labs/realm-file';
import {
  checkTokenMapper,
  MAX_TOKEN_MAPPERS_PER_ATTACHMENT,
  type TokenMapperProblem,
} from '@qauth-labs/shared-claim-mappers';
import { isSystemScope } from '@qauth-labs/shared-validation';

import { clientsDeletedBy, roleClientsAfter } from './roles-section';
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
 * THE `mappers` SECTION OF AN IMPORT (ADR-020 §2 E, ADR-019 Decision 7,
 * issue #704): the realm's token mappers, matched by what each is attached
 * to and its name (`mapperKeyOf`: `client:<client_id>/<name>` or
 * `scope:<scope>/<name>`). Every change of it is a security change with the
 * effect `token-content`, as the mapper operations are: a mapper decides
 * what every token of its client, or every token its scope is granted to,
 * asserts.
 *
 * - A mapper the file lists and the realm does not hold is added, as
 *   `mappers.create` is.
 * - A mapper both hold whose definition differs is changed, its definition
 *   replaced whole, as `mappers.update` replaces it. Definitions are compared
 *   in the mapper language's canonical form, so a file that writes the
 *   same mapper with its members or its tokens in another order changes
 *   nothing.
 * - A mapper the realm holds and the file leaves out stays, unless the
 *   import prunes: then it is removed, as `mappers.delete` is. A file
 *   without a `mappers` section removes none.
 * - A file names a mapper by its attachment and its name, so a renamed or
 *   moved mapper is one mapper removed (when the import prunes) and another
 *   added. What a mapper is attached to never changes, as the admin API
 *   never moves one either.
 * - A mapper is attached to a client the operator manages, or one the
 *   file's `clients` section creates, or to a scope of the catalog, or one
 *   the file's `scopes` section adds. A client no realm file names (a
 *   developer's, a self-registered or CIMD client, the system client, a
 *   service account's) is outside the file, and so are its mappers: the
 *   export leaves them out, a file may not name one, and a pruning import
 *   never removes one. A client or a scope the import deletes takes its
 *   mappers with it: its deletion is the change, so its mappers are no
 *   change of their own, and the file may not list one.
 * - Every mapper the file lists passes the mapper language's check
 *   (`checkTokenMapper`) against the resources the realm registers and
 *   approves once the file is applied: those it keeps, less those the
 *   file's `resources` section removes or no longer approves, and those
 *   the section registers approved. An audience mapper for a resource the
 *   file registers is so planned with it; one for a resource the realm
 *   will not hold approved is refused, naming the entry. The format checked
 *   the rest of the language already: a reserved claim never reaches here.
 * - A client or a scope holds at most {@link MAX_TOKEN_MAPPERS_PER_ATTACHMENT}
 *   mappers once the file is applied, those the import keeps counted.
 *
 * A mapper's direction is never known here: what a claim, or an audience,
 * means is the relying party's, which may grant on it or refuse on it. So
 * every change counts as loosening. A mapper holds no value of the
 * environment the realm runs in: a promotion withholds none of it.
 */

/** Strings in UTF-16 code unit order. */
const byCodeUnit = (a: string, b: string): number =>
  a < b ? -1 : a > b ? 1 : 0;

/**
 * A registry that holds every resource: the canonical form of a stored
 * mapper does not depend on whether its resource is still registered.
 */
const ANY_RESOURCE: ReadonlySet<string> = new (class extends Set<string> {
  override has(): boolean {
    return true;
  }
})();

/**
 * A mapper's definition in the mapper language's canonical form (its
 * members in a fixed order, its tokens each once in order), or a copy of it
 * as it is when the language refuses it: a row an earlier release wrote may
 * fail today's check, and then compares unequal to any file's.
 */
export function canonicalDefinition(definition: unknown): unknown {
  const check = checkTokenMapper(definition, {
    registeredResources: ANY_RESOURCE,
  });
  return check.ok ? check.mapper : structuredClone(definition);
}

/**
 * A mapper as the plan compares it, and as a change shows it whole: the
 * member of its attachment, its name and its canonical definition.
 */
export function storedMapperOf(entry: RealmFileMapper): RealmFileMapper {
  return {
    ...(entry.client_id === undefined ? {} : { client_id: entry.client_id }),
    ...(entry.scope === undefined ? {} : { scope: entry.scope }),
    name: entry.name,
    definition: canonicalDefinition(
      entry.definition
    ) as RealmFileMapper['definition'],
  };
}

/** What a mapper is attached to, as a key of the counts and a sentence names it. */
const attachmentOf = (entry: RealmFileMapper): string =>
  entry.client_id === undefined
    ? `the scope ${entry.scope}`
    : `the client ${entry.client_id}`;

/**
 * The scopes of the catalog a pruning import removes: those the realm holds
 * and the file's `scopes` section leaves out, never a system scope. None
 * when the import does not prune or the file has no `scopes` section.
 */
export function scopesDeletedBy(
  state: ImportState,
  file: RealmFile,
  prune: boolean
): Set<string> {
  if (!prune || file.scopes === undefined) return new Set();
  const listed = new Set(file.scopes.map((entry) => entry.scope));
  return new Set(
    state.scopes
      .map((entry) => entry.scope)
      .filter((scope) => !listed.has(scope) && !isSystemScope(scope))
  );
}

/** The scopes of the catalog once the import's scopes are applied. */
export function scopesAfter(
  state: ImportState,
  file: RealmFile,
  prune: boolean
): Set<string> {
  const scopes = new Set([
    ...state.scopes.map((entry) => entry.scope),
    ...(file.scopes ?? []).map((entry) => entry.scope),
  ]);
  for (const scope of scopesDeletedBy(state, file, prune)) scopes.delete(scope);
  return scopes;
}

/**
 * The resource indicators the realm registers and approves once the
 * import's resources are applied: every one approved now, whoever
 * registered it, with the operator's as the file's `resources` section
 * leaves them. A resource it lists is approved when its status is (left
 * out, it is), and one it removes, when the import prunes, is not.
 */
export function approvedResourcesAfter(
  state: ImportState,
  file: RealmFile,
  prune: boolean
): Set<string> {
  const approved = new Set(state.approvedResources);
  if (file.resources === undefined) return approved;
  if (prune) {
    const listed = new Set(file.resources.map((entry) => entry.resource));
    for (const entry of state.resources) {
      if (!listed.has(entry.resource)) approved.delete(entry.resource);
    }
  }
  for (const entry of file.resources) {
    if ((entry.status ?? 'approved') === 'approved')
      approved.add(entry.resource);
    else approved.delete(entry.resource);
  }
  return approved;
}

/** A pointer into the file's `mappers` entry `index`. */
const pointerOf = (
  index: number,
  ...path: readonly (string | number)[]
): string =>
  [`/mappers/${index}`, ...path.map((part) => `/${String(part)}`)].join('');

/** Why the client of a file's mapper is refused, or `undefined` when the realm will hold it. */
function clientProblem(
  clientId: string,
  context: {
    readonly clients: ReadonlySet<string>;
    readonly deleted: ReadonlySet<string>;
    readonly unmanaged: ReadonlyMap<string, string>;
  }
): string | undefined {
  if (context.clients.has(clientId)) return undefined;
  if (context.deleted.has(clientId)) {
    return 'names a client the import deletes, which takes its mappers with it';
  }
  const unmanaged = context.unmanaged.get(clientId);
  if (unmanaged !== undefined) {
    return `names ${unmanaged}: a mapper in a realm file belongs to a client the operator manages, as a realm file names it`;
  }
  return 'names no client of the realm, and the file creates none of this client_id';
}

/** A problem of the mapper language as the plan says it, at the entry's member. */
function definitionIssue(
  index: number,
  problem: TokenMapperProblem
): ImportPlanIssue {
  return {
    pointer: pointerOf(index, 'definition', ...problem.path),
    message:
      problem.code === 'unregistered_resource'
        ? 'names a resource the realm does not register and approve once the import is applied: register it in the resources section, approved, or name another'
        : problem.message,
  };
}

/**
 * Every reason the file's mappers cannot be planned against `state`: an
 * attachment the realm will not hold, a definition the mapper language
 * refuses against the resources registered once the file is applied, and
 * a client or scope that would hold more mappers than one holds.
 */
function mapperIssues(
  state: ImportState,
  file: RealmFile,
  prune: boolean,
  kept: readonly RealmFileMapper[]
): ImportPlanIssue[] {
  const mappers = file.mappers ?? [];
  const clients = roleClientsAfter(state, file, prune);
  const deletedClients = clientsDeletedBy(state, file, prune);
  const scopes = scopesAfter(state, file, prune);
  const deletedScopes = scopesDeletedBy(state, file, prune);
  const registeredResources = approvedResourcesAfter(state, file, prune);
  const issues: ImportPlanIssue[] = [];
  mappers.forEach((entry, index) => {
    if (entry.client_id !== undefined) {
      const problem = clientProblem(entry.client_id, {
        clients,
        deleted: deletedClients,
        unmanaged: state.unmanagedClients,
      });
      if (problem !== undefined)
        issues.push({
          pointer: pointerOf(index, 'client_id'),
          message: problem,
        });
    } else if (entry.scope !== undefined && !scopes.has(entry.scope)) {
      issues.push({
        pointer: pointerOf(index, 'scope'),
        message: deletedScopes.has(entry.scope)
          ? 'names a scope the import removes from the catalog, which takes its mappers with it'
          : 'names no scope of the catalog, and the file adds none of this value',
      });
    }
    const check = checkTokenMapper(entry.definition, { registeredResources });
    if (!check.ok)
      issues.push(
        ...check.problems.map((problem) => definitionIssue(index, problem))
      );
  });

  // How many each client and scope holds once the file is applied: the
  // file's, and those the import keeps.
  const counts = new Map<string, { count: number; last?: number }>();
  for (const entry of kept) {
    const held = counts.get(attachmentOf(entry)) ?? { count: 0 };
    counts.set(attachmentOf(entry), { ...held, count: held.count + 1 });
  }
  mappers.forEach((entry, index) => {
    const held = counts.get(attachmentOf(entry)) ?? { count: 0 };
    counts.set(attachmentOf(entry), { count: held.count + 1, last: index });
  });
  for (const [attachment, { count, last }] of counts) {
    if (count <= MAX_TOKEN_MAPPERS_PER_ATTACHMENT || last === undefined)
      continue;
    issues.push({
      pointer: pointerOf(last),
      message: `${attachment} would hold ${count} mappers once the import is applied, more than the ${MAX_TOKEN_MAPPERS_PER_ATTACHMENT} one client or scope holds`,
    });
  }
  return issues;
}

/** A security change of the realm's mappers, as the mapper operations declare it. */
const securityChange = (
  draft: Pick<ImportChangeDraft, 'key' | 'path' | 'op' | 'before' | 'after'>
): ImportChangeDraft => ({
  ...draft,
  // What a claim means is the relying party's: never known here.
  direction: 'loosening',
  class: 'security',
  effects: ['token-content'],
  secret: false,
  environmentBound: false,
  needsSecret: false,
});

/**
 * The mappers of the realm that the file's `mappers` leaves out, but none of
 * a client or a scope its own section leaves out: such a one takes its
 * mappers with it.
 */
function mappersOnlyInRealm({
  state,
  file,
}: Pick<ImportSectionContext, 'state' | 'file'>): RealmOnlyItem[] {
  if (file.mappers === undefined) return [];
  const clients = clientsDeletedBy(state, file, true);
  const scopes = scopesDeletedBy(state, file, true);
  return realmOnlyItems(
    state.mappers.filter(
      ({ client_id: clientId, scope }) =>
        (clientId === undefined || !clients.has(clientId)) &&
        (scope === undefined || !scopes.has(scope))
    ),
    file.mappers,
    mapperKeyOf
  );
}

function diffMapperSection(context: ImportSectionContext): ImportSectionDiff {
  const { state, file, prune } = context;
  if (file.mappers === undefined) return { changes: [] };
  const current = new Map(
    state.mappers.map(
      (entry) => [mapperKeyOf(entry), storedMapperOf(entry)] as const
    )
  );
  const wanted = new Map(
    file.mappers.map(
      (entry) => [mapperKeyOf(entry), storedMapperOf(entry)] as const
    )
  );
  const kept = prune
    ? []
    : [...current]
        .filter(([key]) => !wanted.has(key))
        .map(([, entry]) => entry);
  const issues = mapperIssues(state, file, prune, kept);
  if (issues.length > 0) throw new ImportPlanError(issues);

  const keys = [
    ...wanted.keys(),
    // A client or a scope the import deletes takes its mappers: no change of
    // their own.
    ...(prune ? mappersOnlyInRealm(context).map(({ key }) => key) : []),
  ].sort(byCodeUnit);
  const changes: ImportChangeDraft[] = [];
  for (const key of keys) {
    const before = current.get(key);
    const after = wanted.get(key);
    if (after !== undefined && before === undefined) {
      changes.push(
        securityChange({ key, path: '', op: 'create', before: null, after })
      );
    } else if (after === undefined && before !== undefined) {
      changes.push(
        securityChange({ key, path: '', op: 'delete', before, after: null })
      );
    } else if (
      after !== undefined &&
      before !== undefined &&
      !isDeepStrictEqual(before.definition, after.definition)
    ) {
      changes.push(
        securityChange({
          key,
          path: 'definition',
          op: 'update',
          before: structuredClone(before.definition),
          after: structuredClone(after.definition),
        })
      );
    }
  }
  return { changes };
}

/** The `mappers` section. */
export const MAPPERS_SECTION = defineSection({
  name: 'mappers',
  schema: () => realmFileMapperSchema,
  naturalKey: 'name',
  diff: diffMapperSection,
  onlyInRealm: mappersOnlyInRealm,
  export: (state) => state.mappers.map((entry) => structuredClone(entry)),
  // As the mapper operations need them: every change of a mapper is a
  // security operation.
  permissionsFor: () => ['mappers.security'],
  environmentBound: () => [],
  withhold: ({ file }) => file.mappers?.map((entry) => structuredClone(entry)),
});
