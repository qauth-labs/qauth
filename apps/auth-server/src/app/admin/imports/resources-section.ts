import { isDeepStrictEqual } from 'node:util';

import {
  type RealmFile,
  type RealmFileResource,
  realmFileResourceSchema,
} from '@qauth-labs/realm-file';
import {
  ANY_CLIENT,
  isLoopbackHost,
  type ProtectedResourceStatus,
} from '@qauth-labs/shared-validation';

import type { ChangeDirection } from '../change-preview';
import {
  clientsDirection,
  scopesDirection,
  statusDirection,
} from '../resource-servers/directions';
import {
  defineSection,
  type EnvironmentBoundPath,
  type ImportChangeDraft,
  ImportPlanError,
  type ImportPlanIssue,
  type ImportSectionContext,
  type ImportSectionDiff,
  type ImportState,
  promotionPath,
  promotionPathSegments,
  type RealmOnlyItem,
  realmOnlyItems,
} from './section';

/**
 * THE `resources` SECTION OF AN IMPORT (issues #1087, #605): the protected
 * resources the operator registers in the realm, matched by their resource
 * indicator (RFC 8707). Every change of it is a security change with the
 * effect `token-content`, as the resource server operations are: a
 * registration decides which client gets a scope for the resource, and its
 * consent texts are what a user consents to.
 *
 * - A resource the file lists and the realm does not register is
 *   registered, as `resourceServers.create` is: approved, since the import
 *   is.
 * - A resource both hold is compared member by member: its `scopes` (each
 *   with its consent texts and sensitive flag, replaced whole), its
 *   `clients` (`any_client` or the listed `client_id`s, a set) and its
 *   `access_token_signing_alg` (left out, the realm's own algorithm), its
 *   `name` (left out, none) and its `status` (#605; left out, `approved`,
 *   the only status in force), as `resourceServers.update` changes them.
 *   A change of the name is a write: it decides nothing about a token.
 * - A resource the realm registers and the file leaves out stays, unless
 *   the import prunes: then its registration is removed, as
 *   `resourceServers.delete` is. A file without a `resources` section
 *   removes none.
 * - A resource server a developer registered through the developer API
 *   (#605) is not the operator's: no realm file describes it, since a file
 *   never names an account. An export leaves it out, a file that lists its
 *   indicator is refused, and a pruning import never removes it.
 *
 * A resource whose indicator uses plain http or names a loopback host
 * describes the environment it was registered in: a promotion withholds its
 * registration or its removal unless the admin selects it.
 */

/** Strings in UTF-16 code unit order. */
const byCodeUnit = (a: string, b: string): number =>
  a < b ? -1 : a > b ? 1 : 0;

/** A scope of a resource as the plan compares it: every member, each default filled. */
export interface StoredResourceScope {
  readonly scope: string;
  readonly text: Readonly<Record<string, string>>;
  readonly sensitive: boolean;
}

/** A resource as the plan compares it: every member, each default filled, lists sorted. */
export interface StoredResource {
  readonly resource: string;
  readonly scopes: readonly StoredResourceScope[];
  readonly clients: typeof ANY_CLIENT | readonly string[];
  readonly access_token_signing_alg: string | null;
  readonly name: string | null;
  readonly status: ProtectedResourceStatus;
}

/** The members of a resource a change names by its path, in the plan's order. */
export const RESOURCE_CHANGE_MEMBERS = Object.freeze([
  'scopes',
  'clients',
  'access_token_signing_alg',
  'name',
  'status',
] as const);

export type ResourceChangeMember = (typeof RESOURCE_CHANGE_MEMBERS)[number];

/** A resource of a file or of the state, as the plan compares it. */
export function storedResourceOf(entry: RealmFileResource): StoredResource {
  return {
    resource: entry.resource,
    scopes: entry.scopes
      .map((scope) => ({
        scope: scope.scope,
        text: Object.fromEntries(
          Object.entries(scope.text).sort(([a], [b]) => byCodeUnit(a, b))
        ),
        sensitive: scope.sensitive === true,
      }))
      .sort((a, b) => byCodeUnit(a.scope, b.scope)),
    clients:
      entry.clients === ANY_CLIENT
        ? ANY_CLIENT
        : [...new Set(entry.clients)].sort(byCodeUnit),
    access_token_signing_alg: entry.access_token_signing_alg ?? null,
    name: entry.name ?? null,
    status: entry.status ?? 'approved',
  };
}

/**
 * A stored resource as a file lists it: `access_token_signing_alg` left out
 * for the realm's own, `name` for none and `status` for `approved`.
 */
export function realmFileResourceOf(stored: StoredResource): RealmFileResource {
  return {
    resource: stored.resource,
    scopes: stored.scopes.map((scope) => ({
      scope: scope.scope,
      text: { ...scope.text },
      sensitive: scope.sensitive,
    })),
    clients: stored.clients === ANY_CLIENT ? ANY_CLIENT : [...stored.clients],
    ...(stored.access_token_signing_alg === null
      ? {}
      : {
          access_token_signing_alg:
            stored.access_token_signing_alg as RealmFileResource['access_token_signing_alg'],
        }),
    ...(stored.name === null ? {} : { name: stored.name }),
    ...(stored.status === 'approved' ? {} : { status: stored.status }),
  } as RealmFileResource;
}

/** Which way a change of a member of a resource moves. */
function directionOf(
  member: ResourceChangeMember,
  before: StoredResource,
  after: StoredResource
): ChangeDirection {
  if (member === 'scopes')
    return scopesDirection([...before.scopes], [...after.scopes]);
  if (member === 'clients') {
    return clientsDirection(
      before.clients === ANY_CLIENT ? ANY_CLIENT : [...before.clients],
      after.clients === ANY_CLIENT ? ANY_CLIENT : [...after.clients]
    );
  }
  // #605: approving one lets tokens name it; taking it out of force stops them.
  if (member === 'status') return statusDirection(before.status, after.status);
  // How the resource's tokens are signed, or what it is called: not who
  // gets one or what it grants.
  return 'neutral';
}

/**
 * Whether `resource` describes the environment it was registered in: its
 * indicator uses plain http, or names a loopback host.
 */
export function isEnvironmentBoundResource(resource: string): boolean {
  let url: URL;
  try {
    url = new URL(resource);
  } catch {
    return false;
  }
  return url.protocol !== 'https:' || isLoopbackHost(url.hostname);
}

/** A security change of a registration, with the effect the resource server operations declare. */
const securityChange = (
  draft: Pick<
    ImportChangeDraft,
    'key' | 'path' | 'op' | 'before' | 'after' | 'direction'
  >,
  environmentBound: boolean
): ImportChangeDraft => ({
  ...draft,
  class: 'security',
  effects: ['token-content'],
  secret: false,
  environmentBound,
  needsSecret: false,
});

/**
 * The changes of one resource both hold, member by member, in
 * {@link RESOURCE_CHANGE_MEMBERS}' order.
 */
export function resourceUpdateDrafts(
  before: StoredResource,
  after: StoredResource
): ImportChangeDraft[] {
  return RESOURCE_CHANGE_MEMBERS.filter(
    (member) => !isDeepStrictEqual(before[member], after[member])
  ).map((member) => {
    const draft = securityChange(
      {
        key: before.resource,
        path: member,
        op: 'update',
        before: before[member],
        after: after[member],
        direction: directionOf(member, before, after),
      },
      false
    );
    // A name is what the consoles show: it decides nothing about a token.
    return member === 'name'
      ? { ...draft, class: 'write' as const, effects: [] }
      : draft;
  });
}

/** Refuse a file that lists the indicator of a resource server no realm file describes. */
function assertManaged(state: ImportState, file: RealmFile): void {
  const issues: ImportPlanIssue[] = [];
  file.resources?.forEach((entry, index) => {
    const why = state.unmanagedResources.get(entry.resource);
    if (why === undefined) return;
    issues.push({
      pointer: `/resources/${index}/resource`,
      message: `names a resource server of the realm that no realm file describes (${why}): an import never takes it over`,
    });
  });
  if (issues.length > 0) throw new ImportPlanError(issues);
}

/** The resources the operator registers that the file's `resources` leaves out. */
function resourcesOnlyInRealm({
  state,
  file,
}: Pick<ImportSectionContext, 'state' | 'file'>): RealmOnlyItem[] {
  if (file.resources === undefined) return [];
  return realmOnlyItems(
    state.resources,
    file.resources,
    (entry) => entry.resource,
    (entry) => isEnvironmentBoundResource(entry.resource)
  );
}

function diffResourceSection(context: ImportSectionContext): ImportSectionDiff {
  const { state, file, prune } = context;
  if (file.resources === undefined) return { changes: [] };
  assertManaged(state, file);
  const current = new Map(
    state.resources.map(
      (entry) => [entry.resource, storedResourceOf(entry)] as const
    )
  );
  const wanted = new Map(
    file.resources.map(
      (entry) => [entry.resource, storedResourceOf(entry)] as const
    )
  );
  const keys = [
    ...wanted.keys(),
    ...(prune ? resourcesOnlyInRealm(context).map(({ key }) => key) : []),
  ].sort(byCodeUnit);
  const changes: ImportChangeDraft[] = [];
  for (const key of keys) {
    const before = current.get(key);
    const after = wanted.get(key);
    if (after !== undefined && before === undefined) {
      changes.push(
        securityChange(
          {
            key,
            path: '',
            op: 'create',
            before: null,
            after,
            direction: 'loosening',
          },
          isEnvironmentBoundResource(key)
        )
      );
    } else if (after === undefined && before !== undefined) {
      // Removing a registration lifts the binding of its scopes to it: a
      // client may then be given one of them for any audience.
      changes.push(
        securityChange(
          {
            key,
            path: '',
            op: 'delete',
            before,
            after: null,
            direction: 'loosening',
          },
          isEnvironmentBoundResource(key)
        )
      );
    } else if (after !== undefined && before !== undefined) {
      changes.push(...resourceUpdateDrafts(before, after));
    }
  }
  return { changes };
}

/**
 * The registrations a promotion withholds unless selected: each one the
 * plan would register or remove whose indicator describes the environment.
 */
function environmentBoundResources(
  context: ImportSectionContext
): EnvironmentBoundPath[] {
  return diffResourceSection(context)
    .changes.filter((change) => change.environmentBound && change.key !== null)
    .map((change) => ({
      path: promotionPath('resources', change.key as string),
      reason: `${change.op === 'create' ? 'registers' : 'removes'} the resource ${change.key}, whose indicator uses http or a loopback host`,
    }));
}

/**
 * The file's resources with each withheld path under `/resources` as the
 * realm holds it: a resource the realm lacks is left out, and one only the
 * realm holds is kept, so a pruning import does not remove it. A path that
 * names no resource, or a member of one, changes nothing.
 */
function withheldResources(
  { state, file }: ImportSectionContext,
  withheld: ReadonlySet<string>
): RealmFileResource[] | undefined {
  if (file.resources === undefined) return undefined;
  const entries = new Map(
    file.resources.map(
      (entry) => [entry.resource, structuredClone(entry)] as const
    )
  );
  const held = new Map(
    state.resources.map((entry) => [entry.resource, entry] as const)
  );
  for (const path of withheld) {
    const segments = promotionPathSegments(path);
    if (
      segments === undefined ||
      segments[0] !== 'resources' ||
      segments.length !== 2
    )
      continue;
    const [, key] = segments;
    if (key === undefined) continue;
    const realm = held.get(key);
    if (realm === undefined) entries.delete(key);
    else entries.set(key, structuredClone(realm));
  }
  return [...entries.values()];
}

/**
 * The `resources` value of a file that describes `state`: every resource
 * the operator registers, by indicator, and none a developer registered.
 */
function exportResources(state: ImportState): RealmFileResource[] {
  return state.resources
    .map((entry) => realmFileResourceOf(storedResourceOf(entry)))
    .sort((a, b) => byCodeUnit(a.resource, b.resource));
}

/** The `resources` section. */
export const RESOURCES_SECTION = defineSection({
  name: 'resources',
  schema: () => realmFileResourceSchema,
  naturalKey: 'resource',
  diff: diffResourceSection,
  onlyInRealm: resourcesOnlyInRealm,
  export: exportResources,
  // As the resource server operations need them: every change of a
  // registration is a security operation.
  permissionsFor: () => ['resourceServers.security'],
  environmentBound: environmentBoundResources,
  withhold: withheldResources,
});
