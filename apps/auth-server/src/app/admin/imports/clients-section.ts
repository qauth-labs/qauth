import {
  type RealmFileClient,
  realmFileClientSchema,
  roleKeyOf,
} from '@qauth-labs/realm-file';
import {
  ADMIN_API_AUDIENCE,
  isAgentType,
  type SecurityEffect,
} from '@qauth-labs/shared-validation';

import { ADMIN_CLIENT_PERMISSION, holdsAdminScope } from '../clients/fields';
import {
  authenticatesWithSecret,
  changedEnvironmentBoundUris,
  clientFieldChanges,
  environmentBoundReasons,
  IMPORT_CLIENT_FIELDS,
  type ImportClientFieldName,
  isEnvironmentBoundClient,
  serviceAccountRolesOf,
  sortedSet,
  type StoredClient,
  storedClientOf,
  URI_LIST_MEMBERS,
} from './client-fields';
import { roleKeysAfter } from './roles-section';
import {
  defineSection,
  type EnvironmentBoundPath,
  type ImportChangeDraft,
  ImportPlanError,
  type ImportPlanIssue,
  type ImportSectionContext,
  type ImportSectionDiff,
  promotionPath,
  promotionPathSegments,
  type RealmOnlyItem,
  realmOnlyItems,
} from './section';

/**
 * THE `clients` SECTION OF AN IMPORT (ADR-019 Decision 11, issue #518): the
 * clients the operator manages, matched by `client_id`.
 *
 * - A client the file lists and the realm does not is created: a security
 *   change with the effect `token-content`, as `clients.create` is.
 * - A client both hold is compared field by field (`./client-fields.ts`):
 *   each changed field moves the way its entry says and needs what
 *   `clients.update` would need for it.
 * - A client the realm holds and the file leaves out stays, unless the
 *   import prunes: then it is deleted, a security change with the effect
 *   `token-content`, as `clients.delete` is. A file without a `clients`
 *   section says nothing about clients and deletes none.
 * - Creating or deleting a client that holds an admin scope also has the
 *   effect `administration`: it changes who can obtain admin tokens.
 * - A role a client holds as itself (`service_account_roles`, #1511) is given
 *   and taken as `clients.serviceAccountRoles.assign` and `.remove` do, with
 *   `roles.security`: it is a role of the realm once the import's roles are
 *   applied, and is added only to a client with the `client_credentials`
 *   grant, since no token of another carries it. One such a client held
 *   already stays.
 *
 * - The agent types a client may start (`spawn_allowlist`, ADR-014 §11, #1687)
 *   are taken only on an agent type, and each is an agent type once the import
 *   is applied: one of the file, or one of the realm that it leaves as it is,
 *   whoever manages that one ({@link spawnAllowlistIssues}).
 * - The most an agent may hold (`registered_rights`, ADR-014 §5, #1701) is
 *   taken only on an agent type too ({@link registeredRightsIssues}).
 * - The resources a client may report about (`event_audiences`, ADR-014 §7,
 *   #1678) are taken only on a client that proves who it is
 *   ({@link eventAudiencesIssues}).
 *
 * A file that names a client of the realm no realm file manages (one a
 * developer owns, one that registered itself, a CIMD client, the system
 * client, a service account's) cannot be planned: the import would take
 * that client over. Nor can one that would create a client under an id the
 * server keeps for such a client (the system client's, a CIMD `client_id`)
 * before the realm holds it: the server would take the operator's client
 * for that one.
 *
 * Its environment-bound values (#555), which a promotion withholds unless
 * selected, are those its changes mark: a client created or deleted whole
 * that describes the environment (an environment other than `production`, a
 * back-channel logout URI, a redirect URI that uses `http` or a loopback
 * host), path `/clients/<client_id>`; a changed `environment` or
 * back-channel logout URI, path `/clients/<client_id>/<member>`; and each
 * redirect URI of that kind a change adds or removes, path
 * `/clients/<client_id>/<member>/<uri>`, so the other URIs of the same change
 * are promoted.
 */

/** The member that lists the roles a client holds as itself. */
const SERVICE_ACCOUNT_ROLES: ImportClientFieldName = 'service_account_roles';

/**
 * What creating or deleting `client` needs: `clients.create`'s or
 * `clients.delete`'s declaration, and `administration` for a client that can
 * obtain admin tokens, by an admin scope or an audience that names the admin
 * API, as a change of either field has it.
 */
function wholeClientEffects(client: StoredClient): SecurityEffect[] {
  const effects: SecurityEffect[] = ['token-content'];
  const audience = Array.isArray(client.audience)
    ? (client.audience as string[])
    : [];
  if (
    holdsAdminScope({ scopes: client.scopes as string[] }) ||
    audience.includes(ADMIN_API_AUDIENCE)
  ) {
    effects.push('administration');
  }
  return effects;
}

/** Strings in UTF-16 code unit order. */
const byCodeUnit = (a: string, b: string): number =>
  a < b ? -1 : a > b ? 1 : 0;

/**
 * Why the roles the file's clients hold as themselves cannot be planned: one
 * the realm will not hold, and one given to a client no token of which would
 * carry it.
 */
function serviceAccountRoleIssues({
  state,
  file,
  prune,
}: ImportSectionContext): ImportPlanIssue[] {
  const roles = roleKeysAfter(state, file, prune);
  const held = new Map(
    state.clients.map((entry) => [
      entry.client_id,
      new Set((entry.service_account_roles ?? []).map(roleKeyOf)),
    ])
  );
  return (file.clients ?? []).flatMap((entry, index) =>
    (entry.service_account_roles ?? []).flatMap((role, roleIndex) => {
      const pointer = `/clients/${index}/service_account_roles/${roleIndex}`;
      if (!roles.has(roleKeyOf(role))) {
        return [
          {
            pointer,
            message:
              'names a role the realm will not hold: none of the realm the import keeps, and none the roles section creates',
          },
        ];
      }
      const added = held.get(entry.client_id)?.has(roleKeyOf(role)) !== true;
      return added && !entry.grant_types.includes('client_credentials')
        ? [
            {
              pointer,
              message:
                'gives a role to a client without the client_credentials grant, and no token of such a client carries one: add the grant, or leave the role out',
            },
          ]
        : [];
    })
  );
}

/** Whether an entry of the file is an agent type. */
const isAgentTypeEntry = (entry: RealmFileClient): boolean =>
  isAgentType({ isAgent: entry.is_agent, maxAgentMode: entry.max_agent_mode });

/** The agent types of a realm that holds `types`, once `entries` are written over it. */
export function agentTypesWith(
  types: Iterable<string>,
  entries: readonly RealmFileClient[]
): Set<string> {
  const after = new Set(types);
  for (const entry of entries) {
    if (isAgentTypeEntry(entry)) after.add(entry.client_id);
    else after.delete(entry.client_id);
  }
  return after;
}

/**
 * Why the agent types `entry`, the file's client at `index`, may start
 * (`spawn_allowlist`) cannot be stored, where `types` are the agent types it
 * may name: a list on a client that is no agent type, and each name that is
 * none (ADR-014 §11, #1687).
 *
 * It is a check of the import and not of the format: an admin operation can
 * take an agent type away from under a stored list, and an export of that
 * realm must still be a realm file.
 */
export function spawnAllowlistIssues(
  entry: RealmFileClient,
  index: number,
  types: ReadonlySet<string>
): ImportPlanIssue[] {
  const listed = entry.spawn_allowlist ?? [];
  const pointer = `/clients/${index}/spawn_allowlist`;
  if (listed.length > 0 && !isAgentTypeEntry(entry)) {
    return [
      {
        pointer,
        message:
          'lists agent types to start on a client that is no agent type: set is_agent and a max_agent_mode, or leave the list out',
      },
    ];
  }
  return listed.flatMap((clientId, place) =>
    types.has(clientId)
      ? []
      : [
          {
            pointer: `${pointer}/${place}`,
            message:
              'names no agent type (is_agent with a max_agent_mode): the realm holds none under this client_id once the file is applied',
          },
        ]
  );
}

/**
 * Why the `registered_rights` of `entry`, the file's client at `index`, cannot
 * be stored: it is no agent type, and no rule would hold it to them (#1701). A
 * check of the import for the reason {@link spawnAllowlistIssues} is.
 */
export function registeredRightsIssues(
  entry: RealmFileClient,
  index: number
): ImportPlanIssue[] {
  return Object.keys(entry.registered_rights ?? {}).length === 0 ||
    isAgentTypeEntry(entry)
    ? []
    : [
        {
          pointer: `/clients/${index}/registered_rights`,
          message:
            'registers rights for a client that is no agent type: set is_agent and a max_agent_mode, or leave them out',
        },
      ];
}

/**
 * Why the `event_audiences` of `entry`, the file's client at `index`, cannot be
 * stored: it is a public client, which proves nothing by its `client_id`, so
 * nothing it says of an agent is taken (#1678). A check of the import for the
 * reason {@link spawnAllowlistIssues} is: an admin can make a client public from
 * under its list.
 */
export function eventAudiencesIssues(
  entry: RealmFileClient,
  index: number
): ImportPlanIssue[] {
  return (entry.event_audiences ?? []).length === 0 ||
    entry.token_endpoint_auth_method !== 'none'
    ? []
    : [
        {
          pointer: `/clients/${index}/event_audiences`,
          message:
            'lets a public client report what an agent did: set a token_endpoint_auth_method other than none, or leave the list out',
        },
      ];
}

/** The clients the operator manages that the file's `clients` leaves out. */
function clientsOnlyInRealm({
  state,
  file,
}: Pick<ImportSectionContext, 'state' | 'file'>): RealmOnlyItem[] {
  if (file.clients === undefined) return [];
  return realmOnlyItems(
    state.clients,
    file.clients,
    (entry) => entry.client_id,
    (entry) => isEnvironmentBoundClient(storedClientOf(entry))
  );
}

function diffClientSection(context: ImportSectionContext): ImportSectionDiff {
  const { state, file, prune } = context;
  if (file.clients === undefined) return { changes: [] };
  const managed = new Set(state.clients.map((entry) => entry.client_id));
  const issues: ImportPlanIssue[] = [];
  file.clients.forEach((entry, index) => {
    const pointer = `/clients/${index}/client_id`;
    const why = state.unmanagedClients.get(entry.client_id);
    if (why !== undefined) {
      issues.push({
        pointer,
        message: `names a client of the realm that no realm file manages (${why}): an import never takes it over`,
      });
      return;
    }
    if (managed.has(entry.client_id)) return;
    const reserved = state.reservedClientId(entry.client_id);
    if (reserved !== undefined) {
      issues.push({
        pointer,
        message: `is kept for a client no realm file manages (${reserved}): an import never creates one under it`,
      });
    }
  });
  issues.push(...serviceAccountRoleIssues(context));
  const agentTypes = agentTypesWith(state.agentTypes, file.clients);
  if (prune)
    for (const { key } of clientsOnlyInRealm(context)) agentTypes.delete(key);
  file.clients.forEach((entry, index) =>
    issues.push(
      ...spawnAllowlistIssues(entry, index, agentTypes),
      ...registeredRightsIssues(entry, index),
      ...eventAudiencesIssues(entry, index)
    )
  );
  if (issues.length > 0) throw new ImportPlanError(issues);

  const current = new Map(
    state.clients.map(
      (entry) => [entry.client_id, storedClientOf(entry)] as const
    )
  );
  const wanted = new Map(
    file.clients.map((entry) => [entry.client_id, storedClientOf(entry)])
  );
  const keys = [
    ...wanted.keys(),
    ...(prune ? clientsOnlyInRealm(context).map(({ key }) => key) : []),
  ].sort(byCodeUnit);
  const changes: ImportChangeDraft[] = [];
  for (const key of keys) {
    const before = current.get(key);
    const after = wanted.get(key);
    if (after !== undefined && before === undefined) {
      const effects = wholeClientEffects(after);
      changes.push({
        key,
        path: '',
        op: 'create',
        before: null,
        after,
        direction: 'loosening',
        class: 'security',
        effects,
        secret: false,
        environmentBound: isEnvironmentBoundClient(after),
        // A client that authenticates with a secret gets one on the realm.
        needsSecret: authenticatesWithSecret(after),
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
        effects: wholeClientEffects(before),
        secret: false,
        environmentBound: isEnvironmentBoundClient(before),
        needsSecret: false,
      });
    } else if (after !== undefined && before !== undefined) {
      changes.push(...clientUpdateDrafts(key, before, after));
    }
  }
  return { changes };
}

/**
 * The changes of the client `key` that both the realm and the file hold,
 * from `before` to `after`: one per changed member, in table order, each
 * classified as the single operation it equals. The plan lists them; the
 * apply makes them again from the client it locked, so a client that moved
 * since the plan, even in a member the plan does not change, is not written
 * under a classification it no longer has.
 */
export function clientUpdateDrafts(
  key: string,
  before: StoredClient,
  after: StoredClient
): ImportChangeDraft[] {
  return clientFieldChanges(before, after).map((change) => {
    const security = change.classification.class === 'security';
    return {
      key,
      path: change.name,
      op: 'update',
      before: change.before,
      after: change.after,
      direction: change.direction,
      class: security ? 'security' : 'write',
      effects: security ? [...change.classification.effects] : [],
      secret: false,
      environmentBound: change.environmentBound,
      needsSecret:
        change.name === 'token_endpoint_auth_method' &&
        authenticatesWithSecret(after) &&
        !authenticatesWithSecret(before),
    };
  });
}

/** A sentence from the phrases of `reasons`, joined. */
const reasonOf = (subject: string, reasons: readonly string[]): string =>
  `${subject}: ${reasons.join('; ')}`;

/**
 * The client changes a promotion withholds unless selected: each change the
 * plan marks environment-bound, a change of a list of redirect URIs split
 * into the URIs of that kind it adds or removes.
 */
function environmentBoundClients(
  context: ImportSectionContext
): EnvironmentBoundPath[] {
  const paths: EnvironmentBoundPath[] = [];
  for (const change of diffClientSection(context).changes) {
    if (!change.environmentBound || change.key === null) continue;
    const key = change.key;
    if (change.op !== 'update') {
      const client = (
        change.op === 'create' ? change.after : change.before
      ) as StoredClient;
      const subject =
        change.op === 'create'
          ? `creates the client ${key}, which describes the environment it runs in`
          : `deletes the client ${key}, which describes the environment it runs in`;
      paths.push({
        path: promotionPath('clients', key),
        reason: reasonOf(subject, environmentBoundReasons(client)),
      });
    } else if ((URI_LIST_MEMBERS as readonly string[]).includes(change.path)) {
      for (const uri of changedEnvironmentBoundUris(
        change.before,
        change.after
      )) {
        const adds = Array.isArray(change.after) && change.after.includes(uri);
        paths.push({
          path: promotionPath('clients', key, change.path, uri),
          reason: `${adds ? 'adds' : 'removes'} a URI of the client ${key}'s ${change.path} that uses http or a loopback host`,
        });
      }
    } else {
      paths.push({
        path: promotionPath('clients', key, change.path),
        reason: `the client ${key}'s ${change.path} describes the environment it runs in`,
      });
    }
  }
  return paths;
}

/**
 * The file's clients with each withheld path under `/clients` as the realm
 * holds it:
 *
 * - a whole client the realm lacks is left out, and one only the realm holds
 *   is kept, so a pruning import does not delete it;
 * - a member takes the realm's value, or the format's default for a client
 *   the realm lacks;
 * - a URI of a list is in the list exactly when the realm's client has it.
 *
 * A path that names no client of the file or the realm, no member, or the
 * `client_id`, changes nothing.
 */
function withheldClients(
  { state, file }: ImportSectionContext,
  withheld: ReadonlySet<string>
): RealmFileClient[] | undefined {
  if (file.clients === undefined) return undefined;
  const entries = new Map<string, Record<string, unknown>>(
    file.clients.map((entry) => [
      entry.client_id,
      structuredClone(entry) as Record<string, unknown>,
    ])
  );
  const held = new Map(
    state.clients.map((entry) => [entry.client_id, entry] as const)
  );
  for (const path of withheld) {
    const segments = promotionPathSegments(path);
    if (
      segments === undefined ||
      segments[0] !== 'clients' ||
      segments.length < 2
    )
      continue;
    const [, key, member, value, ...rest] = segments;
    if (key === undefined || rest.length > 0) continue;
    const realm = held.get(key) as Record<string, unknown> | undefined;
    if (member === undefined) {
      if (realm === undefined) entries.delete(key);
      else entries.set(key, structuredClone(realm));
      continue;
    }
    const entry = entries.get(key);
    if (
      entry === undefined ||
      member === 'client_id' ||
      !Object.hasOwn(IMPORT_CLIENT_FIELDS, member)
    ) {
      continue;
    }
    if (value === undefined) {
      if (realm !== undefined && Object.hasOwn(realm, member)) {
        entry[member] = structuredClone(realm[member]);
      } else {
        delete entry[member];
      }
      continue;
    }
    if (!(URI_LIST_MEMBERS as readonly string[]).includes(member)) continue;
    const list = Array.isArray(entry[member])
      ? (entry[member] as string[])
      : [];
    const realmList = realm?.[member];
    const realmHasIt = Array.isArray(realmList) && realmList.includes(value);
    // In the plan's order, so an item of the list has one place in both.
    entry[member] = realmHasIt
      ? sortedSet([...list, value])
      : list.filter((uri) => uri !== value);
  }
  return [...entries.values()] as unknown as RealmFileClient[];
}

/** The `clients` section. */
export const CLIENTS_SECTION = defineSection({
  name: 'clients',
  schema: () => realmFileClientSchema,
  naturalKey: 'client_id',
  diff: diffClientSection,
  onlyInRealm: clientsOnlyInRealm,
  // Every client the operator manages, as the state lists it: through the
  // format's schema already, and never with a secret (`./state.ts`).
  export: (state) => state.clients.map((entry) => structuredClone(entry)),
  // As the client operations need them: `clients.security` for a security
  // change, `clients.write` for any other (`classificationOfClientField`);
  // the authority over admins too for a change of a client that obtains admin
  // tokens (`classificationOfClientChange`);
  // and `roles.security` to give or take a role a client holds as itself.
  permissionsFor: (change) => {
    if (change.path === SERVICE_ACCOUNT_ROLES) return ['roles.security'];
    if (change.class !== 'security') return ['clients.write'];
    if (change.op === 'update' && change.effects.includes('administration')) {
      return ['clients.security', ADMIN_CLIENT_PERMISSION];
    }
    return change.op === 'create' &&
      serviceAccountRolesOf(change.after as StoredClient).length > 0
      ? ['clients.security', 'roles.security']
      : ['clients.security'];
  },
  environmentBound: environmentBoundClients,
  withhold: withheldClients,
});
