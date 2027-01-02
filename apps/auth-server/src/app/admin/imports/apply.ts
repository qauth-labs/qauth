import { randomBytes } from 'node:crypto';
import { isDeepStrictEqual } from 'node:util';

import type { RealmPolicyChange } from '@qauth-labs/fastify-plugin-realm-policy';
import {
  mapperKeyOf,
  realmFileResourceSchema,
  roleKeyOf,
} from '@qauth-labs/realm-file';
import { UniqueConstraintError } from '@qauth-labs/shared-errors';
import type { AgentRights } from '@qauth-labs/shared-validation';
import type { FastifyInstance } from 'fastify';

import type { ClientCheckContext } from '../clients/operations';
import {
  assertNoCredentials,
  changesByKey,
  comparableChanges,
} from './apply-changes';
import {
  applyIdentityProviders,
  type ImportUnlinkEvent,
  lockProviderTrust,
  type ProviderApplyContext,
} from './apply-identity-providers';
import { adminMembersOf, changedClientProblems } from './client-checks';
import {
  authenticatesWithSecret,
  IMPORT_CLIENT_FIELDS,
  type ImportClientFieldName,
  serviceAccountRolesOf,
  signInPolicyOfEntry,
  type StoredClient,
  storedClientOf,
  type StoredServiceAccountRole,
  storedServiceAccountRoles,
} from './client-fields';
import { clientUpdateDrafts } from './clients-section';
import { ImportApplyError, PlanChangedError } from './errors';
import {
  GROUP_CHANGE_MEMBERS,
  type GroupChangeMember,
  groupRoleKeys,
  groupUpdateDrafts,
  type StoredGroup,
  storedGroupOf,
  type StoredGroupRole,
} from './groups-section';
import { canonicalDefinition } from './mappers-section';
import { type ImportChange, type ImportPlan, maskUrlCredentials } from './plan';
import {
  realmFileResourceOf as realmFileResourceOfStored,
  RESOURCE_CHANGE_MEMBERS,
  type ResourceChangeMember,
  type StoredResource,
  storedResourceOf,
} from './resources-section';
import { type StoredRole, storedRoleKey, storedRoleOf } from './roles-section';
import {
  SCOPE_CHANGE_MEMBERS,
  type ScopeChangeMember,
  type StoredScope,
  storedScopeOf,
} from './scopes-section';
import {
  normalizedClientOf,
  realmFileGroupOf,
  realmFileResourceOf,
  realmFileRoleOf,
  realmFileScopeOf,
  roleReferencesOf,
} from './state';

/**
 * APPLYING AN IMPORT PLAN (ADR-019 Decision 11, issue #531): the writes a
 * plan (`./plan.ts`) describes, in the caller's transaction, all of them or
 * none. {@link applyPlan} holds no HTTP code: the admin API's apply
 * (`./routes.ts`) runs it in its handler's transaction, after the request was
 * authorized change by change and, for a security plan, approved; a host
 * tool such as the seed script (#533) runs it in a transaction of its own.
 * Authorization is the caller's: this function checks only that the realm
 * still holds what the plan was made against.
 *
 * - **Policies first**, through the policy store (`policyStore.update`), as
 *   one merge patch of the changed fields, conditional on the plan's base
 *   `policies_version`. The store's guard checks that the change it is
 *   about to store is exactly the plan's: the same fields, to the same
 *   values. A secret is never set: a plan that would is refused.
 * - **Then clients**, in the plan's order. Each client the plan changes or
 *   deletes is locked (`FOR NO KEY UPDATE`) and read again; when it no longer
 *   holds the values the plan replaces, nothing is applied. Those that lose
 *   nodes of Authority Trees (#1725) are locked together before the first step,
 *   with their token locks. A created client
 *   is written whole, as the realm file gives it, for no developer and
 *   provisioned by the operator; one that authenticates with a client secret
 *   gets a new one, which is answered once ({@link AppliedImport}) and never
 *   stored, logged or audited: only its Argon2id hash is stored. Every
 *   written client is read back as a realm file would list it, and must be
 *   what the plan says, so a second import of the same file plans nothing.
 * - **Then the resources the operator registers** (#1087), in the plan's
 *   order. Each one the plan changes or removes is locked and read again,
 *   and must still be the operator's and hold what the plan replaces. Its
 *   name and status are the file's (#605): one the file states none of is
 *   approved, as the admin API's are. A resource server a developer
 *   registered is never written.
 * - **Then the scope catalog** (#702), in the plan's order. Each scope the
 *   plan changes or removes is locked and read again, and must still hold
 *   what the plan replaces. A system scope's text alone is written, and a
 *   system scope is never removed.
 * - **Then roles, then groups** (#1324), in the plan's order. Each role or
 *   group the plan changes or deletes is locked and read again, and must
 *   still hold what the plan replaces. A role is created for its client,
 *   which the clients step may just have created; a group carries roles by
 *   their key, which the roles step may just have created. Deleting a role
 *   or a group deletes its assignments and memberships with it. After the
 *   roles, each client the plan gives or takes a role it holds as itself
 *   (#1511) gets its own: the clients step held it against the plan under
 *   the client's lock, which every assignment of one takes.
 * - **Then the token mappers** (#704): those the plan removes first, then
 *   those it changes, then those it adds, so a client or a scope at its
 *   limit takes a mapper in place of one removed. Each is attached to its
 *   client or scope by its natural key, which the steps before may just
 *   have created, and is checked again by the repository against the
 *   resources registered in this transaction, the resources step's
 *   included. A mapper the plan changes or removes must still hold what
 *   the plan replaces, and is written at the version read: one that moved
 *   meanwhile is not written. A client or a scope the plan deleted took its
 *   mappers with it.
 * - **Then the identity providers** (#714), each with its mappers
 *   (`./apply-identity-providers.ts`). What a provider trusts is locked
 *   before the first step.
 * - **Events.** Each client created, changed or deleted gets the event the
 *   client operations of the admin API record, in the transaction; removing
 *   a client's first-party profile revokes its refresh tokens, as there. Each
 *   account a deleted identity provider unlinks gets its own. A role, group,
 *   scope, mapper or identity provider change has no event of its own: the
 *   import's admin audit row names it, as it names every change.
 *
 * A failure anywhere throws, and the caller's transaction rolls back every
 * earlier write: {@link PlanChangedError} when the realm moved since the plan
 * was made, {@link ImportApplyError} when the plan cannot be applied as it
 * stands, and the policy store's own errors (a merged document its rules
 * refuse, such as a mail transport without its secret).
 */

export { ImportApplyError, PlanChangedError } from './errors';

/**
 * The transaction the writes run in: a database transaction, which the
 * events and the admin audit row of the change take too.
 */
export type ImportTransaction = Parameters<
  FastifyInstance['repositories']['adminAuditLog']['appendAdminAudit']
>[0];

/**
 * Who applies the import, as the events name it: an admin's account or a
 * service account's client through the admin API, or the operating-system
 * user who runs the seed script on the host (`operator_cli`, #533).
 */
export interface ImportActor {
  readonly type: 'user' | 'client' | 'operator_cli';
  readonly id: string;
}

/** The event of a client the import changed, as the client operations record it. */
export type ImportClientEvent =
  | {
      readonly type: 'urn:qauth:event:client.created:v1-rc.0';
      readonly clientId: string;
      readonly data: {
        readonly registration: 'admin_api';
        readonly isPublic: boolean;
        readonly isAgent: boolean;
        readonly grantTypes: string[];
        readonly scopes: string[];
        readonly authMethod: string;
      };
    }
  | {
      readonly type: 'urn:qauth:event:client.updated:v1-rc.0';
      readonly clientId: string;
      readonly data: { readonly fields: string[] };
    }
  | {
      readonly type: 'urn:qauth:event:client.deleted:v1-rc.0';
      readonly clientId: string;
      readonly data: Record<string, never>;
    }
  | {
      readonly type: 'urn:qauth:event:client.first_party_changed:v1-rc.0';
      readonly clientId: string;
      readonly data: {
        readonly from: string | null;
        readonly to: string | null;
        readonly flows?: string[];
        readonly pkceRequired?: boolean;
        readonly writtenReason?: string;
        readonly revokedTokenCount: number;
      };
    }
  | {
      readonly type: 'urn:qauth:event:client.verified_domain_changed:v1-rc.0';
      readonly clientId: string;
      readonly data: {
        readonly from: string | null;
        readonly to: string | null;
      };
    };

/** An event the import records. */
export type ImportEvent = ImportClientEvent | ImportUnlinkEvent;

/** What {@link applyPlan} writes with. */
export interface ApplyPlanDependencies {
  readonly repositories: Pick<
    FastifyInstance['repositories'],
    | 'oauthClients'
    | 'refreshTokens'
    | 'realmScopes'
    | 'roles'
    | 'groups'
    | 'protectedResources'
    | 'tokenMappers'
    | 'realmUpstreamProviders'
    | 'upstreamProviderMappers'
    | 'upstreamProviderIcons'
  >;
  readonly policyStore: Pick<FastifyInstance['policyStore'], 'update'>;
  /** The names of the realm's profile fields, read in `tx`: what a provider's mapper writes to. */
  profileFields(
    tx: ImportTransaction,
    realmId: string
  ): Promise<ReadonlySet<string>>;
  /** The stored hash of a client secret: Argon2id, as the server verifies it. */
  hashSecret(secret: string): Promise<string>;
  /** Record `event` in `tx`, as `actor`'s. */
  emit(
    tx: ImportTransaction,
    event: ImportEvent,
    actor: ImportActor
  ): Promise<void>;
  /**
   * The context of the checks `clients.update` makes, which each changed
   * client passes again as it will be stored, read under its lock: the admin
   * API's apply gives it (ADR-019 Decision 11). A host tool, which those
   * checks do not bind, gives none.
   */
  readonly clientChecks?: ClientCheckContext;
}

/** A client secret the import generated: answered once, never stored. */
export interface CreatedClientSecret {
  /** The row id of the client it was made for. */
  readonly id: string;
  /** The `client_id` of the client it was made for. */
  readonly clientId: string;
  readonly clientSecret: string;
}

/** What applying a plan made that only its caller gets. */
export interface AppliedImport {
  /** The secret of each client created that authenticates with one, in the plan's order. */
  readonly createdClientSecrets: readonly CreatedClientSecret[];
}

/** A JSON value's members that would reach an object's prototype. */
const UNSAFE_SEGMENTS: ReadonlySet<string> = new Set([
  '__proto__',
  'constructor',
  'prototype',
]);

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value);

/** The merge patch of the policies a plan's policy changes make. */
function policyPatchOf(
  changes: readonly ImportChange[]
): Record<string, unknown> {
  const patch: Record<string, unknown> = {};
  for (const change of changes) {
    const segments = change.path.split('.');
    const last = segments.at(-1);
    if (
      last === undefined ||
      segments.some((segment) => segment === '' || UNSAFE_SEGMENTS.has(segment))
    ) {
      throw new ImportApplyError(
        `The policy change at ${change.path} names no policy field`
      );
    }
    let node = patch;
    for (const segment of segments.slice(0, -1)) {
      const next = node[segment];
      if (next === undefined) {
        const created: Record<string, unknown> = {};
        node[segment] = created;
        node = created;
      } else if (isRecord(next)) {
        node = next;
      } else {
        throw new ImportApplyError(
          `The policy changes at ${change.path} overlap`
        );
      }
    }
    node[last] = structuredClone(change.after);
  }
  return patch;
}

/**
 * The store's guard: the change it is about to store is exactly the plan's,
 * the same fields to the same values, and sets no secret.
 */
function assertPlannedPolicies(
  change: RealmPolicyChange,
  planned: readonly ImportChange[]
): void {
  const stored = new Map(
    change.diff.changes.map((entry) => [entry.path, entry] as const)
  );
  const same =
    stored.size === planned.length &&
    planned.every((entry) => {
      const write = stored.get(entry.path);
      return (
        write !== undefined &&
        !write.secret &&
        isDeepStrictEqual(maskUrlCredentials(write.after), entry.after)
      );
    });
  if (!same) {
    throw new PlanChangedError(
      'the policies would change otherwise than the plan says'
    );
  }
}

/** The changes of `plan` in the clients section, by `client_id`, in the plan's order. */
function clientChangesOf(plan: ImportPlan): Map<string, ImportChange[]> {
  const byKey = new Map<string, ImportChange[]>();
  for (const change of plan.changes) {
    if (change.section !== 'clients') continue;
    if (change.key === null)
      throw new ImportApplyError('A client change names no client_id');
    const changes = byKey.get(change.key) ?? [];
    changes.push(change);
    byKey.set(change.key, changes);
  }
  return byKey;
}

/** The columns of `oauth_clients` a realm file's client is stored in. */
function columnsOf(client: StoredClient) {
  const backchannelLogoutUri = client.backchannel_logout_uri as string | null;
  return {
    name: client.name as string,
    description: client.description as string | null,
    grantTypes: client.grant_types as never,
    responseTypes: client.response_types as never,
    scopes: client.scopes as string[],
    clientCredentialsScopes: client.client_credentials_scopes as
      | string[]
      | null,
    audience: client.audience as string[] | null,
    redirectUris: client.redirect_uris as string[],
    postLogoutRedirectUris: client.post_logout_redirect_uris as string[],
    backchannelLogoutUri,
    // The operator wrote it, as the seed manifest's entry does (#624).
    backchannelLogoutUriSource:
      backchannelLogoutUri === null ? null : ('admin' as const),
    backchannelLogoutSessionRequired:
      client.backchannel_logout_session_required as boolean,
    idTokenSignedResponseAlg: client.id_token_signed_response_alg as never,
    requirePkce: client.require_pkce as boolean,
    tokenEndpointAuthMethod: client.token_endpoint_auth_method as never,
    isAgent: client.is_agent as boolean,
    maxAgentMode: client.max_agent_mode as never,
    spawnAllowlist: client.spawn_allowlist as string[],
    registeredRights: client.registered_rights as AgentRights,
    eventAudiences: client.event_audiences as string[] | null,
    idJagTargets: client.id_jag_targets as string[],
    jwks: client.jwks as never,
    jwksUri: client.jwks_uri as string | null,
    webauthnAllowedOrigins: client.webauthn_allowed_origins as string[],
    dpopBoundAccessTokens: client.dpop_bound_access_tokens as boolean,
    verifiedDomain: client.verified_domain as string | null,
    firstPartyProfile: client.first_party_profile as never,
    firstPartyPolicy: client.first_party_policy as never,
    firstPartyReason: client.first_party_reason as string | null,
    hostedFlows: client.hosted_flows as string[] | null,
    // The column holds `true` or nothing: the realm's policy decides (#643).
    registrationChallenge: client.registration_challenge === true ? true : null,
    // The same for the management API's allowlist (#656): listed, or not.
    managementApiAccess: client.management_api_access === true ? true : null,
    environment: client.environment as never,
    signInPolicy: signInPolicyOfEntry(client.sign_in_policy as never) as never,
  };
}

/** The columns of `after` whose value differs from `before`'s. */
function changedColumns(before: StoredClient, after: StoredClient) {
  const was = columnsOf(before) as Record<string, unknown>;
  return Object.fromEntries(
    Object.entries(columnsOf(after)).filter(
      ([column, value]) => !isDeepStrictEqual(value, was[column])
    )
  ) as Partial<ReturnType<typeof columnsOf>>;
}

type ClientRow = NonNullable<
  Awaited<
    ReturnType<FastifyInstance['repositories']['oauthClients']['findById']>
  >
>;

/**
 * A stored client as a realm file lists it, read back from its row, with the
 * roles it holds as itself as `roles` gives them: a row holds none.
 */
const storedOfRow = (
  row: ClientRow,
  roles: readonly StoredServiceAccountRole[] = []
): StoredClient => ({
  ...storedClientOf(normalizedClientOf(row)),
  service_account_roles: storedServiceAccountRoles(roles),
});

/** The members of a client whose change may end its nodes in Authority Trees (#1725). */
const NODE_ENDING_MEMBERS: ReadonlySet<string> = new Set<ImportClientFieldName>(
  ['is_agent', 'max_agent_mode']
);

/** The member of a client that lists the roles it holds as itself. */
const SERVICE_ACCOUNT_ROLES: ImportClientFieldName = 'service_account_roles';

/** The roles a plan's value lists for a client that holds them as itself. */
function plannedServiceAccountRoles(
  clientId: string,
  value: unknown
): StoredServiceAccountRole[] {
  if (
    !Array.isArray(value) ||
    !value.every(
      (role) =>
        isRecord(role) &&
        typeof role['role'] === 'string' &&
        (role['client_id'] === undefined ||
          typeof role['client_id'] === 'string')
    )
  ) {
    throw new ImportApplyError(
      `The plan names no roles that ${clientId} holds as itself`
    );
  }
  return value as StoredServiceAccountRole[];
}

/** The first-party columns of a stored client. */
const firstPartyOf = (client: StoredClient) => ({
  profile: client.first_party_profile as string | null,
  policy: client.first_party_policy,
  reason: client.first_party_reason as string | null,
  // A `native_backend` client's DPoP binding is part of its trust (#716).
  dpopBound:
    client.first_party_profile === 'native_backend'
      ? (client.dpop_bound_access_tokens as boolean)
      : null,
});

/** The secret of a new client: 32 random bytes, hex. */
/**
 * A changed member as `client.updated` names it: the admin API's name for it,
 * as `clients.update` records its fields, and for a member the admin API does
 * not hold its stored column's name, in the same case.
 */
function eventFieldOf(path: string): string {
  const field = IMPORT_CLIENT_FIELDS[path as ImportClientFieldName] as
    | { readonly admin?: string }
    | undefined;
  return (
    field?.admin ??
    path.replace(/_([a-z])/g, (_, letter: string) => letter.toUpperCase())
  );
}

const newSecret = (): string => randomBytes(32).toString('hex');

/** A role row as the plan compares it. */
type RoleRow = Awaited<
  ReturnType<ApplyPlanDependencies['repositories']['roles']['listByRealm']>
>[number];

/** A group row as the plan compares it. */
type GroupRow = Awaited<
  ReturnType<ApplyPlanDependencies['repositories']['groups']['listByRealm']>
>[number];

const storedRoleOfRow = (row: RoleRow): StoredRole =>
  storedRoleOf(realmFileRoleOf(row));

/** A catalog scope row as the plan compares it. */
type ScopeRow = Awaited<
  ReturnType<
    ApplyPlanDependencies['repositories']['realmScopes']['listByRealm']
  >
>[number];

const storedScopeOfRow = (row: ScopeRow): StoredScope =>
  storedScopeOf(realmFileScopeOf(row));

/** Whether `value` is a scope's clients as the plan holds them: `any_client` or a list. */
const isScopeClients = (value: unknown): value is StoredScope['clients'] =>
  value === 'any_client' ||
  (Array.isArray(value) &&
    value.every((clientId) => typeof clientId === 'string'));

/** Whether `value` is a scope's texts as the plan holds them: text by locale. */
const isScopeText = (value: unknown): value is StoredScope['text'] =>
  isRecord(value) &&
  Object.values(value).every((text) => typeof text === 'string');

/** A stored scope of the plan's `after`, as a create gives it. */
function plannedScope(key: string, value: unknown): StoredScope {
  if (
    !isRecord(value) ||
    value['scope'] !== key ||
    !isScopeText(value['text']) ||
    typeof value['sensitive'] !== 'boolean' ||
    !isScopeClients(value['clients'])
  ) {
    throw new ImportApplyError(
      `The plan adds the scope ${key} with no scope to store`
    );
  }
  return value as unknown as StoredScope;
}

/** The columns of `realm_scopes` a scope is stored in. */
const scopeColumnsOf = (scope: StoredScope) => ({
  text: { ...scope.text },
  sensitive: scope.sensitive,
  anyClient: scope.clients === 'any_client',
  clientIds: scope.clients === 'any_client' ? [] : [...scope.clients],
});

/** A protected resource row as the plan compares it. */
type ResourceRow = Awaited<
  ReturnType<
    ApplyPlanDependencies['repositories']['protectedResources']['listByRealm']
  >
>[number];

const storedResourceOfRow = (row: ResourceRow): StoredResource =>
  storedResourceOf(realmFileResourceOf(row));

/**
 * The resource `key` the plan's `after` describes, as the format takes it:
 * `undefined` when it is no resource the format accepts.
 */
function plannedResource(
  key: string,
  value: unknown
): StoredResource | undefined {
  if (!isRecord(value) || value['resource'] !== key) return undefined;
  let entry: ReturnType<typeof realmFileResourceOfStored>;
  try {
    entry = realmFileResourceOfStored(value as unknown as StoredResource);
  } catch {
    return undefined;
  }
  const parsed = realmFileResourceSchema.safeParse(entry);
  return parsed.success ? storedResourceOf(parsed.data) : undefined;
}

/** The settings of `protected_resources` a resource is stored with. */
const resourceSettingsOf = (resource: StoredResource) => ({
  scopes: resource.scopes.map((entry) => ({
    ...entry,
    text: { ...entry.text },
  })),
  anyClient: resource.clients === 'any_client',
  clientIds: resource.clients === 'any_client' ? [] : [...resource.clients],
  accessTokenSigningAlg:
    resource.access_token_signing_alg as ResourceRow['accessTokenSigningAlg'],
  name: resource.name,
  status: resource.status,
  // An admin's word stands behind what an admin's write leaves in force.
  ...(resource.status === 'approved' ? { vouched: true as const } : {}),
});

/** A stored role of the plan's `after`, as a create gives it. */
function plannedRole(key: string, value: unknown): StoredRole {
  if (
    !isRecord(value) ||
    typeof value['role'] !== 'string' ||
    !(value['client_id'] === null || typeof value['client_id'] === 'string') ||
    !(value['description'] === null || typeof value['description'] === 'string')
  ) {
    throw new ImportApplyError(
      `The plan creates the role ${key} with no role to store`
    );
  }
  const role = value as unknown as StoredRole;
  if (storedRoleKey(role) !== key) {
    throw new ImportApplyError(
      `The plan creates the role ${key} under another key`
    );
  }
  return role;
}

/** A stored group of the plan's `after`, as a create gives it. */
function plannedGroup(key: string, value: unknown): StoredGroup {
  if (
    !isRecord(value) ||
    value['group'] !== key ||
    !(
      value['description'] === null || typeof value['description'] === 'string'
    ) ||
    typeof value['default'] !== 'boolean' ||
    !isRecord(value['attributes']) ||
    !Object.values(value['attributes']).every(
      (text) => typeof text === 'string'
    ) ||
    !Array.isArray(value['roles'])
  ) {
    throw new ImportApplyError(
      `The plan creates the group ${key} with no group to store`
    );
  }
  return value as unknown as StoredGroup;
}

/**
 * Whether a role a group carried when the plan was made is one this apply
 * deletes before its groups step: a role the plan deletes, or a role of a
 * client it deletes. Either takes the group's hold of the role with it
 * (`group_roles`' foreign keys cascade), so the group no longer carries it
 * when the step reads it.
 */
function deletedBefore(plan: ImportPlan): (role: StoredGroupRole) => boolean {
  const roles = new Set(
    plan.changes
      .filter((change) => change.section === 'roles' && change.op === 'delete')
      .map((change) => change.key)
  );
  const clients = new Set(
    plan.changes
      .filter(
        (change) => change.section === 'clients' && change.op === 'delete'
      )
      .map((change) => change.key)
  );
  return (role) =>
    roles.has(groupRoleKeys([role])[0] ?? '') ||
    (role.client_id !== undefined && clients.has(role.client_id));
}

/** A mapper of the plan: what it is attached to, by natural key, its name and its definition. */
interface PlannedMapper {
  readonly client_id?: string;
  readonly scope?: string;
  readonly name: string;
  readonly definition: unknown;
}

/** The mapper of a plan's change, as its create gives it whole or its delete shows it. */
function plannedMapper(key: string, value: unknown): PlannedMapper {
  if (
    !isRecord(value) ||
    typeof value['name'] !== 'string' ||
    (typeof value['client_id'] === 'string') ===
      (typeof value['scope'] === 'string') ||
    !isRecord(value['definition'])
  ) {
    throw new ImportApplyError(
      `The plan names the mapper ${key} with no mapper to store`
    );
  }
  const mapper = value as unknown as PlannedMapper;
  if (mapperKeyOf(mapper) !== key) {
    throw new ImportApplyError(
      `The plan names the mapper ${key} under another key`
    );
  }
  return mapper;
}

/** What a mapper's attachment and name are, from its key, as a change that only names it holds them. */
function mapperOfKey(
  key: string
): Pick<PlannedMapper, 'client_id' | 'scope' | 'name'> {
  const [, kind, encoded, name] =
    /^(client|scope):([^/]*)\/(.*)$/su.exec(key) ?? [];
  if (encoded === undefined || name === undefined) {
    throw new ImportApplyError(`The plan names no mapper by ${key}`);
  }
  const value = encoded.replaceAll('~1', '/').replaceAll('~0', '~');
  return kind === 'client'
    ? { client_id: value, name }
    : { scope: value, name };
}

/** A token mapper row as the apply reads it. */
type MapperRow = Awaited<
  ReturnType<
    ApplyPlanDependencies['repositories']['tokenMappers']['listByAttachment']
  >
>[number];

/** Applies one plan: the steps of {@link applyPlan}, each with what it needs. */
class PlanApplication {
  private readonly tx: ImportTransaction;
  private readonly plan: ImportPlan;
  private readonly actor: ImportActor;
  private readonly deps: ApplyPlanDependencies;
  readonly secrets: CreatedClientSecret[] = [];
  /** The roles each client the clients step wrote is to hold as itself, by its row id. */
  private readonly serviceAccountRoles: {
    readonly id: string;
    readonly roles: readonly StoredServiceAccountRole[];
  }[] = [];

  constructor(
    tx: ImportTransaction,
    plan: ImportPlan,
    actor: ImportActor,
    deps: ApplyPlanDependencies
  ) {
    this.tx = tx;
    this.plan = plan;
    this.actor = actor;
    this.deps = deps;
  }

  private get realmId(): string {
    return this.plan.realmId;
  }

  /** What the identity provider steps write with. */
  private get providers(): ProviderApplyContext {
    const { tx, plan, deps, actor } = this;
    return {
      tx,
      plan,
      repositories: deps.repositories,
      profileFields: () => deps.profileFields(tx, plan.realmId),
      emit: (event) => deps.emit(tx, event, actor),
    };
  }

  /** Lock what each identity provider the plan deletes or changes trusts, before any row. */
  async lockProviders(): Promise<void> {
    await lockProviderTrust(this.providers);
  }

  /**
   * Lock every client the plan deletes, or whose agent mode or flag it changes, and
   * all of them together (#1725): each may end nodes of Authority Trees as it is
   * written, and holds their trees from then on, which a refresh of another client's
   * may need that holds the token lock of that one.
   */
  async lockClients(): Promise<void> {
    const clientIds = [...clientChangesOf(this.plan)]
      .filter(([, changes]) =>
        changes.some(
          ({ op, path }) =>
            op === 'delete' ||
            (op === 'update' && NODE_ENDING_MEMBERS.has(path))
        )
      )
      .map(([clientId]) => clientId);
    if (clientIds.length === 0) return;
    await this.deps.repositories.oauthClients.lockForNodesEnd(
      this.realmId,
      clientIds,
      this.tx
    );
  }

  async identityProviders(): Promise<void> {
    await applyIdentityProviders(this.providers);
  }

  async policies(): Promise<void> {
    const changes = this.plan.changes.filter(
      (change) => change.section === 'policies'
    );
    if (changes.length === 0) return;
    for (const change of changes) {
      if (change.op !== 'update' || change.key !== null) {
        throw new ImportApplyError(
          `The policy change at ${change.path} is not a field update`
        );
      }
      if (change.secret) {
        throw new ImportApplyError(
          `The policy change at ${change.path} sets a secret, which an import never does`
        );
      }
      assertNoCredentials(change.after, `The policy change at ${change.path}`);
    }
    await this.deps.policyStore.update(this.realmId, policyPatchOf(changes), {
      expectedVersion: this.plan.baseVersion,
      tx: this.tx,
      guard: (change) => assertPlannedPolicies(change, changes),
    });
  }

  async clients(): Promise<void> {
    for (const [clientId, changes] of clientChangesOf(this.plan)) {
      const whole = changes.filter((change) => change.op !== 'update');
      if (whole.length > 0 && changes.length > 1) {
        throw new ImportApplyError(
          `The plan creates or deletes ${clientId} and changes it too`
        );
      }
      if (whole[0]?.op === 'create') await this.create(clientId, whole[0]);
      else if (whole[0]?.op === 'delete') await this.delete(clientId, whole[0]);
      else await this.update(clientId, changes);
    }
  }

  async resources(): Promise<void> {
    const byKey = changesByKey(this.plan, 'resources');
    if (byKey.size === 0) return;
    const repository = this.deps.repositories.protectedResources;
    for (const [key, changes] of byKey) {
      const whole = changes.filter((change) => change.op !== 'update');
      if (whole.length > 0 && changes.length > 1) {
        throw new ImportApplyError(
          `The plan registers or removes the resource ${key} and changes it too`
        );
      }
      if (whole[0]?.op === 'create') {
        assertNoCredentials(whole[0].after, `The resource ${key}`);
        const resource = plannedResource(key, whole[0].after);
        if (resource === undefined) {
          throw new ImportApplyError(
            `The plan registers the resource ${key} with no resource to store`
          );
        }
        const row = await repository.create(
          this.realmId,
          key,
          resourceSettingsOf(resource),
          this.tx
        );
        if (row === undefined) {
          throw new PlanChangedError(
            `a resource ${key} was registered meanwhile`
          );
        }
        continue;
      }
      const found = await repository.findByResource(this.realmId, key, this.tx);
      const row =
        found === undefined
          ? undefined
          : await repository.findByIdForUpdate(this.realmId, found.id, this.tx);
      if (row === undefined)
        throw new PlanChangedError(`the resource ${key} is not registered`);
      if (row.ownerUserId !== null) {
        throw new PlanChangedError(
          `the resource ${key} is a developer's resource server`
        );
      }
      const current = storedResourceOfRow(row);
      if (whole[0]?.op === 'delete') {
        if (!isDeepStrictEqual(maskUrlCredentials(current), whole[0].before)) {
          throw new PlanChangedError(`the resource ${key} changed`);
        }
        if (
          !(await repository.delete(this.realmId, row.id, row.version, this.tx))
        ) {
          throw new PlanChangedError(`the resource ${key} changed`);
        }
        continue;
      }
      const next: Record<ResourceChangeMember, unknown> = {
        scopes: current.scopes,
        clients: current.clients,
        access_token_signing_alg: current.access_token_signing_alg,
        name: current.name,
        status: current.status,
      };
      for (const change of changes) {
        const member = RESOURCE_CHANGE_MEMBERS.find(
          (name) => name === change.path
        );
        if (member === undefined) {
          throw new ImportApplyError(
            `The plan changes the resource ${key}'s ${change.path}, no resource field`
          );
        }
        if (
          !isDeepStrictEqual(maskUrlCredentials(current[member]), change.before)
        ) {
          throw new PlanChangedError(`the resource ${key}'s ${member} changed`);
        }
        assertNoCredentials(
          change.after,
          `The change of the resource ${key}'s ${member}`
        );
        next[member] = change.after;
      }
      const resource = plannedResource(key, { resource: key, ...next });
      if (resource === undefined) {
        throw new ImportApplyError(
          `The plan gives the resource ${key} a value it cannot store`
        );
      }
      const updated = await repository.update(
        this.realmId,
        row.id,
        resourceSettingsOf(resource),
        row.version,
        this.tx
      );
      if (updated === undefined)
        throw new PlanChangedError(`the resource ${key} changed`);
    }
  }

  async scopes(): Promise<void> {
    const byKey = changesByKey(this.plan, 'scopes');
    if (byKey.size === 0) return;
    const rows = await this.deps.repositories.realmScopes.listByRealm(
      this.realmId,
      this.tx
    );
    const stored = new Map(rows.map((row) => [row.scope, row] as const));
    for (const [key, changes] of byKey) {
      const whole = changes.filter((change) => change.op !== 'update');
      if (whole.length > 0 && changes.length > 1) {
        throw new ImportApplyError(
          `The plan adds or removes the scope ${key} and changes it too`
        );
      }
      if (whole[0]?.op === 'create') {
        const scope = plannedScope(key, whole[0].after);
        assertNoCredentials(scope, `The scope ${key}`);
        const row = await this.deps.repositories.realmScopes.create(
          this.realmId,
          key,
          scopeColumnsOf(scope),
          this.tx
        );
        if (row === undefined)
          throw new PlanChangedError(`a scope ${key} was added meanwhile`);
        continue;
      }
      const found = stored.get(key);
      const row =
        found === undefined
          ? undefined
          : await this.deps.repositories.realmScopes.findByIdForUpdate(
              this.realmId,
              found.id,
              this.tx
            );
      if (row === undefined)
        throw new PlanChangedError(`the scope ${key} is gone`);
      const current = storedScopeOfRow(row);
      if (whole[0]?.op === 'delete') {
        if (row.system) {
          throw new ImportApplyError(
            `The plan removes ${key}, a system scope, which stays`
          );
        }
        if (!isDeepStrictEqual(maskUrlCredentials(current), whole[0].before)) {
          throw new PlanChangedError(`the scope ${key} changed`);
        }
        if (
          !(await this.deps.repositories.realmScopes.delete(
            this.realmId,
            row.id,
            row.version,
            this.tx
          ))
        ) {
          throw new PlanChangedError(`the scope ${key} changed`);
        }
        continue;
      }
      const next: Record<ScopeChangeMember, unknown> = {
        text: current.text,
        sensitive: current.sensitive,
        clients: current.clients,
      };
      for (const change of changes) {
        const member = SCOPE_CHANGE_MEMBERS.find(
          (name) => name === change.path
        );
        if (member === undefined) {
          throw new ImportApplyError(
            `The plan changes the scope ${key}'s ${change.path}, no scope field`
          );
        }
        if (
          !isDeepStrictEqual(maskUrlCredentials(current[member]), change.before)
        ) {
          throw new PlanChangedError(`the scope ${key}'s ${member} changed`);
        }
        assertNoCredentials(
          change.after,
          `The change of the scope ${key}'s ${member}`
        );
        next[member] = change.after;
      }
      if (
        !isScopeText(next.text) ||
        typeof next.sensitive !== 'boolean' ||
        !isScopeClients(next.clients)
      ) {
        throw new ImportApplyError(
          `The plan gives the scope ${key} a value it cannot store`
        );
      }
      if (row.system && (next.sensitive || next.clients !== 'any_client')) {
        throw new ImportApplyError(
          `The plan changes the meaning of ${key}, a system scope, whose text alone changes`
        );
      }
      const updated = await this.deps.repositories.realmScopes.update(
        this.realmId,
        row.id,
        scopeColumnsOf({
          scope: key,
          text: next.text,
          sensitive: next.sensitive,
          clients: next.clients,
        }),
        row.version,
        this.tx
      );
      if (updated === undefined)
        throw new PlanChangedError(`the scope ${key} changed`);
    }
  }

  async roles(): Promise<void> {
    const byKey = changesByKey(this.plan, 'roles');
    if (byKey.size === 0) return;
    const rows = await this.deps.repositories.roles.listByRealm(
      this.realmId,
      this.tx
    );
    const stored = new Map(
      rows.map((row) => [storedRoleKey(storedRoleOfRow(row)), row] as const)
    );
    for (const [key, changes] of byKey) {
      const whole = changes.filter((change) => change.op !== 'update');
      if (whole.length > 0 && changes.length > 1) {
        throw new ImportApplyError(
          `The plan creates or deletes the role ${key} and changes it too`
        );
      }
      if (whole[0]?.op === 'create') {
        await this.createRole(key, whole[0]);
        continue;
      }
      const row = await this.lockedRole(key, stored.get(key));
      const current = storedRoleOfRow(row);
      if (whole[0]?.op === 'delete') {
        if (!isDeepStrictEqual(maskUrlCredentials(current), whole[0].before)) {
          throw new PlanChangedError(`the role ${key} changed`);
        }
        if (
          !(await this.deps.repositories.roles.delete(
            this.realmId,
            row.id,
            row.version,
            this.tx
          ))
        ) {
          throw new PlanChangedError(`the role ${key} changed`);
        }
        continue;
      }
      let description = current.description;
      for (const change of changes) {
        if (change.path !== 'description') {
          throw new ImportApplyError(
            `The plan changes the role ${key}'s ${change.path}, no role field`
          );
        }
        if (maskUrlCredentials(current.description) !== change.before) {
          throw new PlanChangedError(`the role ${key}'s description changed`);
        }
        if (!(change.after === null || typeof change.after === 'string')) {
          throw new ImportApplyError(
            `The plan gives the role ${key} a description that is no text`
          );
        }
        assertNoCredentials(
          change.after,
          `The change of the role ${key}'s description`
        );
        description = change.after;
      }
      const updated = await this.deps.repositories.roles.update(
        this.realmId,
        row.id,
        { name: row.name, description },
        row.version,
        this.tx
      );
      if (updated === undefined || updated === 'name_taken') {
        throw new PlanChangedError(`the role ${key} changed`);
      }
    }
  }

  async mappers(): Promise<void> {
    const byKey = changesByKey(this.plan, 'mappers');
    if (byKey.size === 0) return;
    const steps: Array<{ key: string; change: ImportChange }> = [];
    for (const [key, changes] of byKey) {
      const [change] = changes;
      if (change === undefined || changes.length > 1) {
        throw new ImportApplyError(
          `The plan changes the mapper ${key} more than once`
        );
      }
      steps.push({ key, change });
    }
    // Removed first, then changed, then added: a client or a scope at its
    // limit takes a mapper in place of one the plan removes.
    const order: Readonly<Record<ImportChange['op'], number>> = {
      delete: 0,
      update: 1,
      create: 2,
    };
    steps.sort((a, b) => order[a.change.op] - order[b.change.op]);
    for (const { key, change } of steps) {
      if (change.op === 'create') await this.createMapper(key, change);
      else if (change.op === 'delete') await this.deleteMapper(key, change);
      else await this.updateMapper(key, change);
    }
  }

  /** The client or the scope `mapper` names, as the repository attaches a mapper to it. */
  private async mapperAttachment(
    mapper: Pick<PlannedMapper, 'client_id' | 'scope'>
  ): Promise<{ oauthClientId: string } | { realmScopeId: string }> {
    if (mapper.client_id !== undefined) {
      const client = await this.deps.repositories.oauthClients.findByClientId(
        this.realmId,
        mapper.client_id,
        this.tx
      );
      if (client === undefined)
        throw new PlanChangedError(`the client ${mapper.client_id} is gone`);
      return { oauthClientId: client.id };
    }
    const scope = await this.deps.repositories.realmScopes.findByScope(
      this.realmId,
      mapper.scope ?? '',
      this.tx
    );
    if (scope === undefined)
      throw new PlanChangedError(`the scope ${mapper.scope} is gone`);
    return { realmScopeId: scope.id };
  }

  /** The mapper `key` the realm holds, as the step reads it. */
  private async storedMapper(key: string): Promise<MapperRow> {
    const named = mapperOfKey(key);
    const rows = await this.deps.repositories.tokenMappers.listByAttachment(
      this.realmId,
      await this.mapperAttachment(named),
      this.tx
    );
    const row = rows.find((candidate) => candidate.name === named.name);
    if (row === undefined)
      throw new PlanChangedError(`the mapper ${key} is gone`);
    return row;
  }

  /** A write the repository refused, as the apply says it. */
  private refusedMapper(
    key: string,
    result: {
      readonly reason: string;
      readonly problems: readonly { readonly message: string }[];
    }
  ): never {
    if (result.reason === 'invalid') {
      throw new ImportApplyError(
        `The plan gives the mapper ${key} a definition the mapper language refuses: ${result.problems.map((problem) => problem.message).join('; ')}`
      );
    }
    throw new PlanChangedError(
      result.reason === 'not_found'
        ? `the mapper ${key} changed`
        : result.reason === 'name_taken'
          ? `a mapper ${key} was added meanwhile`
          : `the mappers of ${key.slice(0, key.indexOf('/'))} changed`
    );
  }

  private async createMapper(key: string, change: ImportChange): Promise<void> {
    const mapper = plannedMapper(key, change.after);
    assertNoCredentials(mapper, `The mapper ${key}`);
    const result = await this.deps.repositories.tokenMappers.create(
      this.realmId,
      await this.mapperAttachment(mapper),
      { name: mapper.name, definition: structuredClone(mapper.definition) },
      this.tx
    );
    if (!result.ok) this.refusedMapper(key, result);
  }

  private async deleteMapper(key: string, change: ImportChange): Promise<void> {
    if (change.path !== '') {
      throw new ImportApplyError(
        `The plan removes the mapper ${key}'s ${change.path}`
      );
    }
    const row = await this.storedMapper(key);
    const current = {
      ...mapperOfKey(key),
      definition: canonicalDefinition(row.definition),
    };
    if (!isDeepStrictEqual(maskUrlCredentials(current), change.before)) {
      throw new PlanChangedError(`the mapper ${key} changed`);
    }
    if (
      !(await this.deps.repositories.tokenMappers.delete(
        this.realmId,
        row.id,
        row.version,
        this.tx
      ))
    ) {
      throw new PlanChangedError(`the mapper ${key} changed`);
    }
  }

  private async updateMapper(key: string, change: ImportChange): Promise<void> {
    if (change.path !== 'definition') {
      throw new ImportApplyError(
        `The plan changes the mapper ${key}'s ${change.path}, no field a mapper changes`
      );
    }
    const row = await this.storedMapper(key);
    if (
      !isDeepStrictEqual(
        maskUrlCredentials(canonicalDefinition(row.definition)),
        change.before
      )
    ) {
      throw new PlanChangedError(`the mapper ${key}'s definition changed`);
    }
    if (!isRecord(change.after)) {
      throw new ImportApplyError(
        `The plan gives the mapper ${key} a definition that is no mapper`
      );
    }
    assertNoCredentials(
      change.after,
      `The change of the mapper ${key}'s definition`
    );
    const result = await this.deps.repositories.tokenMappers.update(
      this.realmId,
      row.id,
      { name: row.name, definition: structuredClone(change.after) },
      row.version,
      this.tx
    );
    if (!result.ok) this.refusedMapper(key, result);
  }

  /** The role `key` the realm held when the step began, locked for the transaction. */
  private async lockedRole(
    key: string,
    row: RoleRow | undefined
  ): Promise<RoleRow> {
    const locked =
      row === undefined
        ? undefined
        : await this.deps.repositories.roles.findByIdForUpdate(
            this.realmId,
            row.id,
            this.tx
          );
    if (locked === undefined)
      throw new PlanChangedError(`the role ${key} is gone`);
    return locked;
  }

  private async createRole(key: string, change: ImportChange): Promise<void> {
    const role = plannedRole(key, change.after);
    assertNoCredentials(role, `The role ${key}`);
    let oauthClientId: string | null = null;
    if (role.client_id !== null) {
      const client = await this.deps.repositories.oauthClients.findByClientId(
        this.realmId,
        role.client_id,
        this.tx
      );
      if (client === undefined)
        throw new PlanChangedError(`the client ${role.client_id} is gone`);
      oauthClientId = client.id;
    }
    const row = await this.deps.repositories.roles.create(
      this.realmId,
      { name: role.role, description: role.description, oauthClientId },
      this.tx
    );
    if (row === undefined)
      throw new PlanChangedError(`a role ${key} was created meanwhile`);
  }

  async groups(): Promise<void> {
    const byKey = changesByKey(this.plan, 'groups');
    if (byKey.size === 0) return;
    // Read after the roles step: a group carries the roles the realm holds now.
    const roleRows = await this.deps.repositories.roles.listByRealm(
      this.realmId,
      this.tx
    );
    const roles = new Map(
      roleRows.map((row) => [storedRoleKey(storedRoleOfRow(row)), row] as const)
    );
    const rows = await this.deps.repositories.groups.listByRealm(
      this.realmId,
      this.tx
    );
    const stored = new Map(rows.map((row) => [row.name, row] as const));
    for (const [key, changes] of byKey) {
      const whole = changes.filter((change) => change.op !== 'update');
      if (whole.length > 0 && changes.length > 1) {
        throw new ImportApplyError(
          `The plan creates or deletes the group ${key} and changes it too`
        );
      }
      if (whole[0]?.op === 'create') {
        await this.createGroup(key, whole[0], roles);
        continue;
      }
      const row = stored.get(key);
      const locked =
        row === undefined
          ? undefined
          : await this.deps.repositories.groups.findByIdForUpdate(
              this.realmId,
              row.id,
              this.tx
            );
      if (locked === undefined)
        throw new PlanChangedError(`the group ${key} is gone`);
      const carried = await this.deps.repositories.groups.rolesOf(
        this.realmId,
        locked.id,
        this.tx
      );
      const current = this.asPlanned(
        key,
        storedGroupOf(realmFileGroupOf(locked, carried)),
        changes
      );
      if (whole[0]?.op === 'delete') {
        if (!isDeepStrictEqual(maskUrlCredentials(current), whole[0].before)) {
          throw new PlanChangedError(`the group ${key} changed`);
        }
        const deleted = await this.deps.repositories.groups.delete(
          this.realmId,
          locked.id,
          locked.version,
          this.tx
        );
        if (!deleted) throw new PlanChangedError(`the group ${key} changed`);
        continue;
      }
      await this.updateGroup(key, locked, current, carried, changes, roles);
    }
  }

  /**
   * The group `key` as the plan saw it: as it stands, with the roles it
   * carried that this apply deleted before the step (see
   * {@link deletedBefore}). Those are the roles of the plan's `before` the
   * group no longer carries; any other difference is the realm moving since
   * the plan, refused.
   */
  private asPlanned(
    key: string,
    current: StoredGroup,
    changes: readonly ImportChange[]
  ): StoredGroup {
    const planned = changes.find(
      (change) => change.op === 'delete' || change.path === 'roles'
    );
    if (planned === undefined) return current;
    const before =
      planned.op === 'delete' ? planned.before : { roles: planned.before };
    const roles = isRecord(before) ? before['roles'] : undefined;
    if (!Array.isArray(roles)) {
      throw new ImportApplyError(
        `The plan gives the group ${key} no roles it carried`
      );
    }
    const deleted = deletedBefore(this.plan);
    const left = (roles as StoredGroupRole[]).filter((role) => !deleted(role));
    if (!isDeepStrictEqual(maskUrlCredentials(current.roles), left)) {
      throw new PlanChangedError(`the group ${key}'s roles changed`);
    }
    return { ...current, roles: structuredClone(roles as StoredGroupRole[]) };
  }

  private async createGroup(
    key: string,
    change: ImportChange,
    roles: ReadonlyMap<string, RoleRow>
  ): Promise<void> {
    const group = plannedGroup(key, change.after);
    assertNoCredentials(group, `The group ${key}`);
    const row = await this.deps.repositories.groups.create(
      this.realmId,
      {
        name: group.group,
        description: group.description,
        attributes: group.attributes,
        isDefault: group.default,
      },
      this.tx
    );
    if (row === undefined)
      throw new PlanChangedError(`a group ${key} was created meanwhile`);
    for (const roleKey of groupRoleKeys(group.roles)) {
      const role = roles.get(roleKey);
      if (role === undefined)
        throw new PlanChangedError(`the role ${roleKey} is gone`);
      await this.deps.repositories.groups.addRole(
        this.realmId,
        row.id,
        role.id,
        this.tx
      );
    }
  }

  private async updateGroup(
    key: string,
    locked: GroupRow,
    current: StoredGroup,
    carried: readonly RoleRow[],
    changes: readonly ImportChange[],
    roles: ReadonlyMap<string, RoleRow>
  ): Promise<void> {
    const next: Record<string, unknown> = { ...current };
    for (const change of changes) {
      if (!(GROUP_CHANGE_MEMBERS as readonly string[]).includes(change.path)) {
        throw new ImportApplyError(
          `The plan changes the group ${key}'s ${change.path}, no group field`
        );
      }
      const member = change.path as GroupChangeMember;
      if (
        !isDeepStrictEqual(maskUrlCredentials(current[member]), change.before)
      ) {
        throw new PlanChangedError(`the group ${key}'s ${member} changed`);
      }
      assertNoCredentials(
        change.after,
        `The change of the group ${key}'s ${member}`
      );
      next[member] = structuredClone(change.after);
    }
    const after = plannedGroup(key, next);
    // Made again from the locked group, the changes must be the plan's, each
    // as the plan classified it.
    const replanned = groupUpdateDrafts(key, current, after);
    if (
      !isDeepStrictEqual(
        comparableChanges(replanned),
        comparableChanges(changes)
      )
    ) {
      throw new PlanChangedError(`the group ${key} changed`);
    }
    const settingsChanged = changes.some((change) => change.path !== 'roles');
    if (settingsChanged) {
      const updated = await this.deps.repositories.groups.update(
        this.realmId,
        locked.id,
        {
          name: locked.name,
          description: after.description,
          attributes: after.attributes,
          isDefault: after.default,
        },
        locked.version,
        this.tx
      );
      if (updated === undefined || updated === 'name_taken') {
        throw new PlanChangedError(`the group ${key} changed`);
      }
    }
    if (!changes.some((change) => change.path === 'roles')) return;
    const had = new Map(
      carried.map(
        (role) => [storedRoleKey(storedRoleOfRow(role)), role] as const
      )
    );
    const wanted = new Set(groupRoleKeys(after.roles));
    for (const [roleKey, role] of had) {
      if (wanted.has(roleKey)) continue;
      await this.deps.repositories.groups.removeRole(
        this.realmId,
        locked.id,
        role.id,
        this.tx
      );
    }
    for (const roleKey of wanted) {
      if (had.has(roleKey)) continue;
      const role = roles.get(roleKey);
      if (role === undefined)
        throw new PlanChangedError(`the role ${roleKey} is gone`);
      await this.deps.repositories.groups.addRole(
        this.realmId,
        locked.id,
        role.id,
        this.tx
      );
    }
  }

  /**
   * Give each client the plan creates or changes the roles it lists as the
   * client's own (#1511), after the roles step, which may just have created
   * or deleted one: whatever else the client still holds is taken.
   */
  async clientRoles(): Promise<void> {
    if (this.serviceAccountRoles.length === 0) return;
    const repository = this.deps.repositories.roles;
    const rows = await repository.listByRealm(this.realmId, this.tx);
    const roles = new Map(
      rows.map((row) => [storedRoleKey(storedRoleOfRow(row)), row] as const)
    );
    for (const { id, roles: planned } of this.serviceAccountRoles) {
      const wanted = new Set(planned.map(roleKeyOf));
      const held = new Map(
        (await repository.listOfClient(this.realmId, id, this.tx)).map(
          (row) => [storedRoleKey(storedRoleOfRow(row)), row] as const
        )
      );
      for (const [key, role] of held) {
        if (wanted.has(key)) continue;
        await repository.removeFromClient(this.realmId, id, role.id, this.tx);
      }
      for (const key of wanted) {
        if (held.has(key)) continue;
        const role = roles.get(key);
        if (role === undefined)
          throw new PlanChangedError(`the role ${key} is gone`);
        await repository.assignToClient(this.realmId, id, role.id, this.tx);
      }
    }
  }

  /**
   * The roles the locked client `row` holds as itself, as the plan saw them
   * (`planned`): those it holds, with the ones an earlier step of this apply
   * took, each a role of a client the plan deletes.
   */
  private async rolesAsPlanned(
    row: ClientRow,
    planned: unknown
  ): Promise<StoredServiceAccountRole[]> {
    const held = roleReferencesOf(
      await this.deps.repositories.roles.listOfClient(
        this.realmId,
        row.id,
        this.tx
      )
    );
    const keys = new Set(held.map(roleKeyOf));
    const deleted = deletedBefore(this.plan);
    const gone = plannedServiceAccountRoles(row.clientId, planned).filter(
      (role) =>
        !keys.has(roleKeyOf(role)) &&
        role.client_id !== undefined &&
        deleted(role)
    );
    return storedServiceAccountRoles([...held, ...gone]);
  }

  /** The client `clientId` of the realm, locked for the transaction. */
  private async locked(clientId: string): Promise<ClientRow> {
    const clients = this.deps.repositories.oauthClients;
    const found = await clients.findByClientId(this.realmId, clientId, this.tx);
    const row =
      found === undefined
        ? undefined
        : await clients.findByIdForAdminUpdate(this.realmId, found.id, this.tx);
    if (row === undefined)
      throw new PlanChangedError(`the client ${clientId} is gone`);
    return row;
  }

  private emit(event: ImportClientEvent): Promise<void> {
    return this.deps.emit(this.tx, event, this.actor);
  }

  private async create(clientId: string, change: ImportChange): Promise<void> {
    if (!isRecord(change.after) || change.after['client_id'] !== clientId) {
      throw new ImportApplyError(
        `The plan creates ${clientId} with no client to store`
      );
    }
    const client = change.after as StoredClient;
    assertNoCredentials(client, `The client ${clientId}`);
    // A client that authenticates with a secret gets one, answered once; any
    // other gets the hash of a random value nobody holds, as the admin API's
    // registration does, so the column is filled and says nothing.
    const secret = authenticatesWithSecret(client) ? newSecret() : undefined;
    const clientSecretHash = await this.deps.hashSecret(secret ?? newSecret());
    let row: ClientRow;
    try {
      row = await this.deps.repositories.oauthClients.createByAdmin(
        {
          realmId: this.realmId,
          clientId,
          clientSecretHash,
          ...columnsOf(client),
          developerId: null,
          provisionedByOperator: true,
          enabled: true,
          suspended: client.suspended === true,
          suspendedAt: client.suspended === true ? Date.now() : null,
        },
        this.tx
      );
    } catch (error) {
      if (error instanceof UniqueConstraintError) {
        throw new PlanChangedError(
          `a client ${clientId} was created meanwhile`
        );
      }
      throw error;
    }
    const roles = plannedServiceAccountRoles(
      clientId,
      serviceAccountRolesOf(client)
    );
    if (!isDeepStrictEqual(storedOfRow(row, roles), client)) {
      throw new ImportApplyError(
        `The client ${clientId} cannot be stored as the plan gives it`
      );
    }
    if (roles.length > 0) this.serviceAccountRoles.push({ id: row.id, roles });
    if (secret !== undefined)
      this.secrets.push({ id: row.id, clientId, clientSecret: secret });
    await this.emit({
      type: 'urn:qauth:event:client.created:v1-rc.0',
      clientId,
      data: {
        registration: 'admin_api',
        isPublic: row.tokenEndpointAuthMethod === 'none',
        isAgent: row.isAgent,
        grantTypes: [...row.grantTypes],
        scopes: [...row.scopes],
        authMethod: row.tokenEndpointAuthMethod,
      },
    });
    await this.trustChanges(row, null, client);
  }

  private async delete(clientId: string, change: ImportChange): Promise<void> {
    const row = await this.locked(clientId);
    const planned = isRecord(change.before)
      ? change.before[SERVICE_ACCOUNT_ROLES]
      : undefined;
    const roles = await this.rolesAsPlanned(row, planned);
    if (
      !isDeepStrictEqual(
        maskUrlCredentials(storedOfRow(row, roles)),
        change.before
      )
    ) {
      throw new PlanChangedError(`the client ${clientId} changed`);
    }
    await this.deps.repositories.oauthClients.delete(
      this.realmId,
      row.id,
      this.tx
    );
    await this.emit({
      type: 'urn:qauth:event:client.deleted:v1-rc.0',
      clientId,
      data: {},
    });
  }

  private async update(
    clientId: string,
    changes: readonly ImportChange[]
  ): Promise<void> {
    const row = await this.locked(clientId);
    // Read only for a change of them: no other change turns on what the client
    // holds, and the seed, which plans none, reads none.
    const roleChange = changes.find(
      (change) => change.path === SERVICE_ACCOUNT_ROLES
    );
    const before = storedOfRow(
      row,
      roleChange === undefined
        ? []
        : await this.rolesAsPlanned(row, roleChange.before)
    );
    const next: Record<string, unknown> = { ...before };
    for (const change of changes) {
      if (!Object.hasOwn(before, change.path) || change.path === 'client_id') {
        throw new ImportApplyError(
          `The plan changes ${clientId}'s ${change.path}, no client field`
        );
      }
      if (
        !isDeepStrictEqual(
          maskUrlCredentials(before[change.path as keyof StoredClient]),
          change.before
        )
      ) {
        throw new PlanChangedError(
          `the client ${clientId}'s ${change.path} changed`
        );
      }
      assertNoCredentials(
        change.after,
        `The change of ${clientId}'s ${change.path}`
      );
      next[change.path] = structuredClone(change.after);
    }
    const after = next as StoredClient;
    // The plan classified each change against the whole client, so a member
    // it does not change can still decide what a change needs (an admin
    // scope makes any change a security one). Made again from the locked
    // row, the changes must be the plan's, each as the plan classified it.
    const replanned = clientUpdateDrafts(clientId, before, after).map(
      (draft) => ({
        ...draft,
        before: maskUrlCredentials(draft.before),
        after: maskUrlCredentials(draft.after),
      })
    );
    if (
      !isDeepStrictEqual(
        comparableChanges(replanned),
        comparableChanges(changes)
      )
    ) {
      throw new PlanChangedError(`the client ${clientId} changed`);
    }
    // The plan's check read the row outside this lock, and a member no
    // import writes (the client's own token lifetime) may have moved since
    // without changing the plan: the client as it will be stored passes the
    // checks clients.update makes, or nothing is written.
    if (this.deps.clientChecks !== undefined) {
      const named = adminMembersOf(changes.map((change) => change.path));
      const problems = changedClientProblems(
        after,
        row,
        named,
        this.deps.clientChecks
      );
      if (problems.length > 0) {
        throw new ImportApplyError(
          `The client ${clientId} fails the checks clients.update makes: ${problems
            .map((problem) => problem.message)
            .join('; ')}`
        );
      }
    }
    if (roleChange !== undefined) {
      const roles = plannedServiceAccountRoles(clientId, roleChange.after);
      this.serviceAccountRoles.push({ id: row.id, roles });
      // Giving or taking a role writes nothing of the client, as the
      // operations that do it alone do not.
      if (changes.length === 1) return;
    }
    const updated = await this.deps.repositories.oauthClients.updateByImport(
      this.realmId,
      row.id,
      changedColumns(before, after),
      this.tx
    );
    if (
      !isDeepStrictEqual(
        storedOfRow(updated, serviceAccountRolesOf(after)),
        after
      )
    ) {
      throw new ImportApplyError(
        `The client ${clientId} cannot be stored as the plan gives it`
      );
    }
    await this.trustChanges(updated, before, after);
    await this.emit({
      type: 'urn:qauth:event:client.updated:v1-rc.0',
      clientId,
      // A plan also shows DPoP declined at the start (`declinesDpopDefault`),
      // where the stored value need not move: the event names what did.
      data: {
        fields: changes
          .filter(({ path }) => {
            const member = path as keyof StoredClient;
            return (
              path !== SERVICE_ACCOUNT_ROLES &&
              !isDeepStrictEqual(before[member], after[member])
            );
          })
          .map((change) => eventFieldOf(change.path)),
      },
    });
  }

  /**
   * What a write did to a client's trust, as the client operations record
   * it: a change of its first-party profile, policy or reason, or of a
   * `native_backend` client's DPoP binding, writes its event, and removing the profile revokes every refresh token of the
   * client (#631); a change of its verified domain writes its own.
   */
  private async trustChanges(
    row: ClientRow,
    before: StoredClient | null,
    after: StoredClient
  ): Promise<void> {
    const was =
      before === null
        ? { profile: null, policy: null, reason: null, dpopBound: null }
        : firstPartyOf(before);
    const now = firstPartyOf(after);
    if (!isDeepStrictEqual(was, now)) {
      const revokedTokenCount =
        was.profile !== null && now.profile === null
          ? await this.deps.repositories.refreshTokens.revokeAllForClient(
              row.id,
              'first_party_profile_removed',
              this.tx
            )
          : 0;
      const policy = isRecord(now.policy) ? now.policy : undefined;
      await this.emit({
        type: 'urn:qauth:event:client.first_party_changed:v1-rc.0',
        clientId: row.clientId,
        data: {
          from: was.profile,
          to: now.profile,
          ...(now.profile === 'native_backend' && policy !== undefined
            ? {
                flows: [...(policy['flows'] as string[])],
                pkceRequired: policy['pkce_required'] as boolean,
                dpopBound: now.dpopBound === true,
              }
            : {}),
          ...(now.profile !== null && now.reason !== null
            ? { writtenReason: now.reason }
            : {}),
          revokedTokenCount,
        },
      });
    }
    const domainBefore = (before?.verified_domain ?? null) as string | null;
    const domainAfter = after.verified_domain as string | null;
    if (domainBefore !== domainAfter) {
      await this.emit({
        type: 'urn:qauth:event:client.verified_domain_changed:v1-rc.0',
        clientId: row.clientId,
        data: { from: domainBefore, to: domainAfter },
      });
    }
  }
}

/**
 * Apply `plan` in `tx`, as `actor`: the realm's policies, then its clients,
 * then the resources the operator registers, then its scope catalog, then
 * its roles, those its clients hold as themselves and its groups, then its token mappers, then its identity
 * providers, each against the value the plan replaces, and nothing when any of it no longer holds or fails.
 *
 * @throws PlanChangedError when the realm moved since the plan was made
 * @throws ImportApplyError when the plan cannot be applied as it stands
 */
export async function applyPlan(
  tx: ImportTransaction,
  plan: ImportPlan,
  actor: ImportActor,
  dependencies: ApplyPlanDependencies
): Promise<AppliedImport> {
  const application = new PlanApplication(tx, plan, actor, dependencies);
  await application.lockProviders();
  await application.lockClients();
  await application.policies();
  await application.clients();
  await application.resources();
  await application.scopes();
  await application.roles();
  await application.clientRoles();
  await application.groups();
  await application.mappers();
  await application.identityProviders();
  return { createdClientSecrets: application.secrets };
}
