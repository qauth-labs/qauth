import {
  upstreamClientSecretMissing,
  UpstreamOidcConfigError,
  upstreamOidcSettingsOf,
} from '@qauth-labs/fastify-plugin-federation';
import { REALM_POLICY_REGISTRY } from '@qauth-labs/fastify-plugin-realm-policy';
import {
  mapperKeyOf,
  type RealmFileClient,
  realmFileClientSchema,
  type RealmFileGroup,
  type RealmFileMapper,
  type RealmFileResource,
  type RealmFileRole,
  type RealmFileScope,
  roleKeyOf,
} from '@qauth-labs/realm-file';
import {
  ANY_CLIENT,
  isAgentType,
  SYSTEM_SCOPES,
} from '@qauth-labs/shared-validation';
import type { FastifyInstance } from 'fastify';

import {
  isDynamicallyRegistered,
  metadataDocumentOf,
  type OAuthClientRecord,
  PRIVATE_JWK_MEMBERS,
  shownSignInPolicy,
} from '../clients/representation';
import { readPolicyStateOf, setSecretsOf } from '../realms/operations';
import {
  entrySignInPolicyOf,
  storedServiceAccountRoles,
} from './client-fields';
import {
  canonicalProviderMapper,
  type ImportIdentityProvider,
  realmFileIdentityProviderOf,
  settingsMembers,
} from './identity-providers-section';
import type { ImportState } from './section';

/**
 * THE REALM AS AN IMPORT READS IT (issue #518): the stored policies, which
 * secret policy fields are set, every client of the realm, split into those
 * a realm file describes and those it may not name, its scope catalog
 * (#702), its roles and groups (#1324), never the account that holds or
 * belongs to one, the roles each client holds as itself (#1511), its token mappers (#704) and its generic identity providers (#714),
 * never who is linked to one. Read in the admin
 * handler's transaction when there is one, at its READ COMMITTED level: each
 * read sees what was committed when it ran, so a write that commits between
 * two of them can show in one and not the other. The apply (#531) reads it
 * again in its own transaction, recomputes the plan and refuses one whose
 * digest moved, and checks each client it writes under that client's lock,
 * so such a plan is never applied.
 *
 * A realm file's `clients` are the clients the operator manages (#515): an
 * operator provisioned them (the seed manifest, the admin API), no developer
 * owns them, they did not register themselves and have no metadata
 * document, and they are neither the system client (`system_client`) nor a
 * service account's (the service-accounts command manages those).
 */

/** The members of a JWK that hold private key material: never in a file. */
const PRIVATE_KEY_MEMBERS: ReadonlySet<string> = new Set([
  ...PRIVATE_JWK_MEMBERS,
  'priv',
]);

/** A stored key set with its public members only. */
function publicKeySet(
  jwks: NonNullable<OAuthClientRecord['jwks']>
): RealmFileClient['jwks'] {
  return {
    keys: jwks.keys.map((key) =>
      Object.fromEntries(
        Object.entries(key ?? {}).filter(
          ([member]) => !PRIVATE_KEY_MEMBERS.has(member)
        )
      )
    ),
  } as RealmFileClient['jwks'];
}

/**
 * A stored client as a realm file lists it: each member the seed manifest
 * takes, a member whose column holds nothing (`null`, or an empty list where
 * the column's nothing is `null`) left out, so the entry is one a file may
 * hold. Never its secret. `roles` are the roles it holds as itself (#1511).
 */
export function realmFileClientOf(
  row: OAuthClientRecord,
  roles: readonly Pick<RoleRow, 'name' | 'clientId'>[] = []
): RealmFileClient {
  const entry: Record<string, unknown> = {
    client_id: row.clientId,
    name: row.name,
    grant_types: [...row.grantTypes],
    response_types: [...row.responseTypes],
    scopes: [...row.scopes],
    redirect_uris: [...row.redirectUris],
    post_logout_redirect_uris: [...row.postLogoutRedirectUris],
    backchannel_logout_session_required: row.backchannelLogoutSessionRequired,
    require_pkce: row.requirePkce,
    token_endpoint_auth_method: row.tokenEndpointAuthMethod,
    is_agent: row.isAgent,
    id_jag_targets: [...row.idJagTargets],
    webauthn_allowed_origins: [...(row.webauthnAllowedOrigins as string[])],
    dpop_bound_access_tokens: row.dpopBoundAccessTokens,
    environment: row.environment,
  };
  const optional: Record<string, unknown> = {
    description: row.description,
    client_credentials_scopes: row.clientCredentialsScopes,
    audience:
      row.audience !== null && row.audience.length > 0 ? row.audience : null,
    backchannel_logout_uri: row.backchannelLogoutUri,
    id_token_signed_response_alg: row.idTokenSignedResponseAlg,
    max_agent_mode: row.maxAgentMode,
    spawn_allowlist: row.spawnAllowlist.length > 0 ? row.spawnAllowlist : null,
    registered_rights:
      Object.keys(row.registeredRights).length > 0
        ? row.registeredRights
        : null,
    event_audiences:
      row.eventAudiences !== null && row.eventAudiences.length > 0
        ? row.eventAudiences
        : null,
    jwks: row.jwks === null ? null : publicKeySet(row.jwks),
    jwks_uri: row.jwksUri,
    verified_domain: row.verifiedDomain,
    first_party_profile: row.firstPartyProfile,
    first_party_policy:
      row.firstPartyProfile === 'native_backend' ? row.firstPartyPolicy : null,
    first_party_reason:
      row.firstPartyProfile === null ? null : row.firstPartyReason,
    hosted_flows:
      row.hostedFlows !== null && row.hostedFlows.length > 0
        ? row.hostedFlows
        : null,
    registration_challenge: row.registrationChallenge === true ? true : null,
    management_api_access: row.managementApiAccess === true ? true : null,
    // As the admin API shows it: one this release cannot read is none.
    sign_in_policy: entrySignInPolicyOf(shownSignInPolicy(row.signInPolicy)),
    // A client that obtains nothing here is created so where the file goes:
    // its keys would work there otherwise.
    suspended: row.suspended || !row.enabled ? true : null,
    service_account_roles: roles.length > 0 ? roleReferencesOf(roles) : null,
  };
  for (const [member, value] of Object.entries(optional)) {
    if (value !== null && value !== undefined)
      entry[member] = structuredClone(value);
  }
  return entry as unknown as RealmFileClient;
}

/**
 * A stored client as a file's entry for it reads once parsed: the entry of
 * {@link realmFileClientOf} through the format's schema, so a value the
 * format normalizes (a reason it trims, a first-party policy member it
 * defaults) compares as the file's would, and a file built from the state
 * plans no change. A stored value the format cannot hold keeps the entry as
 * read, so a file that names the client shows the change.
 */
export function normalizedClientOf(
  row: OAuthClientRecord,
  roles: readonly Pick<RoleRow, 'name' | 'clientId'>[] = []
): RealmFileClient {
  const entry = realmFileClientOf(row, roles);
  const parsed = realmFileClientSchema.safeParse(entry);
  return parsed.success ? parsed.data : entry;
}

/**
 * Why a realm file may not name a client that is none of the others the
 * import keeps out, but that no operator path is known to have written: a row
 * from before the marker (migration 0023) whose columns could not vouch for
 * it. The seed script's `--rotate` vouches for such a client (#533), as it
 * always did, and so brings it under the realm file.
 */
export const NOT_PROVISIONED_REASON = 'a client no operator provisioned';

/**
 * Why a realm file may not name `row`, or `undefined` when it is a client the
 * file describes.
 */
export function unmanagedReason(
  row: OAuthClientRecord,
  context: {
    readonly systemClientId: string;
    readonly serviceAccountClients: ReadonlySet<string>;
  }
): string | undefined {
  if (metadataDocumentOf(row) !== null) {
    return 'a CIMD client, which its metadata document describes';
  }
  if (isDynamicallyRegistered(row)) return 'a client that registered itself';
  if (row.developerId !== null) return 'a client a developer owns';
  if (row.clientId === context.systemClientId) {
    return 'the system client, which the system_client section describes';
  }
  if (context.serviceAccountClients.has(row.id)) {
    return "a service account's client, which the service-accounts command manages";
  }
  if (!row.provisionedByOperator) return NOT_PROVISIONED_REASON;
  return undefined;
}

/** A stored role as the repository answers it. */
type RoleRow = Awaited<
  ReturnType<FastifyInstance['repositories']['roles']['listByRealm']>
>[number];

/** A stored group as the repository answers it. */
type GroupRow = Awaited<
  ReturnType<FastifyInstance['repositories']['groups']['listByRealm']>
>[number];

/**
 * A stored role as a realm file lists it (#1324): its name, its client's
 * `client_id` for a client role, its description when it has one.
 */
export function realmFileRoleOf(
  row: Pick<RoleRow, 'name' | 'clientId' | 'description'>
): RealmFileRole {
  return {
    role: row.name,
    ...(row.clientId === null ? {} : { client_id: row.clientId }),
    ...(row.description === null ? {} : { description: row.description }),
  };
}

/** Strings in UTF-16 code unit order. */
const byCodeUnit = (a: string, b: string): number =>
  a < b ? -1 : a > b ? 1 : 0;

/** Stored roles as a client that holds them as itself lists them (#1511), by role key. */
export const roleReferencesOf = (
  roles: readonly Pick<RoleRow, 'name' | 'clientId'>[]
) =>
  storedServiceAccountRoles(
    roles.map((role) => ({
      role: role.name,
      ...(role.clientId === null ? {} : { client_id: role.clientId }),
    }))
  );

/**
 * A stored group as a realm file lists it (#1324): its name, its
 * description when it has one, whether it is a default group, its
 * attributes by name and the roles it carries by role key. Never a member.
 */
export function realmFileGroupOf(
  row: Pick<GroupRow, 'name' | 'description' | 'isDefault' | 'attributes'>,
  roles: readonly Pick<RoleRow, 'name' | 'clientId'>[]
): RealmFileGroup {
  return {
    group: row.name,
    ...(row.description === null ? {} : { description: row.description }),
    default: row.isDefault,
    attributes: Object.fromEntries(
      Object.entries(row.attributes).sort(([a], [b]) => byCodeUnit(a, b))
    ),
    roles: roles
      .map((role) => ({
        role: role.name,
        ...(role.clientId === null ? {} : { client_id: role.clientId }),
      }))
      .sort((a, b) => byCodeUnit(roleKeyOf(a), roleKeyOf(b))),
  };
}

/** The roles and groups an import reads, and the roles each client holds as itself, by its row id. */
interface RolesAndGroups {
  readonly roles: RealmFileRole[];
  readonly groups: RealmFileGroup[];
  readonly clientRoles: ReadonlyMap<string, readonly RoleRow[]>;
}

/** The realm's roles and groups as a realm file lists them, read in `tx`. */
async function rolesAndGroups(
  server: ImportStateServer,
  realmId: string,
  tx: ImportReadTransaction
): Promise<RolesAndGroups> {
  const roleRows = await server.repositories.roles.listByRealm(realmId, tx);
  const groupRows = await server.repositories.groups.listByRealm(realmId, tx);
  const links = await server.repositories.groups.listRoleLinks(realmId, tx);
  const assignments = await server.repositories.roles.listClientAssignments(
    realmId,
    tx
  );
  const byId = new Map(roleRows.map((row) => [row.id, row] as const));
  const carried = new Map<string, RoleRow[]>();
  for (const link of links) {
    const role = byId.get(link.roleId);
    if (role === undefined) continue;
    carried.set(link.groupId, [...(carried.get(link.groupId) ?? []), role]);
  }
  const clientRoles = new Map<string, RoleRow[]>();
  for (const { oauthClientId, roleId } of assignments) {
    const role = byId.get(roleId);
    if (role === undefined) continue;
    clientRoles.set(oauthClientId, [
      ...(clientRoles.get(oauthClientId) ?? []),
      role,
    ]);
  }
  return {
    clientRoles,
    roles: roleRows
      .map(realmFileRoleOf)
      .sort((a, b) => byCodeUnit(roleKeyOf(a), roleKeyOf(b))),
    groups: groupRows
      .map((row) => realmFileGroupOf(row, carried.get(row.id) ?? []))
      .sort((a, b) => byCodeUnit(a.group, b.group)),
  };
}

/** A stored catalog scope as the repository answers it. */
type ScopeRow = Awaited<
  ReturnType<FastifyInstance['repositories']['realmScopes']['listByRealm']>
>[number];

/**
 * A stored catalog scope as a realm file lists it (#702): its value, its
 * texts by locale, its sensitive flag and the clients it is open to.
 */
export function realmFileScopeOf(
  row: Pick<
    ScopeRow,
    'scope' | 'text' | 'sensitive' | 'anyClient' | 'clientIds'
  >
): RealmFileScope {
  return {
    scope: row.scope,
    text: Object.fromEntries(
      Object.entries(row.text).sort(([a], [b]) => byCodeUnit(a, b))
    ),
    sensitive: row.sensitive,
    clients: row.anyClient ? ANY_CLIENT : [...row.clientIds].sort(byCodeUnit),
  };
}

/**
 * The realm's scope catalog as a realm file lists it, read in `tx`: each
 * stored scope, and a system scope the realm has no row of at the text QAuth
 * ships, by value. Never a `qauth:` scope, which the table refuses.
 */
async function scopeCatalog(
  server: ImportStateServer,
  realmId: string,
  tx: ImportReadTransaction
): Promise<{ scopes: RealmFileScope[]; scopeIds: Map<string, string> }> {
  const rows = await server.repositories.realmScopes.listByRealm(realmId, tx);
  const stored = new Set(rows.map((row) => row.scope));
  const scopes = [
    ...rows.map(realmFileScopeOf),
    ...SYSTEM_SCOPES.filter((entry) => !stored.has(entry.scope)).map(
      (entry): RealmFileScope => ({
        scope: entry.scope,
        text: { ...entry.text },
        sensitive: false,
        clients: ANY_CLIENT,
      })
    ),
  ].sort((a, b) => byCodeUnit(a.scope, b.scope));
  return {
    scopes,
    scopeIds: new Map(rows.map((row) => [row.id, row.scope] as const)),
  };
}

/** A stored token mapper as the repository answers it. */
type MapperRow = Awaited<
  ReturnType<FastifyInstance['repositories']['tokenMappers']['listByRealm']>
>[number];

/**
 * A stored token mapper as a realm file lists it (#704): the `client_id` of
 * its client or the value of its scope, its name, and its definition as
 * stored, which the mapper language wrote in its canonical form.
 */
export function realmFileMapperOf(
  row: Pick<MapperRow, 'name' | 'definition'>,
  attachment: { readonly client_id: string } | { readonly scope: string }
): RealmFileMapper {
  return {
    ...attachment,
    name: row.name,
    definition: structuredClone(
      row.definition
    ) as RealmFileMapper['definition'],
  };
}

/**
 * The realm's token mappers as a realm file lists them, read in `tx`: those
 * of the clients `managed` names, by row id, and those of the catalog's
 * scopes, by key. A mapper of any other client (a developer's, a
 * self-registered or CIMD client, the system client, a service account's)
 * is left out, as its client is.
 */
async function tokenMappers(
  server: ImportStateServer,
  realmId: string,
  managed: ReadonlyMap<string, string>,
  scopeIds: ReadonlyMap<string, string>,
  tx: ImportReadTransaction
): Promise<RealmFileMapper[]> {
  const rows = await server.repositories.tokenMappers.listByRealm(realmId, tx);
  const mappers: RealmFileMapper[] = [];
  for (const row of rows) {
    const clientId =
      row.oauthClientId === null ? undefined : managed.get(row.oauthClientId);
    const scope =
      row.realmScopeId === null ? undefined : scopeIds.get(row.realmScopeId);
    if (clientId !== undefined)
      mappers.push(realmFileMapperOf(row, { client_id: clientId }));
    else if (scope !== undefined)
      mappers.push(realmFileMapperOf(row, { scope }));
  }
  return mappers.sort((a, b) => byCodeUnit(mapperKeyOf(a), mapperKeyOf(b)));
}

/** A stored identity provider and one of its mappers, as the repositories answer them. */
type ProviderRow = Awaited<
  ReturnType<
    FastifyInstance['repositories']['realmUpstreamProviders']['listByRealm']
  >
>[number];
type ProviderMapperRow = Awaited<
  ReturnType<
    FastifyInstance['repositories']['upstreamProviderMappers']['listByProvider']
  >
>[number];

/**
 * A stored generic provider as a realm file lists it (#714), with what no
 * file says of it, or `undefined` for one whose settings this release cannot
 * read. Its client secret is never read: only whether one is stored.
 */
export function identityProviderOfRow(
  row: Pick<
    ProviderRow,
    | 'type'
    | 'displayName'
    | 'displayOrder'
    | 'hidden'
    | 'enabled'
    | 'marksVerified'
    | 'iconName'
    | 'iconSha256'
    | 'config'
  >,
  held: {
    readonly linkedCredentials: number;
    readonly mappers: readonly Pick<ProviderMapperRow, 'name' | 'definition'>[];
  }
): ImportIdentityProvider | undefined {
  let settings: ReturnType<typeof upstreamOidcSettingsOf>;
  try {
    settings = upstreamOidcSettingsOf(row.config);
  } catch (error) {
    if (error instanceof UpstreamOidcConfigError) return undefined;
    throw error;
  }
  const uploadedIcon = row.iconSha256 !== null;
  const entry = realmFileIdentityProviderOf({
    alias: row.type.slice('oidc_'.length),
    display_name: row.displayName,
    icon: uploadedIcon ? null : row.iconName,
    order: row.displayOrder,
    hidden: row.hidden,
    enabled: row.enabled,
    marks_verified: row.marksVerified,
    ...settingsMembers(settings),
  });
  return {
    entry: {
      ...entry,
      mappers: held.mappers.map(
        canonicalProviderMapper
      ) as typeof entry.mappers,
    },
    uploadedIcon,
    clientSecretSet:
      settings.clientAuthentication.method !== 'private_key_jwt' &&
      !upstreamClientSecretMissing(row.config),
    linkedCredentials: held.linkedCredentials,
  };
}

/**
 * The realm's generic OpenID Connect providers (#714), read in `tx`: each as
 * a file lists it, and the aliases of those whose settings cannot be read.
 */
async function identityProviders(
  server: ImportStateServer,
  realmId: string,
  tx: ImportReadTransaction
): Promise<
  Pick<ImportState, 'identityProviders' | 'unmanagedIdentityProviders'>
> {
  const providers: ImportIdentityProvider[] = [];
  const unmanagedIdentityProviders = new Map<string, string>();
  for (const row of await server.repositories.realmUpstreamProviders.listByRealm(
    realmId,
    tx
  )) {
    const provider = identityProviderOfRow(row, {
      linkedCredentials:
        await server.repositories.realmUpstreamProviders.countLinks(
          realmId,
          row.type,
          tx
        ),
      mappers: await server.repositories.upstreamProviderMappers.listByProvider(
        realmId,
        { providerType: row.type },
        tx
      ),
    });
    if (provider !== undefined) providers.push(provider);
    else {
      unmanagedIdentityProviders.set(
        row.type.slice('oidc_'.length),
        'one whose stored settings this release cannot read'
      );
    }
  }
  return { identityProviders: providers, unmanagedIdentityProviders };
}

/** How many clients one page reads. */
const PAGE_SIZE = 200;

/** The most clients an import reads from one realm: more is refused rather than read without end. */
export const MAX_IMPORT_CLIENTS = 10_000;

/** A realm with more clients than an import reads. */
export class TooManyClientsError extends Error {
  override readonly name = 'TooManyClientsError';

  constructor() {
    super(
      `The realm holds more than ${MAX_IMPORT_CLIENTS} clients, more than an import reads`
    );
  }
}

/** The transaction an import reads in: the admin handler's, or none before it opens. */
export type ImportReadTransaction = Parameters<
  FastifyInstance['repositories']['oauthClients']['pageByRealm']
>[3];

/**
 * What the state is read through: the admin API's server, or the seed
 * script's process (#533), which holds the same repositories and policy store.
 */
export type ImportStateServer = Pick<
  FastifyInstance,
  'repositories' | 'policyStore' | 'realmSecretStore'
>;

/** Every client of the realm `realmId`, read page by page in `tx`. */
async function everyClient(
  server: ImportStateServer,
  realmId: string,
  tx: ImportReadTransaction
): Promise<OAuthClientRecord[]> {
  const rows: OAuthClientRecord[] = [];
  let after: { readonly at: number; readonly id: string } | undefined;
  for (;;) {
    const page = await server.repositories.oauthClients.pageByRealm(
      realmId,
      { limit: PAGE_SIZE, ...(after === undefined ? {} : { after }) },
      {},
      tx
    );
    rows.push(...page);
    if (rows.length > MAX_IMPORT_CLIENTS) throw new TooManyClientsError();
    const last = page.at(-1);
    if (last === undefined || page.length < PAGE_SIZE) return rows;
    after = { at: last.createdAt, id: last.id };
  }
}

/** The clients of the realm `realmId` whose `client_id` is one of `clientIds`, read in `tx`. */
async function namedClients(
  server: ImportStateServer,
  realmId: string,
  clientIds: readonly string[],
  tx: ImportReadTransaction
): Promise<OAuthClientRecord[]> {
  const rows: OAuthClientRecord[] = [];
  for (const clientId of new Set(clientIds)) {
    const row = await server.repositories.oauthClients.findByClientId(
      realmId,
      clientId,
      tx
    );
    if (row !== undefined) rows.push(row);
  }
  return rows;
}

/** A protected resource row, as the repository reads it. */
type ResourceRow = Awaited<
  ReturnType<
    FastifyInstance['repositories']['protectedResources']['listByRealm']
  >
>[number];

/**
 * A resource the operator registers, as a realm file lists it (#1087): its
 * scopes with every member, `any_client` or its clients, and its access
 * token algorithm only when it is not the realm's own.
 */
export function realmFileResourceOf(
  row: Pick<
    ResourceRow,
    | 'resource'
    | 'scopes'
    | 'anyClient'
    | 'clientIds'
    | 'accessTokenSigningAlg'
    | 'name'
    | 'status'
  >
): RealmFileResource {
  return {
    resource: row.resource,
    scopes: row.scopes.map((entry) => ({
      scope: entry.scope,
      text: { ...entry.text },
      sensitive: entry.sensitive === true,
    })),
    clients: row.anyClient ? ANY_CLIENT : [...row.clientIds],
    ...(row.accessTokenSigningAlg === null
      ? {}
      : { access_token_signing_alg: row.accessTokenSigningAlg }),
    // #605: left out for none and for approved, as a file leaves them out.
    ...(row.name === null ? {} : { name: row.name }),
    ...(row.status === 'approved' ? {} : { status: row.status }),
  };
}

/**
 * The realm's resources (#1087, #605), read in `tx`: those the operator
 * registers, as a file lists them, and the indicators of those a developer
 * registered, which no realm file describes.
 */
async function registeredResources(
  server: ImportStateServer,
  realmId: string,
  tx: ImportReadTransaction
): Promise<
  Pick<ImportState, 'resources' | 'unmanagedResources' | 'approvedResources'>
> {
  const rows = await server.repositories.protectedResources.listByRealm(
    realmId,
    tx
  );
  const resources: RealmFileResource[] = [];
  const unmanagedResources = new Map<string, string>();
  const approvedResources = new Set<string>();
  for (const row of rows) {
    // One whose developer is gone stays theirs until an admin approves it: a
    // file that carried it would vouch for it in the realm that imports it.
    if (row.ownerUserId === null && row.vouched)
      resources.push(realmFileResourceOf(row));
    else
      unmanagedResources.set(
        row.resource,
        'a resource server a developer registered'
      );
    if (row.status === 'approved') approvedResources.add(row.resource);
  }
  return { resources, unmanagedResources, approvedResources };
}

/**
 * The state an import of the realm `realm` is planned against, read through
 * `server` in `tx`: the admin handler's transaction, or none in the stages
 * before it, where `realms.imports.apply` reads it to classify the request
 * (#531), or the seed script's own (#533).
 *
 * `only` narrows the clients read to those it names: the seed script plans
 * without pruning, so the plan reads no other client, and a realm of any
 * size is seeded (#533). It reads no role, group, scope, mapper or identity
 * provider then: the seed applies none of them (#1324, #702, #704, #714).
 * Without it every client is read, up to {@link MAX_IMPORT_CLIENTS}, and
 * every role, group, scope, mapper and identity provider.
 *
 * @throws NotFoundError when the realm is gone
 * @throws TooManyClientsError when the realm holds more clients than an import reads
 */
export async function readImportState(
  server: ImportStateServer,
  realm: { readonly id: string; readonly name: string },
  reserved: {
    /** The `client_id` of the realm's system client, whether or not it is provisioned yet. */
    readonly systemClientId: string;
    /** Whether a `client_id` is a CIMD one, which a metadata document describes. */
    readonly isCimdClientId: (clientId: string) => boolean;
  },
  tx: ImportReadTransaction,
  only?: readonly string[]
): Promise<ImportState> {
  const { systemClientId } = reserved;
  const policies = await readPolicyStateOf(server, realm.id, tx);
  const rows =
    only === undefined
      ? await everyClient(server, realm.id, tx)
      : await namedClients(server, realm.id, only, tx);
  const accounts = await server.repositories.serviceAccounts.list(realm.id, tx);
  // The seed narrows its read and applies no role or group (#1324), nor a
  // role a client holds as itself (#1511): it refuses a file that lists one,
  // so it reads none, and what a client holds is left as it is.
  const { roles, groups, clientRoles }: RolesAndGroups =
    only === undefined
      ? await rolesAndGroups(server, realm.id, tx)
      : { roles: [], groups: [], clientRoles: new Map() };
  // Nor the scope catalog (#702), which it applies neither.
  const { scopes, scopeIds } =
    only === undefined
      ? await scopeCatalog(server, realm.id, tx)
      : { scopes: [], scopeIds: new Map<string, string>() };
  // Nor the resources (#1087), which it converges through a step of its own.
  const { resources, unmanagedResources, approvedResources } =
    only === undefined
      ? await registeredResources(server, realm.id, tx)
      : {
          resources: [],
          unmanagedResources: new Map<string, string>(),
          approvedResources: new Set<string>(),
        };
  const serviceAccountClients = new Set(
    accounts.map((account) => account.clientId)
  );
  const clients: RealmFileClient[] = [];
  const unmanagedClients = new Map<string, string>();
  const agentTypes = new Set<string>();
  const managed = new Map<string, string>();
  for (const row of rows) {
    if (isAgentType(row)) agentTypes.add(row.clientId);
    const why = unmanagedReason(row, { systemClientId, serviceAccountClients });
    if (why === undefined) {
      clients.push(normalizedClientOf(row, clientRoles.get(row.id)));
      managed.set(row.id, row.clientId);
    } else unmanagedClients.set(row.clientId, why);
  }
  // Nor the token mappers (#704), which it applies neither.
  const mappers =
    only === undefined
      ? await tokenMappers(server, realm.id, managed, scopeIds, tx)
      : [];
  // Nor the identity providers (#714), which it applies neither.
  const upstream =
    only === undefined
      ? await identityProviders(server, realm.id, tx)
      : {
          identityProviders: [],
          unmanagedIdentityProviders: new Map<string, string>(),
        };
  return {
    realmId: realm.id,
    realmName: realm.name,
    policiesVersion: policies.version,
    // The representation's `<name>Set` flags are dropped by the `input`
    // view: what remains is the stored document (`policyPatchDiff`).
    policies: REALM_POLICY_REGISTRY.parse(policies.policies, 'input'),
    setSecrets: setSecretsOf(policies.policies),
    clients,
    unmanagedClients,
    agentTypes,
    reservedClientId: (clientId) => {
      if (clientId === systemClientId) {
        return 'the system client, which the system_client section describes';
      }
      if (reserved.isCimdClientId(clientId)) {
        return 'a CIMD client_id, which its metadata document describes';
      }
      return undefined;
    },
    scopes,
    roles,
    groups,
    resources,
    unmanagedResources,
    approvedResources,
    mappers,
    ...upstream,
  };
}
