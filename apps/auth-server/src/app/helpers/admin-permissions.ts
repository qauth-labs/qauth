/**
 * The admin permission catalog (ADR-019 Decision 7, ADR-018 §5, issue #507).
 *
 * A permission is what an admin role grants and what an admin operation
 * needs: `realms.read`, `realms.policies.write`. Each permission has exactly
 * one class, `read`, `write` or `security`, and a token may use it only when
 * it carries that class's scope (`admin-scopes.ts`, `effectivePermissions` in
 * `admin-roles.ts`).
 *
 * CONTRACT. The ids are published on the docs site's
 * `reference/admin-permissions.md`, generated from this registry
 * (`admin-permissions-page.ts`), and as a stable surface,
 * `apps/docs-site/public/schemas/admin-permissions.json`
 * (`admin-permissions-surface.ts`), and custom roles store them. Like every
 * QAuth-defined identifier they are promised from 1.0.0 on (ADR-018 §5): from
 * then an id is never renamed and never reused for another meaning. A
 * permission that is no longer needed is RETIRED, not removed: its entry stays
 * with `retiredIn`, so its id stays taken, no role grants it any more and the
 * page lists it as retired. The stable-surface check reports a removed
 * permission or a changed class against the latest release.
 *
 * SECURITY PERMISSIONS. An operation that ADR-019 Decision 7 defines as a
 * security operation ("defined by effect") needs a permission of class
 * `security`, with an id of its own. A security permission never shares an id
 * with a write permission, so no custom role reaches a security operation
 * through `qauth:admin:write`. An operation whose request decides whether it is a
 * security operation, such as a policy patch, names a write permission and a
 * security permission (`realms.policies.write`, `realms.policies.security`),
 * and a request that touches both needs both, and so both scopes.
 *
 * OPERATOR-REALM PERMISSIONS. A permission marked `operatorRealmOnly`
 * manages the deployment's realms themselves: creating, disabling and
 * deleting one, and its hosts (ADR-019 Decision 1: only operator-realm admins
 * assign a realm's host; issue #694). Only an admin of the operator realm
 * uses one. A realm-local admin's grant may list it, through a built-in role
 * defined by class or a custom role, and gives nothing by it
 * ({@link withinCallerRealm}), so a realm's own admins never delete their
 * realm or move its hosts.
 *
 * A new permission is a new {@link definePermission} entry in
 * {@link ADMIN_PERMISSIONS}, added in the pull request of the operation that
 * needs it.
 */
import { PERMISSION_CLASSES, type PermissionClass } from './admin-scopes';

/** A release tag, as the release that retires a permission is named: `v0.3.0`. */
export type ReleaseTag = `v${number}.${number}.${number}`;

const RELEASE_TAG = /^v(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/;

/**
 * A permission id: lower camelCase segments joined by dots, at least two,
 * such as `realms.read` or `realms.policies.security`. The same shape as an
 * operation id (`api-conventions/openapi-conventions.ts`).
 */
export const PERMISSION_ID_PATTERN =
  /^[a-z][a-zA-Z0-9]*(?:\.[a-z][a-zA-Z0-9]*)+$/;

/** A resource: one or more lower camelCase segments, such as `realms` or `realms.policies`. */
const RESOURCE_PATTERN = /^[a-z][a-zA-Z0-9]*(?:\.[a-z][a-zA-Z0-9]*)*$/;

/** One entry of the catalog. */
export interface AdminPermission {
  /** The published id, `<resource>.<action>`: `realms.policies.write`. */
  readonly id: string;
  /** The one class of the permission; it names the scope a token needs to use it. */
  readonly class: PermissionClass;
  /** What the permission acts on: the leading segments of the id, such as `realms.policies`. */
  readonly resource: string;
  /** One sentence for the docs page and the role editor. */
  readonly description: string;
  /**
   * The release that retired the permission. A retired permission keeps its
   * id, so the id is never reused, but it grants nothing and no role may list
   * it any more.
   */
  readonly retiredIn?: ReleaseTag;
  /**
   * `true` when only an admin of the operator realm may use the permission
   * (#694): it manages the deployment's realms, not the realm a grant is on.
   * A realm-local admin's grant that lists it gives nothing by it.
   */
  readonly operatorRealmOnly?: boolean;
}

/** A catalog entry refused by {@link definePermission} or {@link createPermissionRegistry}. */
export class PermissionDefinitionError extends Error {
  override readonly name = 'PermissionDefinitionError';
}

/** Throws {@link PermissionDefinitionError} when `permission` is not well formed. */
function assertPermission(permission: AdminPermission): void {
  const { id, resource, description, retiredIn } = permission;
  const where = `permission ${JSON.stringify(id)}`;
  if (typeof id !== 'string' || !PERMISSION_ID_PATTERN.test(id)) {
    throw new PermissionDefinitionError(
      `${where}: an id is lower camelCase segments joined by dots, such as realms.read`
    );
  }
  if (!PERMISSION_CLASSES.includes(permission.class)) {
    throw new PermissionDefinitionError(
      `${where}: the class must be one of ${PERMISSION_CLASSES.join(', ')}`
    );
  }
  if (
    typeof resource !== 'string' ||
    !RESOURCE_PATTERN.test(resource) ||
    !id.startsWith(`${resource}.`)
  ) {
    throw new PermissionDefinitionError(
      `${where}: the resource must be the leading segments of the id, such as realms for realms.read`
    );
  }
  // An id that ends in a class name says that class. `realms.policies.security`
  // declared as `write` would read as a security permission on the page and in
  // the role editor while `qauth:admin:write` reached it.
  const action = id.slice(id.lastIndexOf('.') + 1);
  if (
    (PERMISSION_CLASSES as readonly string[]).includes(action) &&
    action !== permission.class
  ) {
    throw new PermissionDefinitionError(
      `${where}: an id that ends in .${action} must have the class ${action}`
    );
  }
  if (
    typeof description !== 'string' ||
    description.length === 0 ||
    description.trim() !== description ||
    /[\r\n]/.test(description)
  ) {
    throw new PermissionDefinitionError(
      `${where}: the description is one line of text`
    );
  }
  if (retiredIn !== undefined && !RELEASE_TAG.test(retiredIn)) {
    throw new PermissionDefinitionError(
      `${where}: retiredIn is the tag of the release that retired it, such as v0.3.0`
    );
  }
  if (
    permission.operatorRealmOnly !== undefined &&
    typeof permission.operatorRealmOnly !== 'boolean'
  ) {
    throw new PermissionDefinitionError(
      `${where}: operatorRealmOnly is true or false`
    );
  }
}

/**
 * Define one permission of the catalog.
 *
 * @throws {PermissionDefinitionError} when the id, class, resource,
 *   description or retiring release is not well formed
 */
export function definePermission(permission: AdminPermission): AdminPermission {
  assertPermission(permission);
  return Object.freeze({ ...permission });
}

/** A catalog: every permission once, looked up by id. */
export interface PermissionRegistry {
  /** Every permission, retired ones included, in definition order. */
  readonly all: readonly AdminPermission[];
  /** The permissions a role can grant: every one that is not retired. */
  readonly active: readonly AdminPermission[];
  /** The permission with this exact id, retired or not; `undefined` for an unknown id. */
  get(id: string): AdminPermission | undefined;
  /** Whether `id` names a permission a role can grant now: known and not retired. */
  isGrantable(id: string): boolean;
  /** The grantable permissions of one class, in definition order. */
  ofClass(permissionClass: PermissionClass): readonly AdminPermission[];
  /** Whether `id` names a permission only an operator-realm admin uses (#694). */
  isOperatorRealmOnly(id: string): boolean;
}

/**
 * Build a catalog from its definitions.
 *
 * @throws {PermissionDefinitionError} when two permissions have the same id,
 *   or ids that differ only in case, or when an entry is not well formed
 */
export function createPermissionRegistry(
  permissions: readonly AdminPermission[]
): PermissionRegistry {
  const byId = new Map<string, AdminPermission>();
  const byFoldedId = new Map<string, string>();
  for (const permission of permissions) {
    assertPermission(permission);
    const folded = permission.id.toLowerCase();
    const taken = byFoldedId.get(folded);
    if (taken !== undefined) {
      throw new PermissionDefinitionError(
        taken === permission.id
          ? `permission ${JSON.stringify(permission.id)} is defined twice; an id names one permission`
          : `permissions ${JSON.stringify(taken)} and ${JSON.stringify(permission.id)} differ only in case`
      );
    }
    byFoldedId.set(folded, permission.id);
    byId.set(permission.id, Object.freeze({ ...permission }));
  }

  const all = Object.freeze([...byId.values()]);
  const active = Object.freeze(
    all.filter((permission) => permission.retiredIn === undefined)
  );
  const byClass = new Map<PermissionClass, readonly AdminPermission[]>(
    PERMISSION_CLASSES.map((permissionClass) => [
      permissionClass,
      Object.freeze(
        active.filter((permission) => permission.class === permissionClass)
      ),
    ])
  );

  return Object.freeze({
    all,
    active,
    get: (id: string) => byId.get(id),
    isGrantable: (id: string) => {
      const permission = byId.get(id);
      return permission !== undefined && permission.retiredIn === undefined;
    },
    ofClass: (permissionClass: PermissionClass) =>
      byClass.get(permissionClass) ?? [],
    isOperatorRealmOnly: (id: string) =>
      byId.get(id)?.operatorRealmOnly === true,
  });
}

/**
 * The permissions a caller uses out of `permissions`, those its grants and
 * scopes give: all of them for an admin of the operator realm, and for a
 * realm-local admin every one but those only an operator-realm admin uses
 * (#694). The authority stage applies it to every caller, so no grant of a
 * realm-local admin reaches a realm's lifecycle or its hosts, whatever role
 * it names.
 */
export function withinCallerRealm(
  permissions: ReadonlySet<string>,
  operator: boolean,
  registry: Pick<PermissionRegistry, 'isOperatorRealmOnly'>
): ReadonlySet<string> {
  if (operator) return permissions;
  return new Set(
    [...permissions].filter((id) => !registry.isOperatorRealmOnly(id))
  );
}

/**
 * Every admin permission. The first operations of the admin API need these:
 * reading a realm and patching its policies (#517), exporting it (#530),
 * planning a realm-file import (#518), the AuthMethod plugin operations
 * (#600), the approval requests of security operations (#512), sealing a
 * secret for a security operation (#984), an operator's verification of
 * an account (#1052), the client operations (#632), an admin's deletion
 * of an account (#681), a permission of its own so that a role can grant it
 * alone, as a relying party's account closing needs (#1090), the
 * resource server operations (#1087), the realm lifecycle and hosts, for
 * operator-realm admins only (#694), and the administration of admins: admin
 * accounts and their grants, custom admin roles, and service accounts, the
 * last for operator-realm admins only (#1320).
 */
export const ADMIN_PERMISSIONS: readonly AdminPermission[] = Object.freeze([
  definePermission({
    id: 'realms.read',
    class: 'read',
    resource: 'realms',
    description:
      "Read a realm's representation, with its settings and policies.",
  }),
  definePermission({
    id: 'realms.write',
    class: 'write',
    resource: 'realms',
    description:
      'Disable and enable a realm, and add and remove its endpoint hosts; never its issuer host, which is permanent (#694).',
    operatorRealmOnly: true,
  }),
  definePermission({
    id: 'realms.security',
    class: 'security',
    resource: 'realms',
    description:
      "Create a realm on its permanent issuer host, create a live realm's paired sandbox realm, delete a realm with everything in it, and, for an admin who holds security-admin on every realm, split the operator realm from the default realm (#694).",
    operatorRealmOnly: true,
  }),
  definePermission({
    id: 'realms.export',
    class: 'read',
    resource: 'realms',
    description:
      "Export a realm's configuration as a realm file, which holds no secret value.",
  }),
  definePermission({
    id: 'realms.import.plan',
    class: 'read',
    resource: 'realms',
    description:
      'Compute the dry-run plan of a realm-file import: every change it would make and the permissions each needs. It applies nothing.',
  }),
  definePermission({
    id: 'realms.policies.write',
    class: 'write',
    resource: 'realms.policies',
    description:
      'Change a realm policy whose change is not a security operation, such as a token lifespan.',
  }),
  definePermission({
    id: 'realms.policies.security',
    class: 'security',
    resource: 'realms.policies',
    description:
      'Change a realm policy whose change is a security operation, such as loosening the sign-in methods or the password policy.',
  }),
  definePermission({
    id: 'realms.sessions.read',
    class: 'read',
    resource: 'realms.sessions',
    description:
      "List every session of a realm, live and ended, with the clients it signed in to and where each client's back-channel logout stands, and read how far a realm-wide sign-out is (#1510).",
  }),
  definePermission({
    id: 'realms.sessions.security',
    class: 'security',
    resource: 'realms.sessions',
    description:
      'Sign a whole realm out: end every session of it, or those used since a time, and revoke the refresh tokens with them (#1510).',
  }),
  definePermission({
    id: 'keys.read',
    class: 'read',
    resource: 'keys',
    description:
      "List a realm's keys by purpose, with each one's state, algorithm, dates and next planned rotation, the JWKS the realm serves, and what retiring a key would end; never a private key (#1510).",
  }),
  definePermission({
    id: 'keys.security',
    class: 'security',
    resource: 'keys',
    description:
      'Start the rotation of a key of a realm before it is due, and retire a token-signing key at once in an emergency, which ends the sessions it served (#1510).',
  }),
  definePermission({
    id: 'plugins.read',
    class: 'read',
    resource: 'plugins',
    description:
      "Read the AuthMethod plugins installed in the deployment and a realm's state of each, never a secret value (#600).",
  }),
  definePermission({
    id: 'plugins.write',
    class: 'write',
    resource: 'plugins',
    description:
      "Seal a value for an AuthMethod plugin's secret member (#600); secrets.seal, which seals for every security operation, took its place (#984).",
    retiredIn: 'v0.3.0',
  }),
  definePermission({
    id: 'plugins.security',
    class: 'security',
    resource: 'plugins',
    description:
      'Enable, configure and disable an AuthMethod plugin in a realm, and import and switch its provider-issued client-assertion key: each changes which upstream credentials sign users in (#600, #1073).',
  }),
  definePermission({
    id: 'secrets.seal',
    class: 'write',
    resource: 'secrets',
    description:
      "Seal a value for a security operation's secret member in a realm: it changes nothing, and the operation that sets the value still needs its own permission and an approval (#984).",
  }),
  definePermission({
    id: 'users.read',
    class: 'read',
    resource: 'users',
    description:
      "List, search and read a realm's accounts, each with its credentials (never a secret), its invitation (never its link) and its attributes (#1322); list an account's sessions, consents and linked accounts, and export its data as JSON, which holds no secret (#699); list the actions an account must take at its next sign-in, and read a group's required-action job (#700).",
  }),
  definePermission({
    id: 'users.write',
    class: 'write',
    resource: 'users',
    description:
      "Create an account by invitation, with no password; edit its names; and disable it, which ends its sessions and refresh tokens (#1322); and mail a set-up or reset link to its own contact address (#1323); end one of its sessions, or revoke one of its consents (#699); require an action of it at its next sign-in, or clear one an admin required, and require one of every member of a group, with groups.read (#700). Never a service account's account, nor an admin's switch, credentials or required actions.",
  }),
  definePermission({
    id: 'users.security',
    class: 'security',
    resource: 'users',
    description:
      "Verify an account as the operator, so it counts as verified for sign-in and for owning an agent and an unclaimed account is claimed (#1052); enable a disabled account, whose credentials authenticate it again (#1322); copy a one-time set-up or reset link, change an account's address, and remove its passkeys, authenticator app, recovery codes and linked accounts (#1323); link an enterprise ID-JAG subject to an account, or unlink one, alone or many as one import (#432); sign an account out everywhere, ending every session and refresh token it holds (#699).",
  }),
  definePermission({
    id: 'users.delete',
    class: 'security',
    resource: 'users',
    description:
      'Delete an account at once, with its credentials, consents and sessions, each session ending with its back-channel logouts; never a service account or an admin (#681).',
  }),
  definePermission({
    id: 'agents.read',
    class: 'read',
    resource: 'agents',
    description:
      "Read the agents the accounts of the realm own, those with a private profile among them: each one's profile, picture, public names on other platforms and live sessions, never what a session holds or is for (#1704, #1730). An approval to end an agent's sessions shows the agent, so filing one needs this too.",
  }),
  definePermission({
    id: 'agents.security',
    class: 'security',
    resource: 'agents',
    description:
      "End every live session of an agent of the realm at once: every Authority Tree that roots in it, with its tokens and refresh tokens (#1704). The agent and its owner's account stay as they are.",
  }),
  definePermission({
    id: 'admins.read',
    class: 'read',
    resource: 'admins',
    description:
      "List a realm's admins: each account of the realm that holds an admin grant, with its grants, the id and type of each credential, and from when it may approve; never an enrolment link (#1320).",
  }),
  definePermission({
    id: 'admins.security',
    class: 'security',
    resource: 'admins',
    description:
      'Create and delete an admin account, change its credentials (remove one, or issue a new one-time enrolment link), and grant and remove admin roles: each changes who administers (#1320).',
  }),
  definePermission({
    id: 'adminRoles.read',
    class: 'read',
    resource: 'adminRoles',
    description:
      "List a realm's custom admin roles and the permissions each lists (#1320).",
  }),
  definePermission({
    id: 'adminRoles.security',
    class: 'security',
    resource: 'adminRoles',
    description:
      "Create, change, disable and delete a realm's custom admin roles: a role's permissions decide what every grant of it gives (#1320).",
  }),
  definePermission({
    id: 'serviceAccounts.read',
    class: 'read',
    resource: 'serviceAccounts',
    description:
      "List the operator realm's service accounts, each with its client and whether it is enabled, never a key (#1320).",
    operatorRealmOnly: true,
  }),
  definePermission({
    id: 'serviceAccounts.security',
    class: 'security',
    resource: 'serviceAccounts',
    description:
      'Create a service account for the admin API from public keys alone, and disable, enable and delete one: each changes who administers (#1320).',
    operatorRealmOnly: true,
  }),
  definePermission({
    id: 'clients.read',
    class: 'read',
    resource: 'clients',
    description:
      "List and read every client of a realm, whoever owns it, and preview a change of one; never a client's secret (#632).",
  }),
  definePermission({
    id: 'clients.write',
    class: 'write',
    resource: 'clients',
    description:
      "Change a client's settings whose change is not a security operation, such as its name or a shorter token lifetime, and suspend a client (#632).",
  }),
  definePermission({
    id: 'clients.security',
    class: 'security',
    resource: 'clients',
    description:
      "Register and delete a client, lift a suspension, and change a client's settings whose change is a security operation, such as its redirect URIs, its authentication method or first-party trust (#632).",
  }),
  definePermission({
    id: 'resourceServers.read',
    class: 'read',
    resource: 'resourceServers',
    description:
      'List and read the resource servers (protected resources) of a realm, with their scopes, consent texts and who may ask for them, and preview a change of one (#1087).',
  }),
  definePermission({
    id: 'resourceServers.security',
    class: 'security',
    resource: 'resourceServers',
    description:
      'Register, change and delete a resource server of a realm: its scopes, their consent texts and who may ask for them decide what a token for it asserts (#1087).',
  }),
  definePermission({
    id: 'scopes.read',
    class: 'read',
    resource: 'scopes',
    description:
      "List and read the scopes of a realm's catalog, with their consent texts, whether each is sensitive and the clients it is open to, and preview a change of one (#702).",
  }),
  definePermission({
    id: 'scopes.security',
    class: 'security',
    resource: 'scopes',
    description:
      "Add, change and remove a scope of a realm's catalog: its consent texts, its sensitive flag and the clients it is open to decide what a token asserts and what a user consents to (#702).",
  }),
  definePermission({
    id: 'mappers.read',
    class: 'read',
    resource: 'mappers',
    description:
      "List and read the token mappers of a realm's clients and catalog scopes, and dry-run one for an account (#704).",
  }),
  definePermission({
    id: 'mappers.security',
    class: 'security',
    resource: 'mappers',
    description:
      "Add, change and remove a token mapper of a realm's client or catalog scope: a mapper decides the claims and audiences every matching token asserts (#704).",
  }),
  definePermission({
    id: 'upstreamProviders.read',
    class: 'read',
    resource: 'upstreamProviders',
    description:
      "List and read a realm's upstream identity providers, never a client secret, and test one (#714).",
  }),
  definePermission({
    id: 'upstreamProviders.security',
    class: 'security',
    resource: 'upstreamProviders',
    description:
      "Add, change, order, turn on and off and remove a realm's upstream identity providers: a provider decides which credentials sign an account in (#714).",
  }),
  // Named for the mappers alone: a role that manages them gains nothing over
  // the providers themselves (#714), nor the other way around.
  definePermission({
    id: 'upstreamProviders.mappers.read',
    class: 'read',
    resource: 'upstreamProviders.mappers',
    description:
      "List and read the claim mappers of a realm's upstream providers (#713).",
  }),
  definePermission({
    id: 'upstreamProviders.mappers.security',
    class: 'security',
    resource: 'upstreamProviders.mappers',
    description:
      "Add, change and remove a claim mapper of a realm's upstream provider: a mapper decides which claims of the provider are stored on the accounts that sign in through it (#713).",
  }),
  definePermission({
    id: 'roles.read',
    class: 'read',
    resource: 'roles',
    description:
      'List and read the roles of a realm, realm roles and client roles, and read what an account holds, directly and through its groups (#1324), and what a client’s service account holds (#1511).',
  }),
  definePermission({
    id: 'roles.write',
    class: 'write',
    resource: 'roles',
    description:
      'Create a realm role or a client role of a client of the realm: a role no account holds asserts nothing in a token (#1324).',
  }),
  definePermission({
    id: 'roles.security',
    class: 'security',
    resource: 'roles',
    description:
      'Change and delete a role, and assign a role to an account (#1324) or to a client’s service account (#1511) or take it away: a role either holds reaches its tokens as a claim.',
  }),
  definePermission({
    id: 'groups.read',
    class: 'read',
    resource: 'groups',
    description:
      'List and read the groups of a realm, with their attributes and the roles they carry, and list their members (#1324).',
  }),
  definePermission({
    id: 'groups.security',
    class: 'security',
    resource: 'groups',
    description:
      'Create, change and delete a group, make it carry a role or stop, and add or remove its members: a group and its roles reach its members’ tokens as claims, and a default group decides what every new account holds (#1324).',
  }),
  definePermission({
    id: 'webhooks.read',
    class: 'read',
    resource: 'webhooks',
    description:
      "List and read the webhook subscriptions of a realm: each destination URL, the events it receives, whether it is enabled and its delivery failures, never a signing secret (#537), and each delivery's event type, attempts, status codes, error classes and the start of each answer, never a whole answer (#538).",
  }),
  definePermission({
    id: 'webhooks.security',
    class: 'security',
    resource: 'webhooks',
    description:
      "Add, change and delete a webhook subscription of a realm, rotate its signing secret, send it a test event and send one of its deliveries again: a subscription receives the realm's events at a destination its admin chooses (#537, #538).",
  }),
  definePermission({
    id: 'events.read',
    class: 'read',
    resource: 'events',
    description:
      "Read a realm's events from a cursor, in order: user events with their request IP and user agent, and admin events with their diff, every secret masked (#539).",
  }),
  definePermission({
    id: 'serverInfo.read',
    class: 'read',
    resource: 'serverInfo',
    description:
      'Read what describes the whole deployment: the QAuth release it runs, its deployment switches and the experimental features it turns on (#677).',
    operatorRealmOnly: true,
  }),
  definePermission({
    id: 'approvals.read',
    class: 'read',
    resource: 'approvals',
    description:
      'Read the approval requests of security operations and where each one stands.',
  }),
  definePermission({
    id: 'approvals.approve',
    class: 'security',
    resource: 'approvals',
    description:
      "Approve another admin's security operation, with a fresh passkey.",
  }),
]);

/** The catalog the auth server authorizes against. */
export const PERMISSION_REGISTRY: PermissionRegistry =
  createPermissionRegistry(ADMIN_PERMISSIONS);
