import { createHash } from 'node:crypto';

import { canonicalizeJson } from '@qauth-labs/fastify-plugin-db';
import { WEBAUTHN_PROVIDER_TYPE } from '@qauth-labs/fastify-plugin-federation';
import { TOTP_PROVIDER_TYPE } from '@qauth-labs/fastify-plugin-sign-in-engine';
import { ForbiddenError, NotFoundError } from '@qauth-labs/shared-errors';
import type { FastifyInstance, FastifyRequest } from 'fastify';

import { rfc3339 } from '../../api-conventions/time';
import { callerPermissionsOnRealm } from '../../helpers/admin-authority';
import {
  grantedPermissionIds,
  grantFitsRealmRule,
} from '../../helpers/admin-grant-rules';
import type {
  AdminOperationDefinition,
  ClassifyInput,
  RenderedField,
  RenderedOperation,
  RenderInput,
} from '../../helpers/admin-operations';
import {
  PERMISSION_REGISTRY,
  withinCallerRealm,
} from '../../helpers/admin-permissions';
import {
  BUILT_IN_ROLES,
  builtInRoleNameOf,
  effectivePermissions,
} from '../../helpers/admin-roles';
import { ADMIN_SCOPE_LIST } from '../../helpers/admin-scopes';
import { AdministrationConflictError } from '../../helpers/administration-errors';
import { UnprocessableContentError } from '../../helpers/api-request-errors';
import type { AdminCaller } from '../pipeline';
import { readMaskedCredentials } from '../users/credential-states';
import { type DeletableAccount, deletedAgentsField } from '../users/operations';

/**
 * THE ADMINISTRATION OF ADMINS IN THE ADMIN API (ADR-019 Decision 7, issue
 * #1320; the API half of #679): admin accounts and their grants, custom admin
 * roles, and service accounts. Every operation that changes who administers
 * is a security operation with the effect `administration`, registered as
 * its entry in `admin-operations-reserved.ts` says, so `qauth:admin:write`
 * reaches none of them; the self-protecting ones (creating an admin,
 * changing an admin's credentials, granting and removing a role, changing
 * and deleting a custom role) need a second admin wherever the realm makes
 * any operation mandatory (#521).
 *
 * - `admins.*` and `adminGrants.*` need `admins.security`; listing needs
 *   `admins.read`. An admin of a realm is an account that lives in it and
 *   holds an admin grant: a realm-local admin in its realm, an operator
 *   admin in the operator realm (ADR-019 Decision 1). A realm's path names
 *   only its own accounts, so an admin of one realm never reads or changes
 *   another realm's admins.
 * - `adminRoles.*` need `adminRoles.security`; listing needs
 *   `adminRoles.read`. A role's permissions are checked against the catalog
 *   (`validateCustomRole`); a security permission in it still needs
 *   `qauth:admin:security` on the token that uses it.
 * - `serviceAccounts.*` need `serviceAccounts.security` (listing,
 *   `serviceAccounts.read`), operator-realm admins only: service accounts
 *   live in the operator realm. The caller uploads public keys only.
 *
 * Each operation that acts on something that exists reads it (`loadState`),
 * so its approver is shown it as it stood when the approval was filed, and
 * the approval approves the change of that state only. Nothing an approver is
 * shown, and nothing the audit row or an event keeps, carries an enrolment
 * link: the answer of the call that makes one is its only copy.
 */

/** The ids of the operations. */
export const ADMINISTRATION_OPERATION_IDS = Object.freeze({
  listAdmins: 'admins.list',
  createAdmin: 'admins.create',
  deleteAdmin: 'admins.delete',
  updateAdminCredentials: 'admins.credentials.update',
  createGrant: 'adminGrants.create',
  deleteGrant: 'adminGrants.delete',
  listRoles: 'adminRoles.list',
  createRole: 'adminRoles.create',
  updateRole: 'adminRoles.update',
  deleteRole: 'adminRoles.delete',
  listServiceAccounts: 'serviceAccounts.list',
  createServiceAccount: 'serviceAccounts.create',
  deleteServiceAccount: 'serviceAccounts.delete',
  disableServiceAccount: 'serviceAccounts.disable',
  enableServiceAccount: 'serviceAccounts.enable',
} as const);

const IDS = ADMINISTRATION_OPERATION_IDS;

/** The repositories a state reads, with the transaction it reads in. */
type StateServer = Pick<FastifyInstance, 'repositories'>;
type Transaction = Parameters<
  FastifyInstance['repositories']['users']['findById']
>[2];
type Realm = AdminCaller['targetRealm'];

/** The version of a state: the SHA-256 digest, base64url, of its canonical JSON. */
export function administrationStateVersion(state: unknown): string {
  return createHash('sha256')
    .update(canonicalizeJson(state), 'utf8')
    .digest('base64url');
}

/** The target of a grant as the API names it: a realm's id, or `*` for every realm. */
export const EVERY_REALM = '*';

/** A role a request names: a built-in one by name, or a custom role of the realm by id. */
export type RoleReference =
  | { readonly builtIn: string }
  | { readonly customRoleId: string };

/** The role a grant gives, as its approver is shown it. */
export type GrantRoleState =
  | {
      readonly kind: 'built-in';
      readonly name: string;
      readonly permissions: readonly string[];
    }
  | {
      readonly kind: 'custom';
      readonly id: string;
      readonly name: string;
      readonly permissions: readonly string[];
    };

/** The built-in role that lets a service account delete a realm's accounts unattended (#1090). */
const UNATTENDED_ROLE = 'account-closer';

/**
 * The role `reference` names, in the realm: a built-in role, or a custom role
 * of the realm that is not disabled.
 *
 * @throws UnprocessableContentError for a role the realm does not hold
 * @throws AdministrationConflictError (`role_disabled`) for a disabled one
 */
async function readGrantRole(
  server: StateServer,
  realm: Realm,
  reference: RoleReference,
  tx?: Transaction
): Promise<GrantRoleState> {
  if ('builtIn' in reference) {
    const name = builtInRoleNameOf(reference.builtIn);
    if (name === undefined) {
      throw new UnprocessableContentError(
        [{ pointer: '/role/builtIn', message: 'names no built-in admin role' }],
        'The request names an admin role that does not exist.'
      );
    }
    if (name === UNATTENDED_ROLE) {
      // ADR-019 Decision 7 (amended 2026-11-16): the operator grants it on
      // the host, on one named realm, as the service-accounts command does.
      throw new UnprocessableContentError(
        [
          {
            pointer: '/role/builtIn',
            message: `${UNATTENDED_ROLE} is granted on the host only`,
          },
        ],
        'The request names an admin role the admin API does not grant.'
      );
    }
    return {
      kind: 'built-in',
      name,
      permissions: [...BUILT_IN_ROLES[name].permissionIds],
    };
  }
  const role = await server.repositories.adminRoles.findById(
    realm.id,
    reference.customRoleId,
    tx
  );
  if (role === undefined) {
    throw new UnprocessableContentError(
      [
        {
          pointer: '/role/customRoleId',
          message: 'names no custom admin role of this realm',
        },
      ],
      'The request names an admin role that does not exist.'
    );
  }
  if (role.disabledAt !== null)
    throw new AdministrationConflictError('role_disabled');
  return {
    kind: 'custom',
    id: role.id,
    name: role.name,
    permissions: [...role.permissionIds],
  };
}

/**
 * The realm a grant covers, as the request names it, by the realm rule of
 * #510: an account of the realm holds grants on its own realm; an account of
 * the operator realm, on any realm or on every realm (`*`). A custom role is
 * its realm's: it is granted on that realm only.
 *
 * @throws UnprocessableContentError for a target the rule refuses, or a realm
 *   that does not exist
 */
async function readGrantTarget(
  server: StateServer,
  realm: Realm,
  role: GrantRoleState,
  body: GrantBody,
  tx?: Transaction
): Promise<string> {
  const target = body.everyRealm === true ? EVERY_REALM : body.targetRealmId;
  const pointer = body.everyRealm === true ? '/everyRealm' : '/targetRealmId';
  const refused = (message: string): never => {
    throw new UnprocessableContentError(
      [{ pointer, message }],
      'The grant names a realm its account cannot hold a grant on.'
    );
  };
  if (target === undefined || target.toLowerCase() === realm.id)
    return realm.id;
  if (!realm.isOperator) {
    return refused(
      'an account of a realm other than the operator realm holds grants on its own realm only'
    );
  }
  if (role.kind === 'custom') {
    // A custom role is its realm's: it is granted for that realm only.
    return refused('a custom role is granted on its own realm only');
  }
  if (target === EVERY_REALM) return EVERY_REALM;
  const other = await server.repositories.realms.findById(target, tx);
  if (other === undefined) return refused('names no realm');
  return other.id;
}

/**
 * The caller whose own grants bound what an administration operation gives
 * (#1320): an admin gives no one, itself included, more than it holds.
 */
export type Granter = Pick<AdminCaller, 'issuerRealm' | 'userId' | 'operator'>;

/** A realm a grant covers, or every realm. */
type GrantTarget = Pick<Realm, 'id' | 'isOperator'> | typeof EVERY_REALM;

/**
 * What `granter` holds through its own live grants on `target`: its roles'
 * permissions, whatever its token's scopes. On every realm, only what its
 * grants on every realm give.
 */
async function heldPermissions(
  server: StateServer,
  granter: Granter,
  target: GrantTarget,
  tx?: Transaction
): Promise<ReadonlySet<string>> {
  if (target !== EVERY_REALM) {
    return callerPermissionsOnRealm(server, granter, target, ADMIN_SCOPE_LIST, {
      tx,
    });
  }
  if (!granter.operator) return new Set<string>();
  const live = await server.repositories.adminGrants.listLive(
    granter.issuerRealm.id,
    granter.userId,
    tx
  );
  return effectivePermissions(
    live
      .filter(
        (grant) =>
          grant.grant.targetRealmId === null &&
          grantFitsRealmRule(grant, granter.issuerRealm)
      )
      .flatMap((grant) => grantedPermissionIds(grant)),
    ADMIN_SCOPE_LIST
  );
}

/** The realm `targetRealmId` names, or every realm; `undefined` for one that is gone. */
async function grantTargetOf(
  server: StateServer,
  realm: Realm,
  targetRealmId: string | null,
  tx?: Transaction
): Promise<GrantTarget | undefined> {
  if (targetRealmId === null || targetRealmId === EVERY_REALM)
    return EVERY_REALM;
  if (targetRealmId === realm.id) return realm;
  return server.repositories.realms.findById(targetRealmId, tx);
}

/**
 * Refuse `permissions`, given to an account of `realm` on `target`, unless
 * `granter` holds every one of them there. Only what the account could use
 * counts: a grantable permission, and for an account outside the operator
 * realm none of those only an operator-realm admin uses (#694).
 *
 * @throws ForbiddenError naming what the caller lacks
 */
async function refuseBeyondGranter(
  server: StateServer,
  granter: Granter,
  realm: Pick<Realm, 'isOperator'>,
  permissions: readonly string[],
  target: GrantTarget | undefined,
  tx: Transaction | undefined,
  what: string
): Promise<void> {
  const given = withinCallerRealm(
    new Set(permissions.filter((id) => PERMISSION_REGISTRY.isGrantable(id))),
    realm.isOperator,
    PERMISSION_REGISTRY
  );
  if (given.size === 0) return;
  const held =
    target === undefined
      ? new Set<string>()
      : await heldPermissions(server, granter, target, tx);
  const lacking = [...given].filter((id) => !held.has(id)).sort();
  if (lacking.length > 0) {
    const where =
      target === EVERY_REALM ? 'on every realm' : 'on the realm it covers';
    throw new ForbiddenError(
      `${what} gives permissions the caller does not hold ${where}: ${lacking.join(', ')}`
    );
  }
}

/**
 * Refuse a grant, of `admins.create` or `adminGrants.create`, that gives
 * what `granter` does not hold on the realm it covers.
 */
export async function refuseGrantBeyondGranter(
  server: StateServer,
  granter: Granter,
  realm: Realm,
  state: AdminCreationState,
  tx?: Transaction
): Promise<void> {
  const target = await grantTargetOf(server, realm, state.targetRealmId, tx);
  await refuseBeyondGranter(
    server,
    granter,
    realm,
    state.role.permissions,
    target,
    tx,
    'The grant'
  );
}

/**
 * The permissions over a realm's own accounts a first grant needs: what
 * `admins.credentials.update` and `admins.delete` do to an admin account,
 * these do to any other.
 */
const ACCOUNT_AUTHORITY: readonly string[] = ['users.security', 'users.delete'];

/**
 * Refuse to make an admin of a person's account that holds no live grant
 * unless `granter` holds, on the account's realm, the authority over it that
 * the grant brings: from then on the administration of admins reaches the
 * account's credentials and its deletion. An account that is an admin
 * already, and a service account, whose credentials and deletion that
 * administration refuses, need nothing more.
 *
 * @throws ForbiddenError naming what the caller lacks
 */
export async function refuseFirstGrantBeyondGranter(
  server: StateServer,
  granter: Granter,
  realm: Realm,
  state: GrantCreationState,
  tx?: Transaction
): Promise<void> {
  if (state.account.kind === 'service_account') return;
  const grants = await server.repositories.adminGrants.listByUser(
    realm.id,
    state.account.id,
    tx
  );
  if (grants.some((grant) => grant.revokedAt === null)) return;
  const held = await heldPermissions(server, granter, realm, tx);
  const lacking = ACCOUNT_AUTHORITY.filter((id) => !held.has(id));
  if (lacking.length > 0) {
    throw new ForbiddenError(
      `Making an admin of an account that is not one needs permissions the caller does not hold on its realm: ${lacking.join(', ')}`
    );
  }
}

/**
 * Refuse a change of the credentials of an admin that holds more than
 * `granter`: whoever replaces an admin's passkey can sign in as that admin,
 * so the caller holds, on the realm each live grant of the account covers,
 * everything that grant gives.
 */
export async function refuseCredentialsBeyondGranter(
  server: StateServer,
  granter: Granter,
  realm: Realm,
  accountId: string,
  tx?: Transaction,
  what = "A change of this admin's credentials"
): Promise<void> {
  const live = await server.repositories.adminGrants.listLive(
    realm.id,
    accountId,
    tx
  );
  for (const grant of live) {
    if (!grantFitsRealmRule(grant, realm)) continue;
    const target = await grantTargetOf(
      server,
      realm,
      grant.grant.targetRealmId,
      tx
    );
    await refuseBeyondGranter(
      server,
      granter,
      realm,
      grantedPermissionIds(grant),
      target,
      tx,
      what
    );
  }
}

/**
 * Refuse a change of a client that obtains admin tokens when an admin of the
 * realm holds more than `granter`: the realm's admins sign in through such a
 * client, so the caller holds, on the realm each of their live grants covers,
 * everything that grant gives, as for a change of their credentials
 * ({@link refuseCredentialsBeyondGranter}). A service account signs in
 * through no client but its own, so its grants count for nothing here.
 */
export async function refuseAdminClientBeyondGranter(
  server: StateServer,
  granter: Granter,
  realm: Realm,
  tx?: Transaction
): Promise<void> {
  const held = await server.repositories.adminGrants.listHeldInRealm(
    realm.id,
    tx
  );
  // One check per realm covered, whatever the number of admins.
  const given = new Map<string | null, Set<string>>();
  for (const grant of held) {
    if (grant.account.isServiceAccount || !grantFitsRealmRule(grant, realm))
      continue;
    const { targetRealmId } = grant.grant;
    const permissions = given.get(targetRealmId) ?? new Set<string>();
    for (const id of grantedPermissionIds(grant)) permissions.add(id);
    given.set(targetRealmId, permissions);
  }
  for (const [targetRealmId, permissions] of given) {
    await refuseBeyondGranter(
      server,
      granter,
      realm,
      [...permissions],
      await grantTargetOf(server, realm, targetRealmId, tx),
      tx,
      'A change of a client the admins of this realm sign in through'
    );
  }
}

/**
 * The authority a change of a client that obtains admin tokens needs over the
 * realm's admins: `admins.security`, and no less than any of them holds
 * ({@link refuseAdminClientBeyondGranter}). A caller whose roles hold the
 * permission and whose token's scopes do not is left to the classification,
 * which names the scope to ask for.
 *
 * @throws ForbiddenError
 */
export async function refuseAdminClientAuthority(
  server: StateServer,
  caller: Granter & Pick<AdminCaller, 'permissions' | 'rolePermissions'>,
  realm: Realm,
  tx?: Transaction
): Promise<void> {
  if (!caller.rolePermissions.has('admins.security')) {
    throw new ForbiddenError(
      'A change of a client that obtains admin tokens needs the permission admins.security'
    );
  }
  if (!caller.permissions.has('admins.security')) return;
  await refuseAdminClientBeyondGranter(server, caller, realm, tx);
}

/** The realm policy that lets a workload token act as a service account (#526). */
export const WORKLOAD_ISSUERS_POLICY = 'admin.workloadIssuers';

/** A change of one realm policy: its path, and the value before and after. */
type PolicyValueChange = Readonly<{
  path: string;
  before?: unknown;
  after?: unknown;
}>;

/** The entries of a value of {@link WORKLOAD_ISSUERS_POLICY}, each by its canonical text. */
function workloadIssuerEntries(value: unknown): Map<string, string> {
  const entries = Array.isArray(value)
    ? (value as { serviceAccount: string }[])
    : [];
  return new Map(
    entries.map((entry) => [canonicalizeJson(entry), entry.serviceAccount])
  );
}

/**
 * Refuse a change of the operator realm's policies that trusts a workload
 * issuer for a service account that holds more than `granter`: whoever signs
 * that issuer's tokens acts as the account, so an entry is a credential of it,
 * and the caller holds, on the realm each live grant of the account covers,
 * everything that grant gives ({@link refuseCredentialsBeyondGranter}). An
 * entry that names no account of the realm yet, or one with no live grant,
 * waits for one that may be given anything, so it needs what `security-admin`
 * gives on every realm. An entry
 * that stays as it was, or goes, gives nothing.
 *
 * @throws ForbiddenError naming what the caller lacks
 */
export async function refuseWorkloadIssuersBeyondGranter(
  server: StateServer,
  granter: Granter,
  realm: Realm,
  changes: readonly PolicyValueChange[],
  tx?: Transaction
): Promise<void> {
  // Service accounts live in the operator realm, and only its entries are read.
  if (!realm.isOperator) return;
  const names = new Set<string>();
  for (const change of changes) {
    if (change.path !== WORKLOAD_ISSUERS_POLICY) continue;
    const before = workloadIssuerEntries(change.before);
    for (const [entry, name] of workloadIssuerEntries(change.after)) {
      if (!before.has(entry)) names.add(name);
    }
  }
  for (const name of names) {
    const account = await server.repositories.serviceAccounts.findByName(
      realm.id,
      name,
      tx
    );
    const grants =
      account === undefined
        ? []
        : await server.repositories.adminGrants.listLive(
            realm.id,
            account.userId,
            tx
          );
    if (
      account !== undefined &&
      grants.some((grant) => grantFitsRealmRule(grant, realm))
    ) {
      await refuseCredentialsBeyondGranter(
        server,
        granter,
        realm,
        account.userId,
        tx,
        'A workload issuer trusted for this service account'
      );
      continue;
    }
    await refuseBeyondGranter(
      server,
      granter,
      realm,
      BUILT_IN_ROLES['security-admin'].permissionIds,
      EVERY_REALM,
      tx,
      'A workload issuer trusted for a service account that holds no grant yet'
    );
  }
}

/** A custom role as {@link refuseRoleBeyondGranter} compares it. */
export interface RoleGives {
  readonly permissions: readonly string[];
  readonly disabled: boolean;
}

/**
 * Refuse a custom role, created or changed, that gives what `granter` does
 * not hold on the realm: every permission it lists that it did not give
 * before (`before`: the role as it stands, `null` for a new one). Disabling
 * a role gives nothing.
 */
export async function refuseRoleBeyondGranter(
  server: StateServer,
  granter: Granter,
  realm: Realm,
  before: RoleGives | null,
  after: RoleGives,
  tx?: Transaction
): Promise<void> {
  if (after.disabled) return;
  const gave = new Set(
    before === null || before.disabled ? [] : before.permissions
  );
  const added = after.permissions.filter((id) => !gave.has(id));
  await refuseBeyondGranter(
    server,
    granter,
    realm,
    added,
    realm,
    tx,
    'The role'
  );
}

/** An account of the realm, as the approver of a change of its grants is shown it. */
export interface GrantedAccountState {
  readonly id: string;
  readonly createdAt: number;
  readonly kind: 'person' | 'service_account';
}

/** What `admins.create` grants, as its approver is shown it and the approval binds. */
export interface AdminCreationState {
  readonly realmId: string;
  readonly role: GrantRoleState;
  readonly targetRealmId: string;
}

/** What `adminGrants.create` grants, and to whom. */
export interface GrantCreationState extends AdminCreationState {
  readonly account: GrantedAccountState;
}

/**
 * The body of a grant's creation: the role and where it applies, one realm
 * (the path's when absent) or, with `everyRealm`, every realm.
 */
interface GrantBody {
  readonly role?: RoleReference;
  readonly targetRealmId?: string;
  readonly everyRealm?: boolean;
}

/** The body of an admin's creation. */
interface AdminCreationBody extends GrantBody {
  readonly expiresInMinutes?: number;
}

/**
 * What `admins.create` meets: the role and its target, in a realm that can
 * enrol an admin (one with an issuer, enabled).
 */
export async function readAdminCreationState(
  server: StateServer,
  realm: Realm,
  body: AdminCreationBody,
  tx?: Transaction
): Promise<AdminCreationState> {
  if (realm.issuer === null) throw new AdministrationConflictError('no_issuer');
  if (!realm.enabled) throw new AdministrationConflictError('realm_disabled');
  if (body.role === undefined)
    throw new Error('admins.create reads its role from the body');
  const role = await readGrantRole(server, realm, body.role, tx);
  const targetRealmId = await readGrantTarget(server, realm, role, body, tx);
  return { realmId: realm.id, role, targetRealmId };
}

/** Whether `grant` names `role` on `target`. */
function sameGrant(
  grant: {
    readonly builtInRole: string | null;
    readonly roleId: string | null;
    readonly targetRealmId: string | null;
  },
  role: GrantRoleState,
  targetRealmId: string
): boolean {
  const target = targetRealmId === EVERY_REALM ? null : targetRealmId;
  if (grant.targetRealmId !== target) return false;
  return role.kind === 'built-in'
    ? grant.builtInRole === role.name
    : grant.roleId === role.id;
}

/**
 * What `adminGrants.create` meets: the account of the realm, and the role
 * and its target.
 *
 * @throws NotFoundError when the realm holds no such account
 * @throws AdministrationConflictError (`grant_exists`) when the account holds
 *   this role on this target already
 */
export async function readGrantCreationState(
  server: StateServer,
  realm: Realm,
  accountId: string,
  body: GrantBody,
  tx?: Transaction
): Promise<GrantCreationState> {
  const user = await server.repositories.users.findById(
    realm.id,
    accountId,
    tx
  );
  if (user === undefined) throw new NotFoundError('Account', accountId);
  if (body.role === undefined)
    throw new Error('adminGrants.create reads its role from the body');
  const role = await readGrantRole(server, realm, body.role, tx);
  const targetRealmId = await readGrantTarget(server, realm, role, body, tx);
  const grants = await server.repositories.adminGrants.listByUser(
    realm.id,
    user.id,
    tx
  );
  if (
    grants.some(
      (grant) =>
        grant.revokedAt === null && sameGrant(grant, role, targetRealmId)
    )
  ) {
    throw new AdministrationConflictError('grant_exists');
  }
  const serviceAccount =
    user.isServiceAccount ||
    (await server.repositories.serviceAccounts.findByUser(
      realm.id,
      user.id,
      tx
    )) !== undefined;
  return {
    realmId: realm.id,
    account: {
      id: user.id,
      createdAt: user.createdAt,
      kind: serviceAccount ? 'service_account' : 'person',
    },
    role,
    targetRealmId,
  };
}

/** A grant as the approver of its removal, and the audit row, show it. */
export interface GrantState {
  readonly role:
    | { readonly builtIn: string }
    | { readonly customRoleId: string; readonly name: string | null };
  readonly targetRealmId: string;
  readonly createdAt: number;
}

/** What `adminGrants.delete` meets: `grant: null` when the account holds no such live grant. */
export interface GrantDeletionState {
  readonly accountId: string;
  readonly grantId: string;
  readonly grant: GrantState | null;
}

/** {@link GrantState} of a stored grant. */
async function grantStateOf(
  server: StateServer,
  realm: Realm,
  grant: {
    readonly builtInRole: string | null;
    readonly roleId: string | null;
    readonly targetRealmId: string | null;
    readonly createdAt: number;
  },
  tx?: Transaction
): Promise<GrantState> {
  const role =
    grant.roleId === null
      ? { builtIn: grant.builtInRole ?? '' }
      : {
          customRoleId: grant.roleId,
          name:
            (
              await server.repositories.adminRoles.findById(
                realm.id,
                grant.roleId,
                tx
              )
            )?.name ?? null,
        };
  return {
    role,
    targetRealmId: grant.targetRealmId ?? EVERY_REALM,
    createdAt: grant.createdAt,
  };
}

/**
 * What `adminGrants.delete` meets. An account the realm does not hold, a
 * grant it does not hold and a grant revoked already read alike: there is
 * nothing to remove, and the call answers as a removal does.
 */
export async function readGrantDeletionState(
  server: StateServer,
  realm: Realm,
  accountId: string,
  grantId: string,
  tx?: Transaction
): Promise<GrantDeletionState> {
  const ids = {
    accountId: accountId.toLowerCase(),
    grantId: grantId.toLowerCase(),
  };
  const user = await server.repositories.users.findById(
    realm.id,
    accountId,
    tx
  );
  if (user === undefined) return { ...ids, grant: null };
  const grants = await server.repositories.adminGrants.listByUser(
    realm.id,
    user.id,
    tx
  );
  const grant = grants.find((candidate) => candidate.id === ids.grantId);
  if (grant === undefined || grant.revokedAt !== null)
    return { ...ids, grant: null };
  return { ...ids, grant: await grantStateOf(server, realm, grant, tx) };
}

/**
 * Refuse a service account's account, and one that holds no admin grant
 * that is not revoked: the administration of admins changes an admin's
 * credentials only.
 *
 * @throws NotFoundError when the realm holds no such account
 */
async function adminAccountOfRealm(
  server: StateServer,
  realm: Realm,
  accountId: string,
  tx?: Transaction
) {
  const user = await server.repositories.users.findById(
    realm.id,
    accountId,
    tx
  );
  if (user === undefined) throw new NotFoundError('Account', accountId);
  if (
    user.isServiceAccount ||
    (await server.repositories.serviceAccounts.findByUser(
      realm.id,
      user.id,
      tx
    )) !== undefined
  ) {
    throw new AdministrationConflictError('service_account');
  }
  return user;
}

/** An admin's credentials, as the approver of their change is shown them. */
export interface AdminCredentialsState {
  readonly accountId: string;
  readonly createdAt: number;
  readonly credentials: Awaited<ReturnType<typeof readMaskedCredentials>>;
  /** Whether it holds recovery codes, which the change deletes. */
  readonly recoveryCodes: boolean;
}

/**
 * The credentials `admins.credentials.update` removes: an admin's passkeys
 * and authenticator apps, the ones migration 0096's `admin_credentials_remove`
 * deletes.
 */
const REMOVABLE_CREDENTIAL_TYPES: readonly string[] = [
  WEBAUTHN_PROVIDER_TYPE,
  TOTP_PROVIDER_TYPE,
];

/** The body of `admins.credentials.update`. */
export interface AdminCredentialsBody {
  /** The ids of credentials to remove. */
  readonly remove?: readonly string[];
  /** A new one-time enrolment link, which replaces any the account had. */
  readonly enrolment?: { readonly expiresInMinutes?: number };
}

/**
 * What `admins.credentials.update` meets: an admin account of the realm and
 * its credentials. Each credential the body removes is one of them.
 *
 * @throws NotFoundError when the realm holds no such account
 * @throws AdministrationConflictError for a service account, an account that
 *   holds no live grant, and a new enrolment in a realm that cannot enrol or
 *   for a disabled account
 * @throws UnprocessableContentError for a credential the account does not
 *   hold, or one that is neither a passkey nor an authenticator app
 */
export async function readAdminCredentialsState(
  server: StateServer,
  realm: Realm,
  accountId: string,
  body: AdminCredentialsBody,
  tx?: Transaction
): Promise<AdminCredentialsState> {
  const user = await adminAccountOfRealm(server, realm, accountId, tx);
  const grants = await server.repositories.adminGrants.listByUser(
    realm.id,
    user.id,
    tx
  );
  if (!grants.some((grant) => grant.revokedAt === null)) {
    throw new AdministrationConflictError('not_an_admin');
  }
  if (body.enrolment !== undefined) {
    if (realm.issuer === null)
      throw new AdministrationConflictError('no_issuer');
    if (!realm.enabled) throw new AdministrationConflictError('realm_disabled');
    // Its person could not sign in through the link: the enrolment page
    // refuses a disabled account.
    if (!user.enabled)
      throw new AdministrationConflictError('account_disabled');
  }
  const credentials = await readMaskedCredentials(
    server,
    realm.id,
    user.id,
    tx
  );
  const held = new Set(credentials.map((credential) => credential.id));
  const unknown = (body.remove ?? []).flatMap((id, index) =>
    held.has(id.toLowerCase())
      ? []
      : [
          {
            pointer: `/remove/${index}`,
            message: 'names no credential of the account',
          },
        ]
  );
  if (unknown.length > 0) {
    throw new UnprocessableContentError(
      unknown,
      'The request removes a credential the account does not hold.'
    );
  }
  // A password holds the account's sign-in address, and an upstream or
  // wallet credential its identity: none of them is changed here (#690).
  const types = new Map(
    credentials.map((credential) => [credential.id, credential.type])
  );
  const other = (body.remove ?? []).flatMap((id, index) =>
    REMOVABLE_CREDENTIAL_TYPES.includes(types.get(id.toLowerCase()) ?? '')
      ? []
      : [
          {
            pointer: `/remove/${index}`,
            message: 'is neither a passkey nor an authenticator app',
          },
        ]
  );
  if (other.length > 0) {
    throw new UnprocessableContentError(
      other,
      'The request removes a credential other than a passkey or an authenticator app.'
    );
  }
  const codes = await server.repositories.userRecoveryCodes.currentSet(
    realm.id,
    user.id,
    tx
  );
  return {
    accountId: user.id,
    createdAt: user.createdAt,
    credentials,
    recoveryCodes: codes !== undefined,
  };
}

/** An admin account `admins.delete` deletes: its credentials and every grant it held. */
export interface DeletableAdminAccount extends DeletableAccount {
  readonly grants: readonly {
    readonly id: string;
    readonly createdAt: number;
    readonly revokedAt: number | null;
  }[];
}

/** What `admins.delete` meets: `account: null` when the realm holds no account with that id. */
export interface AdminDeletionState {
  readonly userId: string;
  readonly account: DeletableAdminAccount | null;
}

/**
 * What `admins.delete` meets: an account of the realm that held an admin
 * grant and holds none that is not revoked. An id the realm does not hold
 * reads as `account: null`.
 *
 * @throws AdministrationConflictError for a service account, an account that
 *   never held a grant, and one that still holds one
 */
export async function readAdminDeletionState(
  server: StateServer,
  realmId: string,
  userId: string,
  tx?: Transaction
): Promise<AdminDeletionState> {
  const user = await server.repositories.users.findById(realmId, userId, tx);
  if (user === undefined)
    return { userId: userId.toLowerCase(), account: null };
  if (
    user.isServiceAccount ||
    (await server.repositories.serviceAccounts.findByUser(
      realmId,
      user.id,
      tx
    )) !== undefined
  ) {
    throw new AdministrationConflictError('service_account');
  }
  const grants = await server.repositories.adminGrants.listByUser(
    realmId,
    user.id,
    tx
  );
  if (grants.length === 0)
    throw new AdministrationConflictError('not_an_admin');
  if (grants.some((grant) => grant.revokedAt === null)) {
    throw new AdministrationConflictError('holds_grants');
  }
  const credentials = await readMaskedCredentials(server, realmId, user.id, tx);
  const agents = await server.repositories.agents.countByOwner(
    realmId,
    user.id,
    tx
  );
  return {
    userId: user.id,
    account: {
      createdAt: user.createdAt,
      enabled: user.enabled,
      credentials,
      agents,
      grants: grants
        .map((grant) => ({
          id: grant.id,
          createdAt: grant.createdAt,
          revokedAt: grant.revokedAt,
        }))
        .sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0)),
    },
  };
}

/** A custom role, as the approver of its change or deletion is shown it. */
export interface AdminRoleState {
  readonly id: string;
  readonly name: string;
  readonly permissions: readonly string[];
  readonly disabled: boolean;
  /** How many grants not revoked name it: what a change of it changes. */
  readonly liveGrants: number;
}

/** What `adminRoles.delete` meets: `role: null` when the realm holds no such role. */
export interface AdminRoleDeletionState {
  readonly roleId: string;
  readonly role: AdminRoleState | null;
}

/**
 * The custom role `roleId` of the realm, or `undefined`.
 */
async function readRole(
  server: StateServer,
  realmId: string,
  roleId: string,
  tx?: Transaction
): Promise<{ state: AdminRoleState; revokedGrants: number } | undefined> {
  const role = await server.repositories.adminRoles.findById(
    realmId,
    roleId,
    tx
  );
  if (role === undefined) return undefined;
  const grants = await server.repositories.adminGrants.countByRole(role.id, tx);
  return {
    state: {
      id: role.id,
      name: role.name,
      permissions: [...role.permissionIds],
      disabled: role.disabledAt !== null,
      liveGrants: grants.live,
    },
    revokedGrants: grants.revoked,
  };
}

/**
 * What `adminRoles.update` meets.
 *
 * @throws NotFoundError when the realm holds no such role
 */
export async function readAdminRoleState(
  server: StateServer,
  realmId: string,
  roleId: string,
  tx?: Transaction
): Promise<AdminRoleState> {
  const read = await readRole(server, realmId, roleId, tx);
  if (read === undefined) throw new NotFoundError('AdminRole', roleId);
  return read.state;
}

/**
 * What `adminRoles.delete` meets: `role: null` for an id the realm does not
 * hold.
 *
 * @throws AdministrationConflictError (`role_in_use`) for a role a grant
 *   names, a revoked one included
 */
export async function readAdminRoleDeletionState(
  server: StateServer,
  realmId: string,
  roleId: string,
  tx?: Transaction
): Promise<AdminRoleDeletionState> {
  const read = await readRole(server, realmId, roleId, tx);
  if (read === undefined) return { roleId: roleId.toLowerCase(), role: null };
  if (read.state.liveGrants + read.revokedGrants > 0) {
    throw new AdministrationConflictError('role_in_use');
  }
  return { roleId: read.state.id, role: read.state };
}

/**
 * The version of what `adminRoles.delete` meets. A role's is the version of
 * its own state, the one its `ETag` and `adminRoles.update` carry, so the
 * `ETag` a write answered is an `If-Match` for its deletion as for its change.
 */
export function roleDeletionVersion(state: AdminRoleDeletionState): string {
  return administrationStateVersion(state.role ?? state);
}

/** A service account, as the approver of its change is shown it. */
export interface ServiceAccountState {
  readonly id: string;
  readonly name: string;
  readonly userId: string;
  /** The `client_id` it signs in with. */
  readonly clientId: string;
  readonly enabled: boolean;
  /**
   * The admin grants not revoked it holds, by id: an approval of its
   * enabling binds what the account is given back, not only how many (#1320).
   */
  readonly grants: readonly ServiceAccountGrant[];
}

/** A grant not revoked of a service account, as its approver is shown it. */
export interface ServiceAccountGrant {
  readonly id: string;
  /** `built-in:<name>` or `custom:<role id>`. */
  readonly role: string;
  /** The realm it covers; `null` for every realm. */
  readonly targetRealmId: string | null;
}

/** What a service account's operation meets: `account: null` when the realm holds none with that id. */
export interface ServiceAccountOperationState {
  readonly id: string;
  readonly account: ServiceAccountState | null;
}

/**
 * Refuse a realm other than the operator realm: service accounts live in
 * the operator realm alone (ADR-019 Decision 7).
 *
 * @throws NotFoundError for any other realm
 */
export function assertOperatorRealm(realm: Realm): void {
  if (!realm.isOperator) throw new NotFoundError('ServiceAccounts', realm.id);
}

/** The service account `id` of the operator realm, as its operations meet it. */
export async function readServiceAccountState(
  server: StateServer,
  realm: Realm,
  id: string,
  tx?: Transaction
): Promise<ServiceAccountOperationState> {
  assertOperatorRealm(realm);
  const account = await server.repositories.serviceAccounts.findById(
    realm.id,
    id,
    tx
  );
  if (account === undefined) return { id: id.toLowerCase(), account: null };
  const client = await server.repositories.oauthClients.findById(
    realm.id,
    account.clientId,
    tx
  );
  const grants = await server.repositories.adminGrants.listByUser(
    realm.id,
    account.userId,
    tx
  );
  return {
    id: account.id,
    account: {
      id: account.id,
      name: account.name,
      userId: account.userId,
      clientId: client?.clientId ?? '',
      enabled: account.enabled,
      grants: grants
        .filter((grant) => grant.revokedAt === null)
        .map((grant) => ({
          id: grant.id,
          role:
            grant.roleId === null
              ? `built-in:${grant.builtInRole}`
              : `custom:${grant.roleId}`,
          targetRealmId: grant.targetRealmId,
        }))
        .sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0)),
    },
  };
}

/** The admin caller a `loadState` reads for. */
function callerOf(request: FastifyRequest, operation: string): AdminCaller {
  const caller = request.adminPipeline?.authority;
  if (caller === undefined) {
    throw new Error(
      `${operation} reads its state only behind the admin pipeline`
    );
  }
  return caller;
}

/** A path parameter, as the route's schema holds it: a UUID. */
function pathParam(input: ClassifyInput, name: string): string {
  const value = ((input.params ?? {}) as Record<string, unknown>)[name];
  if (typeof value !== 'string') throw new NotFoundError(name, String(value));
  return value;
}

function bodyOf<Body>(input: ClassifyInput): Body {
  return (input.body ?? {}) as Body;
}

// The `loadState` of each operation that reads one: what the path and the
// body name, in the realm the authority stage resolved, read in the
// handler's transaction inside one (`approvals.create` files from its own).

const loadAdminCreation = async (
  request: FastifyRequest,
  input: ClassifyInput
) => {
  const caller = callerOf(request, IDS.createAdmin);
  const tx = request.adminPipeline?.transaction;
  const state = await readAdminCreationState(
    request.server,
    caller.targetRealm,
    bodyOf<AdminCreationBody>(input),
    tx
  );
  await refuseGrantBeyondGranter(
    request.server,
    caller,
    caller.targetRealm,
    state,
    tx
  );
  return state;
};

const loadAdminDeletion = (request: FastifyRequest, input: ClassifyInput) =>
  readAdminDeletionState(
    request.server,
    callerOf(request, IDS.deleteAdmin).targetRealm.id,
    pathParam(input, 'accountId'),
    request.adminPipeline?.transaction
  );

const loadAdminCredentials = async (
  request: FastifyRequest,
  input: ClassifyInput
) => {
  const caller = callerOf(request, IDS.updateAdminCredentials);
  const tx = request.adminPipeline?.transaction;
  const state = await readAdminCredentialsState(
    request.server,
    caller.targetRealm,
    pathParam(input, 'accountId'),
    bodyOf<AdminCredentialsBody>(input),
    tx
  );
  await refuseCredentialsBeyondGranter(
    request.server,
    caller,
    caller.targetRealm,
    state.accountId,
    tx
  );
  return state;
};

const loadGrantCreation = async (
  request: FastifyRequest,
  input: ClassifyInput
) => {
  const caller = callerOf(request, IDS.createGrant);
  const tx = request.adminPipeline?.transaction;
  const state = await readGrantCreationState(
    request.server,
    caller.targetRealm,
    pathParam(input, 'accountId'),
    bodyOf<GrantBody>(input),
    tx
  );
  await refuseGrantBeyondGranter(
    request.server,
    caller,
    caller.targetRealm,
    state,
    tx
  );
  await refuseFirstGrantBeyondGranter(
    request.server,
    caller,
    caller.targetRealm,
    state,
    tx
  );
  return state;
};

const loadGrantDeletion = (request: FastifyRequest, input: ClassifyInput) =>
  readGrantDeletionState(
    request.server,
    callerOf(request, IDS.deleteGrant).targetRealm,
    pathParam(input, 'accountId'),
    pathParam(input, 'grantId'),
    request.adminPipeline?.transaction
  );

const loadRole = async (request: FastifyRequest, input: ClassifyInput) => {
  const caller = callerOf(request, IDS.updateRole);
  const tx = request.adminPipeline?.transaction;
  const state = await readAdminRoleState(
    request.server,
    caller.targetRealm.id,
    pathParam(input, 'roleId'),
    tx
  );
  const body = bodyOf<{ permissions?: readonly string[]; disabled?: boolean }>(
    input
  );
  await refuseRoleBeyondGranter(
    request.server,
    caller,
    caller.targetRealm,
    state,
    {
      permissions: body.permissions ?? state.permissions,
      disabled: body.disabled ?? state.disabled,
    },
    tx
  );
  return state;
};

const loadRoleDeletion = (request: FastifyRequest, input: ClassifyInput) =>
  readAdminRoleDeletionState(
    request.server,
    callerOf(request, IDS.deleteRole).targetRealm.id,
    pathParam(input, 'roleId'),
    request.adminPipeline?.transaction
  );

const loadServiceAccount =
  (operation: string) => (request: FastifyRequest, input: ClassifyInput) =>
    readServiceAccountState(
      request.server,
      callerOf(request, operation).targetRealm,
      pathParam(input, 'serviceAccountId'),
      request.adminPipeline?.transaction
    );

/**
 * Refuse to delete a service account an entry of the realm's
 * `admin.workloadIssuers` still names: an entry holds the account's name, not
 * its id, so it would act as a later account of that name.
 *
 * @throws AdministrationConflictError (`409`)
 */
export async function refuseTrustedServiceAccountDeletion(
  server: Pick<FastifyInstance, 'policyStore'>,
  realm: Realm,
  state: ServiceAccountOperationState,
  tx?: Transaction
): Promise<void> {
  if (state.account === null) return;
  const { name } = state.account;
  const snapshot = await server.policyStore.get(realm.id, tx);
  const entries = snapshot?.policies.admin.workloadIssuers ?? [];
  if (entries.some((entry) => entry.serviceAccount === name)) {
    throw new AdministrationConflictError('workload_trusted');
  }
}

const loadServiceAccountDeletion = async (
  request: FastifyRequest,
  input: ClassifyInput
) => {
  const { targetRealm } = callerOf(request, IDS.deleteServiceAccount);
  const state = await loadServiceAccount(IDS.deleteServiceAccount)(
    request,
    input
  );
  await refuseTrustedServiceAccountDeletion(
    request.server,
    targetRealm,
    state,
    request.adminPipeline?.transaction
  );
  return state;
};

// What an approver is shown of each request (#512), from the state read at
// filing. Never a key's material, never an enrolment link.

/** The most characters one rendered value holds (`DISPLAY_LIMITS.value`). */
const MAX_VALUE = 1000;

/** `text`, cut to the display's limit. */
function fit(text: string): string {
  return text.length <= MAX_VALUE ? text : `${text.slice(0, MAX_VALUE - 1)}…`;
}

/** The members an RFC 7638 thumbprint is taken over, by key type (AKP: RFC 9964 §6). */
const THUMBPRINT_MEMBERS: Readonly<Record<string, readonly string[]>> = {
  AKP: ['alg', 'kty', 'pub'],
  EC: ['crv', 'kty', 'x', 'y'],
  OKP: ['crv', 'kty', 'x'],
  RSA: ['e', 'kty', 'n'],
};

/**
 * What tells a public key apart for an approver, on one line: its RFC 7638
 * SHA-256 thumbprint, or, for a key type without one here, the SHA-256 of the
 * whole key as canonical JSON. Its `kid` comes last, as the requester chose it.
 */
function publicKeyText(key: Readonly<Record<string, unknown>>): string {
  const text = (value: unknown): string =>
    typeof value === 'string' ? value : JSON.stringify(value);
  const kty = text(key['kty'] ?? '?');
  const members = Object.hasOwn(THUMBPRINT_MEMBERS, kty)
    ? THUMBPRINT_MEMBERS[kty]
    : undefined;
  const known =
    members?.every((member) => typeof key[member] === 'string') === true;
  const hashed = known
    ? Object.fromEntries(members.map((name) => [name, key[name]]))
    : key;
  const digest = createHash('sha256')
    .update(canonicalizeJson(hashed), 'utf8')
    .digest('base64url');
  const kid = key['kid'] === undefined ? '' : `, kid ${text(key['kid'])}`;
  return fit(
    `${known ? 'thumbprint' : 'SHA-256 of the key'} ${digest}, ${kty}${kid}`
  );
}

/** The fields that show a set of permissions, one per class, strictest first. */
function permissionFields(
  permissions: readonly string[],
  prefix = ''
): RenderedField[] {
  const byClass = new Map<string, string[]>();
  // Each once: an id a request repeats would push the others off the line.
  for (const id of new Set(permissions)) {
    const permissionClass = PERMISSION_REGISTRY.get(id)?.class ?? 'unknown';
    byClass.set(permissionClass, [...(byClass.get(permissionClass) ?? []), id]);
  }
  const fields: RenderedField[] = [];
  for (const permissionClass of ['security', 'write', 'read', 'unknown']) {
    const ids = byClass.get(permissionClass);
    if (ids === undefined) continue;
    fields.push({
      label: `${prefix}${permissionClass} permissions`,
      value: fit(ids.join(', ')),
    });
  }
  if (fields.length === 0)
    fields.push({ label: `${prefix}permissions`, value: 'none' });
  return fields;
}

/** What the approver reads of a role a grant gives. */
function roleText(role: GrantRoleState): string {
  return role.kind === 'built-in'
    ? `built-in role ${role.name}`
    : `custom role ${role.name} (${role.id})`;
}

/** What the approver reads of a grant's target. */
function targetText(targetRealmId: string, realmId: string): string {
  if (targetRealmId === EVERY_REALM) return 'every realm';
  return targetRealmId === realmId
    ? 'this realm'
    : `the realm ${targetRealmId}`;
}

function stateOf<State>(input: RenderInput, what: string): State {
  if (input.state === undefined)
    throw new Error(`${what} is shown against the state it was filed against`);
  return input.state as State;
}

function renderAdminCreation(input: RenderInput): RenderedOperation {
  const state = stateOf<AdminCreationState>(input, 'An admin creation');
  const body = (input.body ?? {}) as AdminCreationBody;
  return {
    title: 'Create an admin account',
    fields: [
      { label: 'role', value: roleText(state.role) },
      { label: 'on', value: targetText(state.targetRealmId, state.realmId) },
      ...permissionFields(state.role.permissions),
      {
        label: 'enrolment link',
        value: `valid for ${body.expiresInMinutes ?? DEFAULT_ENROLMENT_MINUTES} minutes; the call's answer is its only copy`,
      },
      {
        label: 'effect',
        value:
          'A new account of this realm, with no password and no credential, and a one-time link through which its person enrols a passkey. It holds the role from now on; it can approve another admin’s request only 7 days after it was created.',
      },
    ],
  };
}

function renderGrantCreation(input: RenderInput): RenderedOperation {
  const state = stateOf<GrantCreationState>(input, 'A grant');
  return {
    title: 'Grant an admin role',
    fields: [
      {
        label: 'account',
        value: `${state.account.id} (${state.account.kind === 'person' ? 'a person' : 'a service account'})`,
      },
      { label: 'account created', value: rfc3339(state.account.createdAt) },
      { label: 'role', value: roleText(state.role) },
      { label: 'on', value: targetText(state.targetRealmId, state.realmId) },
      ...permissionFields(state.role.permissions),
      {
        label: 'effect',
        value:
          'The account holds the role from now on. A person’s account can approve another admin’s request only 7 days after the grant; a service account never approves.',
      },
    ],
  };
}

function renderGrantDeletion(input: RenderInput): RenderedOperation {
  const state = stateOf<GrantDeletionState>(input, 'A grant removal');
  const title = 'Remove an admin role';
  if (state.grant === null) {
    return {
      title,
      fields: [
        { label: 'account', value: state.accountId },
        { label: 'grant', value: state.grantId },
        {
          label: 'now',
          value:
            'The account holds no such grant that is not revoked: nothing is removed.',
        },
      ],
    };
  }
  const { role } = state.grant;
  return {
    title,
    fields: [
      { label: 'account', value: state.accountId },
      { label: 'grant', value: state.grantId },
      {
        label: 'role',
        value:
          'builtIn' in role
            ? `built-in role ${role.builtIn}`
            : `custom role ${role.name ?? role.customRoleId}`,
      },
      {
        label: 'on',
        value:
          state.grant.targetRealmId === EVERY_REALM
            ? 'every realm'
            : state.grant.targetRealmId,
      },
      { label: 'granted', value: rfc3339(state.grant.createdAt) },
      {
        label: 'effect',
        value:
          'The grant is revoked at once: the account no longer holds the role, and its admin tokens no longer reach what the role gave. The grant is kept, revoked, in the record.',
      },
    ],
  };
}

function renderCredentialsUpdate(input: RenderInput): RenderedOperation {
  const state = stateOf<AdminCredentialsState>(
    input,
    'A change of credentials'
  );
  const body = (input.body ?? {}) as AdminCredentialsBody;
  const removed = new Set((body.remove ?? []).map((id) => id.toLowerCase()));
  const fields: RenderedField[] = [
    { label: 'account', value: state.accountId },
    { label: 'created', value: rfc3339(state.createdAt) },
  ];
  // Every credential removed is shown, then as many kept as the rest of 30.
  const removing = state.credentials.filter((credential) =>
    removed.has(credential.id)
  );
  const keeping = state.credentials.filter(
    (credential) => !removed.has(credential.id)
  );
  const shown = [
    ...removing,
    ...keeping.slice(0, Math.max(0, 30 - removing.length)),
  ];
  for (const credential of shown) {
    fields.push({
      label: `${removed.has(credential.id) ? 'remove' : 'keep'} credential ${credential.type}`,
      value: `${credential.id}${credential.maskedIdentifier === null ? '' : `, identifier ${credential.maskedIdentifier}`}`,
    });
  }
  if (state.credentials.length > shown.length) {
    fields.push({
      label: 'kept credentials',
      value: `${state.credentials.length - shown.length} more`,
    });
  }
  if (state.credentials.length === 0)
    fields.push({ label: 'credentials', value: 'none' });
  fields.push({
    label: 'recovery codes',
    value: state.recoveryCodes
      ? 'deleted; the next sign-in shows new ones'
      : 'none',
  });
  if (body.enrolment !== undefined) {
    fields.push({
      label: 'new enrolment link',
      value: `valid for ${body.enrolment.expiresInMinutes ?? DEFAULT_ENROLMENT_MINUTES} minutes, replacing any earlier link; the call's answer is its only copy`,
    });
  }
  fields.push({
    label: 'effect',
    value:
      'Each removed credential no longer signs the account in, and with one removed every session and refresh token of the account ends. A link issued before and not used stops working; a new link lets its person enrol a new passkey. The account cannot approve another admin’s request for 7 days from now.',
  });
  return { title: "Change an admin account's credentials", fields };
}

function renderAdminDeletion(input: RenderInput): RenderedOperation {
  const state = stateOf<AdminDeletionState>(input, 'An admin deletion');
  const title = 'Delete an admin account';
  const { account } = state;
  if (account === null) {
    return {
      title,
      fields: [
        { label: 'account', value: state.userId },
        {
          label: 'now',
          value:
            'The realm holds no account with this id: it is unknown, deleted already, or of another realm. Nothing is deleted.',
        },
      ],
    };
  }
  return {
    title,
    fields: [
      { label: 'account', value: state.userId },
      { label: 'created', value: rfc3339(account.createdAt) },
      { label: 'now', value: account.enabled ? 'enabled' : 'disabled' },
      { label: 'grants', value: `${account.grants.length}, every one revoked` },
      deletedAgentsField(account.agents),
      ...account.credentials.slice(0, 30).map((credential): RenderedField => ({
        label: `credential ${credential.type}`,
        value:
          credential.maskedIdentifier === null
            ? credential.id
            : `${credential.id}, identifier ${credential.maskedIdentifier}`,
      })),
      {
        label: 'effect',
        value:
          'The account is deleted at once, with its credentials and its revoked grants; every session it holds ends first. It cannot be undone.',
      },
    ],
  };
}

function renderRoleCreation(input: RenderInput): RenderedOperation {
  const body = (input.body ?? {}) as {
    name?: string;
    permissions?: readonly string[];
  };
  return {
    title: 'Create a custom admin role',
    fields: [
      { label: 'name', value: String(body.name ?? '') },
      ...permissionFields(body.permissions ?? []),
      {
        label: 'effect',
        value:
          'A role the realm’s admins can be granted. A security permission in it is used only with a token that holds qauth:admin:security.',
      },
    ],
  };
}

function renderRoleUpdate(input: RenderInput): RenderedOperation {
  const state = stateOf<AdminRoleState>(input, 'A role change');
  const body = (input.body ?? {}) as {
    permissions?: readonly string[];
    disabled?: boolean;
  };
  const fields: RenderedField[] = [
    { label: 'role', value: `${state.name} (${state.id})` },
    { label: 'grants', value: `${state.liveGrants} not revoked` },
  ];
  if (body.permissions !== undefined) {
    fields.push(...permissionFields(state.permissions, 'now: '));
    fields.push(...permissionFields(body.permissions, 'after: '));
  }
  if (body.disabled !== undefined) {
    fields.push({
      label: 'disabled',
      value: body.disabled
        ? 'yes: its grants give nothing while it is'
        : 'no: its grants give again',
      before: state.disabled ? 'yes' : 'no',
    });
  }
  fields.push({
    label: 'effect',
    value:
      'What every grant of the role gives changes at once. A change of what it gives counts as a security change of each account that holds it: none of them can approve another admin’s request for 7 days.',
  });
  return { title: 'Change a custom admin role', fields };
}

function renderRoleDeletion(input: RenderInput): RenderedOperation {
  const state = stateOf<AdminRoleDeletionState>(input, 'A role deletion');
  const title = 'Delete a custom admin role';
  if (state.role === null) {
    return {
      title,
      fields: [
        { label: 'role', value: state.roleId },
        {
          label: 'now',
          value: 'The realm holds no role with this id: nothing is deleted.',
        },
      ],
    };
  }
  return {
    title,
    fields: [
      { label: 'role', value: `${state.role.name} (${state.role.id})` },
      ...permissionFields(state.role.permissions),
      { label: 'effect', value: 'The role is deleted. No grant names it.' },
    ],
  };
}

function renderServiceAccountCreation(input: RenderInput): RenderedOperation {
  const body = (input.body ?? {}) as {
    name?: string;
    client_id?: string;
    jwks?: { keys?: readonly Record<string, unknown>[] };
    jwksUri?: string;
  };
  const keys = body.jwks?.keys ?? [];
  return {
    title: 'Create a service account',
    fields: [
      { label: 'name', value: String(body.name ?? '') },
      { label: 'client_id', value: String(body.client_id ?? '') },
      ...(body.jwksUri === undefined
        ? keys.map((key) => ({
            label: 'public key',
            value: publicKeyText(key),
          }))
        : [{ label: 'public keys at', value: body.jwksUri }]),
      {
        label: 'effect',
        value:
          'A service account of the operator realm, signing in with private_key_jwt and the client_credentials grant alone, DPoP-bound. It holds no admin role until one is granted to it; it never approves a security operation.',
      },
    ],
  };
}

function serviceAccountFields(
  state: ServiceAccountOperationState
): RenderedField[] {
  if (state.account === null) {
    return [
      { label: 'service account', value: state.id },
      {
        label: 'now',
        value: 'The operator realm holds no service account with this id.',
      },
    ];
  }
  return [
    {
      label: 'service account',
      value: `${state.account.name} (${state.account.id})`,
    },
    { label: 'client_id', value: state.account.clientId },
    { label: 'now', value: state.account.enabled ? 'enabled' : 'disabled' },
    ...(state.account.grants.length === 0
      ? [{ label: 'grants', value: 'none not revoked' }]
      : state.account.grants.map((grant) => ({
          label: 'grant',
          value: `${grant.role} on ${grant.targetRealmId ?? 'every realm'} (${grant.id})`,
        }))),
  ];
}

const renderServiceAccount =
  (title: string, effect: string) =>
  (input: RenderInput): RenderedOperation => ({
    title,
    fields: [
      ...serviceAccountFields(
        stateOf<ServiceAccountOperationState>(input, title)
      ),
      { label: 'effect', value: effect },
    ],
  });

/** How long an enrolment link lives by default, in minutes: an hour. */
export const DEFAULT_ENROLMENT_MINUTES = 60;

const stateVersion = (state: unknown) => administrationStateVersion(state);

const ADMINISTRATION = ['administration'] as const;

/** The definitions, for `ADMIN_OPERATIONS` (`helpers/admin-operations.ts`). */
export const ADMINISTRATION_OPERATION_DEFINITIONS: readonly AdminOperationDefinition[] =
  Object.freeze([
    {
      id: IDS.listAdmins,
      class: 'read',
      effects: [],
      permissions: ['admins.read'],
      description:
        "List the realm's admins: each account of the realm that holds an admin grant not revoked, with its grants, its credentials' ids and types, and from when it may approve another admin's request.",
    },
    {
      id: IDS.createAdmin,
      class: 'security',
      changes: 'admin',
      effects: [...ADMINISTRATION],
      permissions: ['admins.security'],
      selfProtecting: true,
      description:
        'Create an admin account in the realm, with no password, a one-time enrolment link through which its person enrols a passkey, and its grant. The answer carries the link, its only copy. The approval binds the role as it stood when it was filed.',
      loadState: loadAdminCreation,
      stateVersion,
      render: renderAdminCreation,
    } as AdminOperationDefinition,
    {
      id: IDS.deleteAdmin,
      class: 'security',
      changes: 'admin',
      effects: [...ADMINISTRATION],
      permissions: ['admins.security'],
      description:
        "Delete an admin account of the realm whose grants are every one revoked, with its credentials and the agents it owns; every session it holds ends first. Idempotent by id. A service account's account, an account that never held a grant and one that still holds one are refused.",
      loadState: loadAdminDeletion,
      stateVersion,
      render: renderAdminDeletion,
    } as AdminOperationDefinition,
    {
      id: IDS.updateAdminCredentials,
      class: 'security',
      changes: 'admin',
      effects: ['administration', 'credential-path'],
      permissions: ['admins.security'],
      selfProtecting: true,
      description:
        "Change an admin account's credentials: remove some, issue a new one-time enrolment link, or both. The account cannot approve for 7 days after. The approval binds the account's credentials as they stood when it was filed.",
      loadState: loadAdminCredentials,
      stateVersion,
      render: renderCredentialsUpdate,
    } as AdminOperationDefinition,
    {
      id: IDS.createGrant,
      class: 'security',
      changes: 'admin',
      effects: [...ADMINISTRATION],
      permissions: ['admins.security'],
      selfProtecting: true,
      description:
        'Grant an admin role to an account of the realm, on the realm or, for an account of the operator realm, on another realm or every realm. For a person’s account that holds no admin role yet, the caller also holds users.security and users.delete on the realm. The approval binds the account and the role as they stood when it was filed.',
      loadState: loadGrantCreation,
      stateVersion,
      render: renderGrantCreation,
    } as AdminOperationDefinition,
    {
      id: IDS.deleteGrant,
      class: 'security',
      changes: 'admin',
      effects: [...ADMINISTRATION],
      permissions: ['admins.security'],
      selfProtecting: true,
      description:
        'Revoke an admin grant of an account of the realm. Idempotent: a grant revoked already, or one the account does not hold, answers as a removal does and changes nothing.',
      loadState: loadGrantDeletion,
      stateVersion,
      render: renderGrantDeletion,
    } as AdminOperationDefinition,
    {
      id: IDS.listRoles,
      class: 'read',
      effects: [],
      permissions: ['adminRoles.read'],
      description:
        "List the realm's custom admin roles, each with the permissions it lists.",
    },
    {
      id: IDS.createRole,
      class: 'security',
      changes: 'admin_role',
      effects: [...ADMINISTRATION],
      permissions: ['adminRoles.security'],
      description:
        'Create a custom admin role of the realm: a name and permissions of the catalog. A security permission in it is used only with qauth:admin:security.',
      render: renderRoleCreation,
    } as AdminOperationDefinition,
    {
      id: IDS.updateRole,
      class: 'security',
      changes: 'admin_role',
      effects: [...ADMINISTRATION],
      permissions: ['adminRoles.security'],
      selfProtecting: true,
      description:
        "Change a custom admin role's permissions, or disable or enable it; what each grant of it gives changes with it, and its holders cannot approve for 7 days after. The approval binds the role as it stood when it was filed.",
      loadState: loadRole,
      stateVersion,
      render: renderRoleUpdate,
    } as AdminOperationDefinition,
    {
      id: IDS.deleteRole,
      class: 'security',
      changes: 'admin_role',
      effects: [...ADMINISTRATION],
      permissions: ['adminRoles.security'],
      selfProtecting: true,
      description:
        'Delete a custom admin role no grant names, a revoked one included. Idempotent by id; a role a grant names is refused: disable it instead.',
      loadState: loadRoleDeletion,
      stateVersion: (state: unknown) =>
        roleDeletionVersion(state as AdminRoleDeletionState),
      render: renderRoleDeletion,
    } as AdminOperationDefinition,
    {
      id: IDS.listServiceAccounts,
      class: 'read',
      effects: [],
      permissions: ['serviceAccounts.read'],
      description: "List the operator realm's service accounts, never a key.",
    },
    {
      id: IDS.createServiceAccount,
      class: 'security',
      changes: 'service_account',
      effects: [...ADMINISTRATION],
      permissions: ['serviceAccounts.security'],
      description:
        'Create a service account of the operator realm for the admin API: a client that signs in with private_key_jwt from the public keys given, and its account. A key with a private member is refused. It holds no admin role until one is granted to it.',
      render: renderServiceAccountCreation,
    } as AdminOperationDefinition,
    {
      id: IDS.deleteServiceAccount,
      class: 'security',
      changes: 'service_account',
      effects: [...ADMINISTRATION],
      permissions: ['serviceAccounts.security'],
      description:
        'Delete a service account, its client and its account, with its admin grants. Idempotent by id.',
      loadState: loadServiceAccountDeletion,
      stateVersion,
      render: renderServiceAccount(
        'Delete a service account',
        'The service account, its client, its account and its admin grants are deleted at once; its tokens make no admin call from the next request on. It cannot be undone.'
      ),
    } as AdminOperationDefinition,
    {
      id: IDS.disableServiceAccount,
      class: 'security',
      changes: 'service_account',
      effects: [...ADMINISTRATION],
      permissions: ['serviceAccounts.security'],
      description:
        'Disable a service account: it gets no token, and its tokens make no admin call, from the next request on.',
      loadState: loadServiceAccount(IDS.disableServiceAccount),
      stateVersion,
      render: renderServiceAccount(
        'Disable a service account',
        'It gets no token, and its tokens make no admin call, from the next request on; a token issued before stays refused once it is enabled again.'
      ),
    } as AdminOperationDefinition,
    {
      id: IDS.enableServiceAccount,
      class: 'security',
      changes: 'service_account',
      effects: [...ADMINISTRATION],
      permissions: ['serviceAccounts.security'],
      description: 'Enable a disabled service account again.',
      loadState: loadServiceAccount(IDS.enableServiceAccount),
      stateVersion,
      render: renderServiceAccount(
        'Enable a service account',
        'It gets tokens again, with the admin roles it holds; no token issued before it was disabled comes back.'
      ),
    } as AdminOperationDefinition,
  ]);
