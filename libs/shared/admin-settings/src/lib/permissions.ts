/**
 * The admin permission catalog as the admin console reads it (#679): what
 * its role editor offers and how it names the built-in roles. Generated from
 * the auth server's registry (`apps/auth-server/src/app/helpers/admin-permissions.ts`
 * and `admin-roles.ts`), never edited by hand; the console imports it, since
 * it cannot import the auth server. The admin API decides every role it is
 * sent: this file only says what a screen offers.
 */

/** A permission's class: the admin scope a token needs to use it. */
export type AdminPermissionClass = 'read' | 'write' | 'security';

/** One permission of the catalog. */
export interface AdminPermissionEntry {
  /** The published id, `<resource>.<action>`: `realms.policies.write`. */
  readonly id: string;
  readonly class: AdminPermissionClass;
  /** What it acts on: the leading segments of the id, such as `realms.policies`. */
  readonly resource: string;
  /** What it allows, in one sentence. */
  readonly description: string;
  /**
   * Only an admin of the operator realm uses it (#694): a realm-local admin's
   * grant that lists it gives nothing by it.
   */
  readonly operatorRealmOnly: boolean;
  /** The release that retired it, or `null`: a retired permission grants nothing, and no role may list it. */
  readonly retiredIn: string | null;
}

/** A built-in admin role. */
export interface BuiltInAdminRole {
  /** `viewer`, `editor`, `security-admin` or `account-closer`. */
  readonly name: string;
  /** What it lets its holder do, in one sentence. */
  readonly description: string;
  /** The classes whose every permission it holds; none for a role that lists its permissions. */
  readonly classes: readonly AdminPermissionClass[];
  /** The permissions it holds, in catalog order. */
  readonly permissionIds: readonly string[];
}

/** The generated file. */
export interface AdminPermissionCatalogFile {
  readonly description: string;
  /** Every permission, retired ones included, in definition order. */
  readonly permissions: readonly AdminPermissionEntry[];
  /** The built-in roles, from the least to the most privileged, then `account-closer`. */
  readonly builtInRoles: readonly BuiltInAdminRole[];
}
