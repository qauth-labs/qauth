import type { PermissionRegistry } from './admin-permissions';
import {
  BUILT_IN_ROLE_NAMES,
  type BuiltInRole,
  type BuiltInRoleName,
} from './admin-roles';

/**
 * The admin permission catalog as the admin console reads it (#679): its role
 * editor's permission picker lists each permission with its class and its
 * one sentence, and the built-in roles with what each holds. The console
 * cannot import the auth server, so it imports this file from
 * `@qauth-labs/shared-admin-settings`, as it does the realm policy settings
 * (#589).
 *
 * Generated, never edited by hand: `pnpm nx test auth-server -- -u` rewrites
 * it, and `admin-permissions-metadata.test.ts` fails while the committed file
 * differs. It stays plain `JSON.stringify` output, which `.oxfmtrc.json` leaves
 * alone. The file says what a role may list; the admin API still decides every
 * role it is sent (`validateCustomRole`).
 */

/** The generated file, from the repository root. */
export const ADMIN_PERMISSIONS_METADATA_PATH =
  'libs/shared/admin-settings/src/lib/admin-permissions.json';

/** The file's content: the shape `AdminPermissionCatalogFile` of `@qauth-labs/shared-admin-settings` declares. */
export interface AdminPermissionsMetadata {
  readonly description: string;
  readonly permissions: ReadonlyArray<{
    readonly id: string;
    readonly class: string;
    readonly resource: string;
    readonly description: string;
    readonly operatorRealmOnly: boolean;
    readonly retiredIn: string | null;
  }>;
  readonly builtInRoles: ReadonlyArray<{
    readonly name: string;
    readonly description: string;
    readonly classes: readonly string[];
    readonly permissionIds: readonly string[];
  }>;
}

/** The metadata of `registry` and the built-in roles over it, each in definition order. */
export function adminPermissionsMetadata(
  registry: Pick<PermissionRegistry, 'all'>,
  builtInRoles: Readonly<Record<BuiltInRoleName, BuiltInRole>>
): AdminPermissionsMetadata {
  return {
    description:
      'The admin permission catalog and the built-in admin roles, for the admin console. Generated from apps/auth-server/src/app/helpers/admin-permissions.ts and admin-roles.ts; never edited by hand.',
    permissions: registry.all.map((permission) => ({
      id: permission.id,
      class: permission.class,
      resource: permission.resource,
      description: permission.description,
      operatorRealmOnly: permission.operatorRealmOnly === true,
      retiredIn: permission.retiredIn ?? null,
    })),
    builtInRoles: BUILT_IN_ROLE_NAMES.map((name) => {
      const role = builtInRoles[name];
      return {
        name: role.name,
        description: role.description,
        classes: [...role.classes],
        permissionIds: [...role.permissionIds],
      };
    }),
  };
}

/** The file's text: `JSON.stringify` output with a final newline, as the other generated metadata. */
export function adminPermissionsMetadataText(
  registry: Pick<PermissionRegistry, 'all'>,
  builtInRoles: Readonly<Record<BuiltInRoleName, BuiltInRole>>
): string {
  return `${JSON.stringify(adminPermissionsMetadata(registry, builtInRoles), null, 2)}\n`;
}
