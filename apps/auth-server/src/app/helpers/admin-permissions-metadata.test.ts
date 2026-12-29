import { join } from 'node:path';

import { describe, expect, it } from 'vitest';

import {
  createPermissionRegistry,
  definePermission,
  PERMISSION_REGISTRY,
} from './admin-permissions';
import {
  ADMIN_PERMISSIONS_METADATA_PATH,
  adminPermissionsMetadata,
  adminPermissionsMetadataText,
} from './admin-permissions-metadata';
import {
  BUILT_IN_ROLE_NAMES,
  BUILT_IN_ROLES,
  builtInRolesOf,
} from './admin-roles';

/**
 * The admin console's copy of the permission catalog (#679) is generated from
 * the registry. This test is the generator: when the registry or a built-in
 * role changes, `pnpm nx test auth-server -- -u` rewrites the file, and
 * without `-u` the test fails until the committed file matches.
 */

const REPO_ROOT = join(__dirname, '..', '..', '..', '..', '..');

describe('the admin permission catalog of the admin console (#679)', () => {
  it('is what the registry renders (regenerate with `pnpm nx test auth-server -- -u`)', async () => {
    await expect(
      adminPermissionsMetadataText(PERMISSION_REGISTRY, BUILT_IN_ROLES)
    ).toMatchFileSnapshot(join(REPO_ROOT, ADMIN_PERMISSIONS_METADATA_PATH));
  });

  it('lists every permission, retired ones marked, with its class, sentence and operator flag', () => {
    const registry = createPermissionRegistry([
      ...PERMISSION_REGISTRY.all,
      definePermission({
        id: 'widgets.list',
        class: 'read',
        resource: 'widgets',
        description: 'List the widgets.',
        retiredIn: 'v0.3.0',
      }),
    ]);
    const metadata = adminPermissionsMetadata(
      registry,
      builtInRolesOf(registry)
    );
    expect(metadata.permissions.map((permission) => permission.id)).toEqual(
      registry.all.map((permission) => permission.id)
    );
    expect(metadata.permissions.at(-1)).toEqual({
      id: 'widgets.list',
      class: 'read',
      resource: 'widgets',
      description: 'List the widgets.',
      operatorRealmOnly: false,
      retiredIn: 'v0.3.0',
    });
    const serverInfo = metadata.permissions.find(
      (permission) => permission.id === 'serverInfo.read'
    );
    expect(serverInfo?.operatorRealmOnly).toBe(true);
    expect(serverInfo?.retiredIn).toBeNull();
  });

  it('lists the built-in roles in their order, each with the permissions it holds', () => {
    const metadata = adminPermissionsMetadata(
      PERMISSION_REGISTRY,
      BUILT_IN_ROLES
    );
    expect(metadata.builtInRoles.map((role) => role.name)).toEqual([
      ...BUILT_IN_ROLE_NAMES,
    ]);
    for (const role of metadata.builtInRoles) {
      const builtIn = BUILT_IN_ROLES[role.name as keyof typeof BUILT_IN_ROLES];
      expect(role.permissionIds).toEqual([...builtIn.permissionIds]);
      expect(role.classes).toEqual([...builtIn.classes]);
      expect(role.description).toBe(builtIn.description);
    }
  });
});
