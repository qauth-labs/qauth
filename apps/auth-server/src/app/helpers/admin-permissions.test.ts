import { describe, expect, it } from 'vitest';

import {
  ADMIN_PERMISSIONS,
  type AdminPermission,
  createPermissionRegistry,
  definePermission,
  PERMISSION_ID_PATTERN,
  PERMISSION_REGISTRY,
  PermissionDefinitionError,
  withinCallerRealm,
} from './admin-permissions';

const valid: AdminPermission = {
  id: 'widgets.read',
  class: 'read',
  resource: 'widgets',
  description: 'Read the widgets.',
};

describe('the admin permission catalog (#507)', () => {
  it('holds the permissions the first operations need, each with its class', () => {
    expect(
      ADMIN_PERMISSIONS.map(({ id, class: permissionClass }) => [
        id,
        permissionClass,
      ])
    ).toEqual([
      ['realms.read', 'read'],
      ['realms.write', 'write'],
      ['realms.security', 'security'],
      ['realms.export', 'read'],
      ['realms.import.plan', 'read'],
      ['realms.policies.write', 'write'],
      ['realms.policies.security', 'security'],
      ['realms.sessions.read', 'read'],
      ['realms.sessions.security', 'security'],
      ['keys.read', 'read'],
      ['keys.security', 'security'],
      ['plugins.read', 'read'],
      ['plugins.write', 'write'],
      ['plugins.security', 'security'],
      ['secrets.seal', 'write'],
      ['users.read', 'read'],
      ['users.write', 'write'],
      ['users.security', 'security'],
      ['users.delete', 'security'],
      ['agents.read', 'read'],
      ['agents.security', 'security'],
      ['admins.read', 'read'],
      ['admins.security', 'security'],
      ['adminRoles.read', 'read'],
      ['adminRoles.security', 'security'],
      ['serviceAccounts.read', 'read'],
      ['serviceAccounts.security', 'security'],
      ['clients.read', 'read'],
      ['clients.write', 'write'],
      ['clients.security', 'security'],
      ['resourceServers.read', 'read'],
      ['resourceServers.security', 'security'],
      ['scopes.read', 'read'],
      ['scopes.security', 'security'],
      ['mappers.read', 'read'],
      ['mappers.security', 'security'],
      ['upstreamProviders.read', 'read'],
      ['upstreamProviders.security', 'security'],
      ['upstreamProviders.mappers.read', 'read'],
      ['upstreamProviders.mappers.security', 'security'],
      ['roles.read', 'read'],
      ['roles.write', 'write'],
      ['roles.security', 'security'],
      ['groups.read', 'read'],
      ['groups.security', 'security'],
      ['webhooks.read', 'read'],
      ['webhooks.security', 'security'],
      ['events.read', 'read'],
      ['serverInfo.read', 'read'],
      ['approvals.read', 'read'],
      ['approvals.approve', 'security'],
    ]);
  });

  it('gives each security permission an id no write permission has', () => {
    const security = PERMISSION_REGISTRY.ofClass('security').map(
      (permission) => permission.id
    );
    const write = PERMISSION_REGISTRY.ofClass('write').map(
      (permission) => permission.id
    );
    expect(security).toEqual([
      'realms.security',
      'realms.policies.security',
      'realms.sessions.security',
      'keys.security',
      'plugins.security',
      'users.security',
      'users.delete',
      'agents.security',
      'admins.security',
      'adminRoles.security',
      'serviceAccounts.security',
      'clients.security',
      'resourceServers.security',
      'scopes.security',
      'mappers.security',
      'upstreamProviders.security',
      'upstreamProviders.mappers.security',
      'roles.security',
      'groups.security',
      'webhooks.security',
      'approvals.approve',
    ]);
    expect(security.filter((id) => write.includes(id))).toEqual([]);
  });

  // #984: secrets.seal, which seals for every security operation, took the
  // place of the plugin operations' own seal, so its permission is retired.
  it('retires plugins.write in v0.3.0, and nothing else', () => {
    expect(
      PERMISSION_REGISTRY.all
        .filter((permission) => permission.retiredIn !== undefined)
        .map(({ id, retiredIn }) => [id, retiredIn])
    ).toEqual([['plugins.write', 'v0.3.0']]);
    expect(PERMISSION_REGISTRY.active.map(({ id }) => id)).not.toContain(
      'plugins.write'
    );
  });

  it('cannot be changed at run time', () => {
    expect(Object.isFrozen(ADMIN_PERMISSIONS)).toBe(true);
    expect(Object.isFrozen(PERMISSION_REGISTRY.all)).toBe(true);
    for (const permission of PERMISSION_REGISTRY.all)
      expect(Object.isFrozen(permission)).toBe(true);
    expect(() => {
      (PERMISSION_REGISTRY.all as AdminPermission[]).push(valid);
    }).toThrow(TypeError);
  });
});

describe('createPermissionRegistry', () => {
  // Acceptance criterion of #507: two permissions cannot register with the same id.
  it('refuses two permissions with the same id', () => {
    expect(() =>
      createPermissionRegistry([
        definePermission(valid),
        definePermission({ ...valid, description: 'Another meaning.' }),
      ])
    ).toThrow(
      new PermissionDefinitionError(
        'permission "widgets.read" is defined twice; an id names one permission'
      )
    );
  });

  it('refuses a retired permission and a new one with the same id: an id is never reused', () => {
    expect(() =>
      createPermissionRegistry([
        definePermission({ ...valid, retiredIn: 'v0.3.0' }),
        definePermission(valid),
      ])
    ).toThrow(PermissionDefinitionError);
  });

  it('refuses two ids that differ only in case', () => {
    expect(() =>
      createPermissionRegistry([
        definePermission({
          ...valid,
          id: 'widgets.bulkRead',
          description: 'Read in bulk.',
        }),
        definePermission({
          ...valid,
          id: 'widgets.bulkread',
          description: 'Read in bulk.',
        }),
      ])
    ).toThrow(/differ only in case/);
  });

  it('checks entries that did not come through definePermission', () => {
    expect(() =>
      createPermissionRegistry([{ ...valid, class: 'admin' as never }])
    ).toThrow(PermissionDefinitionError);
  });

  it('looks a permission up by its exact id', () => {
    const registry = createPermissionRegistry([definePermission(valid)]);
    expect(registry.get('widgets.read')).toEqual(valid);
    expect(registry.get('Widgets.read')).toBeUndefined();
    expect(registry.get('widgets')).toBeUndefined();
  });

  it('keeps a retired permission known but not grantable, and out of its class', () => {
    const registry = createPermissionRegistry([
      definePermission(valid),
      definePermission({
        id: 'widgets.list',
        class: 'read',
        resource: 'widgets',
        description: 'List the widgets.',
        retiredIn: 'v0.3.0',
      }),
    ]);
    expect(registry.get('widgets.list')?.retiredIn).toBe('v0.3.0');
    expect(registry.isGrantable('widgets.list')).toBe(false);
    expect(registry.isGrantable('widgets.read')).toBe(true);
    expect(registry.isGrantable('widgets.unknown')).toBe(false);
    expect(registry.all.map((permission) => permission.id)).toEqual([
      'widgets.read',
      'widgets.list',
    ]);
    expect(registry.active.map((permission) => permission.id)).toEqual([
      'widgets.read',
    ]);
    expect(registry.ofClass('read').map((permission) => permission.id)).toEqual(
      ['widgets.read']
    );
  });
});

describe('definePermission', () => {
  it('returns a frozen copy of a well-formed entry', () => {
    const permission = definePermission(valid);
    expect(permission).toEqual(valid);
    expect(permission).not.toBe(valid);
    expect(Object.isFrozen(permission)).toBe(true);
  });

  it.each([
    'realms.read',
    'realms.policies.write',
    'realms.import.plan',
    'serviceAccounts.keys.rotate',
  ])('accepts the id %s', (id) => {
    expect(PERMISSION_ID_PATTERN.test(id)).toBe(true);
  });

  it.each([
    'realms',
    'Realms.read',
    'realms.Read',
    'realms..read',
    'realms.read.',
    'realms_read',
    'realms.policies-write',
    '',
  ])('refuses the id %j', (id) => {
    expect(PERMISSION_ID_PATTERN.test(id)).toBe(false);
    expect(() =>
      definePermission({ ...valid, id, resource: id.split('.')[0] || 'x' })
    ).toThrow(PermissionDefinitionError);
  });

  it('refuses a class other than read, write or security', () => {
    expect(() =>
      definePermission({ ...valid, class: 'admin' as never })
    ).toThrow(/class must be one of read, write, security/);
  });

  it('refuses a resource that is not the leading segments of the id', () => {
    expect(() => definePermission({ ...valid, resource: 'gadgets' })).toThrow(
      /resource/
    );
    expect(() =>
      definePermission({ ...valid, resource: 'widgets.read' })
    ).toThrow(/resource/);
    expect(() => definePermission({ ...valid, resource: 'widg' })).toThrow(
      /resource/
    );
    expect(
      definePermission({
        ...valid,
        id: 'widgets.parts.read',
        resource: 'widgets.parts',
      }).resource
    ).toBe('widgets.parts');
  });

  it('refuses an id that names another class than its own', () => {
    expect(() =>
      definePermission({ ...valid, id: 'widgets.security', class: 'write' })
    ).toThrow(/ends in \.security must have the class security/);
    expect(() =>
      definePermission({ ...valid, id: 'widgets.write', class: 'security' })
    ).toThrow(PermissionDefinitionError);
    expect(
      definePermission({ ...valid, id: 'widgets.approve', class: 'security' })
        .class
    ).toBe('security');
  });

  it.each([
    '',
    ' Read the widgets.',
    'Read the widgets. ',
    'Read\nthe widgets.',
  ])('refuses the description %j', (description) => {
    expect(() => definePermission({ ...valid, description })).toThrow(
      /description/
    );
  });

  it('refuses a retiring release that is not a release tag', () => {
    expect(() =>
      definePermission({ ...valid, retiredIn: '0.3.0' as never })
    ).toThrow(/retiredIn/);
    expect(definePermission({ ...valid, retiredIn: 'v1.2.3' }).retiredIn).toBe(
      'v1.2.3'
    );
  });

  it('refuses an operatorRealmOnly mark that is not true or false', () => {
    expect(() =>
      definePermission({ ...valid, operatorRealmOnly: 'yes' as never })
    ).toThrow(/operatorRealmOnly/);
    expect(
      definePermission({ ...valid, operatorRealmOnly: true }).operatorRealmOnly
    ).toBe(true);
  });
});

describe('the operator-realm permissions (#694)', () => {
  it('are the realm lifecycle, service-account and server-info permissions, and no other', () => {
    expect(
      PERMISSION_REGISTRY.active
        .filter((permission) =>
          PERMISSION_REGISTRY.isOperatorRealmOnly(permission.id)
        )
        .map((permission) => permission.id)
    ).toEqual([
      'realms.write',
      'realms.security',
      // Service accounts live in the operator realm only (#522, #1320).
      'serviceAccounts.read',
      'serviceAccounts.security',
      // The server info describes the whole deployment (ADR-020 §3, #677).
      'serverInfo.read',
    ]);
    expect(PERMISSION_REGISTRY.isOperatorRealmOnly('realms.read')).toBe(false);
    expect(PERMISSION_REGISTRY.isOperatorRealmOnly('no.such.permission')).toBe(
      false
    );
  });

  it("are dropped from a realm-local caller's set and kept for an operator-realm caller", () => {
    const held = new Set([
      'realms.read',
      'realms.write',
      'realms.security',
      'clients.write',
    ]);
    expect(withinCallerRealm(held, true, PERMISSION_REGISTRY)).toBe(held);
    expect(withinCallerRealm(held, false, PERMISSION_REGISTRY)).toEqual(
      new Set(['realms.read', 'clients.write'])
    );
  });
});
