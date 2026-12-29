import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { describe, expect, it } from 'vitest';

import { type Conversion, convertKeycloakRealm } from './convert';
import { readKeycloakExport } from './read-export';
import type { ReportLine } from './report';

/**
 * The rules for roles and groups (#1338), each on a realm of its own.
 * `../migrate.test.ts` runs the command on whole exports.
 */

/** Convert `members` as the realm `acme`, unless they name another, with the client `orders`. */
async function convert(members: Record<string, unknown>): Promise<Conversion> {
  const realm =
    typeof members['realm'] === 'string' ? members['realm'] : 'acme';
  const path = join(mkdtempSync(join(tmpdir(), 'qauth-roles-')), 'realm.json');
  const orders = {
    clientId: 'orders',
    redirectUris: ['https://orders.example/cb'],
  };
  writeFileSync(path, JSON.stringify({ realm, clients: [orders], ...members }));
  return convertKeycloakRealm(await readKeycloakExport(path, realm));
}

const lineIn = (
  lines: readonly ReportLine[] | undefined,
  element: string
): ReportLine => {
  const found = (lines ?? []).filter((line) => line.element === element);
  expect(found, element).toHaveLength(1);
  return found[0] as ReportLine;
};

const realmLine = ({ report }: Conversion, element: string): ReportLine =>
  lineIn(report.realm, element);

const clientLine = (
  { report }: Conversion,
  id: string,
  element: string
): ReportLine =>
  lineIn(
    report.clients.find((client) => client.client_id === id)?.lines,
    element
  );

/** The entry of the group `name` in `realm.json`. */
const groupOf = ({ file }: Conversion, name: string) =>
  file.groups?.find((entry) => entry.group === name);

const roleNames = ({ file }: Conversion): string[] =>
  (file.roles ?? []).map(({ role, client_id }) =>
    client_id ? `${client_id}/${role}` : role
  );

describe('a role', () => {
  it('becomes an entry of `roles`, a client role with the client_id of its client', async () => {
    const result = await convert({
      roles: {
        realm: [{ name: 'staff', description: 'Works at Acme.' }],
        client: { orders: [{ name: 'approve' }] },
      },
    });
    expect(result.file.roles).toEqual([
      { role: 'staff', description: 'Works at Acme.' },
      { role: 'approve', client_id: 'orders' },
    ]);
    expect(realmLine(result, 'roles.realm["staff"]')).toMatchObject({
      status: 'mapped',
      target: 'roles',
    });
    expect(clientLine(result, 'orders', 'roles["approve"]').status).toBe(
      'mapped'
    );
  });

  it('is left out when Keycloak made it for itself, with its own clients’ roles', async () => {
    const result = await convert({
      clients: [{ clientId: 'account' }, { clientId: 'realm-management' }],
      roles: {
        realm: [
          { name: 'offline_access' },
          { name: 'uma_authorization' },
          { name: 'default-roles-acme' },
        ],
        client: {
          account: [{ name: 'manage-account' }],
          'realm-management': [{ name: 'realm-admin' }],
        },
      },
    });
    expect(result.file.roles).toEqual([]);
    for (const name of [
      'offline_access',
      'uma_authorization',
      'default-roles-acme',
    ]) {
      expect(realmLine(result, `roles.realm["${name}"]`).status, name).toBe(
        'dropped'
      );
    }
    // One line accounts for such a client whole.
    expect(result.report.clients.map((client) => client.lines.length)).toEqual([
      1, 1,
    ]);
  });

  it('is left out in the realm `master` when it administers the server, and only there', async () => {
    const roles = { realm: [{ name: 'admin' }, { name: 'create-realm' }] };
    const master = await convert({ realm: 'master', roles });
    expect(master.file.roles).toEqual([]);
    expect(realmLine(master, 'roles.realm["admin"]')).toMatchObject({
      status: 'dropped',
      detail: expect.stringContaining('administer Keycloak'),
    });
    expect(roleNames(await convert({ roles }))).toEqual([
      'admin',
      'create-realm',
    ]);
  });

  it('waits for the operator when its client is not in realm.json', async () => {
    const result = await convert({
      clients: [{ clientId: 'stock-api', bearerOnly: true }],
      roles: {
        client: { 'stock-api': [{ name: 'read' }], gone: [{ name: 'read' }] },
      },
    });
    expect(result.file.roles).toEqual([]);
    expect(clientLine(result, 'stock-api', 'roles["read"]').status).toBe(
      'needs-operator'
    );
    expect(realmLine(result, 'roles.client["gone"]["read"]')).toMatchObject({
      status: 'needs-operator',
      detail: expect.stringContaining('the export does not hold'),
    });
  });

  it.each(['team lead', 'orders/approve', '-staff', 'müdür', 'x'.repeat(101)])(
    'is not renamed when QAuth refuses its name: %s',
    async (name) => {
      const result = await convert({
        roles: { realm: [{ name }] },
        groups: [{ name: 'staff', realmRoles: [name] }],
      });
      expect(result.file.roles).toEqual([]);
      const element = `roles.realm[${JSON.stringify(name)}]`;
      expect(realmLine(result, element).status).toBe('needs-operator');
      // Nor does the group lose it without a word.
      expect(groupOf(result, 'staff')).toEqual({ group: 'staff' });
      expect(realmLine(result, 'groups["/staff"].roles')).toMatchObject({
        status: 'needs-operator',
        value: name,
      });
    }
  );

  it('keeps its description as one line, and drops one that holds a secret', async () => {
    const result = await convert({
      smtpServer: { host: 'smtp.example', password: 'fixture-only-mail' },
      identityProviders: [
        {
          alias: 'sso',
          providerId: 'oidc',
          config: { clientSecret: 'fixture only phrase' },
        },
      ],
      roles: {
        realm: [
          { name: 'lines', description: ' Two\n lines. ' },
          { name: 'long', description: 'x'.repeat(600) },
          { name: 'hidden', description: 'a\u200bb' },
          { name: 'leak', description: 'See fixture-only-mail' },
          // It holds the secret only once it is one line.
          {
            name: 'parted',
            description: 'The words are fixture\n only phrase',
          },
          { name: 'url', description: 'https://me:pw@example.com' },
          { name: 'blank', description: ' ' },
        ],
      },
    });
    const described = Object.fromEntries(
      (result.file.roles ?? []).map(({ role, description }) => [
        role,
        description,
      ])
    );
    expect(described).toEqual({ lines: 'Two lines.', long: 'x'.repeat(500) });
    expect(realmLine(result, 'roles.realm["lines"].description').status).toBe(
      'changed'
    );
    expect(realmLine(result, 'roles.realm["long"].description').status).toBe(
      'changed'
    );
    for (const name of ['hidden', 'leak', 'parted', 'url']) {
      expect(
        realmLine(result, `roles.realm["${name}"].description`).status
      ).toBe('dropped');
    }
    expect(JSON.stringify(result)).not.toMatch(
      /fixture-only-mail|fixture only phrase/
    );
  });

  it('has a line that says so when an approval could not show its description', async () => {
    const result = await convert({
      roles: {
        realm: [
          { name: 'fits', description: 'ü'.repeat(90) },
          { name: 'long', description: 'ü'.repeat(120) },
        ],
      },
    });
    expect(result.report.realm.map(({ element }) => element)).not.toContain(
      'roles.realm["fits"].description'
    );
    expect(realmLine(result, 'roles.realm["long"].description')).toMatchObject({
      status: 'needs-operator',
      detail: expect.stringContaining('Shorten it in realm.json'),
    });
  });

  it('has a line for its attributes, and for a member the converter does not know', async () => {
    const result = await convert({
      roles: {
        realm: [
          {
            name: 'staff',
            attributes: { level: ['1'] },
            future: 'value-of-a-future-member',
            composites: { realm: ['staff'], application: { old: ['x'] } },
          },
        ],
        application: { old: [] },
      },
    });
    expect(realmLine(result, 'roles.realm["staff"].attributes').status).toBe(
      'dropped'
    );
    for (const element of [
      'roles.realm["staff"].future',
      'roles.realm["staff"].composites.application',
      'roles.application',
    ]) {
      expect(realmLine(result, element).status, element).toBe('needs-operator');
    }
    expect(JSON.stringify(result)).not.toContain('value-of-a');
  });

  it('listed twice is refused', async () => {
    await expect(
      convert({ roles: { realm: [{ name: 'staff' }, { name: 'staff' }] } })
    ).rejects.toThrow('lists a role twice');
  });
});

describe('a composite role', () => {
  const ROLES = {
    realm: [
      { name: 'staff' },
      { name: 'auditor' },
      {
        name: 'manager',
        composites: { realm: ['staff'], client: { orders: ['approve'] } },
      },
      { name: 'director', composites: { realm: ['manager', 'auditor'] } },
    ],
    client: { orders: [{ name: 'approve' }] },
  };

  it('becomes a plain role, and its line names every role it reaches', async () => {
    const result = await convert({ roles: ROLES });
    expect(result.file.roles).toContainEqual({ role: 'director' });
    expect(realmLine(result, 'roles.realm["director"]')).toMatchObject({
      status: 'changed',
      target: 'roles',
      value: 'auditor, manager, orders/approve, staff',
    });
  });

  it('is expanded for a user and for a group, at any depth', async () => {
    const result = await convert({
      roles: ROLES,
      groups: [{ name: 'board', realmRoles: ['director'] }],
    });
    const all = [
      { role: 'auditor' },
      { role: 'director' },
      { role: 'manager' },
      { role: 'approve', client_id: 'orders' },
      { role: 'staff' },
    ];
    expect(result.assignmentsOf({ realmRoles: ['director'] })).toEqual({
      groups: [],
      roles: all,
    });
    expect(groupOf(result, 'board')?.roles).toEqual(
      expect.arrayContaining(all)
    );
    expect(groupOf(result, 'board')?.roles).toHaveLength(all.length);
  });

  it('may hold itself through another: each role is given once', async () => {
    const result = await convert({
      roles: {
        realm: [
          { name: 'a', composites: { realm: ['b'] } },
          { name: 'b', composites: { realm: ['a', 'c'] } },
          { name: 'c' },
        ],
      },
    });
    expect(result.assignmentsOf({ realmRoles: ['a'] }).roles).toEqual([
      { role: 'a' },
      { role: 'b' },
      { role: 'c' },
    ]);
  });

  it('names the roles within it that nobody gets, and leaves Keycloak’s own out silently', async () => {
    const result = await convert({
      roles: {
        realm: [
          {
            name: 'boss',
            composites: {
              realm: ['staff', 'offline_access', 'gone'],
              client: {
                'realm-management': ['realm-admin'],
                account: ['manage-account'],
              },
            },
          },
          { name: 'staff' },
          { name: 'offline_access' },
        ],
        client: {
          'realm-management': [
            {
              name: 'realm-admin',
              composites: { client: { 'realm-management': ['view-users'] } },
            },
            { name: 'view-users' },
          ],
        },
      },
    });
    expect(realmLine(result, 'roles.realm["boss"]').value).toBe('staff');
    expect(realmLine(result, 'roles.realm["boss"].composites')).toMatchObject({
      status: 'needs-operator',
      value: 'realm-management/realm-admin, gone',
      detail: expect.stringContaining('administer Keycloak'),
    });
    expect(result.assignmentsOf({ realmRoles: ['boss'] }).roles).toEqual([
      { role: 'boss' },
      { role: 'staff' },
    ]);
  });

  it('takes a realm role named as a client role is written for what it is', async () => {
    const result = await convert({
      roles: {
        realm: [
          { name: 'orders/approve' },
          { name: 'boss', composites: { realm: ['orders/approve'] } },
        ],
        client: { orders: [{ name: 'approve' }] },
      },
    });
    expect(result.assignmentsOf({ realmRoles: ['boss'] }).roles).toEqual([
      { role: 'boss' },
    ]);
  });
});

describe('the default roles', () => {
  const role = (composites: unknown, name = 'default-roles-acme') => ({
    name,
    composites,
  });

  it('become the default group `default-roles`, with each composite expanded', async () => {
    const result = await convert({
      defaultRole: { name: 'default-roles-acme' },
      roles: {
        realm: [
          role({
            realm: ['offline_access', 'member'],
            client: { account: ['manage-account'] },
          }),
          { name: 'offline_access' },
          { name: 'member', composites: { realm: ['reader'] } },
          { name: 'reader' },
        ],
      },
    });
    expect(groupOf(result, 'default-roles')).toEqual({
      group: 'default-roles',
      description: 'The default roles of the realm in Keycloak.',
      default: true,
      roles: [{ role: 'member' }, { role: 'reader' }],
    });
    expect(realmLine(result, 'defaultRole')).toMatchObject({
      status: 'changed',
      value: 'default-roles-acme',
      target: 'groups["default-roles"]',
    });
    // Whoever holds the default role is in the group, and holds the roles through it alone.
    expect(
      result.assignmentsOf({ realmRoles: ['default-roles-acme', 'member'] })
    ).toEqual({
      groups: ['default-roles'],
      roles: [{ role: 'member' }, { role: 'reader' }],
    });
    expect(
      result.assignmentsOf({ realmRoles: ['default-roles-acme'] })
    ).toEqual({
      groups: ['default-roles'],
      roles: [],
    });
    // One without it is not.
    expect(result.assignmentsOf({ realmRoles: ['reader'] }).groups).toEqual([]);
    // Keycloak exports a person of a user storage provider without it, and gives it to them.
    expect(
      result.assignmentsOf({ realmRoles: ['reader'] }, { federated: true })
    ).toEqual({
      groups: ['default-roles'],
      roles: [{ role: 'reader' }],
    });
    // The database puts an imported account in it as well, and the line says so.
    expect(realmLine(result, 'defaultRole').detail).toContain(
      'an imported one too'
    );
  });

  it('has a line that says so when the server would refuse to import it', async () => {
    const names = Array.from(
      { length: 60 },
      (_, index) => `orders-approve-${index}`
    );
    const result = await convert({
      roles: {
        realm: [role({ realm: names }), ...names.map((name) => ({ name }))],
      },
    });
    expect(groupOf(result, 'default-roles')?.roles).toHaveLength(60);
    expect(realmLine(result, 'defaultRole')).toMatchObject({
      status: 'needs-operator',
      detail: expect.stringContaining('Leave out some of its roles'),
    });
  });

  it('are found by the name the realm gives, as a renamed realm keeps its old one', async () => {
    const result = await convert({
      defaultRole: { name: 'default-roles-old' },
      roles: {
        realm: [
          role({ realm: ['member'] }, 'default-roles-old'),
          { name: 'member' },
        ],
      },
    });
    expect(groupOf(result, 'default-roles')?.roles).toEqual([
      { role: 'member' },
    ]);
    expect(roleNames(result)).toEqual(['member']);
  });

  it('are found by the realm’s name when the export does not say', async () => {
    const result = await convert({
      realm: 'Acme',
      roles: { realm: [role({ realm: ['member'] }), { name: 'member' }] },
    });
    expect(groupOf(result, 'default-roles')?.roles).toEqual([
      { role: 'member' },
    ]);
  });

  it('name the ones that nobody gets', async () => {
    const result = await convert({
      defaultRole: { name: 'default-roles-acme' },
      roles: { realm: [role({ realm: ['bad name'] }), { name: 'bad name' }] },
    });
    expect(groupOf(result, 'default-roles')).not.toHaveProperty('roles');
    expect(realmLine(result, 'defaultRole.composites')).toMatchObject({
      status: 'needs-operator',
      value: 'bad name',
    });
  });

  it('make no group when the export does not say which they are, or they are too many', async () => {
    const without = await convert({
      defaultRole: { name: 'default-roles-acme' },
    });
    expect(without.file).not.toHaveProperty('groups');
    expect(realmLine(without, 'defaultRole').status).toBe('needs-operator');

    const names = Array.from({ length: 101 }, (_, index) => `r${index}`);
    const many = await convert({
      defaultRole: { name: 'default-roles-acme' },
      roles: {
        realm: [role({ realm: names }), ...names.map((name) => ({ name }))],
      },
    });
    expect(groupOf(many, 'default-roles')).toBeUndefined();
    expect(realmLine(many, 'defaultRole').status).toBe('needs-operator');
    // A user then holds each of them directly.
    expect(
      many.assignmentsOf({ realmRoles: ['default-roles-acme'] }).roles
    ).toHaveLength(101);
  });
});

describe('a group', () => {
  const TREE = [
    {
      name: 'staff',
      path: '/staff',
      realmRoles: ['staff'],
      subGroups: [
        {
          name: 'admins',
          path: '/staff/admins',
          realmRoles: ['admin'],
          subGroups: [],
        },
        { name: 'Night shift', path: '/staff/Night shift', subGroups: [] },
      ],
    },
    { name: 'guests', path: '/guests', subGroups: [] },
  ];
  const ROLES = { realm: [{ name: 'staff' }, { name: 'admin' }] };

  it('is named by its path, with a `:` for each `/`, and its line says so', async () => {
    const result = await convert({ roles: ROLES, groups: TREE });
    expect(result.file.groups).toEqual([
      { group: 'staff', roles: [{ role: 'staff' }] },
      { group: 'staff:admins', roles: [{ role: 'admin' }] },
      { group: 'staff:Night shift' },
      { group: 'guests' },
    ]);
    expect(realmLine(result, 'groups["/staff"]')).toMatchObject({
      status: 'changed',
      target: 'groups["staff"]',
      detail: expect.stringContaining(
        'Whoever is in a group below it is in it too'
      ),
    });
    expect(realmLine(result, 'groups["/staff/admins"]')).toMatchObject({
      status: 'changed',
      target: 'groups["staff:admins"]',
      detail: expect.stringContaining(
        'Whoever is in it is in each group above it too'
      ),
    });
    // Its path in a token was `/guests`, so the app that checks it must know.
    expect(realmLine(result, 'groups["/guests"]')).toMatchObject({
      status: 'changed',
      target: 'groups["guests"]',
      detail: expect.stringContaining(
        'an app that checks it must learn the name in QAuth'
      ),
    });
  });

  it('puts whoever is in it in every group on its path', async () => {
    const { assignmentsOf } = await convert({ roles: ROLES, groups: TREE });
    expect(assignmentsOf({ groups: ['/staff/admins'] }).groups).toEqual([
      'staff',
      'staff:admins',
    ]);
    expect(
      assignmentsOf({ groups: ['/staff/admins', '/staff', '/guests'] }).groups
    ).toEqual(['guests', 'staff', 'staff:admins']);
    expect(assignmentsOf({ groups: ['/gone', '/staff/gone'] }).groups).toEqual(
      []
    );
    expect(assignmentsOf({})).toEqual({ groups: [], roles: [] });
  });

  it('is left out, with those below it, when QAuth refuses its name', async () => {
    const long = 'x'.repeat(60);
    const result = await convert({
      groups: [
        {
          name: 'müdürler',
          path: '/müdürler',
          subGroups: [{ name: 'a', path: '/müdürler/a' }],
        },
        // Its name holds a `/`: it is not the group `d` within `c`, which has the same path.
        { name: 'c/d', path: '/c/d' },
        { name: long, subGroups: [{ name: 'y'.repeat(60) }] },
        // A name that QAuth would take only after another one.
        {
          name: 'staff',
          path: '/staff',
          subGroups: [{ name: '.hidden', path: '/staff/.hidden' }],
        },
      ],
    });
    expect(result.file.groups?.map(({ group }) => group)).toEqual([
      long,
      'staff',
    ]);
    for (const [path, words] of [
      ['/müdürler', 'Rename the group'],
      ['/müdürler/a', 'a group above it'],
      ['/c/d', 'Rename the group'],
      ['/staff/.hidden', 'Rename the group'],
      [`/${long}/${'y'.repeat(60)}`, 'longer than the 100 characters'],
    ] as const) {
      const line = realmLine(result, `groups[${JSON.stringify(path)}]`);
      expect(line.status, path).toBe('needs-operator');
      expect(line.detail, path).toContain(words);
    }
    expect(
      result.assignmentsOf({ groups: ['/müdürler/a', '/c/d'] }).groups
    ).toEqual([]);
  });

  it('is left out when another comes to its name, so nobody gets the roles of both', async () => {
    const result = await convert({
      roles: ROLES,
      groups: [
        { name: 'staff:admins', path: '/staff:admins', realmRoles: ['staff'] },
        {
          name: 'staff',
          path: '/staff',
          subGroups: [
            { name: 'admins', path: '/staff/admins', realmRoles: ['admin'] },
          ],
        },
      ],
      defaultGroups: ['/staff:admins'],
    });
    expect(result.file.groups).toEqual([{ group: 'staff' }]);
    for (const path of ['/staff:admins', '/staff/admins']) {
      expect(realmLine(result, `groups["${path}"]`)).toMatchObject({
        status: 'needs-operator',
        detail: expect.stringContaining('the same name'),
      });
    }
    expect(realmLine(result, 'defaultGroups["/staff:admins"]').status).toBe(
      'needs-operator'
    );
    expect(result.assignmentsOf({ groups: ['/staff/admins'] }).groups).toEqual([
      'staff',
    ]);
    expect(result.assignmentsOf({ groups: ['/staff:admins'] }).groups).toEqual(
      []
    );
  });

  it('is not taken for the group of the default roles, which every account joins', async () => {
    const result = await convert({
      roles: {
        realm: [
          { name: 'default-roles-acme', composites: { realm: ['staff'] } },
          { name: 'staff' },
          { name: 'admin' },
        ],
      },
      groups: [
        {
          name: 'default-roles',
          path: '/default-roles',
          realmRoles: ['admin'],
        },
      ],
    });
    expect(
      result.file.groups?.map(({ group, roles }) => [group, roles])
    ).toEqual([['default-roles', [{ role: 'staff' }]]]);
    expect(realmLine(result, 'groups["/default-roles"]').status).toBe(
      'needs-operator'
    );
    expect(result.assignmentsOf({ groups: ['/default-roles'] }).groups).toEqual(
      []
    );
  });

  it('is left out when its composites come to more roles than a group takes', async () => {
    const names = Array.from({ length: 100 }, (_, index) => `r${index}`);
    const result = await convert({
      roles: {
        realm: [
          { name: 'all', composites: { realm: names } },
          ...names.map((name) => ({ name })),
        ],
      },
      groups: [
        { name: 'full', realmRoles: ['all'] },
        { name: 'fits', realmRoles: names },
      ],
    });
    expect(result.file.groups?.map(({ group }) => group)).toEqual(['fits']);
    expect(realmLine(result, 'groups["/full"]').status).toBe('needs-operator');
  });

  it('has a line that says so when the server would refuse to import it', async () => {
    // An approval shows each value in a line of 1000 characters, and an `ü` may take 10 of them.
    const names = Array.from(
      { length: 30 },
      (_, index) => `orders-approve-${index}`
    );
    const long = ['x'.repeat(100), 'y'.repeat(100)];
    const result = await convert({
      roles: { realm: [...names, ...long].map((name) => ({ name })) },
      groups: [
        { name: 'fits', realmRoles: names, description: 'ü'.repeat(90) },
        { name: 'roles', realmRoles: [...names, ...long] },
        { name: 'described', description: 'ü'.repeat(120) },
        {
          name: 'attributed',
          attributes: Object.fromEntries(
            ['a', 'b', 'c', 'd'].map((name) => [name, ['x'.repeat(250)]])
          ),
        },
      ],
    });
    expect(realmLine(result, 'groups["/fits"]').status).toBe('changed');
    expect(realmLine(result, 'groups["/roles"]').status).toBe('needs-operator');
    for (const [element, words] of [
      ['groups["/described"].description', 'Shorten it in realm.json'],
      ['groups["/attributed"]', 'Shorten its attributes'],
    ] as const) {
      expect(realmLine(result, element), element).toMatchObject({
        status: 'needs-operator',
        detail: expect.stringContaining(words),
      });
    }
  });

  it('says that roles are lost when a group above it is left out', async () => {
    const names = Array.from({ length: 101 }, (_, index) => `r${index}`);
    const result = await convert({
      roles: { realm: names.map((name) => ({ name })) },
      groups: [
        {
          name: 'staff',
          path: '/staff',
          realmRoles: names,
          subGroups: [
            { name: 'admins', path: '/staff/admins', realmRoles: ['r1'] },
          ],
        },
      ],
      defaultGroups: ['/staff/admins'],
    });
    expect(result.file.groups).toEqual([
      { group: 'staff:admins', default: true, roles: [{ role: 'r1' }] },
    ]);
    for (const element of [
      'groups["/staff/admins"]',
      'defaultGroups["/staff/admins"]',
    ]) {
      const line = realmLine(result, element);
      expect(line, element).toMatchObject({
        status: 'needs-operator',
        value: '/staff',
      });
      expect(line.detail, element).toContain(
        'A group above it is not in realm.json'
      );
      expect(line.detail, element).not.toMatch(
        /keep the roles|get their roles as/
      );
    }
  });

  it('is a default one when Keycloak’s is, with each group above it', async () => {
    const result = await convert({
      roles: ROLES,
      groups: [...TREE, { name: 'bad/name', path: '/bad/name' }],
      defaultGroups: ['/staff/admins', '/guests', '/bad/name', '/gone'],
    });
    const defaults = result.file.groups?.filter(
      (entry) => entry.default === true
    );
    expect(defaults?.map(({ group }) => group)).toEqual([
      'staff',
      'staff:admins',
      'guests',
    ]);
    expect(realmLine(result, 'defaultGroups["/staff/admins"]')).toMatchObject({
      status: 'changed',
      target: 'groups["staff:admins"]',
      detail: expect.stringContaining('Each group above it is one too'),
    });
    expect(realmLine(result, 'defaultGroups["/guests"]')).toMatchObject({
      status: 'mapped',
      detail: expect.stringContaining('an imported one too'),
    });
    // A person of a user storage provider is in them, though no export says so.
    expect(result.assignmentsOf({}, { federated: true }).groups).toEqual([
      'guests',
      'staff',
      'staff:admins',
    ]);
    expect(realmLine(result, 'defaultGroups["/bad/name"]').status).toBe(
      'needs-operator'
    );
    expect(realmLine(result, 'defaultGroups["/gone"]').status).toBe(
      'needs-operator'
    );
  });

  it('keeps an attribute of one value, and leaves the others to the operator', async () => {
    const result = await convert({
      smtpServer: { host: 'smtp.example', password: 'fixture-only-mail' },
      groups: [
        {
          name: 'staff',
          attributes: {
            department: ['operations'],
            empty: [''],
            floor: ['3', '4'],
            'cost center': ['4200'],
            long: ['x'.repeat(256)],
            apiKey: ['value-of-a-key'],
            note: ['the mail password is fixture-only-mail'],
            unset: [],
          },
        },
      ],
    });
    expect(groupOf(result, 'staff')?.attributes).toEqual({
      department: 'operations',
      empty: '',
    });
    const status = (name: string) =>
      realmLine(result, `groups["/staff"].attributes[${JSON.stringify(name)}]`)
        .status;
    expect(status('department')).toBe('mapped');
    expect(status('empty')).toBe('mapped');
    for (const name of ['floor', 'cost center', 'long', 'apiKey', 'note']) {
      expect(status(name), name).toBe('needs-operator');
    }
    expect(status('unset')).toBe('dropped');
    // The report shows no value, and nothing holds a secret.
    expect(JSON.stringify(result.report)).not.toContain('operations');
    expect(JSON.stringify(result)).not.toMatch(
      /value-of-a-key|fixture-only-mail/
    );
  });

  it('leaves out an attribute whose name says that it is a secret', async () => {
    const secret = [
      'db_pwd',
      'signingKey',
      'passphrase',
      'pat',
      'door.pin',
      'ssh-key',
      'authToken',
    ];
    const plain = ['patient', 'shipping', 'keyboard', 'pinned'];
    const result = await convert({
      groups: [
        {
          name: 'staff',
          attributes: Object.fromEntries(
            [...secret, ...plain].map((name) => [name, ['x']])
          ),
        },
      ],
    });
    expect(
      Object.keys(groupOf(result, 'staff')?.attributes ?? {}).sort()
    ).toEqual([...plain].sort());
  });

  it('keeps at most as many attributes as QAuth takes', async () => {
    const names = Array.from({ length: 21 }, (_, index) => `a${index}`);
    const result = await convert({
      groups: [
        {
          name: 'staff',
          attributes: Object.fromEntries(names.map((n) => [n, ['x']])),
        },
      ],
    });
    expect(
      Object.keys(groupOf(result, 'staff')?.attributes ?? {})
    ).toHaveLength(20);
    expect(realmLine(result, 'groups["/staff"].attributes["a20"]').status).toBe(
      'needs-operator'
    );
  });

  it('has a line for a member the converter does not know', async () => {
    const result = await convert({
      groups: [{ name: 'staff', future: 'value-of-a-member' }],
    });
    expect(realmLine(result, 'groups["/staff"].future').status).toBe(
      'needs-operator'
    );
    expect(JSON.stringify(result)).not.toContain('value-of-a-member');
  });

  it('listed twice is refused', async () => {
    await expect(
      convert({ groups: [{ name: 'staff' }, { name: 'staff' }] })
    ).rejects.toThrow('lists a group twice');
  });
});

describe('an export without roles or groups', () => {
  it('leaves the sections out, so that an import with --prune deletes none', async () => {
    for (const members of [
      {},
      { roles: null, groups: null, defaultRole: null, defaultGroups: null },
    ]) {
      const { file } = await convert(members);
      expect(file).not.toHaveProperty('roles');
      expect(file).not.toHaveProperty('groups');
    }
  });
});
