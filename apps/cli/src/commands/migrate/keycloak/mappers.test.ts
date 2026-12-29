import { describe, expect, it } from 'vitest';

import {
  clientLine,
  convertRealm,
  mappedFieldsOf,
  realmLine,
} from '../../../testing/keycloak-realm';
import { claimPathOf } from './mappers';
import { fieldNameOf } from './profile-fields';

/** The rules for protocol mappers (#1340), each on a realm of its own. */

const APP = {
  clientId: 'app',
  redirectUris: ['https://app.example/cb'],
  defaultClientScopes: [],
  fullScopeAllowed: true,
};
const TYPES = {
  attribute: 'oidc-usermodel-attribute-mapper',
  property: 'oidc-usermodel-property-mapper',
  group: 'oidc-group-membership-mapper',
  realmRole: 'oidc-usermodel-realm-role-mapper',
  clientRole: 'oidc-usermodel-client-role-mapper',
  audience: 'oidc-audience-mapper',
  constant: 'oidc-hardcoded-claim-mapper',
} as const;

/** The settings of a mapper that writes the claim `claim` to every token, and not to the introspection answer. */
const writes = (
  claim: string,
  more: Record<string, string> = {}
): Record<string, string> => ({
  'access.token.claim': 'true',
  'id.token.claim': 'true',
  'userinfo.token.claim': 'true',
  'introspection.token.claim': 'false',
  'claim.name': claim,
  'jsonType.label': 'String',
  ...more,
});
const EVERY_TOKEN = ['access_token', 'id_token', 'userinfo'];

const mapper = (
  protocolMapper: string,
  config: Record<string, string>,
  name = 'm'
) => ({
  name,
  protocol: 'openid-connect',
  protocolMapper,
  config,
});

/** Convert one mapper of the client `app`, `m`. */
async function convertMapper(
  protocolMapper: string,
  config: Record<string, string>,
  { client = {}, ...realm }: Record<string, unknown> & { client?: object } = {}
) {
  const result = await convertRealm({
    clients: [
      { ...APP, protocolMappers: [mapper(protocolMapper, config)], ...client },
    ],
    ...realm,
  });
  return {
    result,
    mappers: result.file.mappers,
    definition: result.file.mappers?.[0]?.definition,
    fields: mappedFieldsOf(result).map((field) => field.name),
    line: clientLine(result, 'app', 'protocolMappers["m"]'),
  };
}

describe('claimPathOf', () => {
  it.each([
    ['department', ['department']],
    ['realm_access.roles', ['realm_access', 'roles']],
    ['https://acme\\.example/tenant', ['https://acme.example/tenant']],
    ['a\\\\b.c', ['a\\b', 'c']],
    ['a.', ['a']],
    ['', []],
  ])('splits %s as Keycloak does', (name, path) => {
    expect(claimPathOf(name)).toEqual(path);
  });
});

describe('fieldNameOf', () => {
  it.each([
    ['department', 'department'],
    ['cost_center', 'costCenter'],
    ['Department', 'department'],
    ['employee-id.old', 'employeeIdOld'],
    ['HR code', 'hrCode'],
    ['1st', undefined],
    ['bölüm', undefined],
    ['__', undefined],
    ['x'.repeat(65), undefined],
  ])('makes the field of %s', (attribute, name) => {
    expect(fieldNameOf(attribute)).toBe(name);
  });
});

describe('an attribute mapper', () => {
  it('reads a profile field that the file adds, which only an admin edits', async () => {
    const { result, mappers, line } = await convertMapper(
      TYPES.attribute,
      writes('org.unit', { 'user.attribute': 'org_unit' })
    );
    expect(mappers).toEqual([
      {
        client_id: 'app',
        name: 'm',
        definition: {
          type: 'attribute',
          claim: ['org', 'unit'],
          tokens: EVERY_TOKEN,
          attribute: 'orgUnit',
        },
      },
    ]);
    expect(mappedFieldsOf(result)).toEqual([
      expect.objectContaining({
        name: 'orgUnit',
        type: 'text',
        required: false,
        editor: 'admin',
      }),
    ]);
    expect(line).toMatchObject({
      status: 'changed',
      value: 'org_unit',
      target: 'policies.userProfile.fields["orgUnit"]',
    });
  });

  it.each([
    [
      'the access token alone',
      { 'access.token.claim': 'true' },
      ['access_token'],
    ],
    // Keycloak takes the ID token's setting for userinfo when there is none.
    [
      'the ID token, and so userinfo',
      { 'id.token.claim': 'true' },
      ['id_token', 'userinfo'],
    ],
    [
      'the ID token and not userinfo',
      { 'id.token.claim': 'true', 'userinfo.token.claim': 'false' },
      ['id_token'],
    ],
  ])('writes to %s', async (_, config, tokens) => {
    const { definition } = await convertMapper(TYPES.attribute, {
      'claim.name': 'team',
      'user.attribute': 'team',
      ...config,
    });
    expect(definition).toMatchObject({ tokens });
  });

  it.each([
    ['no token', { 'claim.name': 'team' }, 'dropped'],
    [
      'the introspection answer alone',
      { 'claim.name': 'team', 'introspection.token.claim': 'true' },
      'unsupported',
    ],
    ['no claim', { 'access.token.claim': 'true' }, 'dropped'],
  ])('that writes to %s is not carried over', async (_, config, status) => {
    const { mappers, line } = await convertMapper(TYPES.attribute, {
      'user.attribute': 'team',
      ...config,
    });
    expect(mappers).toBeUndefined();
    expect(line?.status).toBe(status);
  });

  it.each([
    ['a list', { multivalued: 'true' }],
    ['a number', { 'jsonType.label': 'long' }],
    ['a boolean', { 'jsonType.label': 'boolean' }],
    ['an object', { 'jsonType.label': 'JSON' }],
  ])(
    'is the operator’s when the claim is %s, which a profile field is not',
    async (_, config) => {
      const { mappers, fields, line } = await convertMapper(
        TYPES.attribute,
        writes('level', { 'user.attribute': 'level', ...config })
      );
      expect(mappers).toBeUndefined();
      expect(fields).toEqual([]);
      expect(line?.status).toBe('needs-operator');
    }
  );

  it.each(['name', 'client_id', '1st', 'bölüm'])(
    'is the operator’s when no profile field can have the name of its attribute, %s',
    async (attribute) => {
      const { mappers, line } = await convertMapper(
        TYPES.attribute,
        writes('value', { 'user.attribute': attribute })
      );
      expect(mappers).toBeUndefined();
      expect(line?.status).toBe('needs-operator');
    }
  );

  it('shares a field with another that reads the same attribute, and not with one that reads another', async () => {
    const read = (attribute: string, name: string) =>
      mapper(
        TYPES.attribute,
        writes(name, { 'user.attribute': attribute }),
        name
      );
    const { result, mappers, fields } = await convertMapper(
      TYPES.attribute,
      {},
      {
        client: {
          protocolMappers: [
            read('cost_center', 'a'),
            read('cost_center', 'b'),
            read('cost-center', 'c'),
          ],
        },
      }
    );
    expect(mappers?.map((entry) => entry.name)).toEqual(['a', 'b']);
    expect(fields).toEqual(['costCenter']);
    expect(clientLine(result, 'app', 'protocolMappers["c"]')?.status).toBe(
      'needs-operator'
    );
  });
});

describe('a mapper of what Keycloak keeps of a person', () => {
  it.each([
    'username',
    'email',
    'emailVerified',
    'id',
    'Username',
    'createdTimestamp',
  ])(
    'is the operator’s for %s, which no mapper of QAuth reads',
    async (property) => {
      const { mappers, line } = await convertMapper(
        TYPES.property,
        writes('login', { 'user.attribute': property })
      );
      expect(mappers).toBeUndefined();
      expect(line?.status).toBe('needs-operator');
    }
  );

  it.each([TYPES.attribute, TYPES.property])(
    'reads a field for a part of the name, which the operator fills (%s)',
    async (type) => {
      const { definition, fields, line } = await convertMapper(
        type,
        writes('given_name', { 'user.attribute': 'firstName' })
      );
      expect(definition).toMatchObject({
        type: 'attribute',
        attribute: 'firstName',
      });
      expect(fields).toEqual(['firstName']);
      expect(line?.status).toBe('needs-operator');
    }
  );
});

describe('a mapper that writes a claim QAuth sets itself', () => {
  it.each([
    'sub',
    'email',
    'email_verified',
    'aud',
    'acr',
    'name',
    'Client-ID',
    'qauth_plan',
  ])('is dropped: %s', async (claim) => {
    for (const [type, config] of [
      [TYPES.attribute, { 'user.attribute': 'team' }],
      [TYPES.constant, { 'claim.value': 'x' }],
      [TYPES.group, {}],
      [TYPES.realmRole, { multivalued: 'true' }],
    ] as const) {
      const { mappers, line } = await convertMapper(
        type,
        writes(claim, config)
      );
      expect(mappers, type).toBeUndefined();
      expect(line, type).toMatchObject({
        status: 'dropped',
        detail: expect.stringContaining('keeps this claim for itself'),
      });
    }
  });

  it.each(['a.b.c.d.e', 'my claim', 'constructor'])(
    'is the operator’s when QAuth takes no claim of its name: %s',
    async (claim) => {
      const { mappers, line } = await convertMapper(TYPES.group, writes(claim));
      expect(mappers).toBeUndefined();
      expect(line).toMatchObject({
        status: 'needs-operator',
        detail: expect.stringContaining('claim path'),
      });
    }
  );
});

it('says that QAuth verifies no phone number', async () => {
  const { mappers, line } = await convertMapper(
    TYPES.attribute,
    writes('phone_number_verified', { 'user.attribute': 'phoneNumberVerified' })
  );
  expect(mappers).toBeUndefined();
  expect(line).toMatchObject({
    status: 'dropped',
    detail: expect.stringContaining('verifies no phone number'),
  });
});

describe('a group mapper', () => {
  const nested = [{ name: 'staff', subGroups: [{ name: 'admins' }] }];

  it.each([
    ['true', 'Keycloak writes `/staff/admins` here'],
    ['false', 'Keycloak writes `admins` here'],
  ])(
    'becomes one, and warns that a person is in the outer group too, with full.path %s',
    async (path, words) => {
      // An export without its groups does not say that none is within another.
      for (const realm of [{ groups: nested }, {}]) {
        const { definition, line } = await convertMapper(
          TYPES.group,
          writes('groups', { 'full.path': path }),
          realm
        );
        expect(definition).toEqual({
          type: 'group',
          claim: ['groups'],
          tokens: EVERY_TOKEN,
        });
        expect(line).toMatchObject({ status: 'needs-operator' });
        expect(line?.detail).toContain(words);
        expect(line?.detail).toContain(
          'what lets in `staff` lets in everybody in a group within it'
        );
      }
    }
  );

  it.each([
    ['true', 'changed'],
    ['false', 'mapped'],
  ])(
    'of groups with none within them is %s for full.path: %s',
    async (path, status) => {
      const { mappers, line } = await convertMapper(
        TYPES.group,
        writes('groups', { 'full.path': path }),
        { groups: [{ name: 'staff', subGroups: [] }] }
      );
      expect(mappers).toHaveLength(1);
      expect(line?.status).toBe(status);
    }
  );
});

it('says that a group claim has the group of the default roles too', async () => {
  const name = 'default-roles-acme';
  const { line } = await convertMapper(
    TYPES.group,
    writes('groups', { 'full.path': 'false' }),
    {
      groups: [{ name: 'staff' }],
      defaultRole: { name },
      roles: { realm: [{ name, composite: true, composites: { realm: [] } }] },
    }
  );
  expect(line).toMatchObject({
    status: 'changed',
    detail: expect.stringContaining('The claim also has `default-roles`'),
  });
});

it('keeps out a value too long for an approval, which would stop the import', async () => {
  const convert = (length: number) =>
    convertMapper(
      TYPES.constant,
      writes('plan', { 'claim.value': 'x'.repeat(length) })
    );
  expect((await convert(800)).mappers).toHaveLength(1);
  const { mappers, line } = await convert(1000);
  expect(mappers).toBeUndefined();
  expect(line).toMatchObject({
    status: 'needs-operator',
    detail: expect.stringContaining('the server refuses an import with it'),
  });
});

describe('a client with lightweight access tokens', () => {
  const light = {
    attributes: { 'client.use.lightweight.access.token.enabled': 'true' },
  };
  const team = (more: Record<string, string>) =>
    writes('team', { 'user.attribute': 'team', ...more });

  it('gets in its access token what Keycloak put in the lightweight one, and no more', async () => {
    const out = await convertMapper(TYPES.attribute, team({}), {
      client: light,
    });
    expect(out.definition).toMatchObject({ tokens: ['id_token', 'userinfo'] });
    const kept = await convertMapper(
      TYPES.attribute,
      team({ 'lightweight.claim': 'true', 'access.token.claim': 'false' }),
      { client: light }
    );
    expect(kept.definition).toMatchObject({ tokens: EVERY_TOKEN });
  });

  it('gets no mapper whose claim is in no token of it', async () => {
    const access = {
      'id.token.claim': 'false',
      'userinfo.token.claim': 'false',
    };
    const { mappers, line } = await convertMapper(
      TYPES.attribute,
      team(access),
      { client: light }
    );
    expect(mappers).toBeUndefined();
    expect(line?.status).toBe('dropped');
    const asked = await convertMapper(
      TYPES.attribute,
      team({ ...access, 'introspection.token.claim': 'true' }),
      { client: light }
    );
    expect(asked.mappers).toBeUndefined();
    expect(asked.line?.status).toBe('unsupported');
  });

  it('keeps a mapper of a scope out when another client of the scope has full tokens', async () => {
    const convert = (config: Record<string, string>) =>
      convertRealm({
        clientScopes: [
          { name: 'api', protocolMappers: [mapper(TYPES.attribute, config)] },
        ],
        clients: [
          { ...APP, defaultClientScopes: ['api'] },
          { ...APP, ...light, clientId: 'light', defaultClientScopes: ['api'] },
        ],
      });
    const mixed = await convert(team({}));
    expect(mixed.file.mappers).toBeUndefined();
    expect(
      realmLine(mixed, 'clientScopes["api"].protocolMappers["m"]')
    ).toMatchObject({
      status: 'needs-operator',
      detail: expect.stringContaining('lightweight access tokens'),
    });
    const both = await convert(team({ 'lightweight.claim': 'true' }));
    expect(both.file.mappers).toHaveLength(1);
  });
});

it('says that no answer about a token holds the claim of a mapper, when Keycloak’s did', async () => {
  const constant = (introspection: Record<string, string> = {}) =>
    convertMapper(TYPES.constant, {
      'claim.name': 'plan',
      'claim.value': 'gold',
      'access.token.claim': 'true',
      ...introspection,
    });
  // On when it is not set, as for the access token.
  for (const config of [undefined, { 'introspection.token.claim': 'true' }]) {
    const { mappers, line } = await constant(config);
    expect(mappers).toHaveLength(1);
    expect(line).toMatchObject({
      status: 'changed',
      detail: expect.stringContaining('introspection'),
    });
  }
  expect(
    (await constant({ 'introspection.token.claim': 'false' })).line?.status
  ).toBe('mapped');
});

describe('a mapper of realm roles', () => {
  it('becomes a role mapper', async () => {
    const { definition, line } = await convertMapper(
      TYPES.realmRole,
      writes('realm_access.roles', { multivalued: 'true' })
    );
    expect(definition).toEqual({
      type: 'role',
      claim: ['realm_access', 'roles'],
      tokens: EVERY_TOKEN,
    });
    expect(line?.status).toBe('changed');
  });

  it.each([
    ['writes one role alone', { multivalued: 'false' }],
    [
      'puts a prefix before each',
      { multivalued: 'true', 'usermodel.realmRoleMapping.rolePrefix': 'acme_' },
    ],
    ['writes no text', { multivalued: 'true', 'jsonType.label': 'JSON' }],
  ])('is the operator’s when it %s', async (_, config) => {
    const { mappers, line } = await convertMapper(
      TYPES.realmRole,
      writes('roles', config)
    );
    expect(mappers).toBeUndefined();
    expect(line?.status).toBe('needs-operator');
  });

  it('is the operator’s when Keycloak keeps some roles from the app', async () => {
    const config = writes('roles', { multivalued: 'true' });
    for (const client of [
      { fullScopeAllowed: false },
      { fullScopeAllowed: null, consentRequired: true },
    ]) {
      const { mappers, line } = await convertMapper(TYPES.realmRole, config, {
        client,
      });
      expect(mappers).toBeUndefined();
      expect(line).toMatchObject({
        status: 'needs-operator',
        detail: expect.stringContaining('fullScopeAllowed'),
      });
    }
  });

  it('on a scope is the operator’s when Keycloak keeps some roles from one of its apps', async () => {
    const convert = (fullScopeAllowed: boolean) =>
      convertRealm({
        clientScopes: [
          {
            name: 'api',
            protocolMappers: [
              mapper(TYPES.realmRole, writes('roles', { multivalued: 'true' })),
            ],
          },
        ],
        clients: [
          { ...APP, defaultClientScopes: ['api'] },
          {
            ...APP,
            clientId: 'narrow',
            defaultClientScopes: ['api'],
            fullScopeAllowed,
          },
        ],
      });
    expect((await convert(true)).file.mappers).toEqual([
      expect.objectContaining({ scope: 'api', name: 'm' }),
    ]);
    const narrow = await convert(false);
    expect(narrow.file.mappers).toBeUndefined();
    expect(
      realmLine(narrow, 'clientScopes["api"].protocolMappers["m"]')?.status
    ).toBe('needs-operator');
  });
});

describe('a mapper of client roles', () => {
  const config = writes('resource_access.${client_id}.roles', {
    multivalued: 'true',
  });
  const ofClient = (id: string) => ({
    ...config,
    'usermodel.clientRoleMapping.clientId': id,
  });
  const roles = {
    client: {
      app: [{ name: 'clerk' }],
      'shop.web': [{ name: 'buyer' }],
      account: [{ name: 'x' }],
    },
  };
  const clients = [
    { ...APP, protocolMappers: [mapper(TYPES.clientRole, config)] },
    { ...APP, clientId: 'shop.web' },
    { ...APP, clientId: 'no-roles' },
    { clientId: 'account' },
  ];

  it('of one client becomes a role mapper of that client', async () => {
    const { definition, line } = await convertMapper(
      TYPES.clientRole,
      ofClient('app')
    );
    expect(definition).toEqual({
      type: 'role',
      claim: ['resource_access', 'app', 'roles'],
      tokens: EVERY_TOKEN,
      client: 'app',
    });
    expect(line?.status).toBe('mapped');
  });

  it('of every client becomes one for each client of the file that has roles', async () => {
    const { mappers, line } = await convertMapper(TYPES.clientRole, config, {
      roles,
      clients,
    });
    expect(mappers?.map(({ name, definition }) => [name, definition])).toEqual([
      [
        'm (app)',
        expect.objectContaining({ claim: ['resource_access', 'app', 'roles'] }),
      ],
      [
        'm (shop.web)',
        expect.objectContaining({
          claim: ['resource_access', 'shop.web', 'roles'],
        }),
      ],
    ]);
    expect(line?.status).toBe('changed');
  });

  it('is the operator’s for a client that is not in the file', async () => {
    const { mappers, line } = await convertMapper(
      TYPES.clientRole,
      ofClient('gone')
    );
    expect(mappers).toBeUndefined();
    expect(line).toMatchObject({ status: 'needs-operator', value: 'gone' });
  });

  it('is carried over for the app’s own roles, which Keycloak never keeps from it', async () => {
    const client = { fullScopeAllowed: false };
    const own = await convertMapper(TYPES.clientRole, ofClient('app'), {
      client,
    });
    expect(own.definition).toMatchObject({ type: 'role', client: 'app' });
    const all = await convertMapper(TYPES.clientRole, config, {
      client,
      roles,
    });
    expect(all.mappers).toBeUndefined();
    expect(all.line?.status).toBe('needs-operator');
  });
});

describe('an audience mapper', () => {
  it.each([
    ['of a client', { 'included.client.audience': 'stock-api' }, 'stock-api'],
    [
      'of a text',
      { 'included.custom.audience': 'https://api.example' },
      'https://api.example',
    ],
  ])(
    '%s is the operator’s: the API must be a resource of the realm',
    async (_, config, value) => {
      const { mappers, line } = await convertMapper(TYPES.audience, {
        ...config,
        'access.token.claim': 'true',
      });
      expect(mappers).toBeUndefined();
      expect(line).toMatchObject({
        status: 'needs-operator',
        value,
        detail: expect.stringContaining('`resources`'),
      });
    }
  );

  it('of the ID token alone is dropped', async () => {
    const { line } = await convertMapper(TYPES.audience, {
      'included.client.audience': 'stock-api',
      'id.token.claim': 'true',
    });
    expect(line?.status).toBe('dropped');
  });
});

describe('a mapper of a hardcoded claim', () => {
  it.each([
    ['String', '42', '42'],
    ['String', '', ''],
    ['int', '42', 42],
    ['long', '-7', -7],
    ['boolean', 'TRUE', true],
    ['boolean', 'yes', false],
    ['JSON', '{"tier":["gold"]}', { tier: ['gold'] }],
  ])(
    'of the type %s with the value %j becomes a constant',
    async (type, text, value) => {
      const { definition, line } = await convertMapper(
        TYPES.constant,
        writes('plan', { 'jsonType.label': type, 'claim.value': text })
      );
      expect(definition).toEqual({
        type: 'constant',
        claim: ['plan'],
        tokens: EVERY_TOKEN,
        value,
      });
      expect(line?.status).toBe('mapped');
    }
  );

  it.each([
    ['int', 'many', 'dropped'],
    ['int', '3000000000', 'dropped'],
    ['JSON', '{', 'dropped'],
    ['JSON', 'null', 'dropped'],
    ['long', '9007199254740993', 'needs-operator'],
    ['String', 'x'.repeat(2000), 'needs-operator'],
  ])(
    'of the type %s with a value QAuth cannot write is not',
    async (type, text, status) => {
      const { mappers, line } = await convertMapper(
        TYPES.constant,
        writes('plan', { 'jsonType.label': type, 'claim.value': text })
      );
      expect(mappers).toBeUndefined();
      expect(line?.status).toBe(status);
    }
  );

  it.each([
    'app-secret-in-clear',
    'Bearer app-secret-in-clear',
    'https://u:in-clear@api.example',
  ])('stays in the export when its value is a secret of it', async (value) => {
    const { result, mappers, line } = await convertMapper(
      TYPES.constant,
      writes('plan', { 'claim.value': value }),
      { client: { secret: 'app-secret-in-clear' } }
    );
    expect(mappers).toBeUndefined();
    expect(line?.status).toBe('needs-operator');
    expect(JSON.stringify(result)).not.toContain('in-clear');
  });
});

describe('a mapper with no equal in QAuth', () => {
  it.each([
    ['script-badge.js', 'unsupported'],
    ['oidc-script-based-protocol-mapper', 'unsupported'],
    ['oidc-usersessionmodel-note-mapper', 'unsupported'],
    ['oidc-sha256-pairwise-sub-mapper', 'unsupported'],
    ['oidc-full-name-mapper', 'dropped'],
    ['oidc-allowed-origins-mapper', 'dropped'],
    ['oidc-hardcoded-role-mapper', 'needs-operator'],
    ['acme-badge-mapper', 'needs-operator'],
  ])('%s is %s', async (type, status) => {
    const { mappers, line } = await convertMapper(type, writes('badge'));
    expect(mappers).toBeUndefined();
    expect(line).toMatchObject({ status, value: type });
  });

  it('says of a script that QAuth runs none (ADR-020)', async () => {
    const { line } = await convertMapper('script-badge.js', writes('badge'));
    expect(line?.detail).toContain('ADR-020');
  });
});

describe('the mappers of a client scope', () => {
  const team = mapper(
    TYPES.attribute,
    writes('team', { 'user.attribute': 'team' }),
    'team'
  );
  const convert = (
    scope: Record<string, unknown>,
    realm: Record<string, unknown> = {}
  ) =>
    convertRealm({
      clientScopes: [scope],
      clients: [{ ...APP, defaultClientScopes: [scope['name']] }],
      ...realm,
    });

  it.each(['api:read', 'profile'])('go to the scope, %s', async (name) => {
    const result = await convert({ name, protocolMappers: [team] });
    expect(result.file.mappers).toEqual([
      expect.objectContaining({ scope: name, name: 'team' }),
    ]);
  });

  it('stay out with a scope that does', async () => {
    const result = await convert(
      { name: 'api:read', protocolMappers: [team] },
      { scopeMappings: [{ clientScope: 'api:read', roles: ['staff'] }] }
    );
    expect(result.file.mappers).toBeUndefined();
    expect(mappedFieldsOf(result)).toEqual([]);
    expect(
      realmLine(result, 'clientScopes["api:read"].protocolMappers["team"]')
        ?.status
    ).toBe('dropped');
  });

  it('go with a scope of Keycloak’s own, but for one the operator added', async () => {
    const own = mapper(
      TYPES.realmRole,
      {
        'claim.name': 'realm_access.roles',
        'access.token.claim': 'true',
        multivalued: 'true',
      },
      'realm roles'
    );
    const result = await convert({
      name: 'roles',
      protocolMappers: [own, team],
    });
    expect(result.file.mappers).toBeUndefined();
    const parent = 'clientScopes["roles"].protocolMappers';
    expect(realmLine(result, `${parent}["realm roles"]`)).toBeUndefined();
    expect(realmLine(result, `${parent}["team"]`)?.status).toBe(
      'needs-operator'
    );
  });

  it.each([
    ['another claim', { 'claim.name': 'roles' }],
    ['another token', { 'id.token.claim': 'true' }],
    [
      'another name for each role',
      { 'usermodel.realmRoleMapping.rolePrefix': 'acme_' },
    ],
  ])('have a line when Keycloak’s own was changed: %s', async (_, change) => {
    const config = {
      'claim.name': 'realm_access.roles',
      'access.token.claim': 'true',
      ...change,
    };
    const changed = mapper(TYPES.realmRole, config, 'realm roles');
    const result = await convert({ name: 'roles', protocolMappers: [changed] });
    expect(
      realmLine(result, 'clientScopes["roles"].protocolMappers["realm roles"]')
    ).toMatchObject({
      status: 'needs-operator',
      detail: expect.stringContaining('was changed'),
    });
  });

  it('of openid stay out when an app that signs people in does not have the scope', async () => {
    const other = { ...APP, clientId: 'other' };
    const openid = { name: 'openid', protocolMappers: [team] };
    const holder = { ...APP, defaultClientScopes: ['openid'] };
    const some = await convert(openid, { clients: [holder, other] });
    expect(some.file.mappers).toBeUndefined();
    expect(
      realmLine(some, 'clientScopes["openid"].protocolMappers["team"]')?.status
    ).toBe('needs-operator');
    const all = await convert(openid, {
      clients: [holder, { ...other, defaultClientScopes: ['openid'] }],
    });
    expect(all.file.mappers).toHaveLength(1);
  });

  it('say that any app may ask for a scope that every realm has', async () => {
    const words = 'one that registers itself too';
    const line = async (name: string) =>
      realmLine(
        await convert({ name, protocolMappers: [team] }),
        `clientScopes["${name}"].protocolMappers["team"]`
      );
    expect((await line('profile'))?.detail).toContain(words);
    expect((await line('api:read'))?.detail).not.toContain(words);
  });

  describe('that Keycloak made for an attribute', () => {
    const nickname = mapper(
      TYPES.attribute,
      writes('nickname', { 'user.attribute': 'nickname' }),
      'nickname'
    );
    const profile = (config: object) => ({
      components: {
        'org.keycloak.userprofile.UserProfileProvider': [
          { config: { 'kc.user.profile.config': [JSON.stringify(config)] } },
        ],
      },
    });
    const element = 'clientScopes["profile"].protocolMappers["nickname"]';

    it('are dropped when no person has it', async () => {
      for (const realm of [{}, profile({ attributes: [{ name: 'email' }] })]) {
        const result = await convert(
          { name: 'profile', protocolMappers: [nickname] },
          realm
        );
        expect(result.file.mappers).toBeUndefined();
        expect(realmLine(result, element)?.status).toBe('dropped');
      }
    });

    it.each([
      [
        'a person',
        { users: [{ username: 'jo', attributes: { nickname: ['J'] } }] },
      ],
      [
        'a group',
        {
          groups: [
            {
              name: 'a',
              subGroups: [{ name: 'b', attributes: { nickname: ['J'] } }],
            },
          ],
        },
      ],
      [
        'a directory',
        {
          components: {
            'org.keycloak.storage.UserStorageProvider': [
              {
                providerId: 'ldap',
                subComponents: {
                  'org.keycloak.storage.ldap.mappers.LDAPStorageMapper': [
                    { config: { 'user.model.attribute': ['nickname'] } },
                  ],
                },
              },
            ],
          },
        },
      ],
      [
        'a store of people this converter does not know',
        {
          components: {
            'org.keycloak.storage.UserStorageProvider': [
              { providerId: 'acme-store' },
            ],
          },
        },
      ],
    ])('are carried over when it may come from %s', async (_, realm) => {
      const result = await convert(
        { name: 'profile', protocolMappers: [nickname] },
        realm
      );
      expect(result.file.mappers).toHaveLength(1);
      expect(realmLine(result, element)?.status).toBe('changed');
    });

    it.each([
      ['declares it', { attributes: [{ name: 'nickname' }] }],
      ['takes any attribute', { unmanagedAttributePolicy: 'ENABLED' }],
    ])(
      'are carried over when the realm’s user profile %s',
      async (_, config) => {
        const result = await convert(
          { name: 'profile', protocolMappers: [nickname] },
          profile(config)
        );
        expect(result.file.mappers).toHaveLength(1);
        expect(realmLine(result, element)?.status).toBe('changed');
      }
    );
  });
});

describe('what a mapper is on', () => {
  it('is no client that signs nobody in', async () => {
    const { mappers, line } = await convertMapper(
      TYPES.group,
      writes('groups'),
      {
        client: { standardFlowEnabled: false, serviceAccountsEnabled: true },
      }
    );
    expect(mappers).toBeUndefined();
    expect(line).toMatchObject({
      status: 'needs-operator',
      detail: expect.stringContaining('nobody signs in'),
    });
  });

  it('has at most 50 mappers, each with a name of its own that QAuth takes', async () => {
    const many = Array.from({ length: 52 }, (_, index) =>
      mapper(TYPES.group, writes(`g${index}`), `m${index}`)
    );
    const { result, mappers } = await convertMapper(
      TYPES.group,
      {},
      {
        client: { protocolMappers: many },
      }
    );
    expect(mappers).toHaveLength(50);
    expect(clientLine(result, 'app', 'protocolMappers["m50"]')?.status).toBe(
      'needs-operator'
    );

    const names = [' a\nb ', 'a b', '', 'x'.repeat(120), `${'x'.repeat(120)}y`];
    const odd = await convertMapper(
      TYPES.group,
      {},
      {
        client: {
          protocolMappers: names.map((name) =>
            mapper(TYPES.group, writes('g'), name)
          ),
        },
      }
    );
    const taken = odd.mappers?.map((entry) => entry.name) ?? [];
    expect(taken).toEqual(
      expect.arrayContaining([
        'a b',
        'a b (2)',
        'mapper',
        'x'.repeat(100),
        `${'x'.repeat(96)} (2)`,
      ])
    );
  });

  it('is not named after a secret that a line break parts in the export', async () => {
    const parted = mapper(
      TYPES.attribute,
      writes('team', { 'user.attribute': 'team' }),
      'fixture\n only phrase'
    );
    const result = await convertRealm({
      identityProviders: [
        {
          alias: 'sso',
          providerId: 'oidc',
          config: { clientSecret: 'fixture only phrase' },
        },
      ],
      clients: [{ ...APP, protocolMappers: [parted] }],
    });
    expect(result.file.mappers?.map((entry) => entry.name)).toEqual(['mapper']);
    expect(JSON.stringify(result)).not.toContain('fixture only phrase');
  });

  it('is named in no output when the name of the mapper holds a password', async () => {
    const name = 'https://user:pw-in-clear@api.example';
    const { result, mappers } = await convertMapper(
      TYPES.group,
      {},
      {
        client: { protocolMappers: [mapper(TYPES.group, writes('g'), name)] },
      }
    );
    expect(mappers?.map((entry) => entry.name)).toEqual(['mapper']);
    expect(clientLine(result, 'app', 'protocolMappers[0]')?.status).toBe(
      'needs-operator'
    );
    expect(JSON.stringify(result)).not.toContain('pw-in-clear');
  });
});
