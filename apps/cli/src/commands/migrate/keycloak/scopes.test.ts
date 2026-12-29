import { describe, expect, it } from 'vitest';

import {
  clientLine,
  convertRealm,
  realmLine,
} from '../../../testing/keycloak-realm';

/** The rules for client scopes (#1340), each on a realm of its own. */

const APP = { clientId: 'app', redirectUris: ['https://app.example/cb'] };
/** An app that signs nobody in: it gets tokens of its own alone. */
const MACHINE = {
  clientId: 'job',
  standardFlowEnabled: false,
  serviceAccountsEnabled: true,
};

const scope = (
  name: string,
  attributes: Record<string, string> = {},
  more = {}
) => ({
  name,
  protocol: 'openid-connect',
  attributes,
  ...more,
});

/** Convert one client scope, `api:read` unless `named`, that `app` has by default. */
async function convertScope(
  attributes: Record<string, string>,
  {
    name = 'api:read',
    ...realm
  }: Record<string, unknown> & { name?: string } = {}
) {
  const result = await convertRealm({
    clientScopes: [scope(name, attributes)],
    clients: [
      { ...APP, defaultClientScopes: [name], optionalClientScopes: [] },
    ],
    ...realm,
  });
  return {
    result,
    entry: result.file.scopes?.find((entry) => entry.scope === name),
    client: result.file.clients?.[0],
    line: realmLine(result, `clientScopes["${name}"]`),
  };
}

describe('Keycloak’s built-in scopes', () => {
  it('become QAuth’s system scopes, with QAuth’s own texts', async () => {
    const names = ['profile', 'email', 'offline_access'];
    const result = await convertRealm({
      clientScopes: [
        scope('openid'),
        ...names.map((name) =>
          scope(name, { 'consent.screen.text': `\${${name}ConsentText}` })
        ),
      ],
      clients: [
        { ...APP, defaultClientScopes: names, optionalClientScopes: [] },
      ],
    });
    // Every realm's catalog holds them, so the file has no entry for one.
    expect(result.file.scopes).toBeUndefined();
    expect(new Set(result.file.clients?.[0]?.scopes)).toEqual(
      new Set(['openid', ...names])
    );
    for (const name of ['openid', 'profile', 'email']) {
      expect(realmLine(result, `clientScopes["${name}"]`)?.status, name).toBe(
        'mapped'
      );
    }
    expect(realmLine(result, 'clientScopes["offline_access"]')).toMatchObject({
      status: 'changed',
      detail: expect.stringContaining('no offline sessions'),
    });
  });

  it('keep a consent text the operator wrote', async () => {
    const { entry } = await convertScope(
      { 'consent.screen.text': 'Your name at Acme' },
      { name: 'profile' }
    );
    expect(entry).toEqual({
      scope: 'profile',
      text: { en: 'Your name at Acme' },
    });
  });

  it.each([
    ['address', 'View your postal address'],
    ['phone', 'View your phone number'],
  ])('add %s to the realm’s catalog', async (name, en) => {
    const { entry, line } = await convertScope(
      { 'consent.screen.text': `\${${name}ScopeConsentText}` },
      { name }
    );
    expect(entry).toEqual({ scope: name, text: { en }, clients: ['app'] });
    expect(line?.status).toBe('mapped');
  });

  it('that only Keycloak needs are dropped, each with its own reason', async () => {
    const names = [
      'roles',
      'web-origins',
      'acr',
      'basic',
      'microprofile-jwt',
      'organization',
      'service_account',
    ];
    const result = await convertRealm({
      clientScopes: names.map((name) => scope(name)),
      clients: [
        { ...APP, defaultClientScopes: names, optionalClientScopes: [] },
      ],
    });
    expect(result.file.scopes).toBeUndefined();
    expect(result.file.clients?.[0]?.scopes).toEqual(['openid']);
    const lines = names.map((name) =>
      realmLine(result, `clientScopes["${name}"]`)
    );
    expect(lines.map((line) => line?.status)).toEqual(
      names.map(() => 'dropped')
    );
    expect(new Set(lines.map((line) => line?.detail)).size).toBe(names.length);
    expect(clientLine(result, 'app', 'defaultClientScopes')?.status).toBe(
      'dropped'
    );
  });
});

describe('a scope of the operator’s own', () => {
  it('is open to the clients that have it, by default or on request, and to no other', async () => {
    const result = await convertRealm({
      clientScopes: [
        scope('api:read', { 'consent.screen.text': 'Read your orders' }),
      ],
      clients: [
        { ...APP, defaultClientScopes: ['api:read'], optionalClientScopes: [] },
        {
          ...MACHINE,
          defaultClientScopes: [],
          optionalClientScopes: ['api:read'],
        },
        {
          ...APP,
          clientId: 'other',
          defaultClientScopes: [],
          optionalClientScopes: [],
        },
        // Not in realm.json, which would refuse a scope that names it.
        {
          clientId: 'api',
          bearerOnly: true,
          defaultClientScopes: ['api:read'],
        },
      ],
    });
    expect(result.file.scopes).toEqual([
      {
        scope: 'api:read',
        text: { en: 'Read your orders' },
        clients: ['app', 'job'],
      },
    ]);
    const scopes = Object.fromEntries(
      (result.file.clients ?? []).map((client) => [
        client.client_id,
        client.scopes,
      ])
    );
    expect(scopes['app']).toEqual(
      expect.arrayContaining(['openid', 'api:read'])
    );
    expect(scopes['job']).toEqual(['api:read']);
    expect(scopes['other']).toEqual(['openid']);
    expect(realmLine(result, 'clientScopes["api:read"]')).toMatchObject({
      status: 'mapped',
      target: 'scopes["api:read"]',
    });
  });

  it('is not in the file when no client of the file has it', async () => {
    const { entry, line } = await convertScope({}, { clients: [APP] });
    expect(entry).toBeUndefined();
    expect(line?.status).toBe('dropped');
  });

  it('shows its name when it has no consent text, as Keycloak does', async () => {
    const { entry, line } = await convertScope({ 'consent.screen.text': '' });
    expect(entry?.text).toEqual({ en: 'api:read' });
    expect(line?.status).toBe('mapped');
  });

  it('has its consent text in the realm’s default locale, and in English until it is translated', async () => {
    const realm = { internationalizationEnabled: true, defaultLocale: 'tr' };
    const { entry, line } = await convertScope(
      { 'consent.screen.text': 'Siparişler' },
      realm
    );
    expect(entry?.text).toEqual({ en: 'Siparişler', tr: 'Siparişler' });
    expect(line).toMatchObject({
      status: 'changed',
      detail: expect.stringContaining('English'),
    });

    const english = await convertScope(
      { 'consent.screen.text': 'Orders' },
      { ...realm, defaultLocale: 'en' }
    );
    expect(english.entry?.text).toEqual({ en: 'Orders' });
    expect(english.line?.status).toBe('mapped');
  });

  it.each([
    ['a key of Keycloak’s translations', '${ordersRead}'],
    ['a text with markup', 'Read <b>orders</b>'],
    ['a text that is too long', 'x'.repeat(281)],
    ['a URL with a password', 'See https://user:pw-in-clear@api.example'],
  ])('shows its name for %s, and asks for the text', async (_, text) => {
    const { result, entry, line } = await convertScope({
      'consent.screen.text': text,
    });
    expect(entry?.text).toEqual({ en: 'api:read' });
    expect(line?.status).toBe('needs-operator');
    expect(JSON.stringify(result)).not.toContain('pw-in-clear');
  });

  it.each(['display.on.consent.screen', 'include.in.token.scope'])(
    'says that QAuth has no %s',
    async (name) => {
      expect((await convertScope({ [name]: 'false' })).line?.status).toBe(
        'changed'
      );
      expect((await convertScope({ [name]: 'true' })).line?.status).toBe(
        'mapped'
      );
    }
  );

  it('names an attribute the converter does not know, and not its value', async () => {
    const { result } = await convertScope({
      'acme.plan': 'gold-in-clear',
      'gui.order': '1',
      'https://user:pw-in-clear@api.example': 'x',
    });
    const element = 'clientScopes["api:read"].attributes';
    expect(realmLine(result, `${element}["acme.plan"]`)?.status).toBe(
      'needs-operator'
    );
    expect(realmLine(result, `${element}[2]`)?.status).toBe('needs-operator');
    expect(JSON.stringify(result)).not.toContain('in-clear');
  });

  it.each([
    'agent:readonly',
    'qauth:admin:read',
    'Profile',
    'api:*',
    'api:{id}',
    'x'.repeat(256),
  ])('stays out when QAuth takes no scope of the name %s', async (name) => {
    const { entry, client, line, result } = await convertScope({}, { name });
    expect(entry).toBeUndefined();
    expect(client?.scopes).toEqual(['openid']);
    expect(line?.status).toBe('needs-operator');
    expect(
      clientLine(result, 'app', `defaultClientScopes["${name}"]`)?.status
    ).toBe('needs-operator');
  });

  it.each(['is.parameterized.scope', 'is.dynamic.scope'])(
    'stays out with a parameter in it (%s)',
    async (name) => {
      const { entry, client, line } = await convertScope({ [name]: 'true' });
      expect(entry).toBeUndefined();
      expect(client?.scopes).toEqual(['openid']);
      expect(line).toMatchObject({
        status: 'needs-operator',
        detail: expect.stringContaining('authorization_details'),
      });
    }
  );

  it('stays out when its name holds a password, and no output names it', async () => {
    const name = 'https://user:pw-in-clear@api.example/read';
    const { result, client } = await convertScope(
      { 'https://user:pw-in-clear@api.example/a': 'x' },
      { name, scopeMappings: [{ clientScope: name, roles: ['staff'] }] }
    );
    expect(client?.scopes).toEqual(['openid']);
    expect(realmLine(result, 'scopeMappings[0]')?.status).toBe('dropped');
    expect(realmLine(result, 'clientScopes[0]')?.status).toBe('needs-operator');
    expect(clientLine(result, 'app', 'defaultClientScopes[0]')?.status).toBe(
      'needs-operator'
    );
    expect(JSON.stringify(result)).not.toContain('pw-in-clear');
  });

  it.each([
    ['clients', 'Leave out some of its `clients`', 60, 'Read your orders'],
    // An approval shows each character outside ASCII as an escape.
    ['text', 'Shorten its text', 1, '注文を読む'.repeat(20)],
  ])(
    'says that an import is refused when its %s are too long for an approval',
    async (_, words, count, text) => {
      const clients = Array.from({ length: count }, (_, index) => ({
        ...APP,
        clientId: `an-app-of-the-shop-${index}`,
        defaultClientScopes: ['api:read'],
      }));
      const { entry, line } = await convertScope(
        { 'consent.screen.text': text },
        { clients }
      );
      expect(entry?.clients).toHaveLength(count);
      expect(line).toMatchObject({
        status: 'needs-operator',
        detail: expect.stringContaining(words),
      });
    }
  );

  it('is open to any client when more have it than a scope can list', async () => {
    const clients = Array.from({ length: 101 }, (_, index) => ({
      ...APP,
      clientId: `app-${index}`,
      defaultClientScopes: ['api:read'],
    }));
    const { entry, line } = await convertScope({}, { clients });
    expect(entry?.clients).toBe('any_client');
    expect(line?.status).toBe('changed');
  });

  it('of another protocol is dropped', async () => {
    const result = await convertRealm({
      clientScopes: [scope('role_list', {}, { protocol: 'saml' })],
      clients: [{ ...APP, defaultClientScopes: ['role_list'] }],
    });
    expect(realmLine(result, 'clientScopes["role_list"]')?.status).toBe(
      'dropped'
    );
    expect(result.file.clients?.[0]?.scopes).toEqual(['openid']);
  });
});

describe('a scope that only people with a role get', () => {
  it.each([
    [
      'a realm role',
      { scopeMappings: [{ clientScope: 'api:read', roles: ['staff'] }] },
      'staff',
    ],
    [
      'a client role',
      {
        clientScopeMappings: {
          app: [{ clientScope: 'api:read', roles: ['clerk'] }],
        },
      },
      'app/clerk',
    ],
  ])(
    'stays out of the file and of every client: %s',
    async (_, realm, value) => {
      const { result, entry, client, line } = await convertScope({}, realm);
      expect(entry).toBeUndefined();
      expect(client?.scopes).toEqual(['openid']);
      expect(line).toMatchObject({ status: 'needs-operator', value });
      expect(
        clientLine(result, 'app', 'defaultClientScopes["api:read"]')?.status
      ).toBe('needs-operator');
    }
  );

  it('stays out when it is one of the system scopes too', async () => {
    const { client } = await convertScope(
      {},
      {
        name: 'email',
        scopeMappings: [{ clientScope: 'email', roles: ['staff'] }],
      }
    );
    expect(client?.scopes).toEqual(['openid']);
  });

  it('is not Keycloak’s own offline_access, unless it asks for another role too', async () => {
    const mapping = (roles: string[]) => ({
      name: 'offline_access',
      scopeMappings: [{ clientScope: 'offline_access', roles }],
    });
    const own = await convertScope({}, mapping(['offline_access']));
    expect(own.client?.scopes).toEqual(
      expect.arrayContaining(['offline_access'])
    );
    const other = await convertScope({}, mapping(['offline_access', 'staff']));
    expect(other.client?.scopes).toEqual(['openid']);
  });
});

describe('the scopes of a client', () => {
  const clientScopes = ['profile', 'email', 'roles', 'api:read'].map((name) =>
    scope(name)
  );

  it('hold its default and its optional ones, and tell the app which it must now ask for', async () => {
    const result = await convertRealm({
      clientScopes,
      clients: [
        {
          ...APP,
          defaultClientScopes: ['roles', 'profile', 'api:read'],
          optionalClientScopes: ['email'],
        },
      ],
    });
    expect(new Set(result.file.clients?.[0]?.scopes)).toEqual(
      new Set(['openid', 'profile', 'api:read', 'email'])
    );
    expect(clientLine(result, 'app', 'defaultClientScopes')).toMatchObject({
      status: 'changed',
      value: 'profile api:read',
      target: 'scopes',
      detail: expect.stringContaining('must now ask'),
    });
    expect(clientLine(result, 'app', 'optionalClientScopes')).toMatchObject({
      status: 'mapped',
      value: 'email',
    });
  });

  it('are none that speak of a person when nobody signs in to it', async () => {
    const result = await convertRealm({
      clientScopes,
      clients: [{ ...MACHINE, defaultClientScopes: ['profile', 'api:read'] }],
    });
    expect(result.file.clients?.[0]?.scopes).toEqual(['api:read']);
    expect(clientLine(result, 'job', 'defaultClientScopes')).toMatchObject({
      status: 'changed',
      value: 'api:read',
    });
  });

  it.each([
    [['profile', 'email'], false],
    [['profile', 'roles'], true],
  ])(
    'say that, of the optional ones too: %j',
    async (optionalClientScopes, others) => {
      const result = await convertRealm({
        clientScopes,
        clients: [
          {
            ...MACHINE,
            defaultClientScopes: ['api:read'],
            optionalClientScopes,
          },
        ],
      });
      const line = clientLine(result, 'job', 'optionalClientScopes');
      expect(line?.status).toBe('dropped');
      expect(line?.detail).toContain('nobody signs in to this client');
      // `profile` is in realm.json, so the line never says that none of them is.
      expect(line?.detail).not.toContain('None of these');
      expect(line?.detail.includes('The others are not in realm.json')).toBe(
        others
      );
    }
  );

  it('ask the operator for one when an app of its own is left with none', async () => {
    const result = await convertRealm({
      clientScopes,
      clients: [{ ...MACHINE, defaultClientScopes: ['profile', 'roles'] }],
    });
    expect(result.file.clients?.[0]).not.toHaveProperty('scopes');
    expect(clientLine(result, 'job', 'defaultClientScopes')).toMatchObject({
      status: 'needs-operator',
      detail: expect.stringContaining('only for a scope'),
    });
  });

  it('are openid alone, for the operator to add to, when the export does not say', async () => {
    const result = await convertRealm({ clients: [APP] });
    expect(result.file.clients?.[0]?.scopes).toEqual(['openid']);
    expect(clientLine(result, 'app', 'defaultClientScopes')?.status).toBe(
      'needs-operator'
    );
  });

  it('leave out one the export does not hold, with a line', async () => {
    const result = await convertRealm({
      clientScopes,
      clients: [{ ...APP, defaultClientScopes: ['gone', 'acr', 'email'] }],
    });
    expect(new Set(result.file.clients?.[0]?.scopes)).toEqual(
      new Set(['openid', 'email'])
    );
    expect(
      clientLine(result, 'app', 'defaultClientScopes["gone"]')?.status
    ).toBe('needs-operator');
    expect(
      clientLine(result, 'app', 'defaultClientScopes["acr"]')
    ).toBeUndefined();
  });

  it('are not carried over for a client that is not in the file', async () => {
    const result = await convertRealm({
      clientScopes,
      clients: [
        {
          clientId: 'app',
          redirectUris: ['https://app.example/*'],
          defaultClientScopes: ['api:read'],
          optionalClientScopes: ['email'],
        },
      ],
    });
    expect(clientLine(result, 'app', 'defaultClientScopes')?.status).toBe(
      'dropped'
    );
    expect(clientLine(result, 'app', 'optionalClientScopes')?.status).toBe(
      'dropped'
    );
  });
});
