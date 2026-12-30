import { describe, expect, it } from 'vitest';

import { structureDifferences, withoutKeys } from './export';

const KEY_PROVIDER = 'org.keycloak.keys.KeyProvider';

/** An export in small, with what Keycloak makes anew for each realm marked by `run`. */
const exported = (run: number) => {
  const id = (n: number) =>
    `00000000-0000-4000-8000-${String(run * 100 + n).padStart(12, '0')}`;
  return {
    id: id(1),
    realm: 'acme',
    defaultRole: { id: id(2), name: 'default-roles-acme' },
    clients: [
      {
        id: id(3),
        clientId: 'orders',
        redirectUris: ['https://orders.acme.example/callback'],
      },
      {
        id: id(4),
        clientId: 'web-app',
        redirectUris: ['https://a.example', 'https://b.example'],
      },
    ],
    users: [
      {
        id: id(5),
        username: 'ada',
        createdTimestamp: 1_700_000_000_000 + run,
        credentials: [
          {
            id: id(6),
            type: 'password',
            createdDate: 1_700_000_000_000 + run,
            secretData: `{"value":"hash-${run}","salt":"salt-${run}"}`,
            credentialData: '{"hashIterations":5,"algorithm":"argon2"}',
          },
        ],
      },
    ],
    components: {
      [KEY_PROVIDER]: [
        {
          id: id(7),
          name: 'rsa-generated',
          config: {
            privateKey: [`key-${run}`],
            certificate: [`cert-${run}`],
            priority: ['100'],
          },
        },
        {
          id: id(8),
          name: 'hmac-generated',
          config: {
            kid: [id(9)],
            secret: [`secret-${run}`],
            algorithm: ['HS512'],
          },
        },
      ],
    },
  };
};

describe('withoutKeys', () => {
  it('replaces a setting it does not know, which may hold a key', () => {
    const provider = {
      name: 'ec',
      config: {
        ellipticPrivateKey: ['a key'],
        keyUse: ['SIG'],
        active: ['true'],
      },
    };
    expect(withoutKeys({ components: { [KEY_PROVIDER]: [provider] } })).toEqual(
      {
        components: {
          [KEY_PROVIDER]: [
            {
              name: 'ec',
              config: {
                ellipticPrivateKey: ['fixture-only-ec-ellipticPrivateKey'],
                keyUse: ['SIG'],
                active: ['true'],
              },
            },
          ],
        },
      }
    );
  });

  it('replaces each of the realm’s own keys with a text that names it, and nothing else', () => {
    const realm = exported(1);
    const [rsa, hmac] = realm.components[KEY_PROVIDER];

    expect(withoutKeys(realm)).toEqual({
      ...realm,
      components: {
        [KEY_PROVIDER]: [
          {
            ...rsa,
            config: {
              privateKey: ['fixture-only-rsa-generated-privateKey'],
              certificate: ['fixture-only-rsa-generated-certificate'],
              priority: ['100'],
            },
          },
          {
            ...hmac,
            config: {
              kid: ['fixture-only-hmac-generated-kid'],
              secret: ['fixture-only-hmac-generated-secret'],
              algorithm: ['HS512'],
            },
          },
        ],
      },
    });
  });

  it.each([
    ['no components', { realm: 'acme' }],
    ['no key provider', { realm: 'acme', components: {} }],
  ])('refuses an export with %s: its keys would stay in it', (_, realm) => {
    expect(() => withoutKeys(realm)).toThrow('the export holds no');
  });
});

describe('structureDifferences', () => {
  it('finds none between two exports of the same realm, whatever order its lists are in', () => {
    const after = exported(2);
    after.clients.reverse();
    after.clients[0]?.redirectUris.reverse();

    expect(
      structureDifferences(withoutKeys(exported(1)), withoutKeys(after))
    ).toEqual([]);
  });

  it('says what came, what went and what changed, by name', () => {
    const [before, after] = [exported(1), exported(2)];
    after.realm = 'other';
    after.clients = after.clients.slice(1);
    Object.assign(after.users[0] ?? {}, { email: 'ada@acme.example' });
    Object.assign(after.users[0]?.credentials[0] ?? {}, {
      credentialData: '{"hashIterations":27500,"algorithm":"pbkdf2-sha256"}',
    });

    expect(
      structureDifferences(withoutKeys(before), withoutKeys(after)).sort()
    ).toEqual([
      '+ users."ada".email',
      '- clients."orders"',
      '~ realm',
      '~ users."ada".credentials.0.credentialData',
    ]);
  });
});
