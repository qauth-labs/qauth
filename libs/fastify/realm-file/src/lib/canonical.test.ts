import { describe, expect, it } from 'vitest';

import { fixtures } from '../testing/fixtures';
import { canonicalRealmFile, serializeRealmFile } from './canonical';
import { parseRealmFile, type RealmFile } from './realm-file';

/** The growth rule of #515: arrays that are sets are written in a canonical order. */

const jwk = (kid: string) => ({
  kty: 'OKP',
  crv: 'Ed25519',
  x: '11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo',
  kid,
});

const file = (): RealmFile =>
  parseRealmFile({
    realm: 'master',
    system_client: {
      redirect_uris: [
        'https://portal.example.com/b',
        'https://portal.example.com/a',
      ],
      jwks_uri: 'https://portal.example.com/.well-known/jwks.json',
    },
    resources: [
      {
        resource: 'https://z.example.com/mcp',
        scopes: [
          {
            scope: 'files:write',
            text: { tr: 'Dosyalarını değiştir', en: 'Change your files' },
          },
          { scope: 'files:read', text: { en: 'Read your files' } },
        ],
        clients: ['web', 'api'],
      },
      {
        resource: 'https://a.example.com/mcp',
        scopes: [{ scope: 'x:read', text: { en: 'Read' } }],
        clients: 'any_client',
      },
    ],
    clients: [
      {
        client_id: 'web',
        name: 'Web',
        grant_types: ['refresh_token', 'authorization_code'],
        scopes: ['profile', 'openid', 'profile'],
        redirect_uris: [
          'https://web.example.com/b',
          'https://web.example.com/a',
        ],
        token_endpoint_auth_method: 'private_key_jwt',
        jwks: { keys: [jwk('z'), jwk('a')] },
        first_party_profile: 'native_backend',
        first_party_policy: { flows: ['reset', 'login'] },
        first_party_reason: 'Our own app.',
      },
      {
        client_id: 'api',
        name: 'API',
        grant_types: ['client_credentials'],
        scopes: ['b', 'a'],
        token_endpoint_auth_method: 'client_secret_basic',
      },
    ],
    policies: {
      registration: { dynamicRegistrationAllowedScopes: ['profile', 'openid'] },
      admin: {
        twoAdminMandatoryOperations: [
          'realms.policies.update',
          'clients.delete',
        ],
      },
    },
    format: 'urn:qauth:realm-file:v1-rc.0',
  });

describe('canonicalRealmFile', () => {
  it('sorts the registered rights of an agent type by adapter, and each list of them as a set (#1701)', () => {
    const agent = {
      client_id: 'lead',
      name: 'Lead',
      grant_types: ['authorization_code'],
      token_endpoint_auth_method: 'private_key_jwt',
      jwks_uri: 'https://lead.example.com/jwks.json',
      is_agent: true,
      max_agent_mode: 'readonly',
    };
    const text = (registered_rights: Record<string, unknown>) =>
      serializeRealmFile(
        parseRealmFile({
          realm: 'master',
          clients: [{ ...agent, registered_rights }],
        })
      );

    // `jwks` is an adapter here, and no key set.
    const one = text({
      linear: { actions: ['b', 'a'] },
      jwks: { locations: ['z', 'y'], actions: ['b', 'a'] },
      github: { actions: [], locations: [] },
    });

    expect(one).toBe(
      text({
        github: { locations: [], actions: [] },
        jwks: { actions: ['a', 'b'], locations: ['y', 'z'] },
        linear: { actions: ['a', 'b'] },
      })
    );
    const rights = JSON.parse(one).clients[0].registered_rights;
    expect(Object.keys(rights)).toEqual(['github', 'jwks', 'linear']);
    expect(rights.jwks).toEqual({ actions: ['a', 'b'], locations: ['y', 'z'] });
  });

  const canonical = canonicalRealmFile(file()) as unknown as Record<
    string,
    never
  >;

  it('puts format and realm first, then the sections in their order', () => {
    expect(Object.keys(canonical)).toEqual([
      'format',
      'realm',
      'policies',
      'clients',
      'resources',
      'system_client',
    ]);
  });

  it('sorts each list of entries by its natural key', () => {
    expect(file().clients?.map(({ client_id }) => client_id)).toEqual([
      'web',
      'api',
    ]);
    expect(
      canonicalRealmFile(file()).clients?.map(({ client_id }) => client_id)
    ).toEqual(['api', 'web']);
    expect(
      canonicalRealmFile(file()).resources?.map(({ resource }) => resource)
    ).toEqual(['https://a.example.com/mcp', 'https://z.example.com/mcp']);
  });

  it("sorts roles by their key (<client_id>/<role> for a client role), groups by name, and a group's roles and attributes", () => {
    const canonicalFile = canonicalRealmFile(
      parseRealmFile({
        realm: 'master',
        roles: [
          { role: 'viewer' },
          { role: 'editor', client_id: 'web' },
          { role: 'admin' },
          { role: 'editor', client_id: 'api' },
        ],
        groups: [
          {
            group: 'Staff',
            attributes: { z: '1', a: '2' },
            roles: [{ role: 'viewer' }, { role: 'editor', client_id: 'api' }],
          },
          { group: 'Admins' },
        ],
      })
    );
    expect(
      canonicalFile.roles?.map((role) => [role.client_id ?? null, role.role])
    ).toEqual([
      [null, 'admin'],
      ['api', 'editor'],
      [null, 'viewer'],
      ['web', 'editor'],
    ]);
    expect(canonicalFile.groups?.map(({ group }) => group)).toEqual([
      'Admins',
      'Staff',
    ]);
    const staff = canonicalFile.groups?.[1];
    expect(Object.keys(staff?.attributes ?? {})).toEqual(['a', 'z']);
    expect(staff?.roles).toEqual([
      { role: 'editor', client_id: 'api' },
      { role: 'viewer' },
    ]);
  });

  it("sorts the catalog's scopes by value, each one's texts by locale and its clients (#702)", () => {
    const canonicalFile = canonicalRealmFile(
      parseRealmFile({
        realm: 'master',
        scopes: [
          {
            scope: 'notes:write',
            text: { en: 'Change notes', de: 'Notizen ändern' },
            clients: ['web', 'api'],
          },
          { scope: 'email', text: { en: 'See your address' } },
        ],
      })
    );
    expect(canonicalFile.scopes?.map(({ scope }) => scope)).toEqual([
      'email',
      'notes:write',
    ]);
    expect(Object.keys(canonicalFile.scopes?.[1]?.text ?? {})).toEqual([
      'de',
      'en',
    ]);
    expect(canonicalFile.scopes?.[1]?.clients).toEqual(['api', 'web']);
  });

  it("sorts mappers by their key, each one's tokens and a constant's object members, never a claim path (#704)", () => {
    const tokens = ['userinfo', 'access_token'];
    const canonicalFile = canonicalRealmFile(
      parseRealmFile({
        realm: 'master',
        mappers: [
          {
            scope: 'notes:read',
            name: 'Tier',
            definition: {
              type: 'constant',
              claim: ['tier'],
              tokens,
              value: { seats: 25, plan: [{ z: 1, a: 2 }, 'b', 'a'] },
            },
          },
          {
            client_id: 'web',
            name: 'Roles',
            definition: { type: 'role', claim: ['z', 'a'], tokens },
          },
          {
            client_id: 'api',
            name: 'Roles',
            definition: { type: 'group', claim: ['groups'], tokens },
          },
        ],
      })
    );
    const mappers = canonicalFile.mappers ?? [];
    expect(
      mappers.map((entry) => [entry.client_id ?? entry.scope, entry.name])
    ).toEqual([
      ['api', 'Roles'],
      ['web', 'Roles'],
      ['notes:read', 'Tier'],
    ]);
    expect(mappers[1]?.definition).toEqual({
      type: 'role',
      claim: ['z', 'a'],
      tokens: ['access_token', 'userinfo'],
    });
    const tier = mappers[2]?.definition as { value: Record<string, unknown> };
    expect(JSON.stringify(tier.value)).toBe(
      '{"plan":[{"a":2,"z":1},"b","a"],"seats":25}'
    );
  });

  it("sorts identity providers by alias and their sets, and keeps the order of a provider's mappers (#714)", () => {
    const entry = (alias: string) => ({
      alias,
      display_name: alias,
      issuer: `https://${alias}.example.com`,
      client_id: 'qauth',
      token_endpoint_auth_method: 'client_secret_basic' as const,
      scopes: ['openid', 'email'],
      id_token_signing_algorithms: ['RS256', 'ES256'],
      mappers: ['Second', 'First'].map((name) => ({
        name,
        definition: { claim: ['z', 'a'], attribute: 'department' },
      })),
    });
    const { identityProviders = [] } = canonicalRealmFile(
      parseRealmFile({
        realm: 'master',
        identityProviders: [entry('zeta'), entry('acme')],
      })
    );
    expect(identityProviders.map(({ alias }) => alias)).toEqual([
      'acme',
      'zeta',
    ]);
    expect(identityProviders[0]).toMatchObject({
      scopes: ['email', 'openid'],
      id_token_signing_algorithms: ['ES256', 'RS256'],
      mappers: [
        { name: 'Second', definition: { claim: ['z', 'a'] } },
        { name: 'First' },
      ],
    });
  });

  it("sorts a client's sets, each value once, nested ones included", () => {
    const web = canonicalRealmFile(file()).clients?.find(
      ({ client_id }) => client_id === 'web'
    );
    expect(web?.grant_types).toEqual(['authorization_code', 'refresh_token']);
    expect(web?.scopes).toEqual(['openid', 'profile']);
    expect(web?.redirect_uris).toEqual([
      'https://web.example.com/a',
      'https://web.example.com/b',
    ]);
    expect(web?.first_party_policy?.flows).toEqual(['login', 'reset']);
  });

  it("keeps a key set's keys in the order written, each with its members sorted", () => {
    const web = canonicalRealmFile(file()).clients?.find(
      ({ client_id }) => client_id === 'web'
    );
    expect(web?.jwks?.keys.map((key) => key['kid'])).toEqual(['z', 'a']);
    for (const key of web?.jwks?.keys ?? []) {
      expect(Object.keys(key)).toEqual(['crv', 'kid', 'kty', 'x']);
    }
  });

  it('writes two key sets that differ only in member order as the same text', () => {
    const withKey = (key: Record<string, unknown>) =>
      parseRealmFile({
        realm: 'master',
        clients: [
          {
            client_id: 'api',
            name: 'API',
            grant_types: ['client_credentials'],
            token_endpoint_auth_method: 'private_key_jwt',
            jwks: { keys: [key] },
          },
        ],
      });
    const { kid, ...rest } = jwk('a');
    const reordered = { kid, x5c: ['leaf', 'intermediate'], ...rest };
    const original = { ...jwk('a'), x5c: ['leaf', 'intermediate'] };
    const text = serializeRealmFile(canonicalRealmFile(withKey(original)));
    expect(serializeRealmFile(canonicalRealmFile(withKey(reordered)))).toBe(
      text
    );
    // A certificate chain keeps its order.
    expect(text.indexOf('"leaf"')).toBeLessThan(text.indexOf('"intermediate"'));
  });

  it("sorts a resource's scopes by scope and its clients", () => {
    const [, z] = canonicalRealmFile(file()).resources ?? [];
    expect(z?.scopes.map(({ scope }) => scope)).toEqual([
      'files:read',
      'files:write',
    ]);
    expect(z?.clients).toEqual(['api', 'web']);
  });

  it('sorts the policy fields the registry declares sets, and only those', () => {
    const { policies } = canonicalRealmFile(file());
    expect(policies?.registration.dynamicRegistrationAllowedScopes).toEqual([
      'openid',
      'profile',
    ]);
    expect(policies?.admin.twoAdminMandatoryOperations).toEqual([
      'clients.delete',
      'realms.policies.update',
    ]);
    expect(canonicalRealmFile(file()).system_client?.redirect_uris).toEqual([
      'https://portal.example.com/a',
      'https://portal.example.com/b',
    ]);
  });

  it("sorts a scope's texts by locale, the format's one map whose keys the file chooses", () => {
    const [, resource] = canonicalRealmFile(file()).resources ?? [];
    const write = resource?.scopes.find(({ scope }) => scope === 'files:write');
    expect(Object.keys(write?.text ?? {})).toEqual(['en', 'tr']);
  });

  it("keeps a resource's access-token algorithm through a round trip, and leaves it out where the file does (#1177)", () => {
    const scopes = [{ scope: 'x:read', text: { en: 'Read' } }];
    const input = parseRealmFile({
      realm: 'master',
      resources: [
        {
          resource: 'https://legacy.example.com/api',
          scopes,
          clients: 'any_client',
          access_token_signing_alg: 'RS256',
        },
        {
          resource: 'https://a.example.com/mcp',
          scopes,
          clients: 'any_client',
        },
      ],
    });
    const text = serializeRealmFile(canonicalRealmFile(input));
    const back = parseRealmFile(JSON.parse(text));
    expect(
      back.resources?.map((entry) => [
        entry.resource,
        entry.access_token_signing_alg,
      ])
    ).toEqual([
      ['https://a.example.com/mcp', undefined],
      ['https://legacy.example.com/api', 'RS256'],
    ]);
    expect(back).toEqual(canonicalRealmFile(input));
    // Absent is the realm's own algorithm: nothing is written for it.
    expect(text.match(/access_token_signing_alg/g)).toHaveLength(1);
    for (const access_token_signing_alg of ['EdDSA', 'rs256', null]) {
      expect(() =>
        parseRealmFile({
          realm: 'master',
          resources: [
            {
              resource: 'https://legacy.example.com/api',
              scopes,
              clients: 'any_client',
              access_token_signing_alg,
            },
          ],
        })
      ).toThrow();
    }
  });

  it('changes nothing a parse would read differently, and is stable', () => {
    const once = canonicalRealmFile(file());
    expect(canonicalRealmFile(once)).toEqual(once);
    expect(parseRealmFile(JSON.parse(serializeRealmFile(once)))).toEqual(once);
  });

  it('leaves the input as it was', () => {
    const input = file();
    const before = structuredClone(input);
    canonicalRealmFile(input);
    expect(input).toEqual(before);
  });

  it.each(fixtures('valid'))('keeps valid/$name valid', ({ value }) => {
    const canonical = canonicalRealmFile(parseRealmFile(value));
    expect(parseRealmFile(JSON.parse(serializeRealmFile(canonical)))).toEqual(
      canonical
    );
  });
});
