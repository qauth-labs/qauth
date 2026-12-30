import {
  manifestSchema,
  parseManifest,
} from '@qauth-labs/infra-db/seed-manifest';
import { REALM_POLICY_REGISTRY } from '@qauth-labs/server-realm-policy';
import { PRIVATE_JWK_MEMBERS } from '@qauth-labs/shared-validation';
import { assert, describe, expect, it } from 'vitest';
import type { z } from 'zod';

import {
  fixtures,
  invalidExpectations,
  readRepoJson,
  SHIPPED_SEED_MANIFESTS,
} from '../testing/fixtures';
import { canonicalRealmFile } from './canonical';
import {
  hasUrlCredentials,
  MAX_REALM_FILE_DEPTH,
  MAX_REALM_FILE_MEMBER_LENGTH,
  URL_CREDENTIALS_MESSAGE,
  urlCredentialPaths,
} from './credentials';
import { REALM_FILE_FORMAT } from './format';
import { MAX_REALM_FILE_ISSUES } from './issues';
import {
  parseRealmFile,
  REALM_FILE_HEADER_KEYS,
  RealmFileError,
  realmFileSchema,
  realmNameWarning,
  safeParseRealmFile,
} from './realm-file';
import {
  CLIENT_ENVIRONMENTS,
  mapperKeyOf,
  REALM_FILE_SECTIONS,
  realmFileClientSchema,
} from './sections';

/** The issues `raw` gives; the test fails when it parses. */
function issuesOf(raw: unknown) {
  const result = safeParseRealmFile(raw);
  if (result.success) throw new Error('expected the file to be refused');
  return result.issues;
}

const client = {
  client_id: 'notes-web',
  name: 'Notes',
  grant_types: ['authorization_code'],
  redirect_uris: ['https://notes.example.com/callback'],
};

const publicJwk = {
  kty: 'OKP',
  crv: 'Ed25519',
  x: '11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo',
};

describe('the fixtures (#515)', () => {
  // Acceptance criterion: every fixture in the valid set parses and every
  // fixture in the invalid set fails with a path to the error.
  it.each(fixtures('valid'))('parses valid/$name', ({ value }) => {
    expect(() => parseRealmFile(value)).not.toThrow();
  });

  const expected = invalidExpectations();

  it('says where every invalid fixture fails, and has no expectation without a fixture', () => {
    expect(Object.keys(expected).sort()).toEqual(
      fixtures('invalid').map(({ name }) => name)
    );
  });

  it.each(fixtures('invalid'))(
    'refuses invalid/$name at the expected path',
    ({ name, value }) => {
      const expectation = expected[name];
      assert.isDefined(expectation);
      const issues = issuesOf(value);
      expect(
        issues.some(
          (issue) =>
            JSON.stringify(issue.path) === JSON.stringify(expectation.path) &&
            issue.message.includes(expectation.message)
        ),
        `${name}: ${JSON.stringify(issues, null, 2)}`
      ).toBe(true);
    }
  );
});

describe('a seed manifest (CFG-12)', () => {
  // Acceptance criterion: today's seed manifest example files parse as realm
  // files. Each is a valid manifest too, so the fixture is a real manifest.
  const manifests = [
    ...SHIPPED_SEED_MANIFESTS.map((path) => ({
      name: path,
      value: readRepoJson(path),
    })),
    ...fixtures('seed-manifests'),
  ];

  it.each(manifests)(
    '$name is a valid manifest and a valid realm file',
    ({ value }) => {
      expect(() => parseManifest(value)).not.toThrow();
      expect(() => parseRealmFile(value)).not.toThrow();
    }
  );

  it('keeps every member the manifest gives a section', () => {
    for (const { value } of manifests) {
      const manifest = parseManifest(value) as Record<string, unknown>;
      const file = parseRealmFile(value) as unknown as Record<string, unknown>;
      for (const [key, section] of Object.entries(manifest))
        expect(file[key]).toEqual(section);
    }
  });

  it('carries every section of the manifest', () => {
    const fileKeys = Object.keys(realmFileSchema().shape);
    for (const key of Object.keys(manifestSchema.shape))
      expect(fileKeys).toContain(key);
  });
});

describe('the top-level keys', () => {
  it('are format, realm and the sections, in that order', () => {
    expect(Object.keys(realmFileSchema().shape)).toEqual([
      ...REALM_FILE_HEADER_KEYS,
      ...REALM_FILE_SECTIONS.map(({ name }) => name),
    ]);
  });

  it('give each section the schema it declares', () => {
    const shape = realmFileSchema().shape as Record<string, z.ZodType>;
    for (const section of REALM_FILE_SECTIONS) {
      const optional = shape[section.name] as unknown as {
        unwrap(): z.ZodType;
      };
      const value = optional.unwrap();
      const declared =
        section.kind === 'list'
          ? (value as unknown as { element: z.ZodType }).element
          : value;
      expect(declared, section.name).toBe(section.schema());
    }
  });

  it('take the format by default and refuse another one, naming both', () => {
    expect(parseRealmFile({ realm: 'master' }).format).toBe(REALM_FILE_FORMAT);
    expect(
      parseRealmFile({ format: REALM_FILE_FORMAT, realm: 'master' }).format
    ).toBe(REALM_FILE_FORMAT);
    const [issue] = issuesOf({
      format: 'urn:qauth:realm-file:v2',
      realm: 'master',
    });
    assert.isDefined(issue);
    expect(issue.path).toEqual(['format']);
    expect(issue.message).toContain(REALM_FILE_FORMAT);
    expect(issue.message).toContain('urn:qauth:realm-file:v2');
  });

  // Acceptance criterion: an unknown top-level key is rejected and names the key.
  it('refuse an unknown key, one issue per key, each naming it', () => {
    const issues = issuesOf({ realm: 'master', clinets: [], realm_id: 'x' });
    expect(issues.map(({ path }) => path)).toEqual([['clinets'], ['realm_id']]);
    expect(issues[0]?.message).toContain('"clinets"');
    expect(issues[0]?.pointer).toBe('/clinets');
    expect(issues[1]?.message).toContain('"realm_id"');
  });

  // Acceptance criterion: a section unknown to this server version is
  // rejected with the section name. The growth rules name the sections a
  // later release may add; none is skipped.
  it.each(['agentTypes', 'brand'])(
    'refuse a section of a later release, %s, naming it',
    (section) => {
      const issues = issuesOf({ realm: 'master', [section]: [] });
      expect(issues).toHaveLength(1);
      expect(issues[0]?.path).toEqual([section]);
      expect(issues[0]?.message).toContain(`"${section}" is not a section`);
      expect(issues[0]?.message).toContain('never skipped');
    }
  );

  it('need the realm, a name of one character at least', () => {
    expect(issuesOf({}).map(({ path }) => path)).toEqual([['realm']]);
    expect(issuesOf({ realm: '' }).map(({ path }) => path)).toEqual([
      ['realm'],
    ]);
    expect(() => parseRealmFile({ realm: 'master' })).not.toThrow();
  });

  it('refuse what is not an object', () => {
    for (const raw of [null, [], 'master', 1]) {
      expect(issuesOf(raw)[0]?.path).toEqual([]);
    }
  });
});

describe('a secret value', () => {
  // Acceptance criterion: a file with client_secret or a private JWK member
  // is rejected.
  it.each(['clients', 'cimd_clients'])(
    'is refused as a client_secret of a %s entry',
    (name) => {
      const entry =
        name === 'clients'
          ? { ...client, client_secret: 'value' }
          : {
              client_id: 'https://client.example.com/metadata.json',
              scopes: [],
              client_secret: 'v',
            };
      const issues = issuesOf({ realm: 'master', [name]: [entry] });
      expect(issues).toEqual([
        expect.objectContaining({
          path: [name, 0, 'client_secret'],
          message: expect.stringContaining('is a secret'),
        }),
      ]);
    }
  );

  it('is refused as a client_secret of the system client', () => {
    const issues = issuesOf({
      realm: 'master',
      system_client: {
        redirect_uris: ['https://portal.example.com/auth/callback'],
        jwks_uri: 'https://portal.example.com/.well-known/jwks.json',
        client_secret: 'value',
      },
    });
    expect(issues[0]).toMatchObject({
      path: ['system_client', 'client_secret'],
      message: expect.stringContaining('is a secret'),
    });
  });

  it.each([...PRIVATE_JWK_MEMBERS])(
    'is refused as the private JWK member %s',
    (member) => {
      const issues = issuesOf({
        realm: 'master',
        clients: [
          {
            ...client,
            token_endpoint_auth_method: 'private_key_jwt',
            jwks: { keys: [{ ...publicJwk, [member]: 'AQAB' }] },
          },
        ],
      });
      expect(issues).toContainEqual(
        expect.objectContaining({
          path: ['clients', 0, 'jwks', 'keys', 0],
          message: expect.stringContaining(`"${member}"`),
        })
      );
    }
  );

  it('is refused in a system client key too', () => {
    const issues = issuesOf({
      realm: 'master',
      system_client: {
        redirect_uris: ['https://portal.example.com/auth/callback'],
        jwks: { keys: [{ ...publicJwk, d: 'AQAB' }] },
      },
    });
    expect(issues[0]?.path).toEqual(['system_client', 'jwks', 'keys', 0]);
  });

  // "Any field annotated as secret": derived from the policy registry, so a
  // secret field another area registers is refused the same way.
  it('is refused for every secret field of the policies, and its <name>Set flag with it', () => {
    const secrets = REALM_POLICY_REGISTRY.fields().filter(
      ({ field }) => field.secret
    );
    expect(secrets.length).toBeGreaterThan(0);
    for (const { path, segments } of secrets) {
      for (const [member, value] of [
        [segments[segments.length - 1], 'value'],
        [`${segments[segments.length - 1]}Set`, true],
      ] as const) {
        const policies: Record<string, unknown> = {};
        let node = policies;
        for (const segment of segments.slice(0, -1)) {
          node[segment] = {};
          node = node[segment] as Record<string, unknown>;
        }
        assert.isDefined(member);
        node[member] = value;
        const issues = issuesOf({ realm: 'master', policies });
        expect(issues, path).toHaveLength(1);
        expect(issues[0]?.path).toEqual([
          'policies',
          ...segments.slice(0, -1),
          member,
        ]);
        expect(issues[0]?.message).toContain(`policies.${path}`);
        expect(issues[0]?.message).toContain('secret');
      }
    }
  });

  it('never appears in a parsed file, nor in its error', () => {
    const result = safeParseRealmFile({
      realm: 'master',
      clients: [{ ...client, client_secret: 'top-secret-value' }],
      policies: { mail: { smtp: { password: 'top-secret-value' } } },
    });
    expect(JSON.stringify(result)).not.toContain('top-secret-value');
    try {
      parseRealmFile({
        realm: 'master',
        clients: [{ ...client, client_secret: 'top-secret' }],
      });
      expect.unreachable();
    } catch (error) {
      expect(error).toBeInstanceOf(RealmFileError);
      expect((error as Error).message).not.toContain('top-secret');
      expect((error as Error).message).toContain('/clients/0/client_secret');
    }
  });
});

describe('a URL with a user name or password', () => {
  const PASSWORD = 'Hunter2Pass';
  const credentialed = `https://svc:${PASSWORD}@keys.example.com/jwks.json`;
  const backend = {
    client_id: 'notes-api',
    name: 'Notes API',
    grant_types: ['client_credentials'],
    token_endpoint_auth_method: 'private_key_jwt',
    jwks_uri: 'https://keys.example.com/jwks.json',
  };
  const systemClient = {
    redirect_uris: ['https://portal.example.com/auth/callback'],
    jwks_uri: 'https://portal.example.com/.well-known/jwks.json',
  };

  // A secret of its own: the user information of a URL. Each place a file
  // names a URL, and a string the schema does not read as one.
  it.each([
    [
      'a jwks_uri',
      { clients: [{ ...backend, jwks_uri: credentialed }] },
      '/clients/0/jwks_uri',
    ],
    [
      'a redirect URI',
      { clients: [{ ...client, redirect_uris: [credentialed] }] },
      '/clients/0/redirect_uris/0',
    ],
    [
      'a back-channel logout URI, whose own rule quotes the value',
      { clients: [{ ...client, backchannel_logout_uri: credentialed }] },
      '/clients/0/backchannel_logout_uri',
    ],
    [
      'an audience',
      { clients: [{ ...backend, audience: [credentialed] }] },
      '/clients/0/audience/0',
    ],
    [
      'an ID-JAG target',
      { clients: [{ ...backend, id_jag_targets: [credentialed] }] },
      '/clients/0/id_jag_targets/0',
    ],
    [
      'a CIMD client_id',
      { cimd_clients: [{ client_id: credentialed, scopes: [] }] },
      '/cimd_clients/0/client_id',
    ],
    [
      'a resource indicator',
      {
        resources: [
          { resource: credentialed, scopes: [], clients: 'any_client' },
        ],
      },
      '/resources/0/resource',
    ],
    [
      "the system client's jwks_uri",
      { system_client: { ...systemClient, jwks_uri: credentialed } },
      '/system_client/jwks_uri',
    ],
    [
      'a policy field',
      { policies: { mail: { fromName: credentialed } } },
      '/policies/mail/fromName',
    ],
    ['the format', { format: credentialed }, '/format'],
  ])('is refused as %s, and never quoted', (_, sections, pointer) => {
    const raw = { realm: 'master', ...sections };
    const issues = issuesOf(raw);
    expect(issues.filter((issue) => issue.pointer === pointer)).toEqual([
      { path: expect.any(Array), pointer, message: URL_CREDENTIALS_MESSAGE },
    ]);
    expect(JSON.stringify(issues)).not.toContain(PASSWORD);
    expect(() => parseRealmFile(raw)).toThrow(RealmFileError);
    expect(() => parseRealmFile(raw)).not.toThrow(PASSWORD);
  });

  // The parser reads a URL as a URL parser does, as Node's fetch would.
  it.each([
    `https:/svc:${PASSWORD}@keys.example.com/jwks.json`,
    `HTTPS://svc:${PASSWORD}@keys.example.com/jwks.json`,
    `https:\\\\svc:${PASSWORD}@keys.example.com/jwks.json`,
    'https://svc@keys.example.com/jwks.json',
    'ftp://svc:pw@files.example.com/',
    // Text that starts with a URL: a URL parser reads the authority up to the
    // first slash, so everything before the @ is a user name to it.
    'https://example.com is ours; mail me@example.com',
  ])('is found in %s', (value) => {
    expect(hasUrlCredentials(value)).toBe(true);
  });

  it.each([
    'Notes: support@example.com',
    'mailto:ops@example.com',
    'no-reply@example.com',
    'See https://example.com, or mail me@example.com',
    'https://keys.example.com/jwks.json?owner=ops@example.com',
    'https://keys.example.com/@ops/jwks.json',
  ])('is not found in %s', (value) => {
    expect(hasUrlCredentials(value)).toBe(false);
  });

  it('leaves text that only holds an @ alone', () => {
    expect(() =>
      parseRealmFile({
        realm: 'master',
        clients: [
          {
            ...client,
            name: 'Notes: support@example.com',
            description: 'mailto:ops@example.com',
          },
        ],
        policies: { mail: { fromAddress: 'no-reply@example.com' } },
      })
    ).not.toThrow();
  });

  // A message at a member that holds the URL may quote the member whole, as
  // the format's does.
  it('is never quoted by an issue at a member that holds it', () => {
    const raw = { realm: 'master', format: { nested: credentialed } };
    const issues = issuesOf(raw);
    expect(issues).toEqual([
      {
        path: ['format', 'nested'],
        pointer: '/format/nested',
        message: URL_CREDENTIALS_MESSAGE,
      },
    ]);
    expect(() => parseRealmFile(raw)).not.toThrow(PASSWORD);
  });

  it('leaves the issue of an unknown member that holds it, which names only the member', () => {
    const issues = issuesOf({ realm: 'master', extras: { url: credentialed } });
    expect(issues.map(({ pointer }) => pointer)).toEqual([
      '/extras',
      '/extras/url',
    ]);
    expect(JSON.stringify(issues)).not.toContain(PASSWORD);
  });

  it('is found at any depth without a recursion, in document order', () => {
    let deep: unknown = credentialed;
    for (let level = 0; level < 100_000; level++) deep = [deep];
    expect(urlCredentialPaths(deep)).toHaveLength(1);
    expect(
      urlCredentialPaths({ b: [credentialed], a: { c: credentialed } })
    ).toEqual([
      ['b', 0],
      ['a', 'c'],
    ]);
  });
});

describe('a key set', () => {
  // The seed manifest drops a member of `jwks` beside `keys`; a realm file
  // refuses it, so a misspelt `keys` or private keys under another name fail.
  it.each([
    [
      'clients',
      {
        clients: [{ ...client, token_endpoint_auth_method: 'private_key_jwt' }],
      },
    ],
    [
      'system_client',
      {
        system_client: {
          redirect_uris: ['https://portal.example.com/auth/callback'],
        },
      },
    ],
  ])('of %s holds keys and nothing else', (name, sections) => {
    const raw = JSON.parse(
      JSON.stringify({ realm: 'master', ...sections })
    ) as Record<string, unknown>;
    const holder = (
      name === 'clients'
        ? (raw['clients'] as unknown[])[0]
        : raw['system_client']
    ) as Record<string, unknown>;
    holder['jwks'] = {
      keys: [publicJwk],
      private_keys: [{ ...publicJwk, d: 'secret' }],
    };
    const prefix = name === 'clients' ? ['clients', 0] : ['system_client'];
    const issues = issuesOf(raw);
    expect(issues).toEqual([
      expect.objectContaining({
        path: [...prefix, 'jwks', 'private_keys'],
        message: expect.stringContaining('"private_keys" is not a field of'),
      }),
    ]);
    holder['jwks'] = { keys: [publicJwk] };
    expect(() => parseRealmFile(raw)).not.toThrow();
  });
});

describe('the clients sections', () => {
  it('take a seed-manifest client with its OAuth metadata names, as the manifest does', () => {
    const entry = {
      client_id: 'notes-api',
      name: 'Notes API',
      description: 'The notes service.',
      grant_types: ['client_credentials'],
      response_types: [],
      scopes: ['notes:sync'],
      audience: ['https://notes.example.com/api'],
      redirect_uris: [],
      require_pkce: true,
      token_endpoint_auth_method: 'private_key_jwt',
      is_agent: true,
      max_agent_mode: 'readonly',
      jwks_uri: 'https://notes.example.com/.well-known/jwks.json',
    };
    expect(
      parseRealmFile({ realm: 'master', clients: [entry] }).clients
    ).toEqual([entry]);
    expect(() =>
      parseRealmFile({
        realm: 'master',
        clients: [
          { ...entry, jwks_uri: undefined, jwks: { keys: [publicJwk] } },
        ],
      })
    ).not.toThrow();
  });

  it.each(CLIENT_ENVIRONMENTS)('take the environment %s', (environment) => {
    const file = parseRealmFile({
      realm: 'master',
      clients: [{ ...client, environment }],
    });
    expect(file.clients?.[0]?.environment).toBe(environment);
  });

  it('leave the environment out when the entry does: production, the column default', () => {
    expect(
      parseRealmFile({ realm: 'master', clients: [client] }).clients?.[0]
    ).not.toHaveProperty('environment');
    expect(CLIENT_ENVIRONMENTS[CLIENT_ENVIRONMENTS.length - 1]).toBe(
      'production'
    );
  });

  it("keep the seed manifest's rules between members", () => {
    const issues = issuesOf({
      realm: 'master',
      clients: [{ ...client, token_endpoint_auth_method: 'private_key_jwt' }],
    });
    expect(issues[0]).toMatchObject({
      path: ['clients', 0, 'token_endpoint_auth_method'],
    });
  });

  it('refuse a typo of a member as an unknown field', () => {
    const issues = issuesOf({
      realm: 'master',
      clients: [{ ...client, grant_type: ['authorization_code'] }],
    });
    expect(issues).toEqual([
      expect.objectContaining({
        path: ['clients', 0, 'grant_type'],
        message: '"grant_type" is not a field of a clients entry',
      }),
    ]);
  });

  it('refuse what marks a client as developer-owned or dynamically registered', () => {
    for (const member of ['developer_id', 'dynamic_registered_at']) {
      const [issue] = issuesOf({
        realm: 'master',
        clients: [{ ...client, [member]: 'x' }],
      });
      assert.isDefined(issue);
      expect(issue.message).toContain('operator-managed clients only');
    }
  });
});

describe('natural keys', () => {
  it('name each section that has one, and only policies has none', () => {
    expect(
      Object.fromEntries(
        REALM_FILE_SECTIONS.map(({ name, naturalKey }) => [name, naturalKey])
      )
    ).toEqual({
      policies: undefined,
      clients: 'client_id',
      cimd_clients: 'client_id',
      resources: 'resource',
      scopes: 'scope',
      roles: 'role',
      groups: 'group',
      mappers: 'name',
      identityProviders: 'alias',
      system_client: 'client_id',
    });
  });

  it('refuse a client_id listed twice across the client sections', () => {
    const cimd = 'https://client.example.com/oauth/metadata.json';
    const issues = issuesOf({
      realm: 'master',
      clients: [{ ...client, client_id: cimd, name: 'Twice' }],
      cimd_clients: [{ client_id: cimd, scopes: [] }],
    });
    expect(issues).toEqual([
      expect.objectContaining({
        path: ['cimd_clients', 0, 'client_id'],
        message: expect.stringContaining('is listed at clients.0 already'),
      }),
    ]);
  });

  it('match a role by its client and its name, so a realm role and client roles share a name', () => {
    expect(
      safeParseRealmFile({
        realm: 'master',
        roles: [
          { role: 'editor' },
          { role: 'editor', client_id: 'web' },
          { role: 'editor', client_id: 'api' },
        ],
      })
    ).toMatchObject({ success: true });
    expect(
      issuesOf({
        realm: 'master',
        roles: [
          { role: 'editor', client_id: 'web' },
          { role: 'viewer' },
          { role: 'editor', client_id: 'web' },
        ],
      })
    ).toEqual([
      expect.objectContaining({
        path: ['roles', 2, 'role'],
        message: expect.stringContaining('is listed at roles.0 already'),
      }),
    ]);
  });

  it('take a scope of the catalog, and a system scope listed for its text (#702)', () => {
    expect(
      safeParseRealmFile({
        realm: 'master',
        scopes: [
          { scope: 'openid', text: { en: 'Prove who you are' } },
          {
            scope: 'agent:exec',
            text: { en: 'Act for you' },
            clients: 'any_client',
          },
          {
            scope: 'notes:read',
            text: { en: 'Read your notes', de: 'Deine Notizen lesen' },
            sensitive: true,
            clients: ['notes-app'],
          },
        ],
      })
    ).toMatchObject({ success: true });
  });

  it('refuse a scope listed twice, a parameterized or qauth: one, and a system scope that changes its meaning (#702)', () => {
    const text = { en: 'Read your notes' };
    expect(
      issuesOf({
        realm: 'master',
        scopes: [
          { scope: 'notes:read', text },
          { scope: 'notes:read', text },
        ],
      })
    ).toEqual([
      expect.objectContaining({
        path: ['scopes', 1, 'scope'],
        message: expect.stringContaining('is listed at scopes.0 already'),
      }),
    ]);
    for (const scope of [
      'notes:*',
      'notes:{id}',
      'qauth:admin:write',
      'Agent:readonly',
      '',
    ]) {
      expect(
        issuesOf({ realm: 'master', scopes: [{ scope, text }] }),
        scope
      ).toEqual([expect.objectContaining({ path: ['scopes', 0, 'scope'] })]);
    }
    expect(
      issuesOf({
        realm: 'master',
        scopes: [{ scope: 'email', text, sensitive: true }],
      })
    ).toEqual([expect.objectContaining({ path: ['scopes', 0, 'sensitive'] })]);
    expect(
      issuesOf({
        realm: 'master',
        scopes: [{ scope: 'email', text, clients: ['web'] }],
      })
    ).toEqual([expect.objectContaining({ path: ['scopes', 0, 'clients'] })]);
    expect(
      issuesOf({
        realm: 'master',
        scopes: [{ scope: 'notes:read', text: { de: 'x' } }],
      })
    ).toHaveLength(1);
    expect(
      issuesOf({
        realm: 'master',
        scopes: [{ scope: 'notes:read', text, system: true }],
      })
    ).toHaveLength(1);
  });

  it('refuse a group listed twice, and a role listed twice in one group', () => {
    expect(
      issuesOf({
        realm: 'master',
        groups: [{ group: 'Staff' }, { group: 'Staff' }],
      })
    ).toEqual([expect.objectContaining({ path: ['groups', 1, 'group'] })]);
    expect(
      issuesOf({
        realm: 'master',
        groups: [
          {
            group: 'Staff',
            roles: [
              { role: 'a', client_id: 'web' },
              { role: 'a', client_id: 'web' },
            ],
          },
        ],
      })
    ).toEqual([expect.objectContaining({ path: ['groups', 0, 'roles', 1] })]);
  });

  it('hold no assignment: no account, member, parent group or composite role', () => {
    for (const raw of [
      { roles: [{ role: 'admin', users: ['alice'] }] },
      { roles: [{ role: 'admin', composites: ['viewer'] }] },
      { groups: [{ group: 'Staff', members: ['alice'] }] },
      { groups: [{ group: 'Staff', parent: 'Everyone' }] },
      { groups: [{ group: 'Staff', subGroups: [] }] },
      {
        groups: [
          { group: 'Staff', roles: [{ role: 'admin', users: ['alice'] }] },
        ],
      },
    ]) {
      expect(
        issuesOf({ realm: 'master', ...raw }).length,
        JSON.stringify(raw)
      ).toBe(1);
    }
  });

  it("refuse a role name or a group's attribute the admin API would refuse", () => {
    expect(
      issuesOf({ realm: 'master', roles: [{ role: 'has/slash' }] })
    ).toHaveLength(1);
    expect(issuesOf({ realm: 'master', roles: [{ role: '' }] })).toHaveLength(
      1
    );
    expect(
      issuesOf({
        realm: 'master',
        groups: [{ group: 'Staff', attributes: { '1bad': 'x' } }],
      })
    ).toHaveLength(1);
    const many = Object.fromEntries(
      Array.from({ length: 21 }, (_, i) => [`a${i}`, 'x'])
    );
    expect(
      issuesOf({
        realm: 'master',
        groups: [{ group: 'Staff', attributes: many }],
      })
    ).toHaveLength(1);
  });

  it('compare the system client by the id it takes, SYSTEM_CLIENT_ID included', () => {
    const system = {
      redirect_uris: ['https://portal.example.com/auth/callback'],
      jwks_uri: 'https://portal.example.com/.well-known/jwks.json',
    };
    const raw = {
      realm: 'master',
      clients: [{ ...client, client_id: 'portal' }],
      system_client: system,
    };
    expect(parseRealmFile(raw).system_client?.client_id).toBe('system');
    const result = safeParseRealmFile(raw, {
      env: { SYSTEM_CLIENT_ID: 'portal' },
    });
    expect(result.success).toBe(false);
    expect(!result.success && result.issues[0]?.path).toEqual([
      'system_client',
      'client_id',
    ]);
  });

  it('refuse a resource listed twice', () => {
    const resource = {
      resource: 'https://mcp.example.com/mcp',
      scopes: [{ scope: 'files:read', text: { en: 'Read your files' } }],
      clients: 'any_client',
    };
    const issues = issuesOf({
      realm: 'master',
      resources: [resource, resource],
    });
    expect(issues[0]?.path).toEqual(['resources', 1, 'resource']);
  });

  it("take a resource's name and status, each optional, and refuse a status or a name it does not know (#605)", () => {
    const resource = {
      resource: 'https://mcp.example.com/mcp',
      scopes: [{ scope: 'files:read', text: { en: 'Read your files' } }],
      clients: 'any_client',
    };
    const file = parseRealmFile({
      realm: 'master',
      resources: [
        resource,
        {
          ...resource,
          resource: 'https://b.example.com/mcp',
          name: 'Files',
          status: 'disabled',
        },
      ],
    });
    expect(file.resources?.map(({ name, status }) => [name, status])).toEqual([
      [undefined, undefined],
      ['Files', 'disabled'],
    ]);
    for (const status of ['pending', 'approved', 'rejected', 'disabled']) {
      expect(
        safeParseRealmFile({
          realm: 'master',
          resources: [{ ...resource, status }],
        }).success
      ).toBe(true);
    }
    expect(
      issuesOf({
        realm: 'master',
        resources: [{ ...resource, status: 'paused' }],
      })[0]?.path
    ).toEqual(['resources', 0, 'status']);
    expect(
      issuesOf({
        realm: 'master',
        resources: [{ ...resource, name: '<b>Files</b>' }],
      })[0]?.path
    ).toEqual(['resources', 0, 'name']);
    expect(
      issuesOf({ realm: 'master', resources: [{ ...resource, name: '' }] })[0]
        ?.path
    ).toEqual(['resources', 0, 'name']);
  });
});

describe('the mappers section (#704)', () => {
  const roles = { type: 'role', claim: ['roles'], tokens: ['access_token'] };
  const mapper = (entry: Record<string, unknown>) => ({
    realm: 'master',
    mappers: [entry],
  });

  it('takes each type of the mapper language, on a client or on a scope', () => {
    const file = parseRealmFile({
      realm: 'master',
      mappers: [
        { client_id: 'web', name: 'Roles', definition: roles },
        {
          client_id: 'web',
          name: 'Web roles',
          definition: { ...roles, client: 'web' },
        },
        { scope: 'notes:read', name: 'Roles', definition: roles },
        {
          scope: 'notes:read',
          name: 'Groups',
          definition: { ...roles, type: 'group' },
        },
        {
          client_id: 'web',
          name: 'Department',
          definition: {
            type: 'attribute',
            claim: ['org', 'department'],
            tokens: ['id_token', 'userinfo'],
            attribute: 'department',
            transform: 'lowercase',
          },
        },
        {
          client_id: 'web',
          name: 'Tier',
          definition: {
            type: 'constant',
            claim: ['tier'],
            tokens: ['access_token'],
            value: 3,
          },
        },
        {
          client_id: 'web',
          name: 'Notes API',
          definition: {
            type: 'audience',
            resource: 'https://notes.example.com/api',
          },
        },
      ],
    });
    expect(file.mappers).toHaveLength(7);
  });

  it('matches a mapper by what it is attached to and its name, so two attachments share a name', () => {
    expect(
      issuesOf({
        realm: 'master',
        mappers: [
          { client_id: 'web', name: 'Roles', definition: roles },
          { scope: 'web', name: 'Roles', definition: roles },
          { client_id: 'api', name: 'Roles', definition: roles },
          {
            client_id: 'web',
            name: 'Roles',
            definition: { ...roles, claim: ['app_roles'] },
          },
        ],
      })
    ).toEqual([
      expect.objectContaining({
        path: ['mappers', 3, 'name'],
        message: expect.stringContaining(
          '"client:web/Roles" is listed at mappers.0 already'
        ),
      }),
    ]);
  });

  it('keys an attachment with a / apart from the name, so no two mappers share a key', () => {
    expect(mapperKeyOf({ client_id: 'a/b', name: 'c' })).toBe('client:a~1b/c');
    expect(mapperKeyOf({ client_id: 'a', name: 'b/c' })).toBe('client:a/b/c');
    expect(mapperKeyOf({ scope: 'a~1b', name: 'c' })).toBe('scope:a~01b/c');
    expect(
      mapperKeyOf({ client_id: null, scope: 'notes:read', name: 'Tier' })
    ).toBe('scope:notes:read/Tier');
  });

  it('refuses a mapper attached to both a client and a scope, or to neither', () => {
    expect(
      issuesOf(
        mapper({
          client_id: 'web',
          scope: 'notes:read',
          name: 'R',
          definition: roles,
        })
      )
    ).toEqual([expect.objectContaining({ path: ['mappers', 0, 'scope'] })]);
    expect(issuesOf(mapper({ name: 'R', definition: roles }))).toEqual([
      expect.objectContaining({ path: ['mappers', 0] }),
    ]);
  });

  it('refuses a name of more than one line, with white space around it, or too long', () => {
    for (const name of [
      '',
      ' Roles',
      'Roles ',
      'Two\nlines',
      'x'.repeat(101),
    ]) {
      expect(
        issuesOf(mapper({ client_id: 'web', name, definition: roles })),
        name
      ).toEqual([expect.objectContaining({ path: ['mappers', 0, 'name'] })]);
    }
  });

  it('refuses what the mapper language refuses, each at its member', () => {
    const at = (definition: unknown) =>
      issuesOf(mapper({ client_id: 'web', name: 'M', definition })).map(
        ({ path }) => path
      );
    expect(at({ ...roles, claim: ['Email'] })).toEqual([
      ['mappers', 0, 'definition', 'claim', 0],
    ]);
    expect(at({ ...roles, claim: ['has space'] })).toEqual([
      ['mappers', 0, 'definition', 'claim'],
    ]);
    expect(at({ ...roles, tokens: ['id_token', 'id_token'] })).toEqual([
      ['mappers', 0, 'definition', 'tokens'],
    ]);
    expect(at({ ...roles, tokens: ['refresh_token'] })).toEqual([
      ['mappers', 0, 'definition', 'tokens', 0],
    ]);
    expect(at({ ...roles, type: 'script', script: 'return 1' })).toEqual([
      ['mappers', 0, 'definition', 'type'],
    ]);
    expect(at({ ...roles, value: 1 })).toEqual([
      ['mappers', 0, 'definition', 'value'],
    ]);
    expect(
      at({
        type: 'attribute',
        claim: ['x'],
        tokens: ['access_token'],
        attribute: 'email',
      })
    ).toEqual([['mappers', 0, 'definition', 'attribute']]);
    expect(
      at({
        type: 'constant',
        claim: ['x'],
        tokens: ['access_token'],
        value: null,
      })
    ).toEqual([['mappers', 0, 'definition', 'value']]);
    expect(
      at({
        type: 'constant',
        claim: ['x'],
        tokens: ['access_token'],
        value: 'x'.repeat(1100),
      })
    ).toEqual([['mappers', 0, 'definition', 'value']]);
    expect(at({ type: 'audience', resource: 'urn:qauth:aud:admin' })).toEqual([
      ['mappers', 0, 'definition', 'resource'],
    ]);
    expect(at({ type: 'audience', resource: 'not a uri' })).toEqual([
      ['mappers', 0, 'definition', 'resource'],
    ]);
  });

  it('leaves whether an audience is registered to the import, which reads the realm', () => {
    expect(
      safeParseRealmFile(
        mapper({
          client_id: 'web',
          name: 'Audience',
          definition: {
            type: 'audience',
            resource: 'https://unregistered.example.com/api',
          },
        })
      ).success
    ).toBe(true);
  });
});

describe('the policies section', () => {
  it('is the registry document view: camelCase groups, each field defaulted', () => {
    const file = parseRealmFile({
      realm: 'master',
      policies: { tokens: { accessTokenLifespanSeconds: 600 } },
    });
    expect(file.policies?.tokens.accessTokenLifespanSeconds).toBe(600);
    expect(file.policies).toEqual(
      REALM_POLICY_REGISTRY.parse(
        { tokens: { accessTokenLifespanSeconds: 600 } },
        'document'
      )
    );
  });

  it('names the realm representation, less its <name>Set flags', () => {
    const representation = REALM_POLICY_REGISTRY.toRepresentation(
      REALM_POLICY_REGISTRY.parse({}, 'document')
    ) as Record<string, Record<string, unknown>>;
    const flags = REALM_POLICY_REGISTRY.fields()
      .filter(({ field }) => field.secret)
      .map(({ segments }) => [
        ...segments.slice(0, -1),
        `${segments[segments.length - 1]}Set`,
      ]);
    for (const flag of flags) {
      let node: Record<string, unknown> = representation;
      for (const segment of flag.slice(0, -1))
        node = node[segment] as Record<string, unknown>;
      const last = flag.at(-1);
      assert.isDefined(last);
      delete node[last];
    }
    expect(
      parseRealmFile({ realm: 'master', policies: representation }).policies
    ).toEqual(representation);
  });

  it('is left out of a file that does not name it', () => {
    expect(parseRealmFile({ realm: 'master' })).not.toHaveProperty('policies');
  });
});

describe('the work a refused file costs', () => {
  const URL_WITH_PASSWORD = 'https://user:hunter2@app.example.com/callback';
  /** `count` clients, each wrong in one member and with a password in a URL of another. */
  const wrong = (count: number) =>
    Array.from({ length: count }, (_, index) => ({
      client_id: `app-${index}`,
      name: 7,
      redirect_uris: [URL_WITH_PASSWORD],
    }));

  it('grows with the file, not with its square', () => {
    const clients = wrong(20_000);
    const started = performance.now();
    const issues = issuesOf({ realm: 'local', clients });
    // Seconds on a busy machine; every issue against every URL takes minutes.
    expect(performance.now() - started).toBeLessThan(20_000);
    expect(issues).toHaveLength(MAX_REALM_FILE_ISSUES + 1);
  }, 120_000);

  it('does not grow with the length of the path that many URLs share', () => {
    let nested: unknown = Array.from({ length: 80_000 }, () => 'a://b@c');
    for (let depth = 0; depth < 25; depth++)
      nested = { ['x'.repeat(1_000) + depth]: nested };
    const started = performance.now();
    const issues = issuesOf({ realm: 'local', zz: nested });
    expect(performance.now() - started).toBeLessThan(5_000);
    expect(JSON.stringify(issues).length).toBeLessThan(2 * 1024 * 1024);
  }, 120_000);

  it('grows with the issues alone when one URL has a password', () => {
    const clients = wrong(20_000).map((entry, index) =>
      index === 0
        ? entry
        : { ...entry, redirect_uris: ['https://app.example.com/callback'] }
    );
    const started = performance.now();
    expect(issuesOf({ realm: 'local', clients })).toHaveLength(
      MAX_REALM_FILE_ISSUES + 1
    );
    expect(performance.now() - started).toBeLessThan(20_000);
  }, 120_000);

  it('names the first issues, then how many it leaves out, and quotes no password', () => {
    const issues = issuesOf({ realm: 'local', clients: wrong(300) });
    expect(issues).toHaveLength(MAX_REALM_FILE_ISSUES + 1);
    expect(issues[0]?.pointer).toMatch(/^\/clients\/0\//);
    expect(issues.at(-1)).toMatchObject({
      path: [],
      pointer: '',
      message: expect.stringMatching(/^the file has (\d+ )?more problems/),
    });
    expect(JSON.stringify(issues)).not.toContain('hunter2');
  });

  it('still says nothing else at or above a URL with a password', () => {
    const issues = issuesOf({
      realm: 'local',
      clients: [{ ...client, redirect_uris: [URL_WITH_PASSWORD, 7] }],
    });
    expect(issues).toContainEqual(
      expect.objectContaining({
        pointer: '/clients/0/redirect_uris/0',
        message: URL_CREDENTIALS_MESSAGE,
      })
    );
    expect(
      issues.filter(({ pointer }) => pointer === '/clients/0/redirect_uris/0')
    ).toHaveLength(1);
    expect(issues.map(({ pointer }) => pointer)).toContain(
      '/clients/0/redirect_uris/1'
    );
  });

  it('is one issue for a file that nests too deep or names a member too long, however it is made', () => {
    let deep: unknown = URL_WITH_PASSWORD;
    for (let depth = 0; depth < 50_000; depth++) deep = [deep];
    expect(issuesOf({ realm: 'local', clients: deep })).toEqual([
      {
        path: [],
        pointer: '',
        message: expect.stringContaining(`${MAX_REALM_FILE_DEPTH} levels`),
      },
    ]);
    const long = 'x'.repeat(MAX_REALM_FILE_MEMBER_LENGTH + 1);
    expect(issuesOf({ realm: 'local', [long]: [] })).toEqual([
      { path: [], pointer: '', message: expect.not.stringContaining(long) },
    ]);
  });
});

describe('realmNameWarning', () => {
  it('warns when the target realm is another, and only then', () => {
    expect(realmNameWarning({ realm: 'master' }, 'master')).toBeUndefined();
    expect(realmNameWarning({ realm: 'notes-sandbox' }, 'notes')).toContain(
      '"notes-sandbox"'
    );
  });
});

describe('realmFileClientSchema', () => {
  it('is strict, as the manifest client is', () => {
    expect(
      realmFileClientSchema.safeParse({ ...client, unknown: 1 }).success
    ).toBe(false);
  });

  it('lists the roles a client holds as itself, each once, in the order of their keys (#1511)', () => {
    const roles = [
      { role: 'viewer' },
      { role: 'editor', client_id: 'desk' },
      { role: 'admin' },
    ];
    const file = parseRealmFile({
      realm: 'master',
      clients: [{ ...client, service_account_roles: roles }],
    });
    expect(file.clients?.[0]?.service_account_roles).toEqual(roles);
    expect(canonicalRealmFile(file)).toMatchObject({
      clients: [
        {
          service_account_roles: [
            { role: 'admin' },
            { role: 'editor', client_id: 'desk' },
            { role: 'viewer' },
          ],
        },
      ],
    });
    expect(
      issuesOf({
        realm: 'master',
        clients: [
          {
            ...client,
            service_account_roles: [{ role: 'admin' }, { role: 'admin' }],
          },
        ],
      })
    ).toEqual([
      expect.objectContaining({
        pointer: '/clients/0/service_account_roles/1',
        message: expect.stringContaining('listed already'),
      }),
    ]);
    expect(
      issuesOf({
        realm: 'master',
        clients: [
          {
            ...client,
            service_account_roles: [{ role: 'admin', user: 'someone' }],
          },
        ],
      })
    ).toHaveLength(1);
  });
});

describe('the identityProviders section (#714)', () => {
  const acme = {
    alias: 'acme',
    display_name: 'Acme SSO',
    issuer: 'https://login.acme.example',
    client_id: 'qauth',
    token_endpoint_auth_method: 'client_secret_basic',
  };
  const endpoints = {
    authorization: 'https://login.acme.example/auth',
    token: 'https://login.acme.example/token',
    jwks: 'https://login.acme.example/certs',
  };
  const provider = (members: Record<string, unknown>) => ({
    realm: 'master',
    identityProviders: [{ ...acme, ...members }],
  });
  const refusedAt = (members: Record<string, unknown>) =>
    issuesOf(provider(members)).map(({ pointer }) => pointer);

  it('takes a provider with its required members alone, and fills no default', () => {
    expect(parseRealmFile(provider({})).identityProviders).toEqual([acme]);
  });

  it('matches a provider by its alias, which one file names once', () => {
    expect(
      issuesOf({
        realm: 'master',
        identityProviders: [acme, { ...acme, display_name: 'Two' }],
      })
    ).toEqual([
      expect.objectContaining({
        path: ['identityProviders', 1, 'alias'],
        message: expect.stringContaining(
          'alias "acme" is listed at identityProviders.0 already'
        ),
      }),
    ]);
  });

  it.each(['client_secret', 'clientSecret'])(
    'refuses %s and never repeats it',
    (member) => {
      const issues = issuesOf(provider({ [member]: 'hunter2' }));
      expect(issues).toEqual([
        expect.objectContaining({
          pointer: `/identityProviders/0/${member}`,
          message: expect.stringContaining('secretsToSet'),
        }),
      ]);
      expect(JSON.stringify(issues)).not.toContain('hunter2');
    }
  );

  it('refuses an address that is no https URL, an issuer with a query and one with credentials', () => {
    for (const issuer of [
      'http://login.acme.example',
      'https://login.acme.example?tenant=1',
      'https://login.acme.example#top',
      'login.acme.example',
      'https://user:pass@login.acme.example',
    ]) {
      expect(refusedAt({ issuer })).toEqual(['/identityProviders/0/issuer']);
    }
    expect(
      refusedAt({
        endpoints: { ...endpoints, token: 'http://login.acme.example' },
      })
    ).toEqual(['/identityProviders/0/endpoints/token']);
    expect(
      safeParseRealmFile(
        provider({
          endpoints: {
            ...endpoints,
            token: 'https://login.acme.example/token?x=1',
          },
        })
      )
    ).toMatchObject({ success: true });
  });

  it('refuses what the settings of a provider cannot hold together', () => {
    expect(refusedAt({ scopes: ['email'] })).toEqual([
      '/identityProviders/0/scopes',
    ]);
    expect(refusedAt({ scopes: ['openid', 'openid'] })).toEqual([
      '/identityProviders/0/scopes/1',
    ]);
    expect(refusedAt({ token_endpoint_auth_signing_alg: 'ES256' })).toEqual([
      '/identityProviders/0/token_endpoint_auth_signing_alg',
    ]);
    expect(refusedAt({ fetch_userinfo: true, endpoints })).toEqual([
      '/identityProviders/0/endpoints/userinfo',
    ]);
    expect(refusedAt({ id_token_signing_algorithms: ['HS256'] })).toEqual([
      '/identityProviders/0/id_token_signing_algorithms/0',
    ]);
    expect(refusedAt({ icon: 'my-logo' })).toEqual([
      '/identityProviders/0/icon',
    ]);
  });

  it('holds each mapper to the mapper language, and a name to one mapper of its provider', () => {
    const definition = { claim: ['department'], attribute: 'department' };
    expect(
      refusedAt({
        mappers: [
          { name: 'Department', definition },
          { name: 'Department', definition },
          {
            name: 'Groups',
            definition: { claim: ['groups'], attribute: 'groups' },
          },
        ],
      })
    ).toEqual([
      '/identityProviders/0/mappers/2/definition/attribute',
      '/identityProviders/0/mappers/1/name',
    ]);
  });

  it('holds at most 32 providers', () => {
    const many = Array.from({ length: 33 }, (_, index) => ({
      ...acme,
      alias: `p${index}`,
    }));
    expect(
      issuesOf({ realm: 'master', identityProviders: many })[0]?.pointer
    ).toBe('/identityProviders');
  });
});
