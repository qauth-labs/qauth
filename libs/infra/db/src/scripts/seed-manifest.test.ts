import { defined } from '@qauth-labs/shared-testing/defined';
import { describe, expect, it } from 'vitest';

import {
  firstPartyColumnsOf,
  hostedFlowsColumnOf,
  isCimdClientIdShape,
  manifestSchema,
  parseManifest,
  registrationChallengeColumnOf,
} from './seed-manifest';

/**
 * Validation of the seed manifest, and of its `cimd_clients` section (#770).
 * What an entry writes is covered against real Postgres in
 * `cimd-client-grants.integration.test.ts`.
 */
describe('manifestSchema', () => {
  const machineClient = {
    client_id: 'memory-mcp-demo',
    name: 'memory-mcp demo',
    grant_types: ['client_credentials'],
    scopes: ['mcp:read'],
    audience: ['http://localhost:8088'],
    token_endpoint_auth_method: 'client_secret_basic',
  };
  const cimdClient = {
    client_id: 'https://client.example.com/oauth/metadata.json',
    scopes: ['mcp:read', 'offline_access'],
    audience: ['https://mcp.example.com/mcp'],
  };

  it('accepts a manifest written before cimd_clients existed, unchanged', () => {
    const manifest = { realm: 'master', clients: [machineClient] };
    expect(manifestSchema.parse(manifest)).toEqual(manifest);
  });

  it('accepts ID-JAG targets on a provisioned client, apart from its audience (#434)', () => {
    const idJagClient = {
      ...machineClient,
      grant_types: ['urn:ietf:params:oauth:grant-type:token-exchange'],
      id_jag_targets: [
        'https://as.partner.example',
        'https://mcp.partner.example/mcp',
      ],
    };
    const parsed = manifestSchema.parse({
      realm: 'master',
      clients: [idJagClient],
    });
    expect(parsed.clients?.[0]?.id_jag_targets).toEqual(
      idJagClient.id_jag_targets
    );
    expect(parsed.clients?.[0]?.audience).toEqual(machineClient.audience);
  });

  it.each([
    ['an empty string', ['']],
    ['a string instead of a list', 'https://as.partner.example'],
  ])('refuses ID-JAG targets holding %s', (_label, idJagTargets) => {
    const result = manifestSchema.safeParse({
      realm: 'master',
      clients: [{ ...machineClient, id_jag_targets: idJagTargets }],
    });
    expect(result.success).toBe(false);
  });

  it('takes up to 16 agent types an agent type may start, each once (ADR-014 §11, #1687)', () => {
    const parse = (spawn_allowlist: unknown) =>
      manifestSchema.safeParse({
        realm: 'master',
        clients: [{ ...machineClient, spawn_allowlist }],
      });
    const types = Array.from({ length: 16 }, (_, i) => `type-${i}`);
    expect(parse(types).data?.clients?.[0]?.spawn_allowlist).toEqual(types);
    expect(parse([]).success).toBe(true);

    for (const refused of [
      [...types, 'type-16'],
      [''],
      ['a'.repeat(256)],
      'reviewer',
      null,
    ])
      expect(parse(refused).success, JSON.stringify(refused)).toBe(false);
    expect(
      parse(['reviewer', 'tester', 'reviewer']).error?.issues
    ).toMatchObject([
      {
        path: ['clients', 0, 'spawn_allowlist', 2],
        message: expect.stringContaining('"reviewer"'),
      },
    ]);
  });

  it('takes the most an agent type may hold, by credential adapter (ADR-014 §5, #1701)', () => {
    const parse = (registered_rights: unknown) =>
      manifestSchema.safeParse({
        realm: 'master',
        clients: [{ ...machineClient, registered_rights }],
      });
    const rights = {
      github: { actions: ['contents:read'], locations: ['https://g.test/a'] },
      linear: { actions: ['issues:read'] },
    };
    expect(parse(rights).data?.clients?.[0]?.registered_rights).toEqual(rights);
    expect(parse({}).success).toBe(true);

    for (const refused of [
      null,
      [],
      { GitHub: { actions: [] } },
      { github: {} },
      { github: { actions: ['contents:read', 'contents:read'] } },
    ])
      expect(parse(refused).success, JSON.stringify(refused)).toBe(false);
  });

  describe('the resources a client may report about (ADR-014 §7, #1678)', () => {
    const parse = (event_audiences: unknown, fields = {}) =>
      manifestSchema.safeParse({
        realm: 'master',
        clients: [{ ...machineClient, event_audiences, ...fields }],
      });
    const NOTES = 'https://notes.example.com/api';

    it('takes absolute URIs, as the aud of a token has them', () => {
      const audiences = [NOTES, 'urn:example:files'];
      expect(parse(audiences).data?.clients?.[0]?.event_audiences).toEqual(
        audiences
      );
      expect(parse([]).success).toBe(true);
    });

    it.each([
      ['no absolute URI', 'notes.example.com/api'],
      ['a path alone', '/api'],
      ['a client_id', 'notes-api'],
      ['an empty string', ''],
      ['a URI with a fragment', `${NOTES}#notes`],
      ['a URI with a space', `${NOTES} `],
      ['a QAuth API audience', 'urn:qauth:aud:account:v1-rc.1'],
    ])('refuses %s, and names it', (_label, entry) => {
      const { error } = parse([NOTES, entry]);
      expect(error?.issues).toMatchObject([
        {
          path: ['clients', 0, 'event_audiences', 1],
          message: expect.stringContaining(
            `"${entry}": an entry of event_audiences `
          ),
        },
      ]);
    });

    it.each([null, NOTES, [1]])(
      'refuses %j, which is no list of them',
      (value) => {
        expect(parse(value).success).toBe(false);
      }
    );

    it('refuses one on a public client, and no empty list', () => {
      const PUBLIC = { token_endpoint_auth_method: 'none' };
      expect(parse([NOTES], PUBLIC).error?.issues).toMatchObject([
        {
          path: ['clients', 0, 'event_audiences'],
          message: expect.stringContaining('public client'),
        },
      ]);
      expect(parse([], PUBLIC).success).toBe(true);
      expect(
        parse([NOTES], { token_endpoint_auth_method: undefined }).success
      ).toBe(true);
    });
  });

  it('accepts a manifest with only CIMD entries, or with both kinds', () => {
    expect(
      manifestSchema.safeParse({ realm: 'master', cimd_clients: [cimdClient] })
        .success
    ).toBe(true);
    expect(
      manifestSchema.safeParse({
        realm: 'master',
        clients: [machineClient],
        cimd_clients: [
          cimdClient,
          { client_id: 'https://other.example.com/c', scopes: [] },
        ],
      }).success
    ).toBe(true);
  });

  it.each([
    [{ realm: 'master' }],
    [{ realm: 'master', clients: [] }],
    [{ realm: 'master', clients: [], cimd_clients: [] }],
  ])('refuses a manifest with no client: %j', (manifest) => {
    expect(manifestSchema.safeParse(manifest).success).toBe(false);
  });

  it('refuses a client_id listed under both clients and cimd_clients', () => {
    const result = manifestSchema.safeParse({
      realm: 'master',
      clients: [{ ...machineClient, client_id: cimdClient.client_id }],
      cimd_clients: [cimdClient],
    });
    expect(result.success).toBe(false);
  });

  it('refuses the same CIMD client_id twice', () => {
    const result = manifestSchema.safeParse({
      realm: 'master',
      cimd_clients: [cimdClient, { ...cimdClient, scopes: [] }],
    });
    expect(result.success).toBe(false);
  });

  it.each([
    ['a field the document owns', { name: 'Example' }],
    ['a redirect URI', { redirect_uris: ['https://client.example.com/cb'] }],
    [
      'a post-logout redirect URI (#675)',
      { post_logout_redirect_uris: ['https://client.example.com/bye'] },
    ],
    ['a secret', { client_secret: 'x' }],
    [
      'ID-JAG targets (#434)',
      { id_jag_targets: ['https://as.partner.example'] },
    ],
    [
      'agent types to start (ADR-014 §11, #1687)',
      { spawn_allowlist: ['reviewer'] },
    ],
    [
      'rights of an agent type (ADR-014 §5, #1701)',
      { registered_rights: { github: { actions: ['contents:read'] } } },
    ],
    [
      'resources to report about (ADR-014 §7, #1678)',
      { event_audiences: ['https://notes.example.com/api'] },
    ],
  ])('refuses a CIMD entry carrying %s', (_label, extra) => {
    const result = manifestSchema.safeParse({
      realm: 'master',
      cimd_clients: [{ ...cimdClient, ...extra }],
    });
    expect(result.success).toBe(false);
  });

  it.each(['urn:qauth:aud:developer:v1-rc.1', 'URN:QAUTH:AUD:account:v1-rc.1'])(
    'refuses a CIMD entry granting the reserved audience %s (#509)',
    (audience) => {
      const result = manifestSchema.safeParse({
        realm: 'master',
        cimd_clients: [
          {
            ...cimdClient,
            audience: ['https://mcp.example.com/mcp', audience],
          },
        ],
      });
      expect(result.success).toBe(false);
      expect(result.error?.issues[0]).toMatchObject({
        path: ['cimd_clients', 0, 'audience', 1],
        message: expect.stringContaining(
          `"${audience}" is in the "urn:qauth:aud:" audience namespace`
        ),
      });
    }
  );

  it('lets a provisioned client list a reserved audience (#509)', () => {
    const accountConsole = {
      ...machineClient,
      audience: ['urn:qauth:aud:account:v1-rc.1'],
    };
    expect(
      manifestSchema.parse({ realm: 'master', clients: [accountConsole] })
    ).toEqual({
      realm: 'master',
      clients: [accountConsole],
    });
  });

  // #522: only a private_key_jwt client may hold the admin API's audience.
  it.each(['client_secret_basic', 'client_secret_post', 'none', undefined])(
    'refuses a %s client that lists the admin audience, naming it',
    (method) => {
      const entry: Record<string, unknown> = {
        ...machineClient,
        audience: ['http://localhost:8088', 'urn:qauth:aud:admin:v1-rc.0'],
      };
      if (method === undefined) delete entry['token_endpoint_auth_method'];
      else entry['token_endpoint_auth_method'] = method;
      const result = manifestSchema.safeParse({
        realm: 'master',
        clients: [entry],
      });
      expect(result.success).toBe(false);
      expect(result.error?.issues[0]).toMatchObject({
        path: ['clients', 0, 'audience'],
        message: expect.stringContaining(
          'only a client with token_endpoint_auth_method=private_key_jwt'
        ),
      });
    }
  );

  it('lets a private_key_jwt client list the admin audience (#522)', () => {
    const keyed = {
      ...machineClient,
      audience: ['urn:qauth:aud:admin:v1-rc.0'],
      token_endpoint_auth_method: 'private_key_jwt',
      jwks_uri: 'https://ci.example.com/jwks.json',
    };
    expect(manifestSchema.parse({ realm: 'master', clients: [keyed] })).toEqual(
      {
        realm: 'master',
        clients: [keyed],
      }
    );
  });

  it('requires a CIMD entry to state its scopes', () => {
    const withoutScopes = {
      client_id: cimdClient.client_id,
      audience: cimdClient.audience,
    };
    expect(
      manifestSchema.safeParse({
        realm: 'master',
        cimd_clients: [withoutScopes],
      }).success
    ).toBe(false);
  });

  // #507: QAuth's own scopes are never granted to a self-described client.
  it.each(['qauth:admin:read', 'QAuth:admin:security', 'qauth:other'])(
    'refuses a CIMD entry granting %s, naming it',
    (scope) => {
      const result = manifestSchema.safeParse({
        realm: 'master',
        cimd_clients: [{ ...cimdClient, scopes: ['mcp:read', scope] }],
      });
      expect(result.success).toBe(false);
      expect(result.error?.issues[0]).toMatchObject({
        path: ['cimd_clients', 0, 'scopes', 1],
        message: expect.stringContaining(
          `"${scope}" is in the "qauth:" scope namespace`
        ),
      });
    }
  );

  it("grants a CIMD entry other servers' admin: scopes, which are ordinary scopes", () => {
    const parsed = manifestSchema.parse({
      realm: 'master',
      cimd_clients: [{ ...cimdClient, scopes: ['admin:org', 'admin:read'] }],
    });
    expect(parsed.cimd_clients?.[0]?.scopes).toEqual([
      'admin:org',
      'admin:read',
    ]);
  });

  // An operator-provisioned client is the operator's own decision; the admin
  // API's clients are provisioned this way (#510).
  it('leaves the scopes of an operator-provisioned client to the operator', () => {
    const parsed = manifestSchema.parse({
      realm: 'master',
      clients: [{ ...machineClient, scopes: ['qauth:admin:read'] }],
    });
    expect(parsed.clients?.[0]?.scopes).toEqual(['qauth:admin:read']);
  });

  it('refuses a CIMD client_id that is not a CIMD client_id', () => {
    const result = manifestSchema.safeParse({
      realm: 'master',
      cimd_clients: [
        {
          ...cimdClient,
          client_id: 'http://client.example.com/oauth/metadata.json',
        },
      ],
    });
    expect(result.success).toBe(false);
  });
});

describe('isCimdClientIdShape', () => {
  it.each([
    'https://client.example.com/oauth/metadata.json',
    'https://client.example.com/c',
    'https://client.example.com:8443/c?v=1',
  ])('accepts %s', (value) => {
    expect(isCimdClientIdShape(value)).toBe(true);
  });

  it.each([
    ['http, not https', 'http://client.example.com/c'],
    ['no path', 'https://client.example.com'],
    ['the root path', 'https://client.example.com/'],
    ['a fragment', 'https://client.example.com/c#x'],
    // CIMD -03 §3 (#1178): never normalised, so only the form it is fetched in.
    ['an empty fragment', 'https://client.example.com/c#'],
    ['userinfo', 'https://user@client.example.com/c'],
    ['an empty userinfo', 'https://@client.example.com/c'],
    ['a dot segment', 'https://client.example.com/a/../c'],
    ['an encoded dot segment', 'https://client.example.com/a/%2e%2e/c'],
    ['the default port', 'https://client.example.com:443/c'],
    ['an upper-case host', 'https://Client.example.com/c'],
    ['a backslash', 'https://client.example.com\\c'],
    ['a non-ASCII host', 'https://client.exämple.com/c'],
    ['a space', 'https://client.example.com/a b'],
    ['not a URL', 'memory-mcp-demo'],
  ])('refuses %s', (_label, value) => {
    expect(isCimdClientIdShape(value)).toBe(false);
  });

  describe('webauthn_allowed_origins (#467)', () => {
    const nativeClient = (origins: unknown) => ({
      realm: 'master',
      clients: [
        {
          client_id: 'native-app',
          name: 'Native app',
          grant_types: ['authorization_code'],
          webauthn_allowed_origins: origins,
        },
      ],
    });
    const APK_ORIGIN =
      'android:apk-key-hash:sYUC8p5I9SxqFernBPHmDxz_YVZXmVJdW8s-m3RTTqE';

    it('accepts an Android app origin and an https origin, in the browser form', () => {
      const parsed = manifestSchema.parse(
        nativeClient([APK_ORIGIN, 'https://App.Example.com:443'])
      );
      expect(parsed.clients?.[0]?.webauthn_allowed_origins).toEqual([
        APK_ORIGIN,
        'https://app.example.com',
      ]);
    });

    it.each([
      ['a path', 'https://app.example.com/login'],
      ['plain http off localhost', 'http://app.example.com'],
      ['a hex fingerprint', 'android:apk-key-hash:FA:C6:17'],
      ['an IP address', 'https://192.0.2.1'],
    ])('refuses %s, naming the entry', (_name, origin) => {
      const result = manifestSchema.safeParse(nativeClient([origin]));
      expect(result.success).toBe(false);
      expect(result.error?.issues[0]?.message).toContain(`"${origin}"`);
    });

    it('refuses more than 20 origins', () => {
      expect(
        manifestSchema.safeParse(
          nativeClient(Array.from({ length: 21 }, () => APK_ORIGIN))
        ).success
      ).toBe(false);
    });
  });

  describe('dpop_bound_access_tokens (#480)', () => {
    const dpopClient = (value: unknown) => ({
      realm: 'master',
      clients: [
        {
          client_id: 'agent-root',
          name: 'Agent root',
          grant_types: ['authorization_code', 'refresh_token'],
          ...(value === undefined ? {} : { dpop_bound_access_tokens: value }),
        },
      ],
    });

    it('accepts true and false, and leaves it out when omitted', () => {
      expect(
        manifestSchema.parse(dpopClient(true)).clients?.[0]
          ?.dpop_bound_access_tokens
      ).toBe(true);
      expect(
        manifestSchema.parse(dpopClient(false)).clients?.[0]
          ?.dpop_bound_access_tokens
      ).toBe(false);
      expect(
        defined(manifestSchema.parse(dpopClient(undefined)).clients?.[0])
          .dpop_bound_access_tokens
      ).toBeUndefined();
    });

    it.each([
      ['the string "true"', 'true'],
      ['a number', 1],
      ['null', null],
    ])('refuses %s', (_name, value) => {
      expect(manifestSchema.safeParse(dpopClient(value)).success).toBe(false);
    });
  });

  describe('verified_domain (#593)', () => {
    const verifiedClient = (value: unknown) => ({
      realm: 'master',
      clients: [
        {
          client_id: 'notes',
          name: 'Notes',
          grant_types: ['authorization_code'],
          ...(value === undefined ? {} : { verified_domain: value }),
        },
      ],
    });

    it('stores the domain lower case and in its xn-- form, and leaves it out when omitted', () => {
      expect(
        manifestSchema.parse(verifiedClient('Notes.Example.com')).clients?.[0]
          ?.verified_domain
      ).toBe('notes.example.com');
      expect(
        manifestSchema.parse(verifiedClient('bücher.example')).clients?.[0]
          ?.verified_domain
      ).toBe('xn--bcher-kva.example');
      expect(
        defined(manifestSchema.parse(verifiedClient(undefined)).clients?.[0])
          .verified_domain
      ).toBeUndefined();
    });

    it.each([
      ['a URL', 'https://notes.example.com'],
      ['a port', 'notes.example.com:443'],
      ['an IP address', '192.0.2.1'],
      ['a single label', 'intranet'],
    ])('refuses %s, naming the entry', (_name, value) => {
      const result = manifestSchema.safeParse(verifiedClient(value));
      expect(result.success).toBe(false);
      expect(result.error?.issues[0]?.message).toContain(`"${value}"`);
    });

    it('refuses a redirect URI the consent screen cannot show, naming it', () => {
      const result = manifestSchema.safeParse({
        realm: 'master',
        clients: [
          {
            client_id: 'notes',
            name: 'Notes',
            grant_types: ['authorization_code'],
            redirect_uris: [
              'https://notes.example.com/cb',
              'https://notes_app.example.com/cb',
            ],
          },
        ],
      });
      expect(result.success).toBe(false);
      expect(result.error?.issues[0]?.message).toContain(
        '"https://notes_app.example.com/cb"'
      );
    });

    // OAuth 2.1 §2.3 (draft-ietf-oauth-v2-1@17, #929).
    it.each([
      ['code', 'https://notes.example.com/cb?code=1'],
      ['state', 'https://notes.example.com/cb?state=a'],
      ['iss', 'https://notes.example.com/cb?iss=x'],
      ['error', 'https://notes.example.com/cb?error=e'],
    ])(
      'refuses a redirect URI whose query carries %s, naming it',
      (name, uri) => {
        const result = manifestSchema.safeParse({
          realm: 'master',
          clients: [
            {
              client_id: 'notes',
              name: 'Notes',
              grant_types: ['authorization_code'],
              redirect_uris: ['https://notes.example.com/cb?tab=1', uri],
            },
          ],
        });
        expect(result.success).toBe(false);
        expect(result.error?.issues).toHaveLength(1);
        expect(result.error?.issues[0]?.path).toEqual([
          'clients',
          0,
          'redirect_uris',
          1,
        ]);
        expect(result.error?.issues[0]?.message).toBe(
          `"${uri}": the query carries "${name}", a parameter of the authorization response, which a redirect URI must not carry`
        );
      }
    );

    it('takes a redirect URI whose query carries other parameters', () => {
      expect(
        manifestSchema.parse({
          realm: 'master',
          clients: [
            {
              client_id: 'notes',
              name: 'Notes',
              grant_types: ['authorization_code'],
              redirect_uris: ['https://notes.example.com/cb?tab=1'],
            },
          ],
        }).clients?.[0]?.redirect_uris
      ).toEqual(['https://notes.example.com/cb?tab=1']);
    });

    it('refuses it on a CIMD entry, whose verified domain is the host of its client id', () => {
      expect(
        manifestSchema.safeParse({
          realm: 'master',
          cimd_clients: [
            {
              client_id: 'https://client.example.com/c',
              scopes: [],
              verified_domain: 'other.example.com',
            },
          ],
        }).success
      ).toBe(false);
    });
  });

  describe('post_logout_redirect_uris (#675)', () => {
    const logoutClient = (uris?: string[]) => ({
      realm: 'master',
      clients: [
        {
          client_id: 'notes',
          name: 'Notes',
          grant_types: ['authorization_code'],
          redirect_uris: ['https://notes.example.com/cb'],
          ...(uris === undefined ? {} : { post_logout_redirect_uris: uris }),
        },
      ],
    });

    it('accepts URIs a redirect URI may be, and leaves the list out when omitted', () => {
      // The query rule of #929 is the redirect URI's alone.
      const uris = [
        'https://notes.example.com/bye',
        'com.example.notes:/bye',
        'https://notes.example.com/bye?state=a',
      ];
      expect(
        manifestSchema.parse(logoutClient(uris)).clients?.[0]
          ?.post_logout_redirect_uris
      ).toEqual(uris);
      expect(
        defined(manifestSchema.parse(logoutClient()).clients?.[0])
          .post_logout_redirect_uris
      ).toBeUndefined();
    });

    it.each([
      [
        'a URI the consent screen cannot show',
        'https://notes_app.example.com/bye',
      ],
      ['a relative reference', '/bye'],
    ])('refuses %s, naming it', (_label, uri) => {
      const result = manifestSchema.safeParse(
        logoutClient(['https://notes.example.com/bye', uri])
      );
      expect(result.success).toBe(false);
      expect(result.error?.issues[0]?.path).toEqual([
        'clients',
        0,
        'post_logout_redirect_uris',
        1,
      ]);
    });
  });

  describe('backchannel_logout_uri (OpenID Connect Back-Channel Logout 1.0 §2.2, #624)', () => {
    const logoutClient = (extra: Record<string, unknown> = {}) => ({
      realm: 'master',
      clients: [
        {
          client_id: 'notes',
          name: 'Notes',
          grant_types: ['authorization_code'],
          redirect_uris: ['https://notes.example.com/cb'],
          ...extra,
        },
      ],
    });

    it('accepts an https URI and the sid flag, and leaves both out when omitted', () => {
      const entry = manifestSchema.parse(
        logoutClient({
          backchannel_logout_uri:
            'https://notes.example.com/backchannel?tenant=a',
          backchannel_logout_session_required: true,
        })
      ).clients?.[0];
      expect(entry?.backchannel_logout_uri).toBe(
        'https://notes.example.com/backchannel?tenant=a'
      );
      expect(entry?.backchannel_logout_session_required).toBe(true);
      const bare = manifestSchema.parse(logoutClient()).clients?.[0];
      expect(bare?.backchannel_logout_uri).toBeUndefined();
      expect(bare?.backchannel_logout_session_required).toBeUndefined();
    });

    it.each([
      ['an http URI', 'http://notes.example.com/backchannel', 'must use https'],
      [
        'a fragment',
        'https://notes.example.com/backchannel#x',
        'must not include a fragment',
      ],
      [
        'credentials',
        'https://u:p@notes.example.com/backchannel',
        'must not carry a user name or password',
      ],
    ])('refuses %s, naming the field and why', (_label, uri, problem) => {
      const result = manifestSchema.safeParse(
        logoutClient({ backchannel_logout_uri: uri })
      );
      expect(result.success).toBe(false);
      expect(result.error?.issues[0]).toMatchObject({
        path: ['clients', 0, 'backchannel_logout_uri'],
        message: expect.stringContaining(`backchannel_logout_uri ${problem}`),
      });
    });

    it('refuses the URI on a CIMD entry, whose document is the place for it', () => {
      const result = manifestSchema.safeParse({
        realm: 'master',
        cimd_clients: [
          {
            client_id: 'https://notes.example.com/client.json',
            backchannel_logout_uri: 'https://notes.example.com/backchannel',
          },
        ],
      });
      expect(result.success).toBe(false);
    });
  });

  describe('client_credentials_scopes (#891)', () => {
    /** A relying party that signs users in and receives SSF events as itself. */
    const receiverClient = (overrides: Record<string, unknown>) => ({
      realm: 'master',
      clients: [
        {
          client_id: 'notes-app',
          name: 'Notes',
          grant_types: [
            'authorization_code',
            'refresh_token',
            'client_credentials',
          ],
          redirect_uris: ['https://notes.example.com/callback'],
          scopes: ['openid', 'notes:read', 'ssf:stream'],
          audience: ['https://auth.example.com'],
          ...overrides,
        },
      ],
    });

    it('accepts a list of scopes the client holds, and leaves it out when omitted', () => {
      expect(
        manifestSchema.parse(
          receiverClient({ client_credentials_scopes: ['ssf:stream'] })
        ).clients?.[0]?.client_credentials_scopes
      ).toEqual(['ssf:stream']);
      expect(
        defined(manifestSchema.parse(receiverClient({})).clients?.[0])
          .client_credentials_scopes
      ).toBeUndefined();
    });

    it('refuses a scope the client does not hold in scopes, naming it', () => {
      const result = manifestSchema.safeParse(
        receiverClient({
          client_credentials_scopes: ['ssf:stream', 'notes:write'],
        })
      );
      expect(result.success).toBe(false);
      expect(result.error?.issues).toHaveLength(1);
      expect(result.error?.issues[0]?.path).toEqual([
        'clients',
        0,
        'client_credentials_scopes',
      ]);
      expect(result.error?.issues[0]?.message).toContain('"notes:write"');
    });

    it('refuses any scope when the entry has no scopes', () => {
      const result = manifestSchema.safeParse(
        receiverClient({
          scopes: undefined,
          client_credentials_scopes: ['ssf:stream'],
        })
      );
      expect(result.success).toBe(false);
      expect(result.error?.issues[0]?.message).toContain('"ssf:stream"');
    });

    it('refuses it on a client without the client_credentials grant', () => {
      const result = manifestSchema.safeParse(
        receiverClient({
          grant_types: ['authorization_code', 'refresh_token'],
          client_credentials_scopes: ['ssf:stream'],
        })
      );
      expect(result.success).toBe(false);
      expect(result.error?.issues[0]?.message).toContain(
        'client_credentials grant'
      );
    });

    it('refuses an empty list, and says how to give the client no token of its own', () => {
      const result = manifestSchema.safeParse(
        receiverClient({ client_credentials_scopes: [] })
      );
      expect(result.success).toBe(false);
      expect(result.error?.issues[0]?.message).toContain(
        'leave client_credentials out'
      );
    });

    it.each([
      ['a string instead of a list', 'ssf:stream'],
      ['an empty string', ['']],
      ['null', null],
    ])('refuses %s', (_name, value) => {
      expect(
        manifestSchema.safeParse(
          receiverClient({ client_credentials_scopes: value })
        ).success
      ).toBe(false);
    });
  });

  // #956: a CIMD client's document may add `client_credentials`, so the
  // operator's entry says which of its scopes that grant may issue it.
  describe('client_credentials_scopes on a CIMD entry (#956)', () => {
    const cimdEntry = (overrides: Record<string, unknown>) => ({
      realm: 'master',
      cimd_clients: [
        {
          client_id: 'https://client.example.com/oauth/metadata.json',
          scopes: ['notes:read', 'ssf:stream'],
          ...overrides,
        },
      ],
    });

    it('accepts a list of scopes the entry grants, and leaves it out when omitted', () => {
      expect(
        manifestSchema.parse(
          cimdEntry({ client_credentials_scopes: ['ssf:stream'] })
        ).cimd_clients?.[0]?.client_credentials_scopes
      ).toEqual(['ssf:stream']);
      expect(
        defined(manifestSchema.parse(cimdEntry({})).cimd_clients?.[0])
          .client_credentials_scopes
      ).toBeUndefined();
    });

    it('refuses a scope the entry does not grant, naming it', () => {
      const result = manifestSchema.safeParse(
        cimdEntry({ client_credentials_scopes: ['ssf:stream', 'notes:write'] })
      );
      expect(result.success).toBe(false);
      expect(result.error?.issues).toHaveLength(1);
      expect(result.error?.issues[0]?.path).toEqual([
        'cimd_clients',
        0,
        'client_credentials_scopes',
      ]);
      expect(result.error?.issues[0]?.message).toContain('"notes:write"');
    });

    it('refuses any scope when the entry grants none', () => {
      const result = manifestSchema.safeParse(
        cimdEntry({ scopes: [], client_credentials_scopes: ['ssf:stream'] })
      );
      expect(result.success).toBe(false);
      expect(result.error?.issues[0]?.message).toContain('"ssf:stream"');
    });

    // `scopes` refuses QAuth's own scopes first; the list can name none either.
    it('refuses a scope in the qauth: namespace', () => {
      expect(
        manifestSchema.safeParse(
          cimdEntry({ client_credentials_scopes: ['qauth:admin:read'] })
        ).success
      ).toBe(false);
    });

    it('refuses an empty list, and says that leaving it out gives no token', () => {
      const result = manifestSchema.safeParse(
        cimdEntry({ client_credentials_scopes: [] })
      );
      expect(result.success).toBe(false);
      expect(result.error?.issues[0]?.message).toContain('leave it out');
    });

    it.each([
      ['a string instead of a list', 'ssf:stream'],
      ['an empty string', ['']],
      ['null', null],
    ])('refuses %s', (_name, value) => {
      expect(
        manifestSchema.safeParse(
          cimdEntry({ client_credentials_scopes: value })
        ).success
      ).toBe(false);
    });
  });
});

describe('first-party profiles (#631, ADR-017 Decision 2)', () => {
  const KEYS = {
    keys: [
      {
        kty: 'OKP',
        crv: 'Ed25519',
        x: '11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo',
      },
    ],
  };
  const nativeBackend = {
    client_id: 'notes-backend',
    name: 'Notes',
    grant_types: ['authorization_code', 'refresh_token'],
    redirect_uris: ['com.example.notes:/callback'],
    token_endpoint_auth_method: 'private_key_jwt',
    jwks: KEYS,
    first_party_profile: 'native_backend',
    first_party_reason: 'Notes is our own app, published under our brand.',
  };
  const webFrontEnd = {
    client_id: 'console',
    name: 'Console',
    grant_types: ['authorization_code', 'refresh_token'],
    redirect_uris: ['https://console.example.com/callback'],
    token_endpoint_auth_method: 'private_key_jwt',
    jwks_uri: 'https://console.example.com/jwks.json',
    first_party_profile: 'web_redirect',
    first_party_reason: 'Our own console.',
  };

  /** The messages of a refused entry. */
  function refusal(client: Record<string, unknown>): string[] {
    const result = manifestSchema.safeParse({
      realm: 'master',
      clients: [client],
    });
    expect(result.success, JSON.stringify(client)).toBe(false);
    return result.error?.issues.map((issue) => issue.message) ?? [];
  }

  function without(
    client: Record<string, unknown>,
    ...keys: string[]
  ): Record<string, unknown> {
    return Object.fromEntries(
      Object.entries(client).filter(([key]) => !keys.includes(key))
    );
  }

  it('accepts a native backend and fills its policy defaults', () => {
    const parsed = manifestSchema.parse({
      realm: 'master',
      clients: [nativeBackend],
    });
    const client = parsed.clients?.[0];
    expect(client?.first_party_profile).toBe('native_backend');
    expect(client && firstPartyColumnsOf(client)).toEqual({
      profile: 'native_backend',
      policy: {
        flows: ['login'],
        email_code_after_password: false,
        pkce_required: true,
      },
      reason: 'Notes is our own app, published under our brand.',
    });
  });

  it('keeps the policy the operator wrote, and trims the reason', () => {
    const parsed = manifestSchema.parse({
      realm: 'master',
      clients: [
        {
          ...nativeBackend,
          first_party_policy: {
            flows: ['login', 'register', 'reset'],
            pkce_required: false,
          },
          first_party_reason: '  Our own app.  ',
        },
      ],
    });
    const client = parsed.clients?.[0];
    expect(client && firstPartyColumnsOf(client)).toEqual({
      profile: 'native_backend',
      policy: {
        flows: ['login', 'register', 'reset'],
        email_code_after_password: false,
        pkce_required: false,
      },
      reason: 'Our own app.',
    });
  });

  it('accepts a web front-end, with no policy', () => {
    const parsed = manifestSchema.parse({
      realm: 'master',
      clients: [webFrontEnd],
    });
    const client = parsed.clients?.[0];
    expect(client && firstPartyColumnsOf(client)).toEqual({
      profile: 'web_redirect',
      policy: null,
      reason: 'Our own console.',
    });
  });

  it('writes no first-party column for an entry without a profile', () => {
    const parsed = manifestSchema.parse({
      realm: 'master',
      clients: [
        without(webFrontEnd, 'first_party_profile', 'first_party_reason'),
      ],
    });
    const client = parsed.clients?.[0];
    expect(client && firstPartyColumnsOf(client)).toEqual({
      profile: null,
      policy: null,
      reason: null,
    });
  });

  it('refuses a profile without a written reason, or with a blank or overlong one', () => {
    for (const client of [
      without(nativeBackend, 'first_party_reason'),
      without(webFrontEnd, 'first_party_reason'),
    ]) {
      expect(refusal(client).join('\n')).toContain(
        'first_party_profile requires first_party_reason'
      );
    }
    expect(refusal({ ...webFrontEnd, first_party_reason: '   ' })).not.toEqual(
      []
    );
    expect(
      refusal({ ...webFrontEnd, first_party_reason: 'x'.repeat(1001) })
    ).not.toEqual([]);
    expect(
      manifestSchema.safeParse({
        realm: 'master',
        clients: [{ ...webFrontEnd, first_party_reason: 'x'.repeat(1000) }],
      }).success
    ).toBe(true);
  });

  it('refuses a reason or a policy without the profile it belongs to', () => {
    expect(
      refusal(without(webFrontEnd, 'first_party_profile')).join('\n')
    ).toContain(
      'first_party_reason applies only together with first_party_profile'
    );
    expect(
      refusal({ ...webFrontEnd, first_party_policy: {} }).join('\n')
    ).toContain(
      'first_party_policy applies only to first_party_profile=native_backend'
    );
  });

  it('refuses a native profile without the backend keys', () => {
    const messages = refusal(without(nativeBackend, 'jwks')).join('\n');
    expect(messages).toContain(
      'first_party_profile=native_backend requires the backend'
    );
  });

  it('refuses a native profile without a browser-leg redirect URI', () => {
    for (const redirectUris of [
      undefined,
      [],
      ['http://notes.example.com/callback'],
      ['http://localhost:8080/callback'],
      ['notes:/callback'],
    ]) {
      const client =
        redirectUris === undefined
          ? without(nativeBackend, 'redirect_uris')
          : { ...nativeBackend, redirect_uris: redirectUris };
      expect(
        refusal(client).join('\n'),
        JSON.stringify(redirectUris)
      ).toContain('requires at least one redirect URI for the browser leg');
    }
    for (const redirectUri of [
      'https://notes.example.com/app/callback',
      'com.example.notes:/callback',
      'http://127.0.0.1/callback',
      'http://[::1]:8080/callback',
    ]) {
      expect(
        manifestSchema.safeParse({
          realm: 'master',
          clients: [
            {
              ...nativeBackend,
              redirect_uris: ['http://localhost:8080/callback', redirectUri],
            },
          ],
        }).success,
        redirectUri
      ).toBe(true);
    }
  });

  it('refuses a native profile without the authorization_code grant', () => {
    expect(
      refusal({ ...nativeBackend, grant_types: ['refresh_token'] }).join('\n')
    ).toContain(
      'first_party_profile=native_backend requires the authorization_code grant'
    );
  });

  it('refuses a profile on a client that does not use private_key_jwt, or on an agent', () => {
    for (const method of [
      'client_secret_basic',
      'client_secret_post',
      'none',
    ]) {
      expect(
        refusal({ ...webFrontEnd, token_endpoint_auth_method: method }).join(
          '\n'
        ),
        method
      ).toContain(
        'first_party_profile requires token_endpoint_auth_method=private_key_jwt'
      );
    }
    expect(
      refusal(without(webFrontEnd, 'token_endpoint_auth_method')).join('\n')
    ).toContain(
      'first_party_profile requires token_endpoint_auth_method=private_key_jwt'
    );
    expect(refusal({ ...webFrontEnd, is_agent: true }).join('\n')).toContain(
      'first_party_profile cannot be set on an agent'
    );
  });

  it('refuses an unknown profile and a policy that does not parse', () => {
    expect(
      refusal({ ...nativeBackend, first_party_profile: 'native_attested' })
    ).not.toEqual([]);
    for (const policy of [
      { flows: [] },
      { flows: ['login', 'login'] },
      { flows: ['signup'] },
      { dpop: true },
      'login',
    ]) {
      expect(
        refusal({ ...nativeBackend, first_party_policy: policy }),
        JSON.stringify(policy)
      ).not.toEqual([]);
    }
  });
});

describe('parseManifest: the system client id', () => {
  const SECTION = {
    redirect_uris: ['https://portal.example.com/callback'],
    jwks: {
      keys: [
        {
          kty: 'OKP',
          crv: 'Ed25519',
          x: '11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo',
        },
      ],
    },
  };

  it("takes SYSTEM_CLIENT_ID for a section that names no client_id, as the auth server's id", () => {
    const parsed = parseManifest(
      { realm: 'master', system_client: SECTION },
      { SYSTEM_CLIENT_ID: ' portal ' }
    );
    expect(parsed.system_client?.client_id).toBe('portal');
  });

  it('keeps a client_id the section names, and falls back to system without SYSTEM_CLIENT_ID', () => {
    expect(
      parseManifest(
        { realm: 'master', system_client: { ...SECTION, client_id: 'named' } },
        { SYSTEM_CLIENT_ID: 'portal' }
      ).system_client?.client_id
    ).toBe('named');
    for (const env of [{}, { SYSTEM_CLIENT_ID: '  ' }]) {
      expect(
        parseManifest({ realm: 'master', system_client: SECTION }, env)
          .system_client?.client_id
      ).toBe('system');
    }
  });

  it('refuses a clients entry that names the id SYSTEM_CLIENT_ID gave the section', () => {
    expect(() =>
      parseManifest(
        {
          realm: 'master',
          system_client: SECTION,
          clients: [
            {
              client_id: 'portal',
              name: 'Portal',
              grant_types: ['client_credentials'],
              token_endpoint_auth_method: 'client_secret_basic',
            },
          ],
        },
        { SYSTEM_CLIENT_ID: 'portal' }
      )
    ).toThrow(/listed twice/);
  });
});

describe('hosted flows (#640, ADR-017 Decision 8)', () => {
  const webClient = {
    client_id: 'notes-web',
    name: 'Notes',
    grant_types: ['authorization_code', 'refresh_token'],
    redirect_uris: ['https://notes.example.com/callback'],
  };

  function parse(client: Record<string, unknown>) {
    return manifestSchema.safeParse({ realm: 'master', clients: [client] });
  }

  it('accepts the register flow on an authorization-code client, with no profile', () => {
    const parsed = parse({ ...webClient, hosted_flows: ['register'] });
    expect(parsed.success).toBe(true);
    const client = parsed.data?.clients?.[0];
    expect(client && hostedFlowsColumnOf(client)).toEqual(['register']);
  });

  it('writes NULL for no list and for an empty one', () => {
    for (const client of [webClient, { ...webClient, hosted_flows: [] }]) {
      const parsed = parse(client);
      expect(parsed.success).toBe(true);
      const spec = parsed.data?.clients?.[0];
      expect(spec && hostedFlowsColumnOf(spec)).toBeNull();
    }
  });

  it('refuses an unknown flow, a repeat, and a client without the authorization_code grant', () => {
    expect(parse({ ...webClient, hosted_flows: ['login'] }).success).toBe(
      false
    );
    expect(
      parse({ ...webClient, hosted_flows: ['register', 'register'] }).success
    ).toBe(false);
    const machine = parse({
      ...webClient,
      grant_types: ['client_credentials'],
      redirect_uris: undefined,
      hosted_flows: ['register'],
    });
    expect(machine.success).toBe(false);
    expect(
      machine.error?.issues.map((issue) => issue.message).join('\n')
    ).toContain('hosted_flows requires the authorization_code grant');
  });
});

describe('the registration challenge (#643, ADR-017 Decision 7)', () => {
  const webClient = {
    client_id: 'notes-web',
    name: 'Notes',
    grant_types: ['authorization_code', 'refresh_token'],
    redirect_uris: ['https://notes.example.com/callback'],
    hosted_flows: ['register'],
  };

  function parse(client: Record<string, unknown>) {
    return manifestSchema.safeParse({ realm: 'master', clients: [client] });
  }

  it('writes true for a client that requires it, and NULL otherwise', () => {
    const cases: [Record<string, unknown>, true | null][] = [
      [{ ...webClient, registration_challenge: true }, true],
      [{ ...webClient, registration_challenge: false }, null],
      [webClient, null],
    ];
    for (const [client, column] of cases) {
      const parsed = parse(client);
      expect(parsed.success).toBe(true);
      const spec = parsed.data?.clients?.[0];
      expect(spec && registrationChallengeColumnOf(spec)).toBe(column);
    }
  });

  it('refuses anything but a boolean', () => {
    expect(parse({ ...webClient, registration_challenge: 'yes' }).success).toBe(
      false
    );
  });
});

describe('the management API allowlist (#656, ADR-017 Decision 12)', () => {
  const cliClient = {
    client_id: 'qauth-cli',
    name: 'QAuth CLI',
    grant_types: ['authorization_code'],
    token_endpoint_auth_method: 'none',
    redirect_uris: ['http://127.0.0.1/callback'],
    scopes: ['openid', 'qauth:developer:read', 'qauth:developer:write'],
    audience: ['urn:qauth:aud:developer:v1-rc.1'],
    management_api_access: true,
  };

  function parse(client: Record<string, unknown>) {
    return manifestSchema.safeParse({ realm: 'master', clients: [client] });
  }

  function messages(client: Record<string, unknown>): string {
    const parsed = parse(client);
    expect(parsed.success).toBe(false);
    return parsed.error?.issues.map((issue) => issue.message).join('\n') ?? '';
  }

  it('takes a public CLI client with the code flow, a loopback redirect and the developer audience', () => {
    const parsed = parse(cliClient);
    expect(parsed.success, JSON.stringify(parsed.error?.issues)).toBe(true);
    expect(parsed.data?.clients?.[0]?.management_api_access).toBe(true);
    // Left out or false: not listed.
    expect(parse({ ...cliClient, management_api_access: false }).success).toBe(
      true
    );
    const { management_api_access: _listed, ...unlisted } = cliClient;
    expect(
      parse(unlisted).data?.clients?.[0]?.management_api_access
    ).toBeUndefined();
  });

  it('refuses anything but a boolean', () => {
    expect(parse({ ...cliClient, management_api_access: 'yes' }).success).toBe(
      false
    );
    expect(parse({ ...cliClient, management_api_access: 1 }).success).toBe(
      false
    );
  });

  it('requires the authorization_code grant', () => {
    expect(
      messages({
        ...cliClient,
        grant_types: ['client_credentials'],
        token_endpoint_auth_method: 'client_secret_basic',
        redirect_uris: undefined,
      })
    ).toContain('management_api_access requires the authorization_code grant');
  });

  it("requires the client to list the developer API's audience", () => {
    expect(messages({ ...cliClient, audience: undefined })).toContain(
      "management_api_access requires audience to list the developer API's audience"
    );
    expect(
      messages({ ...cliClient, audience: ['https://mcp.example.com/mcp'] })
    ).toContain('urn:qauth:aud:developer:v1-rc.1');
    // Without the flag, the same client needs no audience.
    expect(
      parse({ ...cliClient, audience: undefined, management_api_access: false })
        .success
    ).toBe(true);
  });

  it('refuses it on an agent', () => {
    expect(messages({ ...cliClient, is_agent: true })).toContain(
      'management_api_access cannot be set on an agent'
    );
  });

  it('refuses it on a first-party client: ADR-017 question 8 keeps the ordinary consent rules', () => {
    expect(
      messages({
        ...cliClient,
        token_endpoint_auth_method: 'private_key_jwt',
        jwks_uri: 'https://cli.example.com/jwks.json',
        first_party_profile: 'web_redirect',
        first_party_reason: 'Our own CLI.',
      })
    ).toContain('management_api_access cannot be set on a first-party client');
  });

  it('allows only the grants a sign-in at the browser gives', () => {
    expect(
      parse({
        ...cliClient,
        grant_types: ['authorization_code', 'refresh_token'],
      }).success
    ).toBe(true);
    expect(
      messages({
        ...cliClient,
        grant_types: [
          'authorization_code',
          'urn:ietf:params:oauth:grant-type:jwt-bearer',
        ],
      })
    ).toContain(
      'management_api_access allows only the authorization_code and refresh_token grants'
    );
    // Without the flag, the same client may hold it.
    expect(
      parse({
        ...cliClient,
        grant_types: [
          'authorization_code',
          'urn:ietf:params:oauth:grant-type:jwt-bearer',
        ],
        management_api_access: false,
      }).success
    ).toBe(true);
  });
});

describe('resources (#1087)', () => {
  const resource = {
    resource: 'https://mcp.example.com/mcp',
    scopes: [
      {
        scope: 'files:read',
        text: { en: 'Read your files', tr: 'Dosyalarınızı okusun' },
      },
      {
        scope: 'files:write',
        text: { en: 'Change your files' },
        sensitive: true,
      },
    ],
    clients: 'any_client',
  };

  it('accepts a manifest that registers only resources', () => {
    const manifest = { realm: 'master', resources: [resource] };
    expect(manifestSchema.parse(manifest)).toEqual(manifest);
  });

  it('accepts a resource open to a list of clients', () => {
    const listed = {
      ...resource,
      clients: ['app', 'https://agent.example/client.json'],
    };
    expect(
      manifestSchema.safeParse({ realm: 'master', resources: [listed] }).success
    ).toBe(true);
  });

  it('still refuses a manifest that lists nothing', () => {
    expect(
      manifestSchema.safeParse({ realm: 'master', resources: [] }).success
    ).toBe(false);
  });

  it.each([
    ['a relative resource indicator', { ...resource, resource: '/mcp' }],
    ['a fragment', { ...resource, resource: 'https://mcp.example.com/mcp#x' }],
    ['a QAuth API audience', { ...resource, resource: 'urn:qauth:aud:admin' }],
    ['no scope', { ...resource, scopes: [] }],
    [
      'a scope of QAuth’s own',
      { ...resource, scopes: [{ scope: 'openid', text: { en: 'x' } }] },
    ],
    [
      'an agent mode',
      { ...resource, scopes: [{ scope: 'agent:exec', text: { en: 'x' } }] },
    ],
    [
      'a text without English',
      { ...resource, scopes: [{ scope: 'a', text: { tr: 'x' } }] },
    ],
    [
      'markup in a text',
      { ...resource, scopes: [{ scope: 'a', text: { en: '<b>x</b>' } }] },
    ],
    [
      'a scope listed twice',
      {
        ...resource,
        scopes: [
          { scope: 'a', text: { en: 'x' } },
          { scope: 'a', text: { en: 'y' } },
        ],
      },
    ],
    ['an empty client list', { ...resource, clients: [] }],
    ['a client listed twice', { ...resource, clients: ['app', 'app'] }],
    ['an unknown member', { ...resource, audience: ['x'] }],
  ])('refuses %s', (_name, entry) => {
    expect(
      manifestSchema.safeParse({ realm: 'master', resources: [entry] }).success
    ).toBe(false);
  });

  it('refuses a resource listed twice', () => {
    const result = manifestSchema.safeParse({
      realm: 'master',
      resources: [resource, resource],
    });
    expect(result.success).toBe(false);
    expect(result.error?.issues.map((issue) => issue.message)).toContain(
      '"https://mcp.example.com/mcp" is listed twice in resources'
    );
  });
});
