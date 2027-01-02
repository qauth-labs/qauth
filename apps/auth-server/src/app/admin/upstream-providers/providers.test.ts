import type {
  RealmAuthMethodPlugin,
  RealmUpstreamProvider,
} from '@qauth-labs/fastify-plugin-db';
import { EgressError } from '@qauth-labs/fastify-plugin-egress';
import { upstreamClientSecretDestination } from '@qauth-labs/fastify-plugin-federation';
import { NotFoundError } from '@qauth-labs/shared-errors';
import type { FastifyRequest } from 'fastify';
import { describe, expect, it, vi } from 'vitest';

import { OTHER_FORMATS, rgbaPng } from '../../../testing/png-fixtures';
import { DISPLAY_LIMITS } from '../../approvals/display-text';
import { OPERATION_REGISTRY } from '../../helpers/admin-operations';
import { RESERVED_OPERATIONS } from '../../helpers/admin-operations-reserved';
import {
  BUILT_IN_ROLES,
  effectivePermissions,
} from '../../helpers/admin-roles';
import type { AdminRateLimitCheck } from '../pipeline';
import { PROVIDER_ICON_MAX_DIMENSION, reencodedIcon } from './provider-icon';
import {
  assertProviderAddresses,
  assertProviderCanBeEnabled,
  findProvider,
  listProviders,
  UPSTREAM_PROVIDER_OPERATION_IDS,
} from './provider-operations';
import {
  type AdminUpstreamProvider,
  type AdminUpstreamProviderDetail,
  adminUpstreamProviderDetailSchema,
  genericProviderOf,
  pluginProviderOf,
  providerOrderVersion,
} from './provider-representation';
import {
  applyProviderPatch,
  assertProviderOrder,
  assertProviderUpdate,
  createdSettingsOf,
  providerCreateBodySchema,
  providerPatchBodySchema,
} from './provider-settings';

/**
 * The upstream provider operations of the admin API (#714), without a
 * listener: their classification and permissions, what the API shows of a
 * provider and never shows of its client secret, the bodies it takes, what a
 * change of its trust and of where its secret goes asks for, what an
 * approver is shown, and the routes in the admin document. The routes behind
 * the pipeline, their approvals, writes and links are exercised against real
 * containers in `admin-upstream-providers.integration.test.ts`.
 */

const REALM = '018f2d6e-8a8b-7c3d-9e0f-1a2b3c4d5e6f';
const REALM_ROW = {
  id: REALM,
  name: 'acme',
  issuer: 'https://auth.example.com',
};
const TYPE = 'oidc_corp';
const READ = 'upstreamProviders.read';
const SECURITY = 'upstreamProviders.security';
/** A sealed value of the right form, and the text no answer may hold. */
const SEALED = {
  sealed: 'v1.kid-9.aXZhaXZhaXZhaXZh.c2VhbGVkLWZvci10aGUtb3BlcmF0aW9u',
};
const CIPHERTEXT = 'v1.kid-1.aXZhaXZhaXZhaXZh.Y2lwaGVydGV4dGNpcGhlcnRleHQ';

const BY_HAND = {
  authorization: 'https://idp.example/authorize',
  token: 'https://idp.example/token',
  jwks: 'https://idp.example/keys',
};
/** The same, as the library stores them. */
const STORED_BY_HAND = { ...BY_HAND, issParameterSupported: false };

/** The config a generic provider's row stores, with a client secret. */
const config = (changes: Record<string, unknown> = {}) => {
  const settings = {
    issuer: 'https://idp.example',
    clientId: 'qauth',
    scopes: ['openid', 'email', 'profile'],
    responseMode: 'query',
    idTokenSigningAlgorithms: ['RS256'],
    fetchUserinfo: false,
    ...changes,
  };
  return {
    ...settings,
    clientAuthentication: changes['clientAuthentication'] ?? {
      method: 'client_secret_basic',
      clientSecretSealed: CIPHERTEXT,
      clientSecretDestination: upstreamClientSecretDestination(
        settings as never
      ),
    },
  };
};

const row = (
  changes: Partial<RealmUpstreamProvider> = {}
): RealmUpstreamProvider =>
  ({
    id: '018f2d6e-8a8b-7c3d-9e0f-1a2b3c4d5e71',
    realmId: REALM,
    type: TYPE,
    displayName: 'Corp',
    displayOrder: 0,
    hidden: false,
    enabled: true,
    marksVerified: true,
    iconName: null,
    iconSha256: null,
    config: config(),
    version: 4,
    createdAt: Date.UTC(2026, 11, 1),
    updatedAt: Date.UTC(2026, 11, 2),
    ...changes,
  }) as RealmUpstreamProvider;

const PLUGIN = {
  id: 'corp-sso',
  type: 'corp_sso',
  package: '@example/qauth-plugin-corp-sso',
  displayName: 'Corp SSO',
  kind: 'auth-method',
} as never as Parameters<typeof pluginProviderOf>[1] & { package: string };

const pluginRow = (
  changes: Partial<RealmAuthMethodPlugin> = {}
): RealmAuthMethodPlugin =>
  ({
    realmId: REALM,
    pluginId: PLUGIN.id,
    pluginPackage: PLUGIN.package,
    pluginType: PLUGIN.type,
    enabled: false,
    config: { privateMember: 'a-plugin-config-value' },
    secrets: {},
    displayName: null,
    displayOrder: 5,
    hidden: false,
    marksVerified: true,
    iconName: null,
    iconSha256: null,
    version: 2,
    createdAt: Date.UTC(2026, 11, 1),
    updatedAt: Date.UTC(2026, 11, 2),
    ...changes,
  }) as RealmAuthMethodPlugin;

/** The stored provider with `links` accounts linked to it. */
const detail = (
  changes: Partial<RealmUpstreamProvider> = {},
  linkedCredentials = 0
): AdminUpstreamProviderDetail => ({
  ...genericProviderOf(REALM_ROW, row(changes)),
  linkedCredentials,
});

const operation = (id: string) => {
  const found = OPERATION_REGISTRY.get(id);
  if (found === undefined) throw new Error(`${id} is not registered`);
  return found;
};

const createBody = (changes: Record<string, unknown> = {}) => ({
  alias: 'corp',
  displayName: 'Corp',
  oidc: {
    issuer: 'https://idp.example',
    client_id: 'qauth',
    token_endpoint_auth_method: 'client_secret_basic',
  },
  clientSecret: SEALED,
  ...changes,
});

/** The pointers a body schema refuses, joined as the API names them. */
function refusedBy(
  schema: {
    safeParse(value: unknown): {
      success: boolean;
      error?: { issues: unknown[] };
    };
  },
  body: unknown
): string[] {
  const parsed = schema.safeParse(body);
  return (parsed.error?.issues ?? []).map(
    (issue) =>
      `/${(issue as { path: PropertyKey[] }).path.map(String).join('/')}`
  );
}

const pointers = (problems: readonly { pointer: string }[]) =>
  problems.map(({ pointer }) => pointer);

/** The patch as the route parses it. */
const patchOf = (body: Record<string, unknown>) =>
  providerPatchBodySchema.parse(body);

interface ServerOptions {
  readonly rows?: RealmUpstreamProvider[];
  readonly pluginState?: RealmAuthMethodPlugin;
  readonly links?: number;
  readonly validateDestination?: (url: string) => Promise<unknown>;
}

function server({
  rows = [row()],
  pluginState,
  links = 0,
  validateDestination,
}: ServerOptions) {
  const validate = vi.fn(validateDestination ?? (async () => ({})));
  return {
    validate,
    value: {
      authMethodPluginDescriptions: { installed: [PLUGIN] },
      egress: { validateDestination: validate },
      repositories: {
        realmUpstreamProviders: {
          listByRealm: vi.fn(async () => rows),
          find: vi.fn(async (_realmId: string, type: string) =>
            rows.find((entry) => entry.type === type)
          ),
          countLinks: vi.fn(async () => links),
        },
        realmAuthMethodPlugins: {
          listByRealm: vi.fn(async () =>
            pluginState === undefined ? [] : [pluginState]
          ),
          find: vi.fn(async () => pluginState),
        },
      },
    },
  };
}

function pipelineRequest(options: ServerOptions = {}) {
  const made = server(options);
  const request = {
    adminPipeline: { authority: { targetRealm: REALM_ROW }, transaction: 'tx' },
    server: made.value,
  } as unknown as FastifyRequest;
  return { request, validate: made.validate };
}

const input = (body: unknown, provider = TYPE) => ({
  method: 'PATCH',
  params: { realmId: REALM, provider },
  query: {},
  body,
});

const refusal = (reason: 'address' | 'network') =>
  new EgressError({
    reason,
    outcome: reason === 'network' ? 'failed' : 'blocked',
    purpose: 'upstream-discovery',
    host: 'idp.internal',
    message: `refused: ${reason}`,
  });

describe('the upstream provider operations in the registry (#714)', () => {
  it('reads with its read permission, and writes as security operations with credential-path', () => {
    expect(
      Object.values(UPSTREAM_PROVIDER_OPERATION_IDS).map((id) => {
        const entry = operation(id);
        return [
          id,
          entry.class,
          entry.effects,
          entry.permissions,
          entry.classify,
        ];
      })
    ).toEqual(
      Object.values(UPSTREAM_PROVIDER_OPERATION_IDS).map((id) =>
        /\.(list|get|test)$/.test(id)
          ? [id, 'read', [], [READ], undefined]
          : [id, 'security', ['credential-path'], [SECURITY], undefined]
      )
    );
    for (const id of ['create', 'update', 'disable', 'delete']) {
      expect(
        RESERVED_OPERATIONS.find(
          (entry) => entry.id === `upstreamProviders.${id}`
        )
      ).toMatchObject({ effects: ['credential-path'] });
    }
  });

  it('is written with qauth:admin:security alone, never with qauth:admin:write', () => {
    for (const held of [
      BUILT_IN_ROLES['security-admin'].permissionIds,
      [READ, SECURITY],
    ]) {
      expect([
        ...effectivePermissions(held, [
          'qauth:admin:read',
          'qauth:admin:write',
        ]),
      ]).not.toContain(SECURITY);
      expect([
        ...effectivePermissions(held, ['qauth:admin:security']),
      ]).toContain(SECURITY);
    }
    expect(BUILT_IN_ROLES.editor.permissionIds).not.toContain(SECURITY);
    expect(BUILT_IN_ROLES.viewer.permissionIds).toContain(READ);
  });
});

describe('what the admin API shows of a provider (#714)', () => {
  it('shows a generic provider whole, with its redirect URI and never its client secret', () => {
    const shown = detail({ iconName: 'briefcase' }, 3);
    expect(adminUpstreamProviderDetailSchema.parse(shown)).toEqual(shown);
    expect(shown).toMatchObject({
      provider: TYPE,
      kind: 'oidc',
      alias: 'corp',
      plugin: null,
      linkedCredentials: 3,
      redirectUri: 'https://auth.example.com/upstream/oidc_corp/callback',
      oidc: {
        issuer: 'https://idp.example',
        token_endpoint_auth_method: 'client_secret_basic',
        clientSecretSet: true,
        endpoints: null,
        scopes: ['openid', 'email', 'profile'],
      },
    });
    expect(JSON.stringify(shown)).not.toContain(CIPHERTEXT);
    expect(JSON.stringify(shown)).not.toContain('v1.kid-1');
  });

  it('says that no client secret is stored', () => {
    const shown = genericProviderOf(
      REALM_ROW,
      row({
        config: config({
          clientAuthentication: { method: 'client_secret_post' },
        }),
      })
    );
    expect(shown.oidc?.clientSecretSet).toBe(false);
  });

  it('shows settings it cannot read as none, and no redirect URI without an issuer', () => {
    const shown = genericProviderOf(
      { issuer: null },
      row({ config: { issuer: 'http://not-https.example' } })
    );
    expect(shown.oidc).toBeNull();
    expect(shown.redirectUri).toBeNull();
  });

  it('shows a plugin by its own name until an admin sets one, and nothing of its config', () => {
    const shown = pluginProviderOf(REALM_ROW, PLUGIN, pluginRow());
    expect(shown).toMatchObject({
      provider: 'corp_sso',
      kind: 'plugin',
      alias: null,
      plugin: 'corp-sso',
      displayName: 'Corp SSO',
      oidc: null,
      redirectUri: null,
    });
    expect(JSON.stringify(shown)).not.toContain('a-plugin-config-value');
    expect(
      pluginProviderOf(REALM_ROW, PLUGIN, pluginRow({ displayName: 'Staff' }))
        .displayName
    ).toBe('Staff');
    // A preset runs on the server's own client, so its callback is known.
    expect(
      pluginProviderOf(
        REALM_ROW,
        { ...PLUGIN, kind: 'upstream-oidc-preset' },
        pluginRow()
      ).redirectUri
    ).toBe('https://auth.example.com/upstream/corp_sso/callback');
  });
});

describe('the providers of a realm (#714)', () => {
  it('lists generic providers and configured plugins in one order, the generic ones first within a place', async () => {
    const listed = await listProviders(
      server({
        rows: [
          row({ type: 'oidc_b', displayOrder: 5 }),
          row({ type: 'oidc_a', displayOrder: 9 }),
          row({ type: 'oidc_c', displayOrder: 1 }),
        ],
        pluginState: pluginRow({ displayOrder: 5 }),
      }).value as never,
      REALM_ROW
    );
    expect(listed.map(({ shown }) => shown.provider)).toEqual([
      'oidc_c',
      'oidc_b',
      'corp_sso',
      'oidc_a',
    ]);
  });

  it('leaves out a plugin the realm has not configured, and a state another package wrote', async () => {
    for (const pluginState of [
      undefined,
      pluginRow({ pluginPackage: '@example/another' }),
    ]) {
      const made = server({ rows: [], pluginState }).value as never;
      await expect(listProviders(made, REALM_ROW)).resolves.toEqual([]);
      await expect(
        findProvider(made, REALM_ROW, 'corp_sso')
      ).rejects.toBeInstanceOf(NotFoundError);
    }
  });

  it('is 404 for a type the realm does not have', async () => {
    const made = server({}).value as never;
    for (const type of ['oidc_other', 'password', 'corp_sso']) {
      await expect(findProvider(made, REALM_ROW, type)).rejects.toBeInstanceOf(
        NotFoundError
      );
    }
  });
});

describe('the body of a provider creation (#714)', () => {
  it('takes a provider with its defaults: on, listed, verified', () => {
    expect(providerCreateBodySchema.parse(createBody())).toMatchObject({
      enabled: true,
      hidden: false,
      marksVerified: true,
    });
    expect(
      createdSettingsOf(providerCreateBodySchema.parse(createBody()))
    ).toMatchObject({
      issuer: 'https://idp.example',
      scopes: ['openid', 'email', 'profile'],
      responseMode: 'query',
    });
  });

  it('names each setting the library refuses by its place in the body', () => {
    const oidc = createBody().oidc;
    const cases: [unknown, string][] = [
      [{ ...oidc, issuer: 'http://idp.example' }, '/oidc/issuer'],
      [{ ...oidc, issuer: 'https://idp.example/?tenant=1' }, '/oidc/issuer'],
      [{ ...oidc, scopes: ['email'] }, '/oidc/scopes'],
      [
        { ...oidc, token_endpoint_auth_signing_alg: 'ES256' },
        '/oidc/token_endpoint_auth_signing_alg',
      ],
      [
        { ...oidc, endpoints: { ...BY_HAND, token: 'ftp://idp.example' } },
        '/oidc/endpoints/token',
      ],
      [
        { ...oidc, endpoints: { token: BY_HAND.token } },
        '/oidc/endpoints/authorization',
      ],
      [
        { ...oidc, token_endpoint_auth_method: 'none' },
        '/oidc/token_endpoint_auth_method',
      ],
    ];
    for (const [settings, pointer] of cases) {
      expect(
        refusedBy(providerCreateBodySchema, createBody({ oidc: settings }))
      ).toContain(pointer);
    }
  });

  it('needs a client secret for a method that sends one, and refuses it for private_key_jwt', () => {
    const without = { ...createBody(), clientSecret: undefined };
    expect(refusedBy(providerCreateBodySchema, without)).toEqual([
      '/clientSecret',
    ]);
    const assertion = {
      ...createBody().oidc,
      token_endpoint_auth_method: 'private_key_jwt',
    };
    expect(
      refusedBy(providerCreateBodySchema, createBody({ oidc: assertion }))
    ).toEqual(['/clientSecret']);
    expect(
      refusedBy(providerCreateBodySchema, { ...without, oidc: assertion })
    ).toEqual([]);
  });

  it('takes no client secret but a sealed one', () => {
    for (const clientSecret of [
      'plain',
      { value: 'plain' },
      { sealed: 'plain' },
    ]) {
      expect(
        refusedBy(providerCreateBodySchema, createBody({ clientSecret }))[0]
      ).toMatch(/^\/clientSecret/);
    }
  });

  it('refuses an alias that is no routing id, and a name the page cannot show', () => {
    for (const alias of ['', 'Corp', 'corp-sso', '_corp', 'a'.repeat(59)]) {
      expect(
        refusedBy(providerCreateBodySchema, createBody({ alias })),
        alias
      ).toContain('/alias');
    }
    for (const displayName of [
      '',
      ' Corp',
      'Co\nrp',
      'Co\u202erp',
      'x'.repeat(65),
    ]) {
      expect(
        refusedBy(providerCreateBodySchema, createBody({ displayName }))
      ).toContain('/displayName');
    }
  });
});

describe('the icon of a provider (#714)', () => {
  const image = (bytes: Buffer) => ({ image: bytes.toString('base64') });

  it('takes a built-in icon by name, and a PNG it re-encodes', () => {
    for (const icon of [
      { builtin: 'briefcase' },
      image(rgbaPng(32, 32)),
      null,
    ]) {
      expect(refusedBy(providerCreateBodySchema, createBody({ icon }))).toEqual(
        []
      );
      expect(refusedBy(providerPatchBodySchema, { icon })).toEqual([]);
    }
    const upload = rgbaPng(32, 32).toString('base64');
    expect(reencodedIcon(upload)).toEqual(reencodedIcon(upload));
  });

  it('refuses every other type of file, on a creation and a change alike', () => {
    for (const [type, bytes] of Object.entries(OTHER_FORMATS)) {
      for (const [schema, body] of [
        [providerCreateBodySchema, createBody({ icon: image(bytes) })],
        [providerPatchBodySchema, { icon: image(bytes) }],
      ] as const) {
        expect(refusedBy(schema, body)[0], type).toMatch(/^\/icon/);
      }
    }
  });

  it('refuses an unknown name, both members at once, and a picture too large', () => {
    const large = rgbaPng(PROVIDER_ICON_MAX_DIMENSION + 1, 1);
    for (const icon of [
      { builtin: 'no-such-icon' },
      { builtin: 'briefcase', ...image(rgbaPng(8, 8)) },
      image(large),
      { url: 'https://cdn.example/icon.png' },
    ]) {
      expect(refusedBy(providerPatchBodySchema, { icon })[0]).toMatch(
        /^\/icon/
      );
    }
  });
});

describe('a change of what a provider trusts (#714)', () => {
  /** Each change of the trust, with the state it starts from. */
  const changes: [
    string,
    Partial<RealmUpstreamProvider>,
    Record<string, unknown>,
  ][] = [
    ['the issuer', {}, { issuer: 'https://other.example' }],
    ['discovery to endpoints by hand', {}, { endpoints: BY_HAND }],
    [
      'endpoints by hand to discovery',
      { config: config({ endpoints: STORED_BY_HAND }) },
      { endpoints: null },
    ],
    [
      'the key set by hand',
      { config: config({ endpoints: STORED_BY_HAND }) },
      { endpoints: { jwks: 'https://other.example/keys' } },
    ],
    [
      'the token endpoint by hand',
      { config: config({ endpoints: STORED_BY_HAND }) },
      { endpoints: { token: 'https://other.example/token' } },
    ],
  ];

  it.each(changes)(
    'refuses a change of %s while accounts are linked, unless it unlinks them',
    (_what, stored, oidc) => {
      const state = detail(stored, 2);
      const refused = applyProviderPatch(
        state,
        patchOf({ oidc, clientSecret: SEALED })
      );
      expect(pointers(refused.problems)).toEqual(['/unlinkCredentials']);
      expect(refused.problems[0]?.message).toContain('2 accounts');

      const allowed = applyProviderPatch(
        state,
        patchOf({ oidc, clientSecret: SEALED, unlinkCredentials: true })
      );
      expect(allowed.problems).toEqual([]);
      expect(allowed.update.trustChanges).toBe(true);

      // With nobody linked there is nobody to unlink.
      const free = applyProviderPatch(
        detail(stored),
        patchOf({ oidc, clientSecret: SEALED })
      );
      expect(free.problems).toEqual([]);
    }
  );

  it('leaves the links with any other change, and refuses to unlink with one', () => {
    const state = detail({ config: config({ endpoints: STORED_BY_HAND }) }, 2);
    for (const oidc of [
      { client_id: 'qauth-2' },
      { scopes: ['openid'] },
      { endpoints: { authorization: 'https://idp.example/login' } },
      { endpoints: { userinfo: 'https://idp.example/me' } },
      { issuer: 'https://idp.example' },
    ]) {
      const { update, problems } = applyProviderPatch(state, patchOf({ oidc }));
      expect(problems).toEqual([]);
      expect(update.trustChanges).toBe(false);
      expect(
        pointers(
          applyProviderPatch(state, patchOf({ oidc, unlinkCredentials: true }))
            .problems
        )
      ).toEqual(['/unlinkCredentials']);
    }
    expect(
      refusedBy(providerPatchBodySchema, { unlinkCredentials: false })
    ).toEqual(['/unlinkCredentials']);
  });

  it('counts settings nobody can read as another trust', () => {
    const state = detail({ config: { issuer: 1 } }, 1);
    const oidc = createBody().oidc;
    expect(
      pointers(
        applyProviderPatch(state, patchOf({ oidc, clientSecret: SEALED }))
          .problems
      )
    ).toEqual(['/unlinkCredentials']);
  });
});

describe('the client secret of a changed provider (#714)', () => {
  const byHand = { config: config({ endpoints: STORED_BY_HAND }) };

  it.each([
    ['the issuer', {}, { issuer: 'https://other.example' }],
    [
      'the token endpoint by hand',
      byHand,
      { endpoints: { token: 'https://other.example/t' } },
    ],
    ['discovery to a token endpoint by hand', {}, { endpoints: BY_HAND }],
  ])('is needed again with a change of %s', (_what, stored, oidc) => {
    const { problems } = applyProviderPatch(detail(stored), patchOf({ oidc }));
    expect(pointers(problems)).toEqual(['/clientSecret']);
    expect(problems[0]?.message).toContain('never sent to this one');
  });

  it('stays with a change of anything else', () => {
    for (const oidc of [
      { client_id: 'qauth-2' },
      { endpoints: { jwks: 'https://idp.example/other-keys' } },
      { token_endpoint_auth_method: 'client_secret_post' },
    ]) {
      const { update, problems } = applyProviderPatch(
        detail(byHand),
        patchOf({ oidc })
      );
      expect(problems).toEqual([]);
      expect(update.oidc?.clientSecretSet).toBe(true);
      expect(update.sealedSecret).toBeUndefined();
    }
  });

  it('goes with a change to private_key_jwt, and is needed on the way back', () => {
    const assertion = applyProviderPatch(
      detail(),
      patchOf({ oidc: { token_endpoint_auth_method: 'private_key_jwt' } })
    );
    expect(assertion.problems).toEqual([]);
    expect(assertion.update.oidc).toMatchObject({
      clientSecretSet: false,
      token_endpoint_auth_signing_alg: 'RS256',
    });

    const state = detail({
      config: config({
        clientAuthentication: {
          method: 'private_key_jwt',
          signingAlgorithm: 'ES256',
        },
      }),
    });
    expect(
      pointers(
        applyProviderPatch(state, patchOf({ clientSecret: SEALED })).problems
      )
    ).toEqual(['/clientSecret']);
    const back = { token_endpoint_auth_method: 'client_secret_basic' };
    expect(
      pointers(applyProviderPatch(state, patchOf({ oidc: back })).problems)
    ).toEqual(['/clientSecret']);
    expect(
      applyProviderPatch(state, patchOf({ oidc: back, clientSecret: SEALED }))
        .problems
    ).toEqual([]);
  });

  it('is set alone, leaving every other setting', () => {
    const { update, problems } = applyProviderPatch(
      detail({}, 5),
      patchOf({ clientSecret: SEALED })
    );
    expect(problems).toEqual([]);
    expect(update).toMatchObject({
      trustChanges: false,
      sealedSecret: SEALED.sealed,
    });
    expect(update.oidc).toEqual(detail().oidc);
  });
});

describe('the display settings of a changed provider (#714)', () => {
  it('replaces what the patch names and keeps the rest', () => {
    const { update } = applyProviderPatch(
      detail({ displayOrder: 3 }),
      patchOf({ hidden: true, displayName: 'Staff' })
    );
    expect(update).toMatchObject({
      displayName: 'Staff',
      hidden: true,
      order: 3,
      marksVerified: true,
      icon: undefined,
      settings: undefined,
      trustChanges: false,
    });
  });

  it("returns a plugin to its own name, and has none for a generic provider's", () => {
    const plugin = {
      ...pluginProviderOf(REALM_ROW, PLUGIN, pluginRow()),
      linkedCredentials: 0,
    };
    expect(
      applyProviderPatch(plugin, patchOf({ displayName: null }))
    ).toMatchObject({
      update: { displayName: null },
      problems: [],
    });
    expect(
      pointers(
        applyProviderPatch(detail(), patchOf({ displayName: null })).problems
      )
    ).toEqual(['/displayName']);
  });

  it("leaves a plugin's config and secrets to the plugin operations", () => {
    const plugin = {
      ...pluginProviderOf(REALM_ROW, PLUGIN, pluginRow()),
      linkedCredentials: 0,
    };
    const { problems } = applyProviderPatch(
      plugin,
      patchOf({ oidc: { client_id: 'x' }, clientSecret: SEALED })
    );
    expect(pointers(problems)).toEqual(['/oidc', '/clientSecret']);
    expect(problems[0]?.message).toContain('plugins.update');
  });

  it('takes no null for a switch or a place, and no unknown member', () => {
    for (const body of [
      { hidden: null },
      { order: null },
      { marksVerified: null },
      { order: 10_000 },
      { enabled: false },
      { alias: 'other' },
    ]) {
      expect(
        providerPatchBodySchema.safeParse(body).success,
        JSON.stringify(body)
      ).toBe(false);
    }
  });
});

describe('the order of the providers (#714)', () => {
  const state = ['oidc_a', 'oidc_b', 'corp_sso'].map(
    (provider, order) => ({ provider, order }) as AdminUpstreamProvider
  );

  it('gives each provider the place it is named at', () => {
    expect(
      assertProviderOrder(state, {
        providers: ['corp_sso', 'oidc_a', 'oidc_b'],
      })
    ).toEqual([
      { provider: 'corp_sso', order: 0 },
      { provider: 'oidc_a', order: 1 },
      { provider: 'oidc_b', order: 2 },
    ]);
  });

  it('refuses one that is missing, named twice or unknown', () => {
    const refused = (providers: string[]) => {
      try {
        assertProviderOrder(state, { providers });
      } catch (error) {
        return pointers((error as { fields: { pointer: string }[] }).fields);
      }
      return [];
    };
    expect(refused(['oidc_a', 'oidc_b'])).toEqual(['/providers']);
    expect(refused(['oidc_a', 'oidc_a', 'oidc_b', 'corp_sso'])).toEqual([
      '/providers/1',
    ]);
    expect(refused(['oidc_a', 'oidc_x', 'oidc_b', 'corp_sso'])).toEqual([
      '/providers/1',
    ]);
  });

  it('has a version of its own, which only a provider or a place changes', () => {
    const version = providerOrderVersion(state);
    expect(
      providerOrderVersion(
        state.map((entry) => ({ ...entry, displayName: 'New' }))
      )
    ).toBe(version);
    expect(providerOrderVersion([...state].reverse())).not.toBe(version);
    expect(providerOrderVersion(state.slice(1))).not.toBe(version);
  });
});

describe('the addresses of a provider (#714)', () => {
  const settings = (oidc: Record<string, unknown>) =>
    createdSettingsOf(
      providerCreateBodySchema.parse(
        createBody({ oidc: { ...createBody().oidc, ...oidc } })
      )
    );

  it('are checked as an admin of the realm sets them: the issuer, or each endpoint by hand', async () => {
    const made = server({});
    await assertProviderAddresses(
      made.value as never,
      settings({}),
      null,
      'acme'
    );
    expect(made.validate.mock.calls).toEqual([
      [
        'https://idp.example',
        { purpose: expect.any(String), source: 'admin', realm: 'acme' },
      ],
    ]);
    made.validate.mockClear();
    await assertProviderAddresses(
      made.value as never,
      settings({ endpoints: BY_HAND }),
      null,
      'x'
    );
    expect(made.validate.mock.calls.map(([url]) => url)).toEqual(
      Object.values(BY_HAND)
    );
  });

  it('answer one refusal for a private and an unresolved host, naming the member', async () => {
    const messages: string[] = [];
    for (const reason of ['address', 'network'] as const) {
      const made = server({
        validateDestination: async () => {
          throw refusal(reason);
        },
      });
      const error = await assertProviderAddresses(
        made.value as never,
        settings({}),
        null,
        'acme'
      ).catch((caught: unknown) => caught);
      expect(error).toMatchObject({ statusCode: 422 });
      const [field] = (
        error as { fields: { pointer: string; message: string }[] }
      ).fields;
      expect(field?.pointer).toBe('/oidc/issuer');
      messages.push(field?.message ?? '');
    }
    expect(messages[0]).toBe(messages[1]);
  });

  it('are checked before an update is filed, and only the ones it sets anew', async () => {
    const update = operation(UPSTREAM_PROVIDER_OPERATION_IDS.update).loadState;
    const { request, validate } = pipelineRequest({
      validateDestination: async () => {
        throw refusal('address');
      },
    });
    await expect(
      update?.(
        request,
        input(
          patchOf({
            oidc: { issuer: 'https://idp.internal' },
            clientSecret: SEALED,
          })
        )
      )
    ).rejects.toMatchObject({ statusCode: 422 });
    expect(validate).toHaveBeenCalledOnce();
    validate.mockClear();
    await expect(
      update?.(request, input(patchOf({ oidc: { client_id: 'qauth-2' } })))
    ).resolves.toMatchObject({ provider: TYPE, version: 4 });
    expect(validate).not.toHaveBeenCalled();
  });
});

describe('the state of a provider operation (#714)', () => {
  it('is 404 for a provider the realm does not have, and refuses a change before it is filed', async () => {
    for (const id of ['update', 'enable', 'disable', 'delete'] as const) {
      const load = operation(UPSTREAM_PROVIDER_OPERATION_IDS[id]).loadState;
      await expect(
        load?.(pipelineRequest().request, input({}, 'oidc_other'))
      ).rejects.toBeInstanceOf(NotFoundError);
    }
    const { request } = pipelineRequest({ links: 1 });
    await expect(
      operation(UPSTREAM_PROVIDER_OPERATION_IDS.update).loadState?.(
        request,
        input(
          patchOf({
            oidc: { issuer: 'https://other.example' },
            clientSecret: SEALED,
          })
        )
      )
    ).rejects.toMatchObject({ statusCode: 422 });
  });

  it('refuses to turn on a provider that could sign nobody in', () => {
    const noSecret = {
      clientAuthentication: { method: 'client_secret_basic' },
    };
    const noKey = {
      clientAuthentication: {
        method: 'private_key_jwt',
        signingAlgorithm: 'RS256',
      },
    };
    for (const stored of [config(noSecret), config(noKey), { issuer: 1 }]) {
      expect(() =>
        assertProviderCanBeEnabled(detail({ config: stored }))
      ).toThrow(expect.objectContaining({ statusCode: 422 }));
    }
    expect(() => assertProviderCanBeEnabled(detail())).not.toThrow();
  });

  it('binds an approval to the provider it was filed for, not to a later one of its alias', () => {
    const { stateVersion } = operation(UPSTREAM_PROVIDER_OPERATION_IDS.update);
    const first = stateVersion?.(detail({ version: 1 }));
    expect(stateVersion?.(detail({ version: 1 }))).toBe(first);
    expect(stateVersion?.(detail({ version: 2 }))).not.toBe(first);
    const again = detail({
      version: 1,
      createdAt: Date.UTC(2026, 11, 1, 0, 4),
    });
    expect(stateVersion?.(again)).not.toBe(first);
  });
});

describe('what an approver is shown of a provider change (#714)', () => {
  const render = (
    id: keyof typeof UPSTREAM_PROVIDER_OPERATION_IDS,
    body: unknown,
    state?: unknown
  ) =>
    operation(UPSTREAM_PROVIDER_OPERATION_IDS[id]).render?.({
      ...input(body),
      state,
    } as never);

  const field = (rendered: ReturnType<typeof render>, label: string) =>
    rendered?.fields?.find((entry) => entry.label === label);

  it('shows a creation whole, with its defaults, and says only that a secret is set', () => {
    const rendered = render(
      'create',
      providerCreateBodySchema.parse(createBody())
    );
    expect(field(rendered, 'provider')?.value).toBe(TYPE);
    expect(field(rendered, 'issuer')?.value).toBe('https://idp.example');
    expect(field(rendered, 'scopes')?.value).toBe('openid, email, profile');
    expect(field(rendered, 'client secret')?.value).toContain('not shown');
    expect(field(rendered, 'order')?.value).toBe('last');
    expect(JSON.stringify(rendered)).not.toContain(SEALED.sealed);
  });

  it('says that a change unlinks accounts even while none is linked, as one may be when it runs', () => {
    const move = {
      oidc: { issuer: 'https://other.example' },
      clientSecret: SEALED,
    };
    const unlinks = render(
      'update',
      patchOf({ ...move, unlinkCredentials: true }),
      detail()
    );
    expect(field(unlinks, 'accounts unlinked')?.value).toContain(
      'when this runs (0 now)'
    );
    expect(
      field(render('update', patchOf(move), detail()), 'accounts unlinked')
    ).toBeUndefined();
  });

  it('shows a change beside what it replaces, and how many accounts it unlinks', () => {
    const patch = patchOf({
      oidc: { issuer: 'https://other.example' },
      clientSecret: SEALED,
      unlinkCredentials: true,
    });
    const rendered = render('update', patch, detail({}, 2));
    expect(rendered?.title).toContain('whom it trusts');
    expect(field(rendered, 'accounts unlinked')?.value).toContain(
      'when this runs (2 now)'
    );
    expect(field(rendered, 'issuer')).toEqual({
      label: 'issuer',
      value: 'https://other.example',
      before: 'https://idp.example',
    });
    expect(field(rendered, 'client id')).toBeUndefined();
    expect(JSON.stringify(rendered)).not.toContain(SEALED.sealed);
    expect(() => render('update', patch)).toThrow('filed against');
  });

  it('names an uploaded icon by the digest of the picture it stores', () => {
    const upload = rgbaPng(24, 24).toString('base64');
    const rendered = render(
      'update',
      patchOf({ icon: { image: upload } }),
      detail()
    );
    expect(field(rendered, 'icon')?.value).toContain(
      reencodedIcon(upload).sha256
    );
    expect(field(rendered, 'icon')?.before).toBe('(none)');
    expect(JSON.stringify(rendered)).not.toContain(upload);
  });

  it('shows what a deletion ends, and an order before and after', () => {
    expect(
      field(render('delete', null, detail({}, 7)), 'accounts unlinked')?.value
    ).toBe('every account linked to it when this runs (7 now)');
    const state = ['oidc_a', 'oidc_b'].map((provider, order) => ({
      ...detail(),
      provider,
      order,
    }));
    const rendered = render(
      'reorder',
      { providers: ['oidc_b', 'oidc_a'] },
      state
    );
    expect(field(rendered, 'order before')?.value).toBe(
      '1. Corp (oidc_a), 2. Corp (oidc_b)'
    );
    expect(field(rendered, 'order')?.value).toBe(
      '1. Corp (oidc_b), 2. Corp (oidc_a)'
    );
  });

  it('refuses a change an approver could not be shown in full, before it is filed', () => {
    const long = (path: string) => `https://idp.example/${path.repeat(2000)}`;
    const oidc = {
      endpoints: {
        authorization: long('a'),
        token: long('t'),
        jwks: long('j'),
        userinfo: long('u'),
      },
    };
    const state = detail({
      config: config({
        endpoints: { ...oidc.endpoints, issParameterSupported: false },
      }),
    });
    const next = Object.fromEntries(
      Object.entries(oidc.endpoints).map(([name, url]) => [name, `${url}2`])
    );
    const patch = patchOf({ oidc: { endpoints: next }, clientSecret: SEALED });
    const shown = (() => {
      try {
        return assertProviderUpdate(state, patch);
      } catch (error) {
        return error;
      }
    })();
    // Either every line fits the display, or the change is refused: never cut.
    if (shown instanceof Error) {
      expect(shown).toMatchObject({ statusCode: 422 });
    } else {
      const rendered = render('update', patch, state);
      expect(rendered?.fields?.length).toBeLessThanOrEqual(
        DISPLAY_LIMITS.fields
      );
      for (const { value } of rendered?.fields ?? []) {
        expect(value.length).toBeLessThanOrEqual(DISPLAY_LIMITS.value);
      }
    }
  });
});

describe('the upstream provider routes in the admin OpenAPI document (#714)', () => {
  it("pass the API conventions against the server's own registry", async () => {
    const [
      { default: Fastify },
      { default: swagger },
      zod,
      { adminOpenapiOptions },
      pipeline,
    ] = await Promise.all([
      import('fastify'),
      import('@fastify/swagger'),
      import('fastify-type-provider-zod'),
      import('../openapi-options'),
      import('../pipeline'),
    ]);
    const { checkApiConventions } =
      await import('../../api-conventions/openapi-conventions');
    const { upstreamProviderRoutes } = await import('./provider-routes');

    const app = Fastify({ logger: false });
    try {
      app.setValidatorCompiler(zod.validatorCompiler);
      app.setSerializerCompiler(zod.serializerCompiler);
      await app.register(swagger, adminOpenapiOptions);
      const uncounted: AdminRateLimitCheck = async () => ({
        isAllowed: true,
        key: 'uncounted',
      });
      await app.register(pipeline.adminPipeline, {
        registry: OPERATION_REGISTRY,
        refusalsByAddress: uncounted,
        tokenRefusalsByAddress: uncounted,
        callsBySubject: uncounted,
        routes: async (scope) => {
          await scope.register(upstreamProviderRoutes);
        },
      });
      await app.ready();

      const document = app.swagger() as unknown as {
        paths: Record<string, Record<string, Record<string, unknown>>>;
      };
      const base = '/admin/v1-rc.0/realms/{realmId}/upstream-providers';
      expect(Object.keys(document.paths).sort()).toEqual(
        [
          base,
          `${base}/order`,
          `${base}/{provider}`,
          `${base}/{provider}/enable`,
          `${base}/{provider}/disable`,
          `${base}/{provider}/test`,
        ].sort()
      );
      expect(document.paths[`${base}/{provider}`]?.['patch']).toMatchObject({
        operationId: 'upstreamProviders.update',
        'x-qauth-class': 'security',
        'x-qauth-effects': ['credential-path'],
      });
      const report = checkApiConventions(document, {
        operations: OPERATION_REGISTRY,
      });
      expect(report.violations).toEqual([]);
      expect(report.checkedOperations).toBe(9);
    } finally {
      await app.close();
    }
  });
});
