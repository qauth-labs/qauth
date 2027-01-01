import Fastify from 'fastify';
import { afterEach, assert, describe, expect, it, vi } from 'vitest';

/**
 * Mutable env stand-in so a test can flip a discovery feature flag
 * (`ID_JAG_ENABLED`) without re-importing the route module.
 * Starts EMPTY on purpose: every flag reads as `undefined`, which must behave
 * exactly like `false` — that is the fail-closed default the ADR-011 gating
 * relies on.
 */
const { mockEnv } = vi.hoisted(() => ({
  mockEnv: {} as Record<string, unknown>,
}));

vi.mock('../../config/env', () => ({
  env: mockEnv,
}));

import { PolicyValidationError } from '@qauth-labs/fastify-plugin-realm-policy';
import { EXPERIMENTAL_ITEMS } from '@qauth-labs/shared-stability';
import { defined } from '@qauth-labs/shared-testing/defined';

import { testPolicyStore } from '../../testing/realm-policies';
import { supplyRequestRealm, testRealm } from '../../testing/request-realm';
import type { CimdPolicy } from '../helpers/cimd-policy';
import errorHandler from '../plugins/error-handler';
import { ID_JAG_GRANT_PROFILE, JWT_BEARER_GRANT_TYPE } from '../schemas/oauth';
import wellKnownRoutes from './well-known';

afterEach(() => {
  for (const key of Object.keys(mockEnv)) delete mockEnv[key];
});

const ISSUER = 'https://auth.example.com';

/**
 * Build a Fastify app with only the discovery routes registered, every request
 * resolved to a realm whose issuer is `realmIssuer`, and a stub `jwtUtils`
 * exposing the methods these routes rely on. This keeps the test hermetic — no
 * DB, no Redis, no key import.
 */
async function buildApp(overrides?: {
  jwks?: { keys: Array<Record<string, unknown>> };
  /** The issuer of the request's realm. */
  realmIssuer?: string;
  idTokenSigningAlgValuesSupported?: string[];
  /** The request realm's CIMD policy (#534); the seeded defaults (on) when absent. */
  cimd?: CimdPolicy;
  /** A policy store in place of the test one, for a realm whose stored policies fail to read. */
  policyStore?: unknown;
  /** The request realm's `accounts.allowSignUp` (#640); the seeded default (off) when absent. */
  allowSignUp?: boolean;
  /** The rows of the request realm's scope catalog (#702); none, the system scopes alone, when absent. */
  catalog?: readonly Record<string, unknown>[];
}) {
  const app = Fastify({ logger: false });
  // The realm's scope catalog (#702), which gives `scopes_supported`.
  const listByRealm = vi.fn(async () => overrides?.catalog ?? []);
  app.decorate('repositories', {
    realmScopes: { listByRealm },
  } as unknown as never);

  const jwks = overrides?.jwks ?? {
    keys: [
      {
        kty: 'OKP',
        crv: 'Ed25519',
        x: 'stub-x-value',
        use: 'sig',
        alg: 'EdDSA',
        kid: 'test-kid',
      },
    ],
  };

  // Both answer for the realm they are given (#491).
  app.decorate('jwtUtils', {
    getJwks: vi.fn(async () => jwks),
    getIdTokenSigningAlgValuesSupported: vi.fn(
      async () => overrides?.idTokenSigningAlgValuesSupported ?? ['EdDSA']
    ),
  } as unknown as never);
  app.decorate(
    'policyStore',
    (overrides?.policyStore ??
      testPolicyStore(
        {},
        {
          ...(overrides?.cimd === undefined
            ? {}
            : { registration: { cimd: overrides.cimd } }),
          ...(overrides?.allowSignUp === undefined
            ? {}
            : { accounts: { allowSignUp: overrides.allowSignUp } }),
        }
      )) as never
  );
  supplyRequestRealm(
    app,
    testRealm({
      id: 'realm-1',
      issuer: overrides?.realmIssuer ?? ISSUER,
    })
  );

  await app.register(wellKnownRoutes);
  await app.ready();
  return app;
}

describe('GET /.well-known/oauth-authorization-server', () => {
  it('returns RFC 8414 §3 metadata with the expected shape and caching headers (§3.1 GET, §3.2 200 + application/json)', async () => {
    const app = await buildApp();
    try {
      const res = await app.inject({
        method: 'GET',
        url: '/.well-known/oauth-authorization-server',
      });

      expect(res.statusCode).toBe(200);
      expect(res.headers['cache-control']).toBe('public, max-age=3600');
      expect(res.headers['content-type']).toMatch(/application\/json/);

      const body = res.json() as Record<string, unknown>;
      expect(body['issuer']).toBe(ISSUER);
      expect(body['authorization_endpoint']).toBe(`${ISSUER}/oauth/authorize`);
      expect(body['token_endpoint']).toBe(`${ISSUER}/oauth/token`);
      expect(body['introspection_endpoint']).toBe(`${ISSUER}/oauth/introspect`);
      expect(body['userinfo_endpoint']).toBe(`${ISSUER}/oauth/userinfo`);
      expect(body['registration_endpoint']).toBe(`${ISSUER}/oauth/register`);
      expect(body['jwks_uri']).toBe(`${ISSUER}/.well-known/jwks.json`);
      expect(body['response_types_supported']).toEqual(['code']);
      expect(body['grant_types_supported']).toEqual(
        expect.arrayContaining([
          'authorization_code',
          'client_credentials',
          'refresh_token',
        ])
      );
      expect(body['code_challenge_methods_supported']).toEqual(['S256']);
      expect(body['id_token_signing_alg_values_supported']).toEqual(['EdDSA']);
      // RFC 9207 §2.3 (#282): /oauth/authorize emits `iss` on every
      // authorization response, so the AS MUST advertise that it does.
      expect(body['authorization_response_iss_parameter_supported']).toBe(true);
      // #384: private_key_jwt is unflagged and always advertised, together with
      // the algorithms the assertion verifier will actually accept.
      expect(body['token_endpoint_auth_methods_supported']).toContain(
        'private_key_jwt'
      );
      expect(
        (body['token_endpoint_auth_signing_alg_values_supported'] as string[])
          .length
      ).toBeGreaterThan(0);
    } finally {
      await app.close();
    }
  });

  it.each([
    [undefined, undefined],
    [false, undefined],
    [true, ['https://schemas.qauth.dev/agent-task/v1-rc.0']],
  ])(
    'with AUTHORITY_TREE_ENABLED=%s gives %s as authorization_details_types_supported, on both documents (#1695)',
    async (on, types) => {
      mockEnv['AUTHORITY_TREE_ENABLED'] = on;
      const app = await buildApp();
      try {
        for (const url of [
          '/.well-known/oauth-authorization-server',
          '/.well-known/openid-configuration',
        ]) {
          const body = (await app.inject({ method: 'GET', url })).json<
            Record<string, unknown>
          >();
          expect(body['authorization_details_types_supported'], url).toEqual(
            types
          );
          expect('authorization_details_types_supported' in body, url).toBe(
            on === true
          );
        }
      } finally {
        await app.close();
      }
    }
  );

  it('does not advertise ID-JAG when the flag is unset (fail-closed default, ADR-011)', async () => {
    // `mockEnv` is empty, so `env.ID_JAG_ENABLED` is undefined — the served
    // document must look exactly as it does with an explicit `false`.
    const app = await buildApp();
    try {
      const body = (
        await app.inject({
          method: 'GET',
          url: '/.well-known/oauth-authorization-server',
        })
      ).json() as Record<string, unknown>;

      expect(body['grant_types_supported']).not.toContain(
        JWT_BEARER_GRANT_TYPE
      );
      expect('authorization_grant_profiles_supported' in body).toBe(false);
    } finally {
      await app.close();
    }
  });

  it('does not advertise ID-JAG when it is enabled but the issuer allowlist is empty (ADR-011 §4)', async () => {
    // The token endpoint rejects every assertion in this state, so the metadata
    // must not promise the grant.
    mockEnv['ID_JAG_ENABLED'] = true;
    mockEnv['ID_JAG_TRUSTED_ISSUERS'] = [];
    const app = await buildApp();
    try {
      for (const url of [
        '/.well-known/oauth-authorization-server',
        '/.well-known/openid-configuration',
      ]) {
        const body = (
          await app.inject({ method: 'GET', url })
        ).json() as Record<string, unknown>;

        expect(body['grant_types_supported']).not.toContain(
          JWT_BEARER_GRANT_TYPE
        );
        expect('authorization_grant_profiles_supported' in body).toBe(false);
      }
    } finally {
      await app.close();
    }
  });

  it('advertises the jwt-bearer grant and ID-JAG profile once ID_JAG_ENABLED is set and an issuer is trusted', async () => {
    mockEnv['ID_JAG_ENABLED'] = true;
    mockEnv['ID_JAG_TRUSTED_ISSUERS'] = ['https://idp.example.com'];
    const app = await buildApp();
    try {
      const body = (
        await app.inject({
          method: 'GET',
          url: '/.well-known/oauth-authorization-server',
        })
      ).json() as Record<string, unknown>;

      expect(body['grant_types_supported']).toContain(JWT_BEARER_GRANT_TYPE);
      expect(body['authorization_grant_profiles_supported']).toEqual([
        ID_JAG_GRANT_PROFILE,
      ]);
    } finally {
      await app.close();
    }
  });

  it("publishes the realm row's issuer: the JWT plugin holds none of its own (#491)", async () => {
    // The row never ends with a slash (a CHECK refuses one; the boot step
    // drops the one JWT_ISSUER may carry). The JWT plugin, which kept
    // JWT_ISSUER as written before #491, no longer has an issuer to read.
    const app = await buildApp();
    try {
      const res = await app.inject({
        method: 'GET',
        url: '/.well-known/oauth-authorization-server',
      });
      const body = res.json() as Record<string, unknown>;
      expect(body['issuer']).toBe(ISSUER);
      expect(body['token_endpoint']).toBe(`${ISSUER}/oauth/token`);
    } finally {
      await app.close();
    }
  });

  it("builds every URL on the request realm's issuer, not on JWT_ISSUER (ADR-019 Decision 1, #490)", async () => {
    const app = await buildApp({ realmIssuer: 'https://b.example.com' });
    try {
      const res = await app.inject({
        method: 'GET',
        url: '/.well-known/oauth-authorization-server',
        headers: {
          host: 'spoofed.example.net',
          'x-forwarded-host': 'spoofed.example.net',
        },
      });
      const body = res.json() as Record<string, unknown>;
      expect(body['issuer']).toBe('https://b.example.com');
      expect(body['authorization_endpoint']).toBe(
        'https://b.example.com/oauth/authorize'
      );
      expect(body['token_endpoint']).toBe('https://b.example.com/oauth/token');
      expect(body['jwks_uri']).toBe(
        'https://b.example.com/.well-known/jwks.json'
      );
      expect(res.body).not.toContain(ISSUER);
      expect(res.body).not.toContain('spoofed');
    } finally {
      await app.close();
    }
  });
});

describe("scopes_supported is read from the realm's scope catalog (#702)", () => {
  const PATHS = [
    '/.well-known/oauth-authorization-server',
    '/.well-known/openid-configuration',
  ];

  async function scopesSupported(catalog?: readonly Record<string, unknown>[]) {
    const app = await buildApp({ catalog });
    try {
      return await Promise.all(
        PATHS.map(async (url) => {
          const res = await app.inject({ method: 'GET', url });
          expect(res.statusCode, res.body).toBe(200);
          return res.json<Record<string, unknown>>()['scopes_supported'];
        })
      );
    } finally {
      await app.close();
    }
  }

  const row = (scope: string, system = false) => ({
    scope,
    text: { en: `Text of ${scope}` },
    sensitive: false,
    anyClient: true,
    clientIds: [],
    system,
  });

  it('gives the list discovery gave before the catalog for the seeded system scopes', async () => {
    const seeded = [
      'openid',
      'profile',
      'email',
      'offline_access',
      'agent:readonly',
      'agent:admin',
      'agent:exec',
    ].map((scope) => row(scope, true));
    for (const catalog of [undefined, seeded]) {
      for (const list of await scopesSupported(catalog)) {
        expect(list).toEqual(['openid', 'profile', 'email', 'offline_access']);
      }
    }
  });

  it('lists the scopes an operator opened to any client, after the system scopes, but never one open only to some, an agent mode or a qauth: scope', async () => {
    for (const list of await scopesSupported([
      row('photos:write'),
      row('photos:read'),
      row('qauth:admin:read'),
      { ...row('notes:read'), anyClient: false, clientIds: ['app'] },
    ])) {
      expect(list).toEqual([
        'openid',
        'profile',
        'email',
        'offline_access',
        'photos:read',
        'photos:write',
      ]);
    }
  });
});

describe('CIMD in the discovery documents follows the realm policy (#534)', () => {
  const PATHS = [
    '/.well-known/oauth-authorization-server',
    '/.well-known/openid-configuration',
  ];

  async function documents(
    cimd?: CimdPolicy
  ): Promise<Record<string, unknown>[]> {
    const app = await buildApp({ cimd });
    try {
      return await Promise.all(
        PATHS.map(async (url) => {
          const res = await app.inject({ method: 'GET', url });
          expect(res.statusCode, res.body).toBe(200);
          return res.json<Record<string, unknown>>();
        })
      );
    } finally {
      await app.close();
    }
  }

  it('advertises CIMD for a realm with the seeded policy', async () => {
    for (const body of await documents()) {
      expect(body['client_id_metadata_document_supported']).toBe(true);
    }
  });

  it('advertises CIMD whatever trust policy the realm has, which a client cannot see', async () => {
    for (const body of await documents({
      enabled: true,
      trustPolicy: 'allowlist',
      trustedDomains: [],
      deniedDomains: [],
    })) {
      expect(body['client_id_metadata_document_supported']).toBe(true);
    }
  });

  it('omits it for a realm that switched CIMD off, though CIMD_ENABLED is on', async () => {
    mockEnv['CIMD_ENABLED'] = true;
    for (const body of await documents({
      enabled: false,
      trustPolicy: 'accept-any-https',
      trustedDomains: [],
      deniedDomains: [],
    })) {
      expect(body).not.toHaveProperty('client_id_metadata_document_supported');
    }
  });

  it('answers a server error no cache keeps for a realm whose stored policies the schema refuses', async () => {
    const app = await buildApp({
      policyStore: {
        ofRealm: () => {
          throw new PolicyValidationError(
            'the stored policies are not valid',
            []
          );
        },
      },
    });
    try {
      for (const url of PATHS) {
        const res = await app.inject({ method: 'GET', url });
        expect(res.statusCode, url).toBe(500);
        expect(res.headers['cache-control'], url).toBeUndefined();
      }
    } finally {
      await app.close();
    }
  });

  it('advertises it for a realm that has CIMD on, though CIMD_ENABLED is off', async () => {
    mockEnv['CIMD_ENABLED'] = false;
    for (const body of await documents({
      enabled: true,
      trustPolicy: 'accept-any-https',
      trustedDomains: [],
      deniedDomains: [],
    })) {
      expect(body['client_id_metadata_document_supported']).toBe(true);
    }
  });
});

describe('GET /.well-known/openid-configuration', () => {
  it('returns an OIDC Discovery 1.0 §3 document superset of the AS metadata (§4 well-known path, §4.1 GET, §4.2 200 + application/json)', async () => {
    const app = await buildApp();
    try {
      const res = await app.inject({
        method: 'GET',
        url: '/.well-known/openid-configuration',
      });

      expect(res.statusCode).toBe(200);
      expect(res.headers['cache-control']).toBe('public, max-age=3600');

      const body = res.json() as Record<string, unknown>;
      expect(body['issuer']).toBe(ISSUER);
      expect(body['jwks_uri']).toBe(`${ISSUER}/.well-known/jwks.json`);
      expect(body['subject_types_supported']).toEqual(['public']);
      expect(body['claims_supported']).toEqual(
        expect.arrayContaining([
          'sub',
          'email',
          'email_verified',
          'name',
          'nonce',
        ])
      );
      // EdDSA is the only ID-token signing algorithm advertised (OIDC Core §16).
      expect(body['id_token_signing_alg_values_supported']).toEqual(['EdDSA']);
      // #282: the RFC 9207 flag is inherited from the AS metadata, so a client
      // that reads only the OIDC document still learns `iss` is validatable.
      expect(body['authorization_response_iss_parameter_supported']).toBe(true);
    } finally {
      await app.close();
    }
  });

  it('advertises RS256 + EdDSA when the plugin reports an RS256 key is configured (#309)', async () => {
    const app = await buildApp({
      idTokenSigningAlgValuesSupported: ['RS256', 'EdDSA'],
    });
    try {
      const res = await app.inject({
        method: 'GET',
        url: '/.well-known/openid-configuration',
      });
      const body = res.json() as Record<string, unknown>;
      // Discovery reflects exactly what the plugin can produce keys for; when an
      // RS256 key is present RS256 is advertised (and listed first, the default).
      expect(body['id_token_signing_alg_values_supported']).toEqual([
        'RS256',
        'EdDSA',
      ]);
      // The keys asked about are the request realm's (#491).
      expect(
        app.jwtUtils.getIdTokenSigningAlgValuesSupported
      ).toHaveBeenCalledWith(
        expect.objectContaining({ id: 'realm-1', issuer: ISSUER })
      );
    } finally {
      await app.close();
    }
  });
});

describe('prompt_values_supported follows whether the realm offers sign-up (#640)', () => {
  /** The OpenID Provider metadata's `prompt_values_supported`, for a realm. */
  async function promptValues(allowSignUp: boolean) {
    const app = await buildApp({ allowSignUp });
    try {
      const res = await app.inject({
        method: 'GET',
        url: '/.well-known/openid-configuration',
      });
      expect(res.statusCode).toBe(200);
      return (res.json() as Record<string, unknown>)['prompt_values_supported'];
    } finally {
      await app.close();
    }
  }

  it('lists create while the realm allows sign-up', async () => {
    // And `select_account`, which the Interaction API's account chooser serves (#657).
    expect(await promptValues(true)).toEqual([
      'none',
      'login',
      'consent',
      'create',
      'select_account',
    ]);
  });

  it('leaves create out while the realm does not allow sign-up', async () => {
    expect(await promptValues(false)).toEqual([
      'none',
      'login',
      'consent',
      'select_account',
    ]);
  });

  it('is an OpenID Provider member: the RFC 8414 document does not carry it', async () => {
    const app = await buildApp({ allowSignUp: true });
    try {
      const res = await app.inject({
        method: 'GET',
        url: '/.well-known/oauth-authorization-server',
      });
      expect(res.json()).not.toHaveProperty('prompt_values_supported');
    } finally {
      await app.close();
    }
  });
});

describe('GET /.well-known/jwks.json', () => {
  it('serves the JWKS from fastify.jwtUtils.getJwks with the proper media type', async () => {
    const app = await buildApp();
    try {
      const res = await app.inject({
        method: 'GET',
        url: '/.well-known/jwks.json',
      });

      expect(res.statusCode).toBe(200);
      expect(res.headers['cache-control']).toBe('public, max-age=300');
      expect(res.headers['content-type']).toMatch(/application\/jwk-set\+json/);

      const body = res.json() as { keys: Array<Record<string, unknown>> };
      expect(body.keys).toHaveLength(1);
      const [jwk] = body.keys;
      assert.isDefined(jwk);
      expect(jwk['alg']).toBe('EdDSA');
      expect(jwk['use']).toBe('sig');
      expect(jwk['kid']).toBe('test-kid');
      expect(jwk).not.toHaveProperty('d');
      // The JWKS served is the request realm's (#491).
      expect(app.jwtUtils.getJwks).toHaveBeenCalledWith(
        expect.objectContaining({ id: 'realm-1', issuer: ISSUER })
      );
    } finally {
      await app.close();
    }
  });

  it('passes through whatever jwtUtils.getJwks returns (preserves rotation keys)', async () => {
    // Multi-key JWKS — simulates a retired key still being served during
    // rotation so in-flight tokens keep verifying. End-to-end signature
    // verification against a real keypair is covered in the JWT plugin
    // and `libs/server/jwt` unit tests to avoid a direct `jose` dep here.
    const multiKeyJwks = {
      keys: [
        {
          kty: 'OKP',
          crv: 'Ed25519',
          x: 'active-key-x',
          use: 'sig',
          alg: 'EdDSA',
          kid: 'active',
        },
        {
          kty: 'OKP',
          crv: 'Ed25519',
          x: 'retired-key-x',
          use: 'sig',
          alg: 'EdDSA',
          kid: 'retired',
        },
      ],
    };

    const app = await buildApp({ jwks: multiKeyJwks });
    try {
      const res = await app.inject({
        method: 'GET',
        url: '/.well-known/jwks.json',
      });
      expect(res.statusCode).toBe(200);

      const served = res.json() as { keys: Array<Record<string, unknown>> };
      expect(served.keys).toHaveLength(2);
      expect(served.keys.map((k) => k['kid'])).toEqual(['active', 'retired']);
    } finally {
      await app.close();
    }
  });

  it('holds no SET key, even for a realm that runs the SSF transmitter (#865)', async () => {
    const app = Fastify({ logger: false });
    app.decorate('repositories', {
      realmScopes: { listByRealm: async () => [] },
    } as unknown as never);
    const jwks = {
      keys: [
        { kty: 'OKP', crv: 'Ed25519', x: 'x', alg: 'EdDSA', kid: 'token' },
      ],
    };
    const eventKey = {
      kid: 'event',
      publicJwk: { kty: 'OKP', crv: 'Ed25519', kid: 'event' },
    };
    const getVerificationKeys = vi.fn(async () => [eventKey]);
    app.decorate('jwtUtils', {
      getJwks: async () => jwks,
      getIdTokenSigningAlgValuesSupported: async () => ['EdDSA'],
    } as unknown as never);
    app.decorate('ssf', {} as never);
    app.decorate('signer', { getVerificationKeys } as unknown as never);
    app.decorateRequest('realm', null);
    app.addHook('onRequest', async (request) => {
      request.realm = {
        id: 'realm-id',
        issuer: ISSUER,
        ssfTransmitterEnabled: true,
      } as never;
    });
    await app.register(wellKnownRoutes);
    await app.ready();
    try {
      const res = await app.inject({
        method: 'GET',
        url: '/.well-known/jwks.json',
      });
      expect(res.statusCode).toBe(200);
      // The SET keys are published apart, at the transmitter's own JWKS.
      expect(res.json()).toEqual(jwks);
      expect(getVerificationKeys).not.toHaveBeenCalled();
    } finally {
      await app.close();
    }
  });
});

describe('a document whose keys cannot be read (#1847)', () => {
  /** The two documents that read keys, and how long a cache may keep each. */
  const DOCUMENTS = [
    ['/.well-known/jwks.json', 'public, max-age=300'],
    ['/.well-known/ssf-configuration', 'public, max-age=3600'],
  ] as const;

  /**
   * The discovery routes for a realm that runs the SSF transmitter, whose keys
   * `readKeys` gives.
   */
  async function buildKeysApp(
    readKeys: () => Promise<{ keys: Record<string, unknown>[] }>,
    withErrorHandler: boolean
  ) {
    mockEnv['HYBRID_SIGNING_ENABLED'] = true;
    const app = Fastify({ logger: false });
    if (withErrorHandler) await app.register(errorHandler);
    app.decorate('repositories', {
      realmScopes: { listByRealm: async () => [] },
    } as unknown as never);
    app.decorate('jwtUtils', { getJwks: readKeys } as unknown as never);
    app.decorate('signer', { getJwks: readKeys } as unknown as never);
    app.decorate('policyStore', testPolicyStore() as never);
    app.decorate('ssf', {} as never);
    supplyRequestRealm(
      app,
      testRealm({ id: 'realm-1', issuer: ISSUER, ssfTransmitterEnabled: true })
    );
    await app.register(wellKnownRoutes);
    await app.ready();
    return app;
  }

  it.each(DOCUMENTS)(
    '%s answers an error no cache keeps, and is cached as before once they can',
    async (url, cached) => {
      const readKeys = vi
        .fn(async () => ({ keys: [] as Record<string, unknown>[] }))
        .mockRejectedValueOnce(new Error('the signer is away'));
      const app = await buildKeysApp(readKeys, true);
      try {
        const failed = await app.inject({ method: 'GET', url });
        expect(failed.statusCode, failed.body).toBe(500);
        expect(failed.headers['cache-control']).toBe('no-store');

        const served = await app.inject({ method: 'GET', url });
        expect(served.statusCode, served.body).toBe(200);
        expect(served.headers['cache-control']).toBe(cached);
      } finally {
        await app.close();
      }
    }
  );

  it.each(DOCUMENTS)(
    '%s sets its public caching only once they are read, whatever handles the error',
    async (url) => {
      const app = await buildKeysApp(async () => {
        throw new Error('the signer is away');
      }, false);
      try {
        const failed = await app.inject({ method: 'GET', url });
        expect(failed.statusCode, failed.body).toBe(500);
        expect(failed.headers['cache-control']).toBeUndefined();
      } finally {
        await app.close();
      }
    }
  );
});

/**
 * ADR-018 §5 (#477): the served documents mention an experimental item only
 * while its switch is on, by the members its registry entry lists.
 */
describe('experimental items in the served discovery documents', () => {
  const DOCUMENTS = [
    '/.well-known/oauth-authorization-server',
    '/.well-known/openid-configuration',
  ];
  const REGISTRY_MEMBERS = EXPERIMENTAL_ITEMS.flatMap(
    (item) => item.discoveryMembers
  );

  async function serve(): Promise<Record<string, Record<string, unknown>>> {
    const app = await buildApp();
    try {
      const served: Record<string, Record<string, unknown>> = {};
      for (const url of DOCUMENTS) {
        served[url] = (
          await app.inject({ method: 'GET', url })
        ).json() as Record<string, unknown>;
      }
      return served;
    } finally {
      await app.close();
    }
  }

  it('lists no member of any registry item under the default configuration', async () => {
    expect(REGISTRY_MEMBERS.length).toBeGreaterThan(0);
    const served = await serve();
    for (const url of DOCUMENTS) {
      for (const member of REGISTRY_MEMBERS)
        expect(Object.keys(defined(served[url]))).not.toContain(member);
    }
  });

  it("serves the default documents plus the pilot item's members once the pilot is on", async () => {
    const defaults = await serve();
    mockEnv['WALLET_FEDERATION_ENABLED'] = true;
    mockEnv['OID4VP_VERIFIER_PROFILE'] = 'oid4vp-1.0-base';
    // The route reads the same configuration, so the pilot is on for it too.
    const { listEnabledExperimental } =
      await import('../../config/experimental-features');
    expect(listEnabledExperimental().map((item) => item.id)).toContain(
      'oid4vp-1.0-base'
    );
    const members: readonly string[] =
      EXPERIMENTAL_ITEMS.find((item) => item.id === 'oid4vp-1.0-base')
        ?.discoveryMembers ?? [];
    const served = await serve();
    for (const url of DOCUMENTS) {
      const rest = Object.fromEntries(
        Object.entries(defined(served[url])).filter(
          ([member]) => !members.includes(member)
        )
      );
      expect(rest).toEqual(defaults[url]);
      for (const member of members) expect(served[url]).toHaveProperty(member);
    }
  });
});

/**
 * ADR-022 §2 (#1232): the three metadata documents name the reference
 * endpoint of hybrid tokens' post-quantum signatures, `pqc_signature_endpoint`,
 * while hybrid signing is on, and only then.
 */
describe('pqc_signature_endpoint follows HYBRID_SIGNING_ENABLED (#1232)', () => {
  /** The discovery routes with the SSF transmitter on, for a realm that runs it. */
  async function buildTransmitterApp(
    jwks: { keys: Array<Record<string, unknown>> } = { keys: [] },
    /** The SSF JWKS: the event keys (#1235). */
    eventJwks: { keys: Array<Record<string, unknown>> } = { keys: [] }
  ) {
    const app = Fastify({ logger: false });
    app.decorate('repositories', {
      realmScopes: { listByRealm: async () => [] },
    } as unknown as never);
    app.decorate('jwtUtils', {
      getJwks: async () => jwks,
      getIdTokenSigningAlgValuesSupported: async () => ['EdDSA'],
    } as unknown as never);
    app.decorate('signer', {
      getJwks: async (_caller: string, _realmId: string, purpose: string) =>
        purpose === 'event_signing' ? eventJwks : { keys: [] },
    } as unknown as never);
    app.decorate('policyStore', testPolicyStore() as never);
    app.decorate('ssf', {} as never);
    supplyRequestRealm(
      app,
      testRealm({
        id: 'realm-1',
        issuer: 'https://acme.example.com',
        ssfTransmitterEnabled: true,
      })
    );
    await app.register(wellKnownRoutes);
    await app.ready();
    return app;
  }

  const DOCUMENTS = [
    '/.well-known/oauth-authorization-server',
    '/.well-known/openid-configuration',
    '/.well-known/ssf-configuration',
  ];

  it.each(DOCUMENTS)(
    '%s names the endpoint on the realm issuer while hybrid signing is on',
    async (url) => {
      mockEnv['HYBRID_SIGNING_ENABLED'] = true;
      const app = await buildTransmitterApp();
      try {
        const response = await app.inject({ method: 'GET', url });
        expect(response.statusCode, response.body).toBe(200);
        expect(response.json()).toMatchObject({
          pqc_signature_endpoint: 'https://acme.example.com/pqc/signature',
        });
      } finally {
        await app.close();
      }
    }
  );

  it.each(DOCUMENTS)(
    '%s does not name it while hybrid signing is off',
    async (url) => {
      mockEnv['HYBRID_SIGNING_ENABLED'] = false;
      const app = await buildTransmitterApp();
      try {
        const response = await app.inject({ method: 'GET', url });
        expect(response.statusCode, response.body).toBe(200);
        expect(response.json()).not.toHaveProperty('pqc_signature_endpoint');
      } finally {
        await app.close();
      }
    }
  );

  /**
   * ADR-018 §3 (#1199): the AS metadata and the OpenID Connect discovery
   * document list the carrier version every hybrid token carries in `pqc_ver`,
   * while hybrid signing is on; the SSF configuration lists its SETs' since
   * they are hybrid (ADR-022 §5, #1235).
   */
  const TOKEN_DOCUMENTS = [
    '/.well-known/oauth-authorization-server',
    '/.well-known/openid-configuration',
  ];

  it.each(TOKEN_DOCUMENTS)(
    '%s lists the carrier version while hybrid signing is on (#1199)',
    async (url) => {
      mockEnv['HYBRID_SIGNING_ENABLED'] = true;
      const app = await buildTransmitterApp();
      try {
        const response = await app.inject({ method: 'GET', url });
        expect(response.statusCode, response.body).toBe(200);
        expect(response.json()).toMatchObject({
          pqc_ver_values_supported: ['urn:qauth:jws:parallel-hybrid:v1-rc.0'],
        });
      } finally {
        await app.close();
      }
    }
  );

  it.each(TOKEN_DOCUMENTS)(
    '%s lists v1-rc.1 too once the JWKS publishes an SLH-DSA key, even one of a set published ahead (#1248)',
    async (url) => {
      mockEnv['HYBRID_SIGNING_ENABLED'] = true;
      // The JWKS publishes a `next` set beside the active one, so a verifier
      // that reads discovery knows the version before a token carries it.
      const app = await buildTransmitterApp({
        keys: [
          { kty: 'EC', crv: 'P-384', alg: 'ES384', kid: 'active-es384' },
          { kty: 'AKP', alg: 'ML-DSA-87', kid: 'active-ml-dsa', pub: 'x' },
          { kty: 'EC', crv: 'P-384', alg: 'ES384', kid: 'next-es384' },
          { kty: 'AKP', alg: 'ML-DSA-87', kid: 'next-ml-dsa', pub: 'x' },
          {
            kty: 'AKP',
            alg: 'SLH-DSA-SHA2-128f',
            kid: 'next-slh-dsa',
            pub: 'x',
          },
        ],
      });
      try {
        const response = await app.inject({ method: 'GET', url });
        expect(response.statusCode, response.body).toBe(200);
        expect(response.json()).toMatchObject({
          pqc_ver_values_supported: [
            'urn:qauth:jws:parallel-hybrid:v1-rc.0',
            'urn:qauth:jws:parallel-hybrid:v1-rc.1',
          ],
        });
      } finally {
        await app.close();
      }
    }
  );

  it.each(DOCUMENTS)(
    '%s lists no carrier version while hybrid signing is off (#1199)',
    async (url) => {
      mockEnv['HYBRID_SIGNING_ENABLED'] = false;
      const app = await buildTransmitterApp();
      try {
        const response = await app.inject({ method: 'GET', url });
        expect(response.statusCode, response.body).toBe(200);
        expect(response.json()).not.toHaveProperty('pqc_ver_values_supported');
      } finally {
        await app.close();
      }
    }
  );

  it('the SSF configuration lists the carrier version of its hybrid SETs (#1235)', async () => {
    mockEnv['HYBRID_SIGNING_ENABLED'] = true;
    const app = await buildTransmitterApp();
    try {
      const response = await app.inject({
        method: 'GET',
        url: '/.well-known/ssf-configuration',
      });
      expect(response.statusCode, response.body).toBe(200);
      expect(response.json()).toMatchObject({
        pqc_ver_values_supported: ['urn:qauth:jws:parallel-hybrid:v1-rc.0'],
      });
    } finally {
      await app.close();
    }
  });

  it('the SSF configuration lists v1-rc.1 too once the SSF JWKS publishes an SLH-DSA key, never for a token key (#1235)', async () => {
    mockEnv['HYBRID_SIGNING_ENABLED'] = true;
    const slhDsa = {
      kty: 'AKP',
      alg: 'SLH-DSA-SHA2-128f',
      kid: 'slh-dsa',
      pub: 'x',
    };
    // A token key's SLH-DSA key does not make the SETs v1-rc.1.
    const tokenOnly = await buildTransmitterApp({ keys: [slhDsa] });
    const eventSet = await buildTransmitterApp(
      { keys: [] },
      { keys: [slhDsa] }
    );
    try {
      const url = '/.well-known/ssf-configuration';
      expect(
        (await tokenOnly.inject({ method: 'GET', url })).json()
      ).toMatchObject({
        pqc_ver_values_supported: ['urn:qauth:jws:parallel-hybrid:v1-rc.0'],
      });
      expect(
        (await eventSet.inject({ method: 'GET', url })).json()
      ).toMatchObject({
        pqc_ver_values_supported: [
          'urn:qauth:jws:parallel-hybrid:v1-rc.0',
          'urn:qauth:jws:parallel-hybrid:v1-rc.1',
        ],
      });
    } finally {
      await tokenOnly.close();
      await eventSet.close();
    }
  });
});
