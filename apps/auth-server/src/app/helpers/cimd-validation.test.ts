import type { FastifyInstance } from 'fastify';
import { beforeEach, describe, expect, it, vi } from 'vitest';

// The deployment's CIMD tuning keys only: the switch and the trust policy are
// the realm's (#534), read through `fastify.policyStore` from `CIMD` below.
const { ENV, egressGet } = vi.hoisted(() => ({
  ENV: {
    CIMD_CACHE_DEFAULT_TTL: 300,
    CIMD_CACHE_MAX_TTL: 3600,
    CIMD_MAX_DOCUMENT_BYTES: 65536,
    CIMD_FETCH_TIMEOUT_MS: 5000,
    REDIRECT_URI_CUSTOM_SCHEMES: ['myapp'] as string[],
    ID_JAG_ENABLED: false,
    ID_JAG_TRUSTED_ISSUERS: [] as string[],
  },
  egressGet: vi.fn(),
}));
vi.mock('../../config/env', () => ({ env: ENV }));
vi.mock('./egress-get', () => ({ egressGet }));

import { EgressError } from '@qauth-labs/fastify-plugin-egress';

import { blockedEgress, failedEgress } from '../../testing/egress';
import { testPolicyStore } from '../../testing/realm-policies';
import { testRealm } from '../../testing/request-realm';
import type { CimdPolicy } from './cimd-policy';
import {
  CIMD_VALIDATION_EGRESS_PURPOSE,
  validateCimdUrl,
} from './cimd-validation';
import { type ClientResolution, resolveClient } from './client-resolution';

const URL_ = 'https://app.example.com/oauth/client.json';
const ISSUER = 'https://auth.example.com/realms/acme';
const REALM = testRealm({ id: 'realm-1', name: 'acme', issuer: ISSUER });

const CIMD: { -readonly [K in keyof CimdPolicy]: CimdPolicy[K] } = {
  enabled: true,
  trustPolicy: 'accept-any-https',
  trustedDomains: [],
  deniedDomains: [],
};

/** An EC P-256 public key. */
const PUBLIC_KEY = {
  kty: 'EC',
  crv: 'P-256',
  x: 'f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU',
  y: 'x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0',
};
const KEYED = {
  token_endpoint_auth_methods_supported: ['private_key_jwt'],
  jwks: { keys: [PUBLIC_KEY] },
};
const TOKEN_EXCHANGE = 'urn:ietf:params:oauth:grant-type:token-exchange';

function doc(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    client_id: URL_,
    client_name: 'Example MCP client',
    redirect_uris: ['https://app.example.com/callback'],
    ...overrides,
  };
}

/** What the URL answers: a document, another answer, or an error of the egress client. */
type Answer =
  | { readonly status: number; readonly body: string }
  | { readonly error: Error };

const json = (body: unknown): Answer => ({
  status: 200,
  body: JSON.stringify(body),
});

/**
 * The fixtures: one document or answer for each rule, breaking it or meeting
 * it, and the realm's policy where it matters.
 */
const FIXTURES: readonly {
  readonly name: string;
  readonly url?: string;
  readonly answer?: Answer;
  readonly policy?: Partial<CimdPolicy>;
  readonly resources?: readonly string[];
  readonly destination?: 'passed' | 'blocked';
}[] = [
  { name: 'a valid document', answer: json(doc()) },
  { name: 'a URL with a fragment', url: `${URL_}#x` },
  { name: 'an http URL', url: 'http://app.example.com/c.json' },
  {
    name: 'a URL a parser would rewrite',
    url: 'https://APP.example.com/c.json',
  },
  { name: 'a URL with no path', url: 'https://app.example.com/' },
  { name: 'a URL with userinfo', url: 'https://me@app.example.com/c.json' },
  {
    name: 'a realm that switched CIMD off',
    answer: json(doc()),
    policy: { enabled: false },
  },
  {
    name: "the realm's issuer",
    url: `${ISSUER}/client.json`,
    answer: json(doc()),
  },
  {
    name: 'a registered protected resource',
    answer: json(doc()),
    resources: [URL_],
  },
  {
    name: 'a denied host',
    answer: json(doc()),
    policy: { deniedDomains: ['*.example.com'] },
  },
  {
    name: 'a host off the allow list',
    answer: json(doc()),
    policy: { trustPolicy: 'allowlist', trustedDomains: ['example.org'] },
  },
  {
    name: 'a host on the allow list',
    answer: json(doc()),
    policy: { trustPolicy: 'allowlist', trustedDomains: ['*.example.com'] },
  },
  { name: 'a private address', answer: { error: blockedEgress('private') } },
  {
    name: 'a redirect',
    answer: { error: blockedEgress('redirect', 'redirect') },
  },
  {
    name: 'a document too large',
    answer: { error: blockedEgress('size', 'size') },
  },
  { name: 'a timeout', answer: { error: failedEgress('slow') } },
  {
    name: 'a name that did not resolve',
    answer: {
      error: new EgressError({
        reason: 'network',
        outcome: 'failed',
        purpose: 'test',
        host: 'gone.example',
        message: 'ENOTFOUND',
      }),
    },
  },
  { name: 'an error of no egress kind', answer: { error: new Error('boom') } },
  { name: 'a 404', answer: { status: 404, body: '{}' } },
  { name: 'a 503', answer: { status: 503, body: '' } },
  { name: 'a 429', answer: { status: 429, body: '' } },
  {
    name: 'an answer that is not JSON',
    answer: { status: 200, body: '<html>' },
  },
  { name: 'JSON that is not an object', answer: json(['a']) },
  {
    name: 'a missing client_name',
    answer: json(doc({ client_name: undefined })),
  },
  { name: 'an empty redirect_uris', answer: json(doc({ redirect_uris: [] })) },
  {
    name: 'a client_uri too long',
    answer: json(doc({ client_uri: 'x'.repeat(2049) })),
  },
  {
    name: 'another client_id',
    answer: json(doc({ client_id: 'https://other.example.com/c.json' })),
  },
  {
    name: 'another client_id in a malformed document',
    answer: json(
      doc({ client_id: 'https://other.example.com/c.json', client_name: '' })
    ),
  },
  {
    name: 'a private key in jwks',
    answer: json(
      doc({ ...KEYED, jwks: { keys: [{ ...PUBLIC_KEY, d: 'secret' }] } })
    ),
  },
  {
    name: 'a redirect URI with a fragment',
    answer: json(doc({ redirect_uris: ['https://a.example.com/cb#f'] })),
  },
  {
    name: 'a plain-http redirect URI',
    answer: json(doc({ redirect_uris: ['http://app.example.com/cb'] })),
  },
  {
    name: 'a loopback redirect URI',
    answer: json(doc({ redirect_uris: ['http://127.0.0.1:8080/cb'] })),
  },
  {
    name: 'an unlisted bare scheme',
    answer: json(doc({ redirect_uris: ['otherapp:/cb'] })),
  },
  {
    name: 'a listed bare scheme',
    answer: json(doc({ redirect_uris: ['myapp:/cb'] })),
  },
  {
    name: 'a private-use scheme',
    answer: json(doc({ redirect_uris: ['com.example.app:/cb'] })),
  },
  {
    name: 'a redirect URI carrying state',
    answer: json(
      doc({ redirect_uris: ['https://app.example.com/cb?state=x'] })
    ),
  },
  {
    name: 'a redirect URI with a line break',
    answer: json(doc({ redirect_uris: ['https://a.example.com/c\nb'] })),
  },
  {
    name: 'a relative redirect URI',
    answer: json(doc({ redirect_uris: ['/cb'] })),
  },
  {
    name: 'a refused post-logout redirect URI',
    answer: json(
      doc({ post_logout_redirect_uris: ['http://app.example.com/bye'] })
    ),
  },
  {
    name: 'a back-channel logout URI of a refused form',
    answer: json(
      doc({ backchannel_logout_uri: 'http://app.example.com/logout' })
    ),
  },
  {
    name: 'a back-channel logout URI on a private address',
    answer: json(
      doc({ backchannel_logout_uri: 'https://internal.example.com/logout' })
    ),
    destination: 'blocked',
  },
  {
    name: 'only grant types QAuth lacks',
    answer: json(doc({ grant_types: ['implicit'] })),
  },
  {
    name: 'a grant type QAuth lacks beside one it has',
    answer: json(doc({ grant_types: ['implicit', 'authorization_code'] })),
  },
  {
    name: 'only response types QAuth lacks',
    answer: json(doc({ response_types: ['token'] })),
  },
  {
    name: 'both jwks and jwks_uri',
    answer: json(
      doc({ ...KEYED, jwks_uri: 'https://app.example.com/jwks.json' })
    ),
  },
  {
    name: 'a method outside the listed ones',
    answer: json(
      doc({
        token_endpoint_auth_methods_supported: ['none'],
        token_endpoint_auth_method: 'private_key_jwt',
      })
    ),
  },
  {
    name: 'private_key_jwt without keys',
    answer: json(
      doc({ token_endpoint_auth_methods_supported: ['private_key_jwt'] })
    ),
  },
  {
    name: 'private_key_jwt with an http jwks_uri',
    answer: json(
      doc({
        token_endpoint_auth_method: 'private_key_jwt',
        jwks_uri: 'http://app.example.com/jwks.json',
      })
    ),
  },
  { name: 'private_key_jwt with keys', answer: json(doc(KEYED)) },
  {
    name: 'only methods QAuth lacks',
    answer: json(
      doc({ token_endpoint_auth_methods_supported: ['client_secret_basic'] })
    ),
  },
  {
    name: 'keys without private_key_jwt',
    answer: json(doc({ jwks: { keys: [PUBLIC_KEY] } })),
  },
  {
    name: 'token exchange on a public client',
    answer: json(doc({ grant_types: ['authorization_code', TOKEN_EXCHANGE] })),
  },
  {
    name: 'only token exchange on a public client',
    answer: json(doc({ grant_types: [TOKEN_EXCHANGE] })),
  },
  {
    name: 'only token exchange on a confidential client',
    answer: json(doc({ ...KEYED, grant_types: [TOKEN_EXCHANGE] })),
  },
  { name: 'a scope', answer: json(doc({ scope: 'openid profile' })) },
  {
    name: 'a session flag that is not a boolean',
    answer: json(doc({ backchannel_logout_session_required: 'yes' })),
  },
];

function fastifyStub(fixture: (typeof FIXTURES)[number]) {
  const store = new Map<string, string>();
  return {
    redis: {
      get: vi.fn(async (k: string) => store.get(k) ?? null),
      set: vi.fn(async (k: string, v: string) => {
        store.set(k, v);
        return 'OK';
      }),
      del: vi.fn(
        async (...keys: string[]) => keys.filter((k) => store.delete(k)).length
      ),
    },
    store,
    log: { debug: vi.fn(), info: vi.fn(), warn: vi.fn(), error: vi.fn() },
    egress: {
      validateDestination: vi.fn(async () => {
        if (fixture.destination === 'blocked') throw blockedEgress('private');
      }),
    },
    repositories: {
      refreshTokens: { revokeAllForClient: vi.fn(async () => 0) },
      protectedResources: {
        findByResource: vi.fn(async (_realmId: string, resource: string) =>
          (fixture.resources ?? []).includes(resource)
            ? { resource, scopes: [] }
            : undefined
        ),
      },
      oauthClients: {
        findByClientId: vi.fn(async () => undefined),
        upsertCimdClient: vi.fn(async (row: Record<string, unknown>) => ({
          ...row,
          id: '11111111-1111-1111-1111-111111111111',
          audience: null,
          dynamicRegisteredAt: null,
          createdAt: 1,
          updatedAt: 1,
        })),
      },
    },
    passwordHasher: { hashPassword: vi.fn(async () => 'argon2id$sentinel') },
    policyStore: testPolicyStore({}, { registration: { cimd: CIMD } }),
  } as unknown as FastifyInstance & { store: Map<string, string> };
}

function answer(fixture: (typeof FIXTURES)[number]) {
  egressGet.mockReset();
  const reply = fixture.answer ?? json(doc());
  if ('error' in reply) egressGet.mockRejectedValue(reply.error);
  else
    egressGet.mockResolvedValue({
      ...reply,
      headers: { 'cache-control': 'max-age=60' },
    });
}

/** The verdict of what authorization resolved. */
function authorizationVerdict(resolution: ClientResolution): string {
  if (resolution.client !== null) return 'accepted';
  return resolution.failure === 'transient' ? 'unavailable' : 'refused';
}

beforeEach(() => {
  CIMD.enabled = true;
  CIMD.trustPolicy = 'accept-any-https';
  CIMD.trustedDomains = [];
  CIMD.deniedDomains = [];
});

describe('validateCimdUrl gives the verdict of the authorization path', () => {
  it.each(FIXTURES.map((fixture) => [fixture.name, fixture] as const))(
    '%s',
    async (_name, fixture) => {
      Object.assign(CIMD, fixture.policy ?? {});
      const url = fixture.url ?? URL_;

      answer(fixture);
      const authorization = authorizationVerdict(
        await resolveClient(fastifyStub(fixture), REALM, url)
      );
      answer(fixture);
      const validation = await validateCimdUrl(
        fastifyStub(fixture),
        REALM,
        url
      );

      expect(validation.verdict).toBe(authorization);
      const errors = validation.findings.filter(
        (finding) => finding.severity === 'error'
      );
      expect(errors.length > 0).toBe(authorization !== 'accepted');
    }
  );

  it('covers an accepted, a refused and an unavailable verdict', async () => {
    const verdicts = new Set<string>();
    for (const fixture of FIXTURES) {
      Object.assign(
        CIMD,
        {
          enabled: true,
          trustPolicy: 'accept-any-https',
          trustedDomains: [],
          deniedDomains: [],
        },
        fixture.policy ?? {}
      );
      answer(fixture);
      verdicts.add(
        (
          await validateCimdUrl(
            fastifyStub(fixture),
            REALM,
            fixture.url ?? URL_
          )
        ).verdict
      );
    }
    expect([...verdicts].sort()).toEqual([
      'accepted',
      'refused',
      'unavailable',
    ]);
  });
});

describe('validateCimdUrl', () => {
  it('fetches as authorization does: a client URL through the egress client, with its limits', async () => {
    answer({ name: 'valid' });
    const fastify = fastifyStub({ name: 'valid' });

    await validateCimdUrl(fastify, REALM, URL_);

    expect(egressGet).toHaveBeenCalledWith(fastify, URL_, {
      purpose: CIMD_VALIDATION_EGRESS_PURPOSE,
      source: 'client',
      realm: 'acme',
      timeoutMs: 5000,
      maxBytes: 65536,
    });
  });

  it.each<[string, Omit<(typeof FIXTURES)[number], 'name'>]>([
    [
      'a URL that is no CIMD client_id',
      { url: 'http://app.example.com/c.json' },
    ],
    ['a realm that switched CIMD off', { policy: { enabled: false } }],
    ['a denied host', { policy: { deniedDomains: ['app.example.com'] } }],
    ['a reserved client_id', { resources: [URL_] }],
  ])('fetches nothing for %s', async (_name, fixture) => {
    Object.assign(CIMD, fixture.policy ?? {});
    answer({ name: 'valid' });

    const { verdict } = await validateCimdUrl(
      fastifyStub({ name: 'x', ...fixture }),
      REALM,
      fixture.url ?? URL_
    );

    expect(verdict).toBe('refused');
    expect(egressGet).not.toHaveBeenCalled();
  });

  it('neither reads nor writes the document cache of authorization', async () => {
    answer({ name: 'valid' });
    const fastify = fastifyStub({ name: 'valid' });

    await validateCimdUrl(fastify, REALM, URL_);

    expect(fastify.redis.get).not.toHaveBeenCalled();
    expect(fastify.redis.set).not.toHaveBeenCalled();
    expect(fastify.store.size).toBe(0);
  });

  it('says why a private address cannot be fetched', async () => {
    const fixture = {
      name: 'private',
      answer: { error: blockedEgress('10.0.0.1') },
    };
    answer(fixture);

    const { verdict, findings } = await validateCimdUrl(
      fastifyStub(fixture),
      REALM,
      URL_
    );

    expect(verdict).toBe('unavailable');
    expect(findings).toEqual([
      expect.objectContaining({
        code: 'fetch_address_not_public',
        severity: 'error',
        message: expect.stringMatching(/private, loopback, link-local/),
      }),
    ]);
    expect(JSON.stringify(findings)).not.toContain('10.0.0.1');
  });

  it('answers findings only: no member of the document, no header, no server reason', async () => {
    const secret = 'do-not-echo-this-value';
    const fixture = {
      name: 'echo',
      answer: json(
        doc({
          client_name: secret,
          redirect_uris: [`https://app.example.com/cb#${secret}`],
          [secret]: secret,
        })
      ),
    };
    answer(fixture);

    const validation = await validateCimdUrl(fastifyStub(fixture), REALM, URL_);

    expect(Object.keys(validation).sort()).toEqual(['findings', 'verdict']);
    expect(validation.findings.length).toBeGreaterThan(0);
    for (const finding of validation.findings) {
      expect(Object.keys(finding).sort()).toEqual([
        'code',
        'field',
        'hint',
        'message',
        'severity',
      ]);
    }
    const text = JSON.stringify(validation);
    expect(text).not.toContain(secret);
    expect(text).not.toContain('max-age');
  });

  it('warns of a back-channel logout URI on a private address, as authorization drops it', async () => {
    const fixture = {
      name: 'backchannel',
      answer: json(
        doc({ backchannel_logout_uri: 'https://internal.example.com/logout' })
      ),
      destination: 'blocked' as const,
    };
    answer(fixture);

    const { verdict, findings } = await validateCimdUrl(
      fastifyStub(fixture),
      REALM,
      URL_
    );

    expect(verdict).toBe('accepted');
    expect(findings).toEqual([
      expect.objectContaining({
        code: 'backchannel_logout_uri_ignored',
        severity: 'warning',
        field: 'backchannel_logout_uri',
      }),
    ]);
  });
});
