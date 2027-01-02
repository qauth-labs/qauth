import { InvalidClientError } from '@qauth-labs/shared-errors';
import type { FastifyInstance } from 'fastify';
import {
  afterEach,
  beforeEach,
  describe,
  expect,
  it,
  type Mock,
  vi,
} from 'vitest';

// The deployment's CIMD tuning keys only: the switch and the trust policy are
// the realm's (#534), passed as `POLICY`, so a read of them from the
// environment would find nothing here.
const { ENV, egressGet } = vi.hoisted(() => ({
  ENV: {
    CIMD_CACHE_DEFAULT_TTL: 300,
    CIMD_CACHE_MAX_TTL: 3600,
    CIMD_MAX_DOCUMENT_BYTES: 65536,
    CIMD_FETCH_TIMEOUT_MS: 5000,
    REDIRECT_URI_CUSTOM_SCHEMES: [] as string[],
  },
  egressGet: vi.fn(),
}));

vi.mock('../../config/env', () => ({ env: ENV }));

vi.mock('./egress-get', () => ({ egressGet }));

import { EgressError } from '@qauth-labs/fastify-plugin-egress';

import { blockedEgress, failedEgress } from '../../testing/egress';
import {
  CimdAddressFailure,
  CimdClientIdMismatchError,
  cimdDocumentSchema,
  cimdTokenEndpointAuthMethod,
  CimdTransientFailure,
  fetchAndValidateCimdDocument,
  isCimdClientId,
  resolveCacheTtlSeconds,
  toCimdClientInsert,
} from './cimd';
import type { CimdPolicy } from './cimd-policy';

const CLIENT_ID = 'https://app.example.com/oauth/client-metadata.json';

/** The realm's CIMD policy (#534); the seeded defaults before each test. */
const POLICY: { -readonly [K in keyof CimdPolicy]: CimdPolicy[K] } = {
  enabled: true,
  trustPolicy: 'accept-any-https',
  trustedDomains: [],
  deniedDomains: [],
};

function validDoc(overrides: Record<string, unknown> = {}) {
  return {
    client_id: CLIENT_ID,
    client_name: 'Example MCP Client',
    redirect_uris: ['https://app.example.com/callback'],
    ...overrides,
  };
}

function fastifyStub() {
  const store = new Map<string, string>();
  const fake = {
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
  };
  return fake as unknown as FastifyInstance & typeof fake;
}

/** Expire the fresh copies the stub holds, keeping the last valid ones. */
function expireFreshCopies(fastify: { store: Map<string, string> }) {
  for (const key of [...fastify.store.keys()]) {
    if (key.startsWith('cimd:doc:')) fastify.store.delete(key);
  }
}

function ok(body: unknown, headers: Record<string, string> = {}) {
  return { status: 200, body: JSON.stringify(body), headers };
}

beforeEach(() => {
  egressGet.mockReset();
  POLICY.enabled = true;
  POLICY.trustPolicy = 'accept-any-https';
  POLICY.trustedDomains = [];
  POLICY.deniedDomains = [];
});

describe('isCimdClientId', () => {
  it('accepts https URLs with a path component', () => {
    expect(isCimdClientId('https://app.example.com/client.json')).toBe(true);
    expect(isCimdClientId('https://a.test/.well-known/oauth-client')).toBe(
      true
    );
  });

  it('rejects opaque ids, http, bare origins, and fragments', () => {
    expect(isCimdClientId('app-123')).toBe(false); // opaque pre-registered id
    expect(isCimdClientId('550e8400-e29b-41d4-a716-446655440000')).toBe(false); // DCR uuid
    expect(isCimdClientId('http://app.example.com/client.json')).toBe(false); // not https
    expect(isCimdClientId('https://app.example.com')).toBe(false); // bare origin, no path
    expect(isCimdClientId('https://app.example.com/')).toBe(false); // root path only
    expect(isCimdClientId('https://app.example.com/c.json#x')).toBe(false); // fragment
  });

  // CIMD -03 §3 (#1178): the server MUST NOT normalise a Client Identifier URL,
  // so one that is not already the URL QAuth fetches is refused, not fetched
  // under another name.
  it.each([
    ['an empty fragment', 'https://app.example.com/c.json#'],
    ['userinfo', 'https://user@app.example.com/c.json'],
    ['an empty userinfo', 'https://@app.example.com/c.json'],
    ['a dot segment', 'https://app.example.com/a/../c.json'],
    ['a single-dot segment', 'https://app.example.com/./c.json'],
    [
      'a percent-encoded dot segment',
      'https://app.example.com/a/%2e%2e/c.json',
    ],
    ['the default port', 'https://app.example.com:443/c.json'],
    ['an upper-case host', 'https://App.example.com/c.json'],
    ['an upper-case scheme', 'HTTPS://app.example.com/c.json'],
    ['a backslash', 'https://app.example.com\\c.json'],
    [
      'a character the parser percent-encodes',
      'https://app.example.com/c{1}.json',
    ],
    ['the root path with a query', 'https://app.example.com/?client=1'],
  ])('refuses a client_id with %s (-03 §3)', (_label, clientId) => {
    expect(isCimdClientId(clientId)).toBe(false);
  });

  it.each([
    ['a port other than the default', 'https://app.example.com:8443/c.json'],
    [
      'a query (SHOULD NOT, not MUST NOT)',
      'https://app.example.com/c.json?v=1',
    ],
    ['percent-encoding the parser keeps', 'https://app.example.com/c%7e.json'],
  ])('accepts a client_id with %s', (_label, clientId) => {
    expect(isCimdClientId(clientId)).toBe(true);
  });

  it('refuses an over-long or non-ASCII client_id BEFORE parsing it as a URL', () => {
    // `new URL()` is quadratic in the distinct non-ASCII characters of a host,
    // and this runs for any unknown client_id, including one from an HTTP
    // Basic header or a client assertion. A CIMD client_id is an ASCII URL of
    // at most 2048 characters (the document schema's own bound).
    const cjkHost = Array.from({ length: 1000 }, (_, i) =>
      String.fromCodePoint(0x4e00 + i)
    ).join('');
    const atBound = `https://app.example.com/${'a'.repeat(2048 - 'https://app.example.com/'.length)}`;
    const URLConstructor = globalThis.URL;
    const constructed = vi.fn();
    vi.stubGlobal(
      'URL',
      class extends URLConstructor {
        constructor(...args: ConstructorParameters<typeof URL>) {
          constructed();
          super(...args);
        }
      }
    );
    try {
      expect(isCimdClientId(`https://${cjkHost}/client.json`)).toBe(false);
      expect(isCimdClientId('https://bücher.example/client.json')).toBe(false);
      expect(isCimdClientId(`${atBound}a`)).toBe(false);
      expect(constructed).not.toHaveBeenCalled();
    } finally {
      vi.unstubAllGlobals();
    }
    expect(isCimdClientId(atBound)).toBe(true);
    expect(isCimdClientId('https://xn--bcher-kva.example/client.json')).toBe(
      true
    );
  });
});

describe('resolveCacheTtlSeconds', () => {
  it('honours Cache-Control max-age, clamped to the max', () => {
    expect(
      resolveCacheTtlSeconds({ 'cache-control': 'public, max-age=120' })
    ).toBe(120);
    expect(resolveCacheTtlSeconds({ 'cache-control': 'max-age=999999' })).toBe(
      ENV.CIMD_CACHE_MAX_TTL
    );
  });

  it('returns 0 (do not cache) for no-store / no-cache', () => {
    expect(resolveCacheTtlSeconds({ 'cache-control': 'no-store' })).toBe(0);
    expect(
      resolveCacheTtlSeconds({ 'cache-control': 'private, no-cache' })
    ).toBe(0);
  });

  it('falls back to the default TTL with no usable headers', () => {
    expect(resolveCacheTtlSeconds({})).toBe(ENV.CIMD_CACHE_DEFAULT_TTL);
  });
});

describe('fetchAndValidateCimdDocument', () => {
  it('happy path: fetches, validates, caches, and returns the document', async () => {
    const fastify = fastifyStub();
    egressGet.mockResolvedValue(
      ok(validDoc(), { 'cache-control': 'max-age=600' })
    );

    const doc = await fetchAndValidateCimdDocument(fastify, CLIENT_ID, POLICY);

    expect(doc.client_id).toBe(CLIENT_ID);
    expect(doc.client_name).toBe('Example MCP Client');
    expect(doc.redirect_uris).toEqual(['https://app.example.com/callback']);
    expect(egressGet).toHaveBeenCalledTimes(1);
    // The client names its own URL: a `client` destination, which the
    // deployment allowlist never opens (ADR-019 Decision 8).
    expect(egressGet).toHaveBeenCalledWith(fastify, CLIENT_ID, {
      purpose: 'cimd',
      source: 'client',
      timeoutMs: 5000,
      maxBytes: 65536,
    });
    // Kept as the last valid copy for CIMD_CACHE_MAX_TTL longer (CIMD -03
    // §6.1, #1178), written first, then cached with the clamped max-age
    // (600 < max 3600) under the namespace of draft -03's reading.
    const sets = (fastify.redis.set as Mock).mock.calls;
    expect(sets[0]?.[0]).toMatch(/^cimd:last:/);
    expect(sets[0]?.[3]).toBe(600 + 3600);
    expect(sets[1]?.[0]).toMatch(/^cimd:doc:03:[0-9a-f]{64}$/);
    expect(sets[1]?.[3]).toBe(600);
  });

  it('rejects when the document client_id does not equal the URL (impersonation)', async () => {
    const fastify = fastifyStub();
    egressGet.mockResolvedValue(
      ok(validDoc({ client_id: 'https://evil.example/other.json' }))
    );

    await expect(
      fetchAndValidateCimdDocument(fastify, CLIENT_ID, POLICY)
    ).rejects.toBeInstanceOf(InvalidClientError);
  });

  it('rejects a document missing required fields', async () => {
    const fastify = fastifyStub();
    egressGet.mockResolvedValue(ok({ client_id: CLIENT_ID })); // no client_name / redirect_uris

    await expect(
      fetchAndValidateCimdDocument(fastify, CLIENT_ID, POLICY)
    ).rejects.toBeInstanceOf(InvalidClientError);
  });

  it('rejects invalid JSON', async () => {
    const fastify = fastifyStub();
    egressGet.mockResolvedValue({
      status: 200,
      body: '<<not json>>',
      headers: {},
    });

    await expect(
      fetchAndValidateCimdDocument(fastify, CLIENT_ID, POLICY)
    ).rejects.toBeInstanceOf(InvalidClientError);
  });

  it('surfaces an SSRF-blocked target as one that cannot be fetched now, and never caches it', async () => {
    const fastify = fastifyStub();
    egressGet.mockRejectedValue(blockedEgress('resolves to 169.254.169.254'));

    await expect(
      fetchAndValidateCimdDocument(fastify, CLIENT_ID, POLICY)
    ).rejects.toBeInstanceOf(CimdAddressFailure);
    expect(fastify.redis.set).not.toHaveBeenCalled();
  });

  it.each(['https://127.0.0.1/client.json', 'https://[::1]/client.json'])(
    'refuses %s for good: the caller wrote the address itself',
    async (clientId) => {
      egressGet.mockRejectedValue(blockedEgress('is a loopback address'));

      const refusal = await fetchAndValidateCimdDocument(
        fastifyStub(),
        clientId,
        POLICY
      ).catch((error: unknown) => error);

      expect(refusal).toBeInstanceOf(InvalidClientError);
      expect(refusal).not.toBeInstanceOf(CimdAddressFailure);
    }
  );

  it('rejects a non-200 fetch', async () => {
    const fastify = fastifyStub();
    egressGet.mockResolvedValue({ status: 404, body: '', headers: {} });

    await expect(
      fetchAndValidateCimdDocument(fastify, CLIENT_ID, POLICY)
    ).rejects.toBeInstanceOf(InvalidClientError);
  });

  it('serves a cached document without re-fetching (cache-header behaviour)', async () => {
    const fastify = fastifyStub();
    egressGet.mockResolvedValue(
      ok(validDoc(), { 'cache-control': 'max-age=600' })
    );

    await fetchAndValidateCimdDocument(fastify, CLIENT_ID, POLICY); // populate cache
    expect(egressGet).toHaveBeenCalledTimes(1);

    const second = await fetchAndValidateCimdDocument(
      fastify,
      CLIENT_ID,
      POLICY
    );
    expect(second.client_id).toBe(CLIENT_ID);
    // No second network fetch — served from cache.
    expect(egressGet).toHaveBeenCalledTimes(1);
  });

  it('does NOT cache when the response says no-store (re-fetches next time)', async () => {
    const fastify = fastifyStub();
    egressGet.mockResolvedValue(
      ok(validDoc(), { 'cache-control': 'no-store' })
    );

    await fetchAndValidateCimdDocument(fastify, CLIENT_ID, POLICY);
    await fetchAndValidateCimdDocument(fastify, CLIENT_ID, POLICY);

    expect(fastify.redis.set).not.toHaveBeenCalled();
    expect(egressGet).toHaveBeenCalledTimes(2);
  });

  it('rejects when CIMD is disabled', async () => {
    POLICY.enabled = false;
    const fastify = fastifyStub();
    egressGet.mockResolvedValue(ok(validDoc()));

    await expect(
      fetchAndValidateCimdDocument(fastify, CLIENT_ID, POLICY)
    ).rejects.toBeInstanceOf(InvalidClientError);
    expect(egressGet).not.toHaveBeenCalled();
  });

  it('enforces the allowlist trust policy', async () => {
    POLICY.trustPolicy = 'allowlist';
    POLICY.trustedDomains = ['trusted.example'];
    const fastify = fastifyStub();
    egressGet.mockResolvedValue(ok(validDoc()));

    // app.example.com is not allowlisted → rejected before any fetch.
    await expect(
      fetchAndValidateCimdDocument(fastify, CLIENT_ID, POLICY)
    ).rejects.toBeInstanceOf(InvalidClientError);
    expect(egressGet).not.toHaveBeenCalled();
  });

  it('accepts a wildcard-allowlisted subdomain', async () => {
    POLICY.trustPolicy = 'allowlist';
    POLICY.trustedDomains = ['*.example.com'];
    const fastify = fastifyStub();
    egressGet.mockResolvedValue(ok(validDoc()));

    const doc = await fetchAndValidateCimdDocument(fastify, CLIENT_ID, POLICY);
    expect(doc.client_id).toBe(CLIENT_ID);
  });

  it('refuses a host on the denylist whatever the trust policy, before any fetch (#696)', async () => {
    const fastify = fastifyStub();
    egressGet.mockResolvedValue(ok(validDoc()));

    for (const deniedDomains of [
      ['app.example.com'],
      ['*.example.com'],
      ['APP.example.com'],
    ]) {
      for (const trust of [
        { trustPolicy: 'accept-any-https', trustedDomains: [] },
        { trustPolicy: 'allowlist', trustedDomains: ['app.example.com'] },
      ] as const) {
        await expect(
          fetchAndValidateCimdDocument(fastify, CLIENT_ID, {
            enabled: true,
            ...trust,
            trustedDomains: [...trust.trustedDomains],
            deniedDomains: deniedDomains.map((entry) => entry.toLowerCase()),
          }),
          JSON.stringify({ deniedDomains, trust })
        ).rejects.toMatchObject({
          errorDescription: 'client_id host is on the CIMD denylist',
        });
      }
    }
    expect(egressGet).not.toHaveBeenCalled();

    // The host's fully qualified spelling, with its root dot, is the same host.
    for (const deniedDomains of [['app.example.com'], ['*.example.com']]) {
      await expect(
        fetchAndValidateCimdDocument(
          fastify,
          'https://app.example.com./client.json',
          {
            ...POLICY,
            deniedDomains,
          }
        ),
        JSON.stringify(deniedDomains)
      ).rejects.toMatchObject({
        errorDescription: 'client_id host is on the CIMD denylist',
      });
    }
    expect(egressGet).not.toHaveBeenCalled();

    // A sibling or a parent of a denied host is not denied.
    for (const deniedDomains of [
      ['other.example.com'],
      ['*.app.example.com'],
    ]) {
      const doc = await fetchAndValidateCimdDocument(fastify, CLIENT_ID, {
        ...POLICY,
        deniedDomains,
      });
      expect(doc.client_id).toBe(CLIENT_ID);
    }
  });

  it('trusts no host under the allowlist policy with no domains (#534)', async () => {
    const fastify = fastifyStub();
    egressGet.mockResolvedValue(ok(validDoc()));

    await expect(
      fetchAndValidateCimdDocument(fastify, CLIENT_ID, {
        enabled: true,
        trustPolicy: 'allowlist',
        trustedDomains: [],
        deniedDomains: [],
      })
    ).rejects.toMatchObject({
      errorDescription: 'client_id host is not in the CIMD trust allowlist',
    });
    expect(egressGet).not.toHaveBeenCalled();
  });

  // The cache holds a URL's document for every realm; each realm's switch and
  // trust policy run before it is read (#534), so a document one realm
  // resolved never serves a realm that refuses its host or CIMD itself.
  it.each([
    [
      'an allowlist with no domains',
      {
        enabled: true,
        trustPolicy: 'allowlist',
        trustedDomains: [],
        deniedDomains: [],
      },
    ],
    [
      'CIMD switched off',
      {
        enabled: false,
        trustPolicy: 'accept-any-https',
        trustedDomains: [],
        deniedDomains: [],
      },
    ],
  ] as const)(
    'refuses a document another realm cached, for a realm with %s (#534)',
    async (_label, other) => {
      const fastify = fastifyStub();
      egressGet.mockResolvedValue(ok(validDoc()));
      await fetchAndValidateCimdDocument(fastify, CLIENT_ID, POLICY);
      // The fresh copy and the last valid one.
      expect(fastify.redis.set).toHaveBeenCalledTimes(2);

      await expect(
        fetchAndValidateCimdDocument(fastify, CLIENT_ID, {
          ...other,
          trustedDomains: [...other.trustedDomains],
          deniedDomains: [],
        })
      ).rejects.toBeInstanceOf(InvalidClientError);
      // Refused before the cache was read, and with no second fetch.
      expect(fastify.redis.get).toHaveBeenCalledOnce();
      expect(egressGet).toHaveBeenCalledOnce();
    }
  );

  it('recognises the is_agent indicator in the metadata document (ADR-007 §2)', async () => {
    const fastify = fastifyStub();
    egressGet.mockResolvedValue(ok(validDoc({ is_agent: true })));

    const doc = await fetchAndValidateCimdDocument(fastify, CLIENT_ID, POLICY);
    expect(doc.is_agent).toBe(true);
  });
});

describe('toCimdClientInsert — agent classification (ADR-007 §2)', () => {
  const REALM = 'realm-1';
  const SENTINEL = '$argon2id$v=19$m=65536,t=3,p=4$c2FsdA$ZGlnZXN0';

  it('defaults isAgent to false when the document omits the indicator', () => {
    const doc = cimdDocumentSchema.parse(validDoc());
    const insert = toCimdClientInsert(REALM, CLIENT_ID, doc, SENTINEL);
    expect(insert.isAgent).toBe(false);
  });

  it('sets isAgent true when the document declares is_agent', () => {
    const doc = cimdDocumentSchema.parse(validDoc({ is_agent: true }));
    const insert = toCimdClientInsert(REALM, CLIENT_ID, doc, SENTINEL);
    expect(insert.isAgent).toBe(true);
  });
});

// #509: one rule for QAuth's reserved namespaces (ADR-019, amended
// 2026-10-26). A document's `audience` and `resource` are never stored, so a
// `urn:qauth:aud:` value there is ignored, as a `qauth:` scope in its `scope`
// is; the document still resolves.
describe('toCimdClientInsert — the reserved urn:qauth:aud: namespace (#509)', () => {
  it.each([
    ['audience', 'urn:qauth:aud:developer:v1-rc.1'],
    ['audience', ['https://api.example.com', 'urn:qauth:aud:admin:v1-rc.0']],
    ['resource', 'URN:QAUTH:AUD:account:v1-rc.1'],
    ['resource', ['urn:qauth:aud:other']],
  ])(
    'ignores a document whose %s names %j, and grants nothing for it',
    (member, value) => {
      const doc = cimdDocumentSchema.parse(validDoc({ [member]: value }));
      expect(doc).not.toHaveProperty(member);
      const insert = toCimdClientInsert('realm-1', CLIENT_ID, doc, 'sentinel');
      expect(insert).not.toHaveProperty('audience');
      expect(insert.scopes).toEqual([]);
    }
  );

  it('resolves such a document through the cache too', async () => {
    const fastify = fastifyStub();
    egressGet.mockResolvedValue(
      ok(validDoc({ resource: 'urn:qauth:aud:developer:v1-rc.1' }), {
        'cache-control': 'max-age=600',
      })
    );
    await fetchAndValidateCimdDocument(fastify, CLIENT_ID, POLICY);
    const cached = await fetchAndValidateCimdDocument(
      fastify,
      CLIENT_ID,
      POLICY
    );
    expect(egressGet).toHaveBeenCalledTimes(1);
    expect(() =>
      toCimdClientInsert('realm-1', CLIENT_ID, cached, 'sentinel')
    ).not.toThrow();
  });
});

describe('toCimdClientInsert — never operator-provisioned (ANT-2026-O8U3P920)', () => {
  it('pins provisionedByOperator to false, whatever the document says', () => {
    // The document's host chose the redirect URIs, so a CIMD client never
    // receives authorization errors by automatic redirect.
    const doc = cimdDocumentSchema.parse(
      validDoc({ provisioned_by_operator: true, provisionedByOperator: true })
    );
    const insert = toCimdClientInsert('realm-1', CLIENT_ID, doc, 'sentinel');
    expect(insert.provisionedByOperator).toBe(false);
  });
});

describe('toCimdClientInsert — scopes in the reserved qauth: namespace (#507)', () => {
  // The document's scope is never stored, so a qauth: scope there is ignored
  // like any other: the client resolves, and holds no scope from it.
  it.each([
    'openid qauth:admin:read',
    'qauth:admin:write',
    'profile qauth:admin:security',
    'QAUTH:admin:read',
    'admin:org admin:read',
  ])('materialises a document whose scope is %j, with no scope', (scope) => {
    const doc = cimdDocumentSchema.parse(validDoc({ scope }));
    expect(
      toCimdClientInsert('realm-1', CLIENT_ID, doc, 'sentinel').scopes
    ).toEqual([]);
  });
});

describe('toCimdClientInsert — no ID-JAG target (ADR-011, #434)', () => {
  it('pins idJagTargets to [], whatever the document says', () => {
    // Which foreign parties a client may name in an ID-JAG is the operator's
    // decision (seed manifest only); a metadata document cannot make it.
    const doc = cimdDocumentSchema.parse(
      validDoc({
        id_jag_targets: ['https://as.partner.example'],
        idJagTargets: ['https://as.partner.example'],
      })
    );
    const insert = toCimdClientInsert('realm-1', CLIENT_ID, doc, 'sentinel');
    expect(insert.idJagTargets).toEqual([]);
  });
});

describe('toCimdClientInsert — no agent type it may start (ADR-014 §11, #1687)', () => {
  it('pins spawnAllowlist to [], whatever the document says', () => {
    const doc = cimdDocumentSchema.parse(
      validDoc({
        is_agent: true,
        spawn_allowlist: ['reviewer'],
        spawnAllowlist: ['reviewer'],
      })
    );
    const insert = toCimdClientInsert('realm-1', CLIENT_ID, doc, 'sentinel');
    expect(insert.spawnAllowlist).toEqual([]);
  });
});

describe('toCimdClientInsert — no right of an agent type (ADR-014 §5, #1701)', () => {
  it('pins registeredRights to {}, whatever the document says', () => {
    const rights = { github: { actions: ['contents:write'] } };
    const doc = cimdDocumentSchema.parse(
      validDoc({
        is_agent: true,
        registered_rights: rights,
        registeredRights: rights,
      })
    );
    const insert = toCimdClientInsert('realm-1', CLIENT_ID, doc, 'sentinel');
    expect(insert.registeredRights).toEqual({});
  });
});

describe('toCimdClientInsert — no resource to report about (ADR-014 §7, #1678)', () => {
  it('pins eventAudiences to null, whatever the document says', () => {
    const audiences = ['https://notes.example.com/api'];
    const doc = cimdDocumentSchema.parse(
      validDoc({ event_audiences: audiences, eventAudiences: audiences })
    );
    const insert = toCimdClientInsert('realm-1', CLIENT_ID, doc, 'sentinel');
    expect(insert.eventAudiences).toBeNull();
  });
});

describe('toCimdClientInsert — never DPoP-bound by its document (RFC 9449 §5.2, #480)', () => {
  it('pins dpopBoundAccessTokens to false, whatever the document says', () => {
    // RFC 9449 §5.2 defines `dpop_bound_access_tokens` as client metadata, but
    // in QAuth only the operator sets it (seed manifest only).
    const doc = cimdDocumentSchema.parse(
      validDoc({ dpop_bound_access_tokens: true, dpopBoundAccessTokens: true })
    );
    const insert = toCimdClientInsert('realm-1', CLIENT_ID, doc, 'sentinel');
    expect(insert.dpopBoundAccessTokens).toBe(false);
  });
});

describe('toCimdClientInsert — never first party (ADR-017 Decision 2, #631)', () => {
  it('omits the first-party columns, whatever the document says', () => {
    // First-partyness is the operator's to set. The insert never names the
    // columns, so the repository writes NULL on insert and its conflict
    // update never touches them; the database refuses a profile on a CIMD row.
    const doc = cimdDocumentSchema.parse(
      validDoc({
        first_party_profile: 'native_backend',
        first_party_policy: { flows: ['login', 'register'] },
        first_party_reason: 'trust me',
        firstPartyProfile: 'web_redirect',
      })
    );
    const insert = toCimdClientInsert('realm-1', CLIENT_ID, doc, 'sentinel');
    for (const key of [
      'firstPartyProfile',
      'firstPartyPolicy',
      'firstPartyReason',
    ]) {
      expect(insert, key).not.toHaveProperty(key);
    }
  });
});

describe('toCimdClientInsert — grant/response type tolerance (RFC 7591 §2)', () => {
  const REALM = 'realm-1';
  const SENTINEL = '$argon2id$v=19$m=65536,t=3,p=4$c2FsdA$ZGlnZXN0';

  it('materialises portless loopback redirect_uris verbatim (Claude Code shape, #414)', () => {
    // Claude Code's CIMD document declares its loopback callbacks without a
    // port; the ephemeral port only exists at authorization time and is
    // matched by redirectUriMatchesRegistered (RFC 8252 §7.3).
    const redirectUris = [
      'http://localhost/callback',
      'http://127.0.0.1/callback',
    ];
    const doc = cimdDocumentSchema.parse(
      validDoc({ redirect_uris: redirectUris })
    );
    const insert = toCimdClientInsert(REALM, CLIENT_ID, doc, SENTINEL);
    expect(insert.redirectUris).toEqual(redirectUris);
  });

  // Regression (ANT-2026-D0XJAT8S follow-up): one redirect URI registration
  // would refuse makes the whole document unusable, exactly as DCR refuses the
  // whole request — it is no longer dropped while the rest is accepted.
  it('keeps every redirect_uri when registration would accept them all', () => {
    const uris = [
      'https://app.example.com/callback',
      'http://localhost/callback',
      'http://127.0.0.1:8765/callback',
      // A query of other parameters is no authorization response's (#929).
      'https://app.example.com/callback?tab=1',
    ];
    const doc = cimdDocumentSchema.parse(validDoc({ redirect_uris: uris }));
    expect(
      toCimdClientInsert(REALM, CLIENT_ID, doc, SENTINEL).redirectUris
    ).toEqual(uris);
  });

  it.each([
    ['plain http to a non-loopback host', 'http://app.example.com/callback'],
    ['a fragment', 'https://app.example.com/cb#fragment'],
    [
      'a loopback literal registration does not accept',
      'http://127.0.0.2/callback',
    ],
    ['something that is not a URI', 'not a uri'],
    // Found while fixing the findings of scan qauth-20261015-005.
    ['a javascript: scheme', 'javascript:alert(document.domain)'],
    ['a scheme that is not a reverse domain name', 'myapp:/callback'],
    // OAuth 2.1 §2.3 (draft-ietf-oauth-v2-1@17, #929).
    ['code in its query', 'https://app.example.com/callback?code=1'],
    ['state in its query', 'https://app.example.com/callback?state=a'],
    ['iss in its query', 'https://app.example.com/callback?iss=x'],
    ['error in its query', 'https://app.example.com/callback?error=e'],
  ])(
    'refuses the whole document when one redirect_uri has %s',
    (_label, bad) => {
      const doc = cimdDocumentSchema.parse(
        validDoc({ redirect_uris: ['https://app.example.com/callback', bad] })
      );
      let thrown: unknown;
      try {
        toCimdClientInsert(REALM, CLIENT_ID, doc, SENTINEL);
      } catch (err) {
        thrown = err;
      }
      expect(thrown).toBeInstanceOf(InvalidClientError);
      // The audit reason carries DCR's own RFC 7591 error code.
      expect((thrown as InvalidClientError).errorDescription).toMatch(
        /^CIMD document refused: invalid_redirect_uri: /
      );
    }
  );

  describe('REDIRECT_URI_CUSTOM_SCHEMES (#774)', () => {
    const cursorCallback = 'cursor://anysphere.cursor-mcp/oauth/callback';

    afterEach(() => {
      ENV.REDIRECT_URI_CUSTOM_SCHEMES = [];
    });

    it('refuses a document listing a bare scheme when the setting is empty', () => {
      const doc = cimdDocumentSchema.parse(
        validDoc({ redirect_uris: [cursorCallback] })
      );
      expect(() => toCimdClientInsert(REALM, CLIENT_ID, doc, SENTINEL)).toThrow(
        InvalidClientError
      );
    });

    it('accepts a document listing a bare scheme the deployment lists', () => {
      ENV.REDIRECT_URI_CUSTOM_SCHEMES = ['cursor'];
      const doc = cimdDocumentSchema.parse(
        validDoc({
          redirect_uris: ['http://127.0.0.1/callback', cursorCallback],
        })
      );
      expect(
        toCimdClientInsert(REALM, CLIENT_ID, doc, SENTINEL).redirectUris
      ).toEqual(['http://127.0.0.1/callback', cursorCallback]);
    });

    it('still refuses a document listing a bare scheme that is not listed', () => {
      ENV.REDIRECT_URI_CUSTOM_SCHEMES = ['cursor'];
      const doc = cimdDocumentSchema.parse(
        validDoc({ redirect_uris: [cursorCallback, 'myapp:/callback'] })
      );
      let thrown: unknown;
      try {
        toCimdClientInsert(REALM, CLIENT_ID, doc, SENTINEL);
      } catch (err) {
        thrown = err;
      }
      expect(thrown).toBeInstanceOf(InvalidClientError);
      expect((thrown as InvalidClientError).errorDescription).toMatch(
        /^CIMD document refused: invalid_redirect_uri: unsupported scheme: myapp:/
      );
    });
  });

  it('accepts unknown grant_types and keeps only the supported ones (claude.ai shape)', () => {
    // Real-world shape: claude.ai's metadata document declares jwt-bearer
    // alongside the grants QAuth implements. The document must validate and
    // the unknown grant must be dropped, not rejected.
    const doc = cimdDocumentSchema.parse(
      validDoc({
        grant_types: [
          'authorization_code',
          'refresh_token',
          'urn:ietf:params:oauth:grant-type:jwt-bearer',
        ],
        response_types: ['code'],
        token_endpoint_auth_method: 'none',
      })
    );
    const insert = toCimdClientInsert(REALM, CLIENT_ID, doc, SENTINEL);
    expect(insert.grantTypes).toEqual(['authorization_code', 'refresh_token']);
    expect(insert.responseTypes).toEqual(['code']);
  });

  it('rejects a document whose declared grant_types contain nothing QAuth supports', () => {
    const doc = cimdDocumentSchema.parse(
      validDoc({
        grant_types: ['urn:ietf:params:oauth:grant-type:jwt-bearer'],
      })
    );
    expect(() => toCimdClientInsert(REALM, CLIENT_ID, doc, SENTINEL)).toThrow(
      InvalidClientError
    );
  });

  it('rejects a document whose declared response_types contain nothing QAuth supports', () => {
    const doc = cimdDocumentSchema.parse(
      validDoc({ response_types: ['id_token'] })
    );
    expect(() => toCimdClientInsert(REALM, CLIENT_ID, doc, SENTINEL)).toThrow(
      InvalidClientError
    );
  });

  it('falls back to the default grants when the document declares none', () => {
    const doc = cimdDocumentSchema.parse(validDoc());
    const insert = toCimdClientInsert(REALM, CLIENT_ID, doc, SENTINEL);
    expect(insert.grantTypes).toEqual(['authorization_code', 'refresh_token']);
    expect(insert.responseTypes).toEqual(['code']);
  });

  // CIMD -03 §5 (#1178): before -03 both documents fell back to a public
  // client. -03 requires a key set with `private_key_jwt`, and refuses a
  // document that leaves the server no method it supports.
  it('refuses a document that declares private_key_jwt without a key set', () => {
    const doc = cimdDocumentSchema.parse(
      validDoc({ token_endpoint_auth_method: 'private_key_jwt' })
    );
    expect(() => toCimdClientInsert(REALM, CLIENT_ID, doc, SENTINEL)).toThrow(
      expect.objectContaining({
        errorDescription:
          'CIMD document refused: private_key_jwt without jwks or an https jwks_uri',
      })
    );
  });

  it('refuses a document whose only method is one built on a shared secret', () => {
    const doc = cimdDocumentSchema.parse(
      validDoc({ token_endpoint_auth_method: 'client_secret_basic' })
    );
    expect(() => toCimdClientInsert(REALM, CLIENT_ID, doc, SENTINEL)).toThrow(
      InvalidClientError
    );
  });
});

describe('toCimdClientInsert — client JWKS (CIMD §6.2 / RFC 7591 §2, #384)', () => {
  const REALM = 'realm-1';
  const SENTINEL = '$argon2id$v=19$m=65536,t=3,p=4$c2FsdA$ZGlnZXN0';
  const PUBLIC_JWK = { kty: 'EC', crv: 'P-256', x: 'abc', y: 'def', kid: 'k1' };

  it('materialises a confidential client when the document registers an inline jwks', () => {
    const doc = cimdDocumentSchema.parse(
      validDoc({
        token_endpoint_auth_method: 'private_key_jwt',
        jwks: { keys: [PUBLIC_JWK] },
      })
    );
    const insert = toCimdClientInsert(REALM, CLIENT_ID, doc, SENTINEL);
    expect(insert.tokenEndpointAuthMethod).toBe('private_key_jwt');
    expect(insert.jwks).toEqual({ keys: [PUBLIC_JWK] });
    expect(insert.jwksUri).toBeNull();
    // PKCE stays mandatory regardless of the authentication method.
    expect(insert.requirePkce).toBe(true);
  });

  it('materialises a confidential client from a jwks_uri', () => {
    const doc = cimdDocumentSchema.parse(
      validDoc({
        token_endpoint_auth_method: 'private_key_jwt',
        jwks_uri: 'https://app.example.com/jwks.json',
      })
    );
    const insert = toCimdClientInsert(REALM, CLIENT_ID, doc, SENTINEL);
    expect(insert.tokenEndpointAuthMethod).toBe('private_key_jwt');
    expect(insert.jwksUri).toBe('https://app.example.com/jwks.json');
    expect(insert.jwks).toBeNull();
  });

  it('rejects a document that sets both jwks and jwks_uri (RFC 7591 §2)', () => {
    const doc = cimdDocumentSchema.parse(
      validDoc({
        token_endpoint_auth_method: 'private_key_jwt',
        jwks: { keys: [PUBLIC_JWK] },
        jwks_uri: 'https://app.example.com/jwks.json',
      })
    );
    expect(() => toCimdClientInsert(REALM, CLIENT_ID, doc, SENTINEL)).toThrow(
      expect.objectContaining({
        errorDescription: expect.stringMatching(/mutually exclusive/),
      })
    );
  });

  it('ignores a key set the document did not ask to authenticate with', () => {
    // `jwks` without `token_endpoint_auth_method: private_key_jwt` leaves the
    // client public; persisting the keys anyway would leave them lying dormant
    // in the row for a later method flip to pick up.
    const doc = cimdDocumentSchema.parse(
      validDoc({ jwks: { keys: [PUBLIC_JWK] } })
    );
    const insert = toCimdClientInsert(REALM, CLIENT_ID, doc, SENTINEL);
    expect(insert.tokenEndpointAuthMethod).toBe('none');
    expect(insert.jwks).toBeNull();
  });

  it('rejects a document whose jwks carries a private key component', () => {
    expect(
      cimdDocumentSchema.safeParse(
        validDoc({ jwks: { keys: [{ ...PUBLIC_JWK, d: 'private-scalar' }] } })
      ).success
    ).toBe(false);
  });

  // #935: the RSA primes without `d` were dropped and the key registered.
  it('rejects a document whose RSA key carries p and q but no d', () => {
    const result = cimdDocumentSchema.safeParse(
      validDoc({
        token_endpoint_auth_method: 'private_key_jwt',
        jwks: {
          keys: [
            { kty: 'RSA', n: 'bg', e: 'AQAB', kid: 'r1', p: 'cA', q: 'cQ' },
          ],
        },
      })
    );
    expect(result.success).toBe(false);
    expect(result.error?.issues.map((issue) => issue.message)).toContainEqual(
      expect.stringContaining('private member "p", "q" present')
    );
  });

  it('rejects a document whose jwks carries a symmetric key', () => {
    expect(
      cimdDocumentSchema.safeParse(
        validDoc({ jwks: { keys: [{ kty: 'oct', k: 'secret' }] } })
      ).success
    ).toBe(false);
  });

  it('rejects a document whose jwks is empty or oversized', () => {
    expect(
      cimdDocumentSchema.safeParse(validDoc({ jwks: { keys: [] } })).success
    ).toBe(false);
    const tooMany = Array.from({ length: 21 }, (_, i) => ({
      ...PUBLIC_JWK,
      kid: `k${i}`,
    }));
    expect(
      cimdDocumentSchema.safeParse(validDoc({ jwks: { keys: tooMany } }))
        .success
    ).toBe(false);
  });

  it('leaves a document without any key set exactly as it behaved before #384', () => {
    const doc = cimdDocumentSchema.parse(validDoc());
    const insert = toCimdClientInsert(REALM, CLIENT_ID, doc, SENTINEL);
    expect(insert.tokenEndpointAuthMethod).toBe('none');
    expect(insert.jwks).toBeNull();
    expect(insert.jwksUri).toBeNull();
  });
});

describe('toCimdClientInsert — post_logout_redirect_uris (OpenID Connect RP-Initiated Logout 1.0 §3.1, #675)', () => {
  const REALM = 'realm-1';
  const SENTINEL = '$argon2id$v=19$m=65536,t=3,p=4$c2FsdA$ZGlnZXN0';

  it('materialises [] when the document names none', () => {
    const doc = cimdDocumentSchema.parse(validDoc());
    expect(
      toCimdClientInsert(REALM, CLIENT_ID, doc, SENTINEL).postLogoutRedirectUris
    ).toEqual([]);
  });

  it('materialises the URIs a redirect URI may be, verbatim', () => {
    const uris = [
      'https://app.example.com/signed-out',
      'http://127.0.0.1/signed-out',
      // The query rule of #929 is a redirect URI's alone.
      'https://app.example.com/signed-out?state=a',
    ];
    const doc = cimdDocumentSchema.parse(
      validDoc({ post_logout_redirect_uris: uris })
    );
    expect(
      toCimdClientInsert(REALM, CLIENT_ID, doc, SENTINEL).postLogoutRedirectUris
    ).toEqual(uris);
  });

  it.each([
    ['plain http to a non-loopback host', 'http://app.example.com/signed-out'],
    ['a fragment', 'https://app.example.com/signed-out#x'],
    ['a javascript: scheme', 'javascript:alert(document.domain)'],
    ['something that is not a URI', 'not a uri'],
  ])(
    'registers none when one entry has %s, and the client still materialises',
    (_label, bad) => {
      const doc = cimdDocumentSchema.parse(
        validDoc({
          post_logout_redirect_uris: [
            'https://app.example.com/signed-out',
            bad,
          ],
        })
      );
      const insert = toCimdClientInsert(REALM, CLIENT_ID, doc, SENTINEL);
      expect(insert.postLogoutRedirectUris).toEqual([]);
      expect(insert.redirectUris).toEqual(validDoc().redirect_uris);
    }
  );

  it('reads a list over the bound, or not a list of strings, as absent: the document still parses', () => {
    const uris = (count: number) =>
      Array.from(
        { length: count },
        (_, i) => `https://app.example.com/signed-out/${i}`
      );
    expect(
      cimdDocumentSchema.parse(
        validDoc({ post_logout_redirect_uris: uris(20) })
      ).post_logout_redirect_uris
    ).toEqual(uris(20));
    for (const value of [
      uris(21),
      'https://app.example.com/signed-out',
      [42],
      [''],
    ]) {
      const parsed = cimdDocumentSchema.safeParse(
        validDoc({ post_logout_redirect_uris: value })
      );
      expect(parsed.success).toBe(true);
      expect(parsed.data?.post_logout_redirect_uris).toBeUndefined();
    }
  });
});

describe('backchannel_logout_uri in a CIMD document (OpenID Connect Back-Channel Logout 1.0 §2.2, #624)', () => {
  const REALM = 'realm-1';
  const SENTINEL = '$argon2id$v=19$m=65536,t=3,p=4$c2FsdA$ZGlnZXN0';
  const URI = 'https://app.example.com/backchannel';

  /** A stub whose egress client refuses the hosts `refused` names. */
  function withEgress(refused: (url: string) => boolean = () => false) {
    const fastify = fastifyStub();
    Object.assign(fastify, {
      egress: {
        validateDestination: vi.fn(async (url: string) => {
          if (refused(url))
            throw blockedEgress('resolves to a private address');
          return {
            url,
            host: new URL(url).hostname,
            port: 443,
            addresses: ['203.0.113.10'],
          };
        }),
      },
    });
    return fastify;
  }

  it('keeps a URI whose address passes, checked as a client-registered destination', async () => {
    const fastify = withEgress();
    egressGet.mockResolvedValue(
      ok(
        validDoc({
          backchannel_logout_uri: URI,
          backchannel_logout_session_required: true,
        })
      )
    );

    const doc = await fetchAndValidateCimdDocument(fastify, CLIENT_ID, POLICY);

    expect(doc.backchannel_logout_uri).toBe(URI);
    expect(fastify.egress.validateDestination).toHaveBeenCalledWith(URI, {
      purpose: 'backchannel-logout',
      source: 'client',
    });
    const insert = toCimdClientInsert(REALM, CLIENT_ID, doc, SENTINEL);
    expect(insert.backchannelLogoutUri).toBe(URI);
    expect(insert.backchannelLogoutSessionRequired).toBe(true);
  });

  it('keeps a URI whose check failed rather than refused, such as a name that did not resolve now', async () => {
    const fastify = fastifyStub();
    Object.assign(fastify, {
      egress: {
        validateDestination: vi.fn(async () => {
          throw failedEgress('the name did not resolve');
        }),
      },
    });
    egressGet.mockResolvedValue(ok(validDoc({ backchannel_logout_uri: URI })));

    const doc = await fetchAndValidateCimdDocument(fastify, CLIENT_ID, POLICY);

    // Delivery checks the addresses again before every logout token.
    expect(doc.backchannel_logout_uri).toBe(URI);
  });

  it('drops a URI on a private or loopback address, and still resolves the client', async () => {
    const fastify = withEgress(() => true);
    egressGet.mockResolvedValue(
      ok(
        validDoc({
          backchannel_logout_uri: 'https://127.0.0.1/backchannel',
          backchannel_logout_session_required: true,
        })
      )
    );

    const doc = await fetchAndValidateCimdDocument(fastify, CLIENT_ID, POLICY);

    expect(doc).not.toHaveProperty('backchannel_logout_uri');
    expect(doc).not.toHaveProperty('backchannel_logout_session_required');
    const insert = toCimdClientInsert(REALM, CLIENT_ID, doc, SENTINEL);
    expect(insert.backchannelLogoutUri).toBeNull();
    expect(insert.backchannelLogoutSessionRequired).toBe(false);
    // The cached document holds no URI either.
    const cached = await fetchAndValidateCimdDocument(
      fastify,
      CLIENT_ID,
      POLICY
    );
    expect(cached).not.toHaveProperty('backchannel_logout_uri');
  });

  it.each([
    ['http://app.example.com/backchannel'],
    ['https://app.example.com/backchannel#frag'],
    [42],
    [''],
  ])(
    'drops %j, whose form is refused, without asking the egress client',
    async (value) => {
      const fastify = withEgress();
      egressGet.mockResolvedValue(
        ok(validDoc({ backchannel_logout_uri: value }))
      );

      const doc = await fetchAndValidateCimdDocument(
        fastify,
        CLIENT_ID,
        POLICY
      );

      // A value that is not a bounded string reads as absent (`.catch`).
      expect(doc.backchannel_logout_uri).toBeUndefined();
      expect(fastify.egress.validateDestination).not.toHaveBeenCalled();
    }
  );

  it('re-checks the form at materialisation, for a document cached before the field was read', () => {
    const doc = cimdDocumentSchema.parse(
      validDoc({
        backchannel_logout_uri: 'http://app.example.com/backchannel',
      })
    );
    expect(
      toCimdClientInsert(REALM, CLIENT_ID, doc, SENTINEL).backchannelLogoutUri
    ).toBeNull();
  });

  it('registers no URI and no sid flag for a document without the field', () => {
    const doc = cimdDocumentSchema.parse(
      validDoc({ backchannel_logout_session_required: true })
    );
    const insert = toCimdClientInsert(REALM, CLIENT_ID, doc, SENTINEL);
    expect(insert.backchannelLogoutUri).toBeNull();
    expect(insert.backchannelLogoutSessionRequired).toBe(false);
  });
});

// CIMD -03 §5 (#1178): the method comes from token_endpoint_auth_methods_supported.
describe('cimdTokenEndpointAuthMethod (CIMD -03 §5, #1178)', () => {
  const JWKS = {
    keys: [{ kty: 'EC', crv: 'P-256', x: 'abc', y: 'def', kid: 'k1' }],
  };
  const JWKS_URI = 'https://app.example.com/jwks.json';
  const method = (fields: Record<string, unknown>) =>
    cimdTokenEndpointAuthMethod(cimdDocumentSchema.parse(validDoc(fields)));

  it('is none for a document with neither property, never client_secret_basic', () => {
    expect(method({})).toBe('none');
  });

  it('picks private_key_jwt from ["none", "private_key_jwt"] when the document has a jwks_uri', () => {
    expect(
      method({
        token_endpoint_auth_methods_supported: ['none', 'private_key_jwt'],
        jwks_uri: JWKS_URI,
      })
    ).toBe('private_key_jwt');
  });

  it.each([
    ['["none"]', { token_endpoint_auth_methods_supported: ['none'] }],
    ['the singular none', { token_endpoint_auth_method: 'none' }],
    // A method QAuth does not support is no error while another is left.
    [
      'a shared-secret method beside none',
      {
        token_endpoint_auth_methods_supported: ['client_secret_basic', 'none'],
      },
    ],
    [
      'an unknown method beside none',
      { token_endpoint_auth_methods_supported: ['tls_client_auth', 'none'] },
    ],
  ])('is none for %s', (_label, fields) => {
    expect(method(fields)).toBe('none');
  });

  it('reads the singular property only when the list is absent', () => {
    expect(
      method({ token_endpoint_auth_method: 'private_key_jwt', jwks: JWKS })
    ).toBe('private_key_jwt');
    // Both present: the list decides, and the singular value is one of it.
    expect(
      method({
        token_endpoint_auth_method: 'none',
        token_endpoint_auth_methods_supported: ['none', 'private_key_jwt'],
        jwks: JWKS,
      })
    ).toBe('private_key_jwt');
  });

  it.each([
    [
      'the singular value is not one of the list',
      {
        token_endpoint_auth_method: 'private_key_jwt',
        token_endpoint_auth_methods_supported: ['none'],
        jwks: JWKS,
      },
      'CIMD document refused: token_endpoint_auth_method is not one of token_endpoint_auth_methods_supported',
    ],
    [
      'private_key_jwt is offered without jwks or jwks_uri',
      { token_endpoint_auth_methods_supported: ['none', 'private_key_jwt'] },
      'CIMD document refused: private_key_jwt without jwks or an https jwks_uri',
    ],
    [
      'only methods QAuth does not support are declared',
      {
        token_endpoint_auth_methods_supported: [
          'tls_client_auth',
          'client_secret_post',
        ],
        jwks: JWKS,
      },
      'CIMD document refused: no token endpoint authentication method QAuth supports',
    ],
  ])('refuses a document where %s', (_label, fields, description) => {
    let thrown: unknown;
    try {
      method(fields);
    } catch (err) {
      thrown = err;
    }
    expect(thrown).toBeInstanceOf(InvalidClientError);
    expect((thrown as InvalidClientError).errorDescription).toBe(description);
  });

  // Review of #1279: the egress client fetches https only, so such a
  // jwks_uri could never verify an assertion.
  it.each([
    ['keys.json'],
    ['/jwks.json'],
    ['http://app.example.com/jwks.json'],
    ['not a url'],
  ])(
    'refuses a document that offers private_key_jwt with the jwks_uri %s',
    (jwksUri) => {
      expect(() =>
        method({
          token_endpoint_auth_methods_supported: ['none', 'private_key_jwt'],
          jwks_uri: jwksUri,
        })
      ).toThrow(
        expect.objectContaining({
          errorDescription:
            'CIMD document refused: private_key_jwt without jwks or an https jwks_uri',
        })
      );
    }
  );

  it.each([
    ['private_key_jwt'],
    [[]],
    [[42]],
    [['']],
    [Array.from({ length: 17 }, () => 'none')],
  ])(
    'refuses a document whose list is malformed (%j), a terminal failure (-03 §6.1)',
    (value) => {
      expect(
        cimdDocumentSchema.safeParse(
          validDoc({ token_endpoint_auth_methods_supported: value })
        ).success
      ).toBe(false);
    }
  );

  it('materialises the client with the picked method and its key set', () => {
    const doc = cimdDocumentSchema.parse(
      validDoc({
        token_endpoint_auth_methods_supported: ['none', 'private_key_jwt'],
        jwks_uri: JWKS_URI,
      })
    );
    const insert = toCimdClientInsert('realm-1', CLIENT_ID, doc, 'sentinel');
    expect(insert.tokenEndpointAuthMethod).toBe('private_key_jwt');
    expect(insert.jwksUri).toBe(JWKS_URI);
  });

  it('never caches a document it refuses (-03 §6.2)', async () => {
    const fastify = fastifyStub();
    egressGet.mockResolvedValue(
      ok(
        validDoc({
          token_endpoint_auth_methods_supported: ['tls_client_auth'],
        }),
        {
          'cache-control': 'max-age=600',
        }
      )
    );

    await expect(
      fetchAndValidateCimdDocument(fastify, CLIENT_ID, POLICY)
    ).rejects.toBeInstanceOf(InvalidClientError);
    expect(fastify.redis.set).not.toHaveBeenCalled();
  });
});

// CIMD -03 §6.1 (#1178): a transient failure keeps the last valid copy; a
// terminal one forgets every copy.
describe('fetchAndValidateCimdDocument — transient and terminal failures (CIMD -03 §6.1, #1178)', () => {
  async function cachedOnce() {
    const fastify = fastifyStub();
    egressGet.mockResolvedValue(
      ok(validDoc(), { 'cache-control': 'max-age=600' })
    );
    await fetchAndValidateCimdDocument(fastify, CLIENT_ID, POLICY);
    expireFreshCopies(fastify);
    egressGet.mockReset();
    return fastify;
  }

  const networkFailure = () =>
    new EgressError({
      reason: 'network',
      outcome: 'failed',
      purpose: 'cimd',
      host: 'app.example.com',
      message: 'the name did not resolve',
    });

  it.each([
    ['a timeout', () => Promise.reject(failedEgress('timed out'))],
    ['a network error', () => Promise.reject(networkFailure())],
    ['a 503', () => Promise.resolve({ status: 503, body: '', headers: {} })],
    ['a 429', () => Promise.resolve({ status: 429, body: '', headers: {} })],
  ])('serves the last valid copy after %s', async (_label, fetch) => {
    const fastify = await cachedOnce();
    egressGet.mockImplementation(fetch);

    const doc = await fetchAndValidateCimdDocument(fastify, CLIENT_ID, POLICY);

    expect(doc.client_id).toBe(CLIENT_ID);
    expect(egressGet).toHaveBeenCalledOnce();
    expect(fastify.redis.del).not.toHaveBeenCalled();
    expect(fastify.log.warn).toHaveBeenCalledWith(
      expect.objectContaining({ clientId: CLIENT_ID }),
      'CIMD document fetch failed transiently; serving the last valid copy'
    );
  });

  it('throws CimdTransientFailure after a timeout when no valid copy is kept', async () => {
    const fastify = fastifyStub();
    egressGet.mockRejectedValue(failedEgress('timed out'));

    await expect(
      fetchAndValidateCimdDocument(fastify, CLIENT_ID, POLICY)
    ).rejects.toBeInstanceOf(CimdTransientFailure);
  });

  it('keeps no copy of a document the client marked no-store', async () => {
    const fastify = fastifyStub();
    egressGet.mockResolvedValue(
      ok(validDoc(), { 'cache-control': 'no-store' })
    );
    await fetchAndValidateCimdDocument(fastify, CLIENT_ID, POLICY);
    egressGet.mockRejectedValue(failedEgress('timed out'));

    await expect(
      fetchAndValidateCimdDocument(fastify, CLIENT_ID, POLICY)
    ).rejects.toBeInstanceOf(CimdTransientFailure);
  });

  // Security review of #1178: a no-store response replaced a cacheable one,
  // and a timeout then brought the replaced document back.
  it('never serves a copy a newer response marked not to be cached replaced', async () => {
    const fastify = await cachedOnce();
    egressGet.mockResolvedValue(
      ok(validDoc({ client_name: 'Replaced' }), {
        'cache-control': 'no-store',
      })
    );
    expect(
      (await fetchAndValidateCimdDocument(fastify, CLIENT_ID, POLICY))
        .client_name
    ).toBe('Replaced');
    egressGet.mockReset();
    egressGet.mockRejectedValue(failedEgress('timed out'));

    await expect(
      fetchAndValidateCimdDocument(fastify, CLIENT_ID, POLICY)
    ).rejects.toBeInstanceOf(CimdTransientFailure);
  });

  it.each([
    ['a 404', () => Promise.resolve({ status: 404, body: '', headers: {} })],
    [
      'a redirect',
      () => Promise.resolve({ status: 302, body: '', headers: {} }),
    ],
    [
      'a malformed document',
      () =>
        Promise.resolve({ status: 200, body: '{"client_id":', headers: {} }),
    ],
    [
      'a document over the size cap',
      () => Promise.reject(blockedEgress('too large', 'size')),
    ],
  ])('treats %s as terminal and forgets every copy', async (_label, fetch) => {
    const fastify = await cachedOnce();
    egressGet.mockImplementation(fetch);

    await expect(
      fetchAndValidateCimdDocument(fastify, CLIENT_ID, POLICY)
    ).rejects.toBeInstanceOf(InvalidClientError);
    expect(fastify.redis.del).toHaveBeenCalledOnce();
    // A later timeout finds no copy to bring back.
    egressGet.mockReset();
    egressGet.mockRejectedValue(failedEgress('timed out'));
    await expect(
      fetchAndValidateCimdDocument(fastify, CLIENT_ID, POLICY)
    ).rejects.toBeInstanceOf(CimdTransientFailure);
  });

  it('serves the last valid copy whether the host has a private address now or none', async () => {
    for (const failure of [
      blockedEgress('resolves to 10.0.0.1'),
      failedEgress('the name did not resolve'),
    ]) {
      const fastify = await cachedOnce();
      egressGet.mockRejectedValue(failure);

      expect(
        await fetchAndValidateCimdDocument(fastify, CLIENT_ID, POLICY)
      ).toMatchObject({
        client_id: CLIENT_ID,
      });
      expect(fastify.redis.del).not.toHaveBeenCalled();
    }
  });

  it('marks a client_id mismatch, the failure that revokes refresh tokens', async () => {
    const fastify = await cachedOnce();
    egressGet.mockResolvedValue(
      ok(validDoc({ client_id: 'https://app.example.com/other.json' }))
    );

    await expect(
      fetchAndValidateCimdDocument(fastify, CLIENT_ID, POLICY)
    ).rejects.toBeInstanceOf(CimdClientIdMismatchError);
    expect(fastify.redis.del).toHaveBeenCalledOnce();
  });

  // Review of #1279: the schema refused the document first, and the
  // mismatch, the one failure that revokes refresh tokens, went unnoticed.
  it('marks a client_id mismatch in a document the schema refuses', async () => {
    const fastify = await cachedOnce();
    egressGet.mockResolvedValue(
      ok(
        validDoc({
          client_id: 'https://app.example.com/other.json',
          token_endpoint_auth_methods_supported: [],
        })
      )
    );

    await expect(
      fetchAndValidateCimdDocument(fastify, CLIENT_ID, POLICY)
    ).rejects.toBeInstanceOf(CimdClientIdMismatchError);
    expect(fastify.redis.del).toHaveBeenCalledOnce();
  });

  it('keeps the generic refusal for a document the schema refuses that names no other client_id', async () => {
    const fastify = fastifyStub();
    egressGet.mockResolvedValue(ok(validDoc({ client_name: '' })));

    const err = await fetchAndValidateCimdDocument(
      fastify,
      CLIENT_ID,
      POLICY
    ).catch((e) => e);
    expect(err).toBeInstanceOf(InvalidClientError);
    expect(err).not.toBeInstanceOf(CimdClientIdMismatchError);
  });

  // Review of #1279: with the fresh copy written first, a failed write of the
  // last valid one left it holding the document the fresh copy replaced.
  it('writes no fresh copy when the last valid copy could not be written', async () => {
    const fastify = await cachedOnce();
    (fastify.redis.set as Mock).mockImplementation(
      async (key: string, value: string) => {
        if (key.startsWith('cimd:last:')) throw new Error('connection lost');
        fastify.store.set(key, value);
        return 'OK';
      }
    );
    egressGet.mockResolvedValue(
      ok(validDoc({ client_name: 'Replaced' }), {
        'cache-control': 'max-age=600',
      })
    );

    expect(
      (await fetchAndValidateCimdDocument(fastify, CLIENT_ID, POLICY))
        .client_name
    ).toBe('Replaced');
    expect(
      [...fastify.store.keys()].some((key) => key.startsWith('cimd:doc:'))
    ).toBe(false);
  });
});
