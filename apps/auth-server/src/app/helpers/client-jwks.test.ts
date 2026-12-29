import { InvalidClientError } from '@qauth-labs/shared-errors';
import { PRIVATE_JWK_MEMBERS } from '@qauth-labs/shared-validation';
import type { FastifyInstance } from 'fastify';
import { beforeEach, describe, expect, it, vi } from 'vitest';

const { ENV, egressGet } = vi.hoisted(() => ({
  ENV: {
    CIMD_ENABLED: true,
    CIMD_TRUST_POLICY: 'accept-any-https' as const,
    CIMD_TRUSTED_DOMAINS: [] as string[],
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

import { blockedEgress } from '../../testing/egress';
import {
  assertJwksMutuallyExclusive,
  fetchClientJwkSet,
  parseClientJwkSet,
  resolveClientKeySet,
} from './client-jwks';

const PUBLIC_JWK = { kty: 'EC', crv: 'P-256', x: 'abc', y: 'def', kid: 'k1' };
const RSA_PUBLIC_JWK = { kty: 'RSA', n: 'bg', e: 'AQAB', kid: 'r1' };
/** #935: an RSA key carrying its primes but no `d`, which used to be stripped and trusted. */
const RSA_WITH_PRIMES = { ...RSA_PUBLIC_JWK, p: 'cA', q: 'cQ' };
const JWKS_URI = 'https://client.example.com/jwks.json';

function fastifyStub() {
  const store = new Map<string, string>();
  return {
    store,
    redis: {
      get: vi.fn(async (k: string) => store.get(k) ?? null),
      set: vi.fn(async (k: string, v: string) => {
        store.set(k, v);
        return 'OK';
      }),
    },
  } as unknown as FastifyInstance;
}

beforeEach(() => {
  vi.clearAllMocks();
});

describe('parseClientJwkSet', () => {
  it('accepts a well-formed public key set', () => {
    expect(parseClientJwkSet({ keys: [PUBLIC_JWK] }, 'test')).toEqual({
      keys: [PUBLIC_JWK],
    });
  });

  it.each([
    [
      'a private RSA/EC/OKP component',
      { keys: [{ ...PUBLIC_JWK, d: 'secret' }] },
    ],
    ['a symmetric key value', { keys: [{ kty: 'oct', k: 'secret' }] }],
    ['a symmetric key type', { keys: [{ kty: 'oct' }] }],
    ['a key with no kty', { keys: [{ crv: 'P-256', x: 'a', y: 'b' }] }],
    ['an empty key list', { keys: [] }],
    ['a missing key list', {}],
    ['a non-object', 'nope'],
    ['null', null],
  ])('rejects %s', (_label, value) => {
    expect(() => parseClientJwkSet(value, 'test')).toThrow(InvalidClientError);
  });

  it('rejects a key set larger than the cap', () => {
    const keys = Array.from({ length: 21 }, (_, i) => ({
      ...PUBLIC_JWK,
      kid: `k${i}`,
    }));
    expect(() => parseClientJwkSet({ keys }, 'test')).toThrow(
      InvalidClientError
    );
  });

  // ANT-2026-AF8IKIPI: member names are the key set author's, and code that
  // walks the key set (the CIMD re-resolution comparison among it) pays for
  // every name. The names RFC 7517/7518 register are short ASCII tokens.
  it('rejects a key with an overlong member name', () => {
    const jwk = { ...PUBLIC_JWK, ['n'.repeat(65)]: 0 };
    expect(() => parseClientJwkSet({ keys: [jwk] }, 'test')).toThrow(
      InvalidClientError
    );
    expect(() =>
      parseClientJwkSet(
        { keys: [{ ...PUBLIC_JWK, ['n'.repeat(64)]: 0 }] },
        'test'
      )
    ).not.toThrow();
  });

  it('rejects a key with too many members', () => {
    const jwk: Record<string, unknown> = { ...PUBLIC_JWK };
    for (let i = 0; Object.keys(jwk).length <= 32; i++) jwk[`m${i}`] = i;
    expect(() => parseClientJwkSet({ keys: [jwk] }, 'test')).toThrow(
      InvalidClientError
    );
  });
});

// #935: only `d` and `k` were refused. A key carrying the RSA primes or CRT
// values without `d` had them dropped and was trusted, although its owner had
// published its private key.
describe('parseClientJwkSet — every private member refuses the set (#935)', () => {
  it('accepts a public RSA key', () => {
    expect(parseClientJwkSet({ keys: [RSA_PUBLIC_JWK] }, 'test')).toEqual({
      keys: [RSA_PUBLIC_JWK],
    });
  });

  it('refuses an RSA key carrying p and q but no d, and says why', () => {
    expect(() =>
      parseClientJwkSet(
        { keys: [PUBLIC_JWK, RSA_WITH_PRIMES] },
        'registered client jwks'
      )
    ).toThrow(
      expect.objectContaining({
        errorDescription:
          'registered client jwks is not a valid public JWK Set: keys[1]: jwks must contain ' +
          'PUBLIC keys only (private member "p", "q" present): the key\'s private half is ' +
          'published, so the client must rotate it',
      })
    );
  });

  it.each(PRIVATE_JWK_MEMBERS)('refuses a key carrying "%s"', (member) => {
    expect(() =>
      parseClientJwkSet(
        { keys: [{ ...RSA_PUBLIC_JWK, [member]: 'c2VjcmV0' }] },
        'test'
      )
    ).toThrow(
      expect.objectContaining({
        errorDescription: expect.stringContaining(
          `private member "${member}" present`
        ),
      })
    );
  });

  it.each<[string, Record<string, unknown>, string]>([
    [
      'an RSA key with no e',
      { kty: 'RSA', n: 'bg' },
      'keys[0]: a RSA key needs "e"',
    ],
    [
      'an EC key with no y',
      { kty: 'EC', crv: 'P-256', x: 'abc' },
      'keys[0]: a EC key needs "y"',
    ],
    [
      'an OKP key with no x',
      { kty: 'OKP', crv: 'Ed25519' },
      'keys[0]: a OKP key needs "x"',
    ],
  ])('refuses %s, naming the member', (_label, jwk, reason) => {
    expect(() => parseClientJwkSet({ keys: [jwk] }, 'test')).toThrow(
      expect.objectContaining({
        errorDescription: expect.stringContaining(reason),
      })
    );
  });

  it('keeps Zod type messages out of the refusal', () => {
    expect(() =>
      parseClientJwkSet({ keys: [{ ...PUBLIC_JWK, kid: 1 }] }, 'test')
    ).toThrow(
      expect.objectContaining({
        errorDescription: 'test is not a valid public JWK Set',
      })
    );
  });
});

// Regression (ANT-2026-IY5YYLQR): only `kty` was typed, and the key went to
// `jose` as it came. WebCrypto's `importKey` does not refuse a JWK member of
// the wrong type: it converts it to a string, synchronously — and `String()`
// of a deeply nested array copies its text once per level. That ran before the
// assertion's signature was checked, on a key set any CIMD host can publish.
describe('parseClientJwkSet — only typed members the verifier reads reach jose', () => {
  const nested = (depth: number): unknown => {
    let value: unknown = ['x'];
    for (let level = 0; level < depth; level++) value = [value, 0];
    return value;
  };

  it.each([
    ['a nested array inside key_ops', { key_ops: ['verify', nested(50)] }],
    ['a string as key_ops', { key_ops: 'verify' }],
    ['an object as x', { x: { a: 1 } }],
    ['an array as y', { y: ['def'] }],
    ['a number as crv', { crv: 1 }],
    ['a non-string kid', { kid: 1 }],
    ['a non-string alg', { alg: ['ES256'] }],
    ['a non-string use', { use: {} }],
    ['a number as e', { kty: 'RSA', n: 'abc', e: 65537 }],
    ['an overlong n', { kty: 'RSA', n: 'a'.repeat(8193), e: 'AQAB' }],
  ])('rejects %s', (_label, overrides) => {
    expect(() =>
      parseClientJwkSet({ keys: [{ ...PUBLIC_JWK, ...overrides }] }, 'test')
    ).toThrow(InvalidClientError);
  });

  it('passes on only the members jose selects and imports a key by', () => {
    const jwk = {
      ...PUBLIC_JWK,
      alg: 'ES256',
      use: 'sig',
      key_ops: ['verify'],
      ext: true,
      x5c: ['MIIB'],
      pub: [[['deep']]],
      note: 'hi',
    };
    expect(parseClientJwkSet({ keys: [jwk] }, 'test')).toEqual({
      keys: [{ ...PUBLIC_JWK, alg: 'ES256', use: 'sig', key_ops: ['verify'] }],
    });
  });

  // The private members WebCrypto converts are refused by name (#935), so a
  // nested value in one is never converted either.
  it.each<[string, unknown]>([
    ['p', nested(50)],
    ['oth', [{}]],
    ['priv', {}],
  ])('refuses a private member %s whatever its type', (member, value) => {
    expect(() =>
      parseClientJwkSet({ keys: [{ ...PUBLIC_JWK, [member]: value }] }, 'test')
    ).toThrow(
      expect.objectContaining({
        errorDescription: expect.stringContaining(
          `private member "${member}" present`
        ),
      })
    );
  });

  it('re-fetches rather than serve a cached key set with a mistyped member', async () => {
    const fastify = fastifyStub();
    (fastify.redis.get as ReturnType<typeof vi.fn>).mockResolvedValueOnce(
      JSON.stringify({
        keys: [{ ...PUBLIC_JWK, key_ops: ['verify', nested(50)] }],
      })
    );
    egressGet.mockResolvedValue({
      status: 200,
      body: JSON.stringify({ keys: [PUBLIC_JWK] }),
      headers: {},
    });

    await expect(fetchClientJwkSet(fastify, JWKS_URI)).resolves.toEqual({
      keys: [PUBLIC_JWK],
    });
    expect(egressGet).toHaveBeenCalledTimes(1);
  });
});

describe('assertJwksMutuallyExclusive (RFC 7591 §2)', () => {
  it('accepts either form alone, or neither', () => {
    expect(() =>
      assertJwksMutuallyExclusive({ keys: [] }, null, 'x')
    ).not.toThrow();
    expect(() =>
      assertJwksMutuallyExclusive(null, JWKS_URI, 'x')
    ).not.toThrow();
    expect(() => assertJwksMutuallyExclusive(null, null, 'x')).not.toThrow();
    expect(() =>
      assertJwksMutuallyExclusive(undefined, undefined, 'x')
    ).not.toThrow();
  });

  it('rejects both forms at once', () => {
    expect(() =>
      assertJwksMutuallyExclusive({ keys: [] }, JWKS_URI, 'x')
    ).toThrow(
      expect.objectContaining({
        errorDescription: expect.stringMatching(/mutually exclusive/),
      })
    );
  });
});

describe('fetchClientJwkSet', () => {
  it('fetches through the SSRF-guarded path with private addresses disallowed', async () => {
    egressGet.mockResolvedValue({
      status: 200,
      body: JSON.stringify({ keys: [PUBLIC_JWK] }),
      headers: {},
    });

    await expect(fetchClientJwkSet(fastifyStub(), JWKS_URI)).resolves.toEqual({
      keys: [PUBLIC_JWK],
    });
    // A client-supplied URL: never a deployment allowlist destination.
    expect(egressGet).toHaveBeenCalledWith(expect.anything(), JWKS_URI, {
      purpose: 'client-jwks',
      source: 'client',
      timeoutMs: 5000,
      maxBytes: 65536,
    });
  });

  it('serves a cached key set without re-fetching', async () => {
    const fastify = fastifyStub();
    egressGet.mockResolvedValue({
      status: 200,
      body: JSON.stringify({ keys: [PUBLIC_JWK] }),
      headers: {},
    });

    await fetchClientJwkSet(fastify, JWKS_URI);
    await fetchClientJwkSet(fastify, JWKS_URI);

    expect(egressGet).toHaveBeenCalledTimes(1);
  });

  it('rejects a target that resolves to a private address', async () => {
    egressGet.mockRejectedValue(
      blockedEgress('resolves to a non-public address')
    );
    await expect(
      fetchClientJwkSet(fastifyStub(), JWKS_URI)
    ).rejects.toMatchObject({
      errorDescription: expect.stringMatching(/fetch blocked/),
    });
  });

  it('rejects a non-200 response', async () => {
    egressGet.mockResolvedValue({ status: 500, body: '', headers: {} });
    await expect(
      fetchClientJwkSet(fastifyStub(), JWKS_URI)
    ).rejects.toMatchObject({
      errorDescription: expect.stringMatching(/returned 500/),
    });
  });

  it('rejects a document that is not JSON', async () => {
    egressGet.mockResolvedValue({ status: 200, body: '<html>', headers: {} });
    await expect(
      fetchClientJwkSet(fastifyStub(), JWKS_URI)
    ).rejects.toMatchObject({
      errorDescription: expect.stringMatching(/not valid JSON/),
    });
  });

  it('rejects a fetched document carrying private key material', async () => {
    egressGet.mockResolvedValue({
      status: 200,
      body: JSON.stringify({ keys: [{ ...PUBLIC_JWK, d: 'secret' }] }),
      headers: {},
    });
    await expect(
      fetchClientJwkSet(fastifyStub(), JWKS_URI)
    ).rejects.toMatchObject({
      errorDescription: expect.stringMatching(/not a valid public JWK Set/),
    });
  });

  // #935 acceptance: the document is refused, not trusted with the primes
  // dropped, and the refusal tells the operator the client must rotate.
  it('refuses a document whose RSA key carries p and q but no d, and says why', async () => {
    const fastify = fastifyStub();
    egressGet.mockResolvedValue({
      status: 200,
      body: JSON.stringify({ keys: [RSA_WITH_PRIMES] }),
      headers: {},
    });
    await expect(fetchClientJwkSet(fastify, JWKS_URI)).rejects.toMatchObject({
      errorDescription:
        'client jwks_uri document is not a valid public JWK Set: keys[0]: jwks must contain ' +
        'PUBLIC keys only (private member "p", "q" present): the key\'s private half is ' +
        'published, so the client must rotate it',
    });
    expect(fastify.redis.set).not.toHaveBeenCalled();
  });

  it('does not cache a rejected document', async () => {
    const fastify = fastifyStub();
    egressGet.mockResolvedValue({
      status: 200,
      body: '{"keys":[]}',
      headers: {},
    });
    await expect(fetchClientJwkSet(fastify, JWKS_URI)).rejects.toThrow(
      InvalidClientError
    );
    expect(fastify.redis.set).not.toHaveBeenCalled();
  });
});

describe('resolveClientKeySet', () => {
  const base = {
    id: 'row',
    clientId: 'cid',
    clientSecretHash: 'hash',
    enabled: true,
    grantTypes: [],
    scopes: [],
    audience: null,
  };

  it('prefers the inline key set', async () => {
    await expect(
      resolveClientKeySet(fastifyStub(), {
        ...base,
        jwks: { keys: [PUBLIC_JWK] },
      })
    ).resolves.toEqual({ keys: [PUBLIC_JWK] });
    expect(egressGet).not.toHaveBeenCalled();
  });

  it('rejects a client registered with both forms', async () => {
    await expect(
      resolveClientKeySet(fastifyStub(), {
        ...base,
        jwks: { keys: [PUBLIC_JWK] },
        jwksUri: JWKS_URI,
      })
    ).rejects.toMatchObject({
      errorDescription: expect.stringMatching(/mutually exclusive/),
    });
  });

  it('rejects a client registered with neither form', async () => {
    await expect(
      resolveClientKeySet(fastifyStub(), { ...base, jwks: null, jwksUri: null })
    ).rejects.toMatchObject({
      errorDescription: expect.stringMatching(/no registered jwks/),
    });
  });

  it('rejects a client whose jwksUri is an empty string', async () => {
    await expect(
      resolveClientKeySet(fastifyStub(), { ...base, jwks: null, jwksUri: '' })
    ).rejects.toMatchObject({
      errorDescription: expect.stringMatching(/no registered jwks/),
    });
  });
});
