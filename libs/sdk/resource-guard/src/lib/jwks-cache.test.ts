import {
  type CryptoKey,
  exportJWK,
  generateKeyPair,
  type JWK,
  SignJWT,
} from 'jose';
import {
  afterEach,
  beforeAll,
  beforeEach,
  describe,
  expect,
  it,
  vi,
} from 'vitest';

import type { FetchLike } from '../types';
import { InvalidTokenError, ResourceGuardConfigError } from './errors';
import {
  JWKS_CACHE_MAX_AGE_MS,
  JWKS_UNKNOWN_KID_COOLDOWN_MS,
} from './jwks-cache';
import { JwtValidator, type JwtValidatorOptions } from './jwt-validator';
import { KidDenylist } from './kid-denylist';

/**
 * QAuth's JWKS cache rule (ADR-019 Decision 9, #668), on a fake clock: cache
 * the JWKS for at most 5 minutes, refetch it on an unknown `kid` at most once
 * a minute, drop a key it no longer lists; and the guard's `kid` deny-list.
 */

const ISSUER = 'https://auth.example.com';
const RESOURCE = 'https://mcp.example.com';
const JWKS_URI = `${ISSUER}/.well-known/jwks.json`;
const T0 = Date.UTC(2026, 11, 1, 12, 0, 0);
const SECOND = 1_000;

interface SigningKey {
  readonly kid: string;
  readonly alg: string;
  readonly privateKey: CryptoKey;
  readonly jwk: JWK;
}

async function signingKey(kid: string, alg = 'EdDSA'): Promise<SigningKey> {
  const pair = await generateKeyPair(alg, { extractable: true });
  const jwk = { ...(await exportJWK(pair.publicKey)), kid, alg, use: 'sig' };
  return { kid, alg, privateKey: pair.privateKey, jwk };
}

/** An access token signed by `key`, naming it in `kid` unless `header` says otherwise. */
async function tokenOf(
  key: SigningKey,
  header: Record<string, unknown> = {}
): Promise<string> {
  const now = Math.floor(Date.now() / 1000);
  return new SignJWT({
    sub: 'user-1',
    client_id: 'client-1',
    scope: 'mcp:read',
  })
    .setProtectedHeader({
      alg: key.alg,
      typ: 'at+jwt',
      kid: key.kid,
      ...header,
    })
    .setIssuer(ISSUER)
    .setAudience(RESOURCE)
    .setIssuedAt(now)
    .setExpirationTime(now + 3600)
    .sign(key.privateKey);
}

/** A JWKS endpoint that serves whatever `keys` holds now, and counts its fetches. */
function jwksEndpoint(...initial: SigningKey[]) {
  const endpoint = {
    keys: initial.map((key) => key.jwk),
    fetches: 0,
    failing: false,
    inits: [] as unknown[],
    serve(...keys: SigningKey[]) {
      endpoint.keys = keys.map((key) => key.jwk);
    },
    fetch: (async (_url, init) => {
      endpoint.fetches += 1;
      endpoint.inits.push(init);
      if (endpoint.failing) throw new TypeError('fetch failed');
      const body = { keys: structuredClone(endpoint.keys) };
      return {
        ok: true,
        status: 200,
        json: async () => body,
        text: async () => JSON.stringify(body),
      };
    }) as FetchLike,
  };
  return endpoint;
}

function validatorFor(
  endpoint: ReturnType<typeof jwksEndpoint>,
  options: Partial<JwtValidatorOptions> = {}
): JwtValidator {
  return new JwtValidator({
    jwksUri: JWKS_URI,
    issuer: ISSUER,
    audience: RESOURCE,
    fetch: endpoint.fetch,
    ...options,
  });
}

/** Move the fake clock to `ms` after T0. */
function at(ms: number): void {
  vi.setSystemTime(T0 + ms);
}

async function refusal(promise: Promise<unknown>): Promise<string> {
  try {
    await promise;
  } catch (error) {
    if (error instanceof InvalidTokenError) return error.reason;
    throw error;
  }
  throw new Error('the token was accepted');
}

let k1: SigningKey;
let k2: SigningKey;

beforeAll(async () => {
  k1 = await signingKey('key-1');
  k2 = await signingKey('key-2');
});

beforeEach(() => {
  // Only the clock: the JWKS fetch's timeout runs on real timers.
  vi.useFakeTimers({ toFake: ['Date'] });
  at(0);
});

afterEach(() => {
  vi.useRealTimers();
});

describe('the JWKS cache rule', () => {
  it('states the rule as its defaults: 5 minutes, and 1 minute for an unknown kid', () => {
    expect(JWKS_CACHE_MAX_AGE_MS).toBe(300_000);
    expect(JWKS_UNKNOWN_KID_COOLDOWN_MS).toBe(60_000);
  });

  it('expires the cache at 5 minutes', async () => {
    const endpoint = jwksEndpoint(k1);
    const validator = validatorFor(endpoint);
    const token = await tokenOf(k1);

    await validator.validate(token);
    expect(endpoint.fetches).toBe(1);

    at(5 * 60 * SECOND - 1);
    await validator.validate(token);
    expect(endpoint.fetches).toBe(1);

    at(5 * 60 * SECOND);
    await validator.validate(token);
    expect(endpoint.fetches).toBe(2);
  });

  it('lets the operator lower the cache lifetime', async () => {
    const endpoint = jwksEndpoint(k1);
    const validator = validatorFor(endpoint, { cacheTtlMs: 30 * SECOND });
    const token = await tokenOf(k1);

    await validator.validate(token);
    at(30 * SECOND);
    await validator.validate(token);
    expect(endpoint.fetches).toBe(2);
  });

  it('refuses a cache lifetime above 5 minutes unless the loud option allows it', async () => {
    const endpoint = jwksEndpoint(k1);
    expect(() =>
      validatorFor(endpoint, { cacheTtlMs: 5 * 60 * SECOND + 1 })
    ).toThrow(ResourceGuardConfigError);
    expect(() =>
      validatorFor(endpoint, { cacheTtlMs: 10 * 60 * SECOND })
    ).toThrow(/dangerouslyAllowJwksCacheAboveFiveMinutes/);

    const validator = validatorFor(endpoint, {
      cacheTtlMs: 10 * 60 * SECOND,
      dangerouslyAllowJwksCacheAboveFiveMinutes: true,
    });
    const token = await tokenOf(k1);
    await validator.validate(token);
    at(5 * 60 * SECOND);
    await validator.validate(token);
    expect(endpoint.fetches).toBe(1);
    at(10 * 60 * SECOND);
    await validator.validate(token);
    expect(endpoint.fetches).toBe(2);
  });

  it.each([0, -1, 1.5, Number.NaN, Number.POSITIVE_INFINITY])(
    'refuses %s as a cache lifetime or a cooldown',
    (value) => {
      const endpoint = jwksEndpoint(k1);
      expect(() => validatorFor(endpoint, { cacheTtlMs: value })).toThrow(
        ResourceGuardConfigError
      );
      expect(() =>
        validatorFor(endpoint, { unknownKidCooldownMs: value })
      ).toThrow(ResourceGuardConfigError);
    }
  );

  it('fetches once for two unknown-kid tokens within a minute', async () => {
    const endpoint = jwksEndpoint(k1);
    const validator = validatorFor(endpoint);
    await validator.validate(await tokenOf(k1));
    expect(endpoint.fetches).toBe(1);

    const unknown = await tokenOf(k2);
    at(60 * SECOND);
    expect(await refusal(validator.validate(unknown))).toBe(
      'no matching signing key'
    );
    expect(endpoint.fetches).toBe(2);

    at(90 * SECOND);
    expect(await refusal(validator.validate(unknown))).toBe(
      'no matching signing key'
    );
    expect(endpoint.fetches).toBe(2);
  });

  it('does not refetch for an unknown kid within a minute of any fetch', async () => {
    const endpoint = jwksEndpoint(k1);
    const validator = validatorFor(endpoint);
    const unknown = await tokenOf(k2);

    // The first token finds the cache empty: one fetch, and no second one
    // for its unknown kid.
    expect(await refusal(validator.validate(unknown))).toBe(
      'no matching signing key'
    );
    expect(endpoint.fetches).toBe(1);

    at(59 * SECOND);
    expect(await refusal(validator.validate(unknown))).toBe(
      'no matching signing key'
    );
    expect(endpoint.fetches).toBe(1);
  });

  it('finds a newly published key at the unknown-kid refetch', async () => {
    const endpoint = jwksEndpoint(k1);
    const validator = validatorFor(endpoint);
    await validator.validate(await tokenOf(k1));

    endpoint.serve(k1, k2);
    at(60 * SECOND);
    await expect(validator.validate(await tokenOf(k2))).resolves.toMatchObject({
      sub: 'user-1',
    });
    expect(endpoint.fetches).toBe(2);
  });

  it('lets the operator lower the unknown-kid cooldown', async () => {
    const endpoint = jwksEndpoint(k1);
    const validator = validatorFor(endpoint, {
      unknownKidCooldownMs: 10 * SECOND,
    });
    await validator.validate(await tokenOf(k1));
    at(10 * SECOND);
    await refusal(validator.validate(await tokenOf(k2)));
    expect(endpoint.fetches).toBe(2);
  });

  it('stops verifying a key the JWKS no longer lists after the next fetch', async () => {
    const endpoint = jwksEndpoint(k1, k2);
    const validator = validatorFor(endpoint);
    const signedByK2 = await tokenOf(k2);
    await validator.validate(signedByK2);

    endpoint.serve(k1);
    // Still cached: the rule allows up to 5 minutes.
    at(4 * 60 * SECOND);
    await validator.validate(signedByK2);
    expect(endpoint.fetches).toBe(1);

    at(5 * 60 * SECOND);
    expect(await refusal(validator.validate(signedByK2))).toBe(
      'no matching signing key'
    );
    expect(endpoint.fetches).toBe(2);
    await expect(validator.validate(await tokenOf(k1))).resolves.toBeDefined();
  });

  it('never uses a set past its lifetime when the refetch fails', async () => {
    const endpoint = jwksEndpoint(k1);
    const validator = validatorFor(endpoint);
    const token = await tokenOf(k1);
    await validator.validate(token);

    endpoint.failing = true;
    at(5 * 60 * SECOND);
    const error = await validator
      .validate(token)
      .catch((caught: unknown) => caught);
    expect(error).toBeInstanceOf(InvalidTokenError);
    expect((error as InvalidTokenError).jwksUnavailable).toBe(true);

    endpoint.failing = false;
    await expect(validator.validate(token)).resolves.toBeDefined();
  });

  it('makes one fetch for lookups that arrive together', async () => {
    const endpoint = jwksEndpoint(k1);
    const validator = validatorFor(endpoint);
    const token = await tokenOf(k1);
    await Promise.all([1, 2, 3, 4].map(() => validator.validate(token)));
    expect(endpoint.fetches).toBe(1);
  });

  it('refuses a redirect from the JWKS endpoint, as jose does', async () => {
    const endpoint = jwksEndpoint(k1);
    await validatorFor(endpoint).validate(await tokenOf(k1));
    expect(endpoint.inits[0]).toMatchObject({
      method: 'GET',
      redirect: 'manual',
      headers: { 'cache-control': 'no-cache' },
    });
  });
});

describe('the kid deny-list', () => {
  it('refuses a denied kid at once, without a fetch, whatever the JWKS lists', async () => {
    const endpoint = jwksEndpoint(k1);
    const denylist = new KidDenylist();
    const validator = validatorFor(endpoint, { denylist });
    const token = await tokenOf(k1);
    await validator.validate(token);

    denylist.deny(k1.kid);
    expect(await refusal(validator.validate(token))).toBe(
      'signing key is denied'
    );
    expect(endpoint.fetches).toBe(1);

    // A later fetch that still lists the key changes nothing.
    at(5 * 60 * SECOND);
    expect(await refusal(validator.validate(token))).toBe(
      'signing key is denied'
    );
  });

  it('drops a denied key from the cached set, so no token can reach it without its kid', async () => {
    const endpoint = jwksEndpoint(k1);
    const denylist = new KidDenylist();
    const validator = validatorFor(endpoint, { denylist });
    const kidless = await tokenOf(k1, { kid: undefined });
    await validator.validate(kidless);

    denylist.deny(k1.kid);
    expect(await refusal(validator.validate(kidless))).toBe(
      'no matching signing key'
    );
  });

  it('refuses a hybrid token whose ML-DSA key, named in pqc_kid, is denied', async () => {
    const endpoint = jwksEndpoint(k1);
    const denylist = new KidDenylist(['pqc-key-1']);
    const validator = validatorFor(endpoint, { denylist });
    const hybrid = await tokenOf(k1, { pqc_kid: 'pqc-key-1' });
    expect(await refusal(validator.validate(hybrid))).toBe(
      'signing key is denied'
    );
    expect(endpoint.fetches).toBe(0);
  });

  it.each([
    ['answers', false],
    ['fails', true],
  ] as const)(
    'refuses a hybrid token whose pqc_kid is denied while the JWKS fetch is in flight, and the fetch %s',
    async (_case, failing) => {
      const endpoint = jwksEndpoint(k1);
      endpoint.failing = failing;
      const denylist = new KidDenylist();
      // The retirement event lands after the first check, while the lookup waits on the fetch.
      const fetch: FetchLike = async (url, init) => {
        denylist.deny('pqc-key-1');
        return endpoint.fetch(url, init);
      };
      const validator = validatorFor(endpoint, { denylist, fetch });
      const hybrid = await tokenOf(k1, { pqc_kid: 'pqc-key-1' });
      expect(await refusal(validator.validate(hybrid))).toBe(
        'signing key is denied'
      );
      expect(endpoint.fetches).toBe(1);
    }
  );

  it('is not a verdict on the key set', async () => {
    const denylist = new KidDenylist([k1.kid]);
    const error = await validatorFor(jwksEndpoint(k1), { denylist })
      .validate(await tokenOf(k1))
      .catch((caught: unknown) => caught);
    expect((error as InvalidTokenError).jwksUnavailable).toBe(false);
  });
});

/** Whether this runtime's Web Crypto signs with ML-DSA-65 (Node 24.7 and later). */
const mlDsaSupported = await generateKeyPair('ML-DSA-65').then(
  () => true,
  () => false
);

describe.skipIf(!mlDsaSupported)('the ML-DSA key (SDK-06)', () => {
  it('follows the same rule and deny-list as the classical key', async () => {
    const pqc = await signingKey('pqc-key-1', 'ML-DSA-65');
    const endpoint = jwksEndpoint(k1, pqc);
    const denylist = new KidDenylist();
    const validator = validatorFor(endpoint, {
      denylist,
      allowedAlgorithms: ['ML-DSA-65'],
    });
    const token = await tokenOf(pqc);

    await validator.validate(token);
    at(5 * 60 * SECOND);
    await validator.validate(token);
    expect(endpoint.fetches).toBe(2);

    endpoint.serve(k1);
    at(10 * 60 * SECOND);
    expect(await refusal(validator.validate(token))).toBe(
      'no matching signing key'
    );

    endpoint.serve(k1, pqc);
    at(11 * 60 * SECOND);
    await validator.validate(token);
    denylist.deny(pqc.kid);
    expect(await refusal(validator.validate(token))).toBe(
      'signing key is denied'
    );
  });
});
