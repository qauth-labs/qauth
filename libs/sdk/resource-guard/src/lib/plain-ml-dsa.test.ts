import {
  generateKeyPairSync,
  type KeyObject,
  sign as nodeSign,
} from 'node:crypto';

import { base64url, type JWK } from 'jose';
import { beforeAll, describe, expect, it } from 'vitest';

import type { FetchLike, ResourceGuardConfig, ValidatedToken } from '../types';
import { ResourceGuard } from './core';
import { InvalidTokenError } from './errors';
import { JwtValidator } from './jwt-validator';

/**
 * A plain ML-DSA access token (#1241, RFC 9964): signed by the issuer's
 * ML-DSA key alone, with no classical signature, for a resource registered
 * for it. The tokens here are signed by OpenSSL through `node:crypto`, an
 * implementation independent of the guard's verifier.
 */

const ISSUER = 'https://auth.example.com';
const RESOURCE = 'https://mcp.example.com';
const JWKS_URI = `${ISSUER}/.well-known/jwks.json`;
const INTROSPECT = `${ISSUER}/oauth/introspect`;
const CLIENT = { clientId: 'rs', clientSecret: 'rs-secret' };
const SILENT = { warn: () => undefined, error: () => undefined };
const CLAIMS = { sub: 'user-1', client_id: 'client-1', scope: 'mcp:read' };

type Set = 'ML-DSA-44' | 'ML-DSA-65' | 'ML-DSA-87';
const SETS: readonly Set[] = ['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87'];

const keys = new Map<Set, { privateKey: KeyObject; jwk: JWK }>();

beforeAll(() => {
  for (const set of SETS) {
    const pair = generateKeyPairSync(set.toLowerCase() as 'ml-dsa-44');
    const exported = pair.publicKey.export({ format: 'jwk' }) as JWK;
    keys.set(set, {
      privateKey: pair.privateKey,
      jwk: {
        kty: 'AKP',
        alg: set,
        pub: exported['pub'],
        kid: `plain-${set}`,
        use: 'sig',
      },
    });
  }
});

const keyOf = (set: Set) =>
  keys.get(set) as { privateKey: KeyObject; jwk: JWK };
const encode = (value: unknown) => base64url.encode(JSON.stringify(value));

/** A plain ML-DSA token of `set`, its header and claims extended or replaced. */
function plainToken(
  set: Set,
  options: {
    header?: Record<string, unknown>;
    claims?: Record<string, unknown>;
    signWith?: Set;
  } = {}
): string {
  const now = Math.floor(Date.now() / 1000);
  const header = {
    alg: set,
    kid: `plain-${set}`,
    typ: 'at+jwt',
    ...options.header,
  };
  const claims = {
    ...CLAIMS,
    iss: ISSUER,
    aud: RESOURCE,
    iat: now,
    exp: now + 300,
    ...options.claims,
  };
  const input = `${encode(header)}.${encode(claims)}`;
  const signature = nodeSign(
    null,
    Buffer.from(input, 'ascii'),
    keyOf(options.signWith ?? set).privateKey
  );
  return `${input}.${base64url.encode(signature)}`;
}

/** An issuer whose JWKS publishes the three plain keys, and its introspection endpoint. */
function issuer(options: { active?: boolean } = {}) {
  const calls: string[] = [];
  const fetch: FetchLike = async (input) => {
    const url = String(input);
    calls.push(url);
    let body: unknown;
    if (url === JWKS_URI) {
      body = { keys: SETS.map((set) => keyOf(set).jwk) };
    } else if (url === INTROSPECT) {
      body =
        options.active === false
          ? { active: false }
          : {
              active: true,
              ...CLAIMS,
              iss: ISSUER,
              aud: RESOURCE,
              token_type: 'Bearer',
            };
    } else {
      throw new Error(`unexpected fetch of ${url}`);
    }
    return {
      ok: true,
      status: 200,
      json: async () => structuredClone(body),
      text: async () => JSON.stringify(body),
    };
  };
  return { fetch, calls };
}

function guardFor(
  as: { fetch: FetchLike },
  config: Partial<ResourceGuardConfig> = {}
): ResourceGuard {
  return new ResourceGuard({
    resource: RESOURCE,
    authorizationServer: ISSUER,
    allowedAlgorithms: [...SETS],
    logger: SILENT,
    fetch: as.fetch,
    ...config,
  });
}

async function refusal(validation: Promise<ValidatedToken>): Promise<string> {
  try {
    await validation;
  } catch (error) {
    if (error instanceof InvalidTokenError) return error.reason;
    throw error;
  }
  throw new Error('the token was accepted');
}

describe('a plain ML-DSA access token (#1241)', () => {
  it.each(SETS)(
    'is accepted as post-quantum-verified when allowedAlgorithms names %s',
    async (set) => {
      const as = issuer();
      const guard = guardFor(as, { allowedAlgorithms: [set] });

      const validated = await guard.authenticate(`Bearer ${plainToken(set)}`, [
        'mcp:read',
      ]);

      expect(validated).toMatchObject({
        sub: 'user-1',
        clientId: 'client-1',
        audience: [RESOURCE],
        pqcVerified: true,
      });
      // The issuer publishes ML-DSA keys, so the guard requires a
      // post-quantum signature: the token's own meets it, and nothing else
      // is fetched.
      expect(as.calls).toEqual([JWKS_URI]);
    }
  );

  it.each(['required', 'accept', 'off'] as const)(
    'meets pqc: %s',
    async (pqc) => {
      const validated = await guardFor(issuer(), { pqc }).authenticate(
        `Bearer ${plainToken('ML-DSA-87')}`
      );
      expect(validated.pqcVerified).toBe(true);
    }
  );

  it('is refused by a guard whose allowedAlgorithms do not name its set, the default included', async () => {
    const token = plainToken('ML-DSA-87');
    expect(
      await refusal(
        guardFor(issuer(), { allowedAlgorithms: undefined }).authenticate(
          `Bearer ${token}`
        )
      )
    ).toBe('token algorithm not allowed');
    expect(
      await refusal(
        guardFor(issuer(), { allowedAlgorithms: ['ML-DSA-65'] }).authenticate(
          `Bearer ${token}`
        )
      )
    ).toBe('token algorithm not allowed');
  });

  it('is refused when its payload was changed after signing, or another key signed it', async () => {
    const [header, , signature] = plainToken('ML-DSA-65').split('.');
    const forged = `${header}.${encode({ ...CLAIMS, sub: 'admin', iss: ISSUER, aud: RESOURCE, exp: 4_102_444_800 })}.${signature}`;
    expect(
      await refusal(guardFor(issuer()).authenticate(`Bearer ${forged}`))
    ).toBe('signature verification failed');
    // Signed by the ML-DSA-44 key, its header naming the ML-DSA-65 one.
    const other = plainToken('ML-DSA-44', {
      header: { alg: 'ML-DSA-44', kid: 'plain-ML-DSA-65' },
    });
    expect(
      await refusal(guardFor(issuer()).authenticate(`Bearer ${other}`))
    ).toBe('no matching signing key');
  });

  it('is refused for another audience, another issuer, and once expired', async () => {
    const guard = guardFor(issuer());
    expect(
      await refusal(
        guard.authenticate(
          `Bearer ${plainToken('ML-DSA-87', { claims: { aud: 'https://other' } })}`
        )
      )
    ).toBe('token audience does not match this resource');
    expect(
      await refusal(
        guard.authenticate(
          `Bearer ${plainToken('ML-DSA-87', { claims: { iss: 'https://evil' } })}`
        )
      )
    ).toBe('token issuer not trusted');
    expect(
      await refusal(
        guard.authenticate(
          `Bearer ${plainToken('ML-DSA-87', { claims: { exp: Math.floor(Date.now() / 1000) - 60 } })}`
        )
      )
    ).toBe('token expired');
  });

  it('is refused as an ID token (typ JWT) and as a sender-constrained token (cnf)', async () => {
    const guard = guardFor(issuer());
    expect(
      await refusal(
        guard.authenticate(
          `Bearer ${plainToken('ML-DSA-65', { header: { typ: 'JWT' } })}`
        )
      )
    ).toBe('token is not an access token (typ is not at+jwt)');
    expect(
      await refusal(
        guard.authenticate(
          `Bearer ${plainToken('ML-DSA-65', { claims: { cnf: { jkt: 'x' } } })}`
        )
      )
    ).toMatch(/proof/);
  });

  it.each(['crit', 'b64', 'pqc_ver', 'pqc_alg', 'pqc_kid'])(
    "is refused when its header carries '%s'",
    async (member) => {
      const token = plainToken('ML-DSA-65', {
        header: { [member]: member === 'b64' ? false : ['x'] },
      });
      expect(
        await refusal(guardFor(issuer()).authenticate(`Bearer ${token}`))
      ).toBe('token verification failed');
    }
  );

  it('is refused when its key is denied, before any fetch', async () => {
    const as = issuer();
    const guard = guardFor(as, { deniedKids: ['plain-ML-DSA-87'] });
    expect(
      await refusal(guard.authenticate(`Bearer ${plainToken('ML-DSA-87')}`))
    ).toBe('signing key is denied');
    expect(as.calls).toEqual([]);
  });

  it('is refused with a signature in a second form: an unused bit of its last character set', async () => {
    // 4627 bytes leave four unused bits in the last character.
    const [header, payload, signature] = plainToken('ML-DSA-87').split('.');
    const alphabet =
      'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
    const last = signature.at(-1) ?? 'A';
    const flipped = alphabet[alphabet.indexOf(last) ^ 1];
    const token = `${header}.${payload}.${signature.slice(0, -1)}${flipped}`;
    expect(
      await refusal(guardFor(issuer()).authenticate(`Bearer ${token}`))
    ).toBe('signature verification failed');
  });

  it('is introspected in introspection mode, and post-quantum-verified when active', async () => {
    const as = issuer();
    const guard = guardFor(as, {
      validationMode: 'introspection',
      introspectionClient: CLIENT,
    });
    const validated = await guard.authenticate(
      `Bearer ${plainToken('ML-DSA-87')}`
    );
    expect(validated.pqcVerified).toBe(true);
    expect(as.calls).toEqual([JWKS_URI, INTROSPECT]);

    const inactive = guardFor(issuer({ active: false }), {
      validationMode: 'introspection',
      introspectionClient: CLIENT,
    });
    await expect(
      inactive.authenticate(`Bearer ${plainToken('ML-DSA-87')}`)
    ).rejects.toBeInstanceOf(InvalidTokenError);
  });

  it('is accepted by the JwtValidator alone, as post-quantum-verified', async () => {
    const validator = new JwtValidator({
      jwksUri: JWKS_URI,
      issuer: ISSUER,
      audience: RESOURCE,
      allowedAlgorithms: ['ML-DSA-44'],
      fetch: issuer().fetch,
    });
    expect(await validator.validate(plainToken('ML-DSA-44'))).toMatchObject({
      sub: 'user-1',
      pqcVerified: true,
    });
  });
});
