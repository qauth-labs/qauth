/**
 * DPoP-bound tokens and the act chain at the guard (#667): the proof
 * verifier, the three `dpop` modes, the challenges, server-provided nonces,
 * and the delegation policy.
 */
import {
  base64url,
  calculateJwkThumbprint,
  type CryptoKey,
  exportJWK,
  generateKeyPair,
  type JWK,
  SignJWT,
} from 'jose';
import { afterEach, beforeAll, describe, expect, it, vi } from 'vitest';

import type { FetchLike, ResourceGuardConfig } from '../types';
import { readActChain } from './act-chain';
import { ResourceGuard } from './core';
import { createDpopNonceSource } from './dpop-nonce';
import { DpopProofVerifier } from './dpop-proof';
import { MemoryDpopReplayStore } from './dpop-replay-store';
import {
  DpopProofError,
  InsufficientScopeError,
  InvalidTokenError,
  MissingTokenError,
  ResourceGuardConfigError,
} from './errors';

const ISSUER = 'https://auth.example.com';
const RESOURCE = 'https://mcp.example.com';
const METADATA_URL = `${RESOURCE}/.well-known/oauth-protected-resource`;
const ALGS = 'ES256 ES384 ES512 EdDSA Ed25519 PS256 PS384 PS512';

interface ProofKey {
  privateKey: CryptoKey;
  jwk: JWK;
  jkt: string;
}

let signingKey: CryptoKey;
let signingJwk: JWK;
let keyA: ProofKey;
let keyB: ProofKey;

async function proofKey(): Promise<ProofKey> {
  const pair = await generateKeyPair('ES256', { extractable: true });
  const full = await exportJWK(pair.publicKey);
  const jwk: JWK = { kty: full.kty, crv: full.crv, x: full.x, y: full.y };
  return {
    privateKey: pair.privateKey,
    jwk,
    jkt: await calculateJwkThumbprint(jwk, 'sha256'),
  };
}

beforeAll(async () => {
  const pair = await generateKeyPair('EdDSA', { extractable: true });
  signingKey = pair.privateKey;
  signingJwk = {
    ...(await exportJWK(pair.publicKey)),
    alg: 'EdDSA',
    kid: 'k1',
  };
  keyA = await proofKey();
  keyB = await proofKey();
});

afterEach(() => {
  vi.useRealTimers();
});

function jwksFetch(): FetchLike {
  return (async () => ({
    ok: true,
    status: 200,
    json: async () => ({ keys: [signingJwk] }),
    text: async () => JSON.stringify({ keys: [signingJwk] }),
  })) as FetchLike;
}

async function accessToken(
  claims: Record<string, unknown> = {},
  audience: string = RESOURCE
): Promise<string> {
  return new SignJWT({ client_id: 'agent-1', scope: 'mcp:read', ...claims })
    .setProtectedHeader({ alg: 'EdDSA', kid: 'k1', typ: 'at+jwt' })
    .setSubject('user-1')
    .setIssuedAt()
    .setIssuer(ISSUER)
    .setAudience(audience)
    .setExpirationTime('300s')
    .sign(signingKey);
}

async function athOf(token: string): Promise<string> {
  const digest = await crypto.subtle.digest(
    'SHA-256',
    new TextEncoder().encode(token)
  );
  return base64url.encode(new Uint8Array(digest));
}

interface ProofOptions {
  key?: ProofKey;
  htm?: string;
  htu?: string;
  token?: string;
  jti?: string;
  iat?: number;
  nonce?: string;
}

async function proof(options: ProofOptions = {}): Promise<string> {
  const key = options.key ?? keyA;
  const payload: Record<string, unknown> = {
    jti: options.jti ?? crypto.randomUUID(),
    htm: options.htm ?? 'GET',
    htu: options.htu ?? `${RESOURCE}/notes`,
    iat: options.iat ?? Math.floor(Date.now() / 1000),
  };
  if (options.token !== undefined) payload['ath'] = await athOf(options.token);
  if (options.nonce !== undefined) payload['nonce'] = options.nonce;
  return new SignJWT(payload)
    .setProtectedHeader({ typ: 'dpop+jwt', alg: 'ES256', jwk: key.jwk })
    .sign(key.privateKey);
}

function guardWith(config: Partial<ResourceGuardConfig> = {}): ResourceGuard {
  return new ResourceGuard({
    resource: RESOURCE,
    authorizationServer: ISSUER,
    fetch: jwksFetch(),
    logger: { warn: () => undefined, error: () => undefined },
    ...config,
  });
}

/** The request fields a `GET /notes` with `dpop` carries. */
function getNotes(dpop: string | undefined) {
  return { dpop, method: 'GET', url: '/notes' };
}

async function refusal(promise: Promise<unknown>): Promise<unknown> {
  try {
    await promise;
  } catch (error) {
    return error;
  }
  throw new Error('expected a refusal');
}

describe('DpopProofVerifier', () => {
  const URL_ = `${RESOURCE}/notes`;

  it('accepts a proof and returns its key thumbprint', async () => {
    const verifier = new DpopProofVerifier();
    const token = 'an-access-token';
    const result = await verifier.verify({
      proof: await proof({ token }),
      method: 'GET',
      url: URL_,
      accessToken: token,
      expectedThumbprint: keyA.jkt,
    });
    expect(result.thumbprint).toBe(keyA.jkt);
    expect(result.algorithm).toBe('ES256');
  });

  it('refuses a replay within the window', async () => {
    const verifier = new DpopProofVerifier();
    const same = await proof();
    await verifier.verify({ proof: same, method: 'GET', url: URL_ });
    const error = await refusal(
      verifier.verify({ proof: same, method: 'GET', url: URL_ })
    );
    expect(error).toBeInstanceOf(DpopProofError);
    expect((error as DpopProofError).reason).toBe('replayed');
  });

  it('refuses a proof signed with another key than the token is bound to', async () => {
    const verifier = new DpopProofVerifier();
    const error = await refusal(
      verifier.verify({
        proof: await proof({ key: keyB }),
        method: 'GET',
        url: URL_,
        expectedThumbprint: keyA.jkt,
      })
    );
    expect((error as DpopProofError).reason).toBe('key-mismatch');
  });

  it.each([
    ['htu', { htu: `${RESOURCE}/other` }],
    ['htm', { htm: 'POST' }],
    ['iat', { iat: Math.floor(Date.now() / 1000) - 120 }],
  ] as const)('refuses a proof with the wrong %s', async (reason, options) => {
    const verifier = new DpopProofVerifier();
    const error = await refusal(
      verifier.verify({ proof: await proof(options), method: 'GET', url: URL_ })
    );
    expect((error as DpopProofError).reason).toBe(reason);
  });

  it('refuses a proof whose ath is the hash of another token', async () => {
    const verifier = new DpopProofVerifier();
    const error = await refusal(
      verifier.verify({
        proof: await proof({ token: 'another-token' }),
        method: 'GET',
        url: URL_,
        accessToken: 'the-token',
        expectedThumbprint: keyA.jkt,
      })
    );
    expect((error as DpopProofError).reason).toBe('ath');
  });

  it('refuses a missing proof, two proofs, and an algorithm off the allowlist', async () => {
    const verifier = new DpopProofVerifier({ algorithms: ['EdDSA'] });
    const one = await proof();
    for (const [value, reason] of [
      [undefined, 'missing-proof'],
      ['', 'missing-proof'],
      [[one, one], 'multiple-proofs'],
      [`${one}, ${one}`, 'multiple-proofs'],
      [one, 'alg'],
    ] as const) {
      const error = await refusal(
        verifier.verify({ proof: value, method: 'GET', url: URL_ })
      );
      expect((error as DpopProofError).reason).toBe(reason);
    }
  });

  it('records a proof only once every other check passed', async () => {
    const replayStore = new MemoryDpopReplayStore();
    const verifier = new DpopProofVerifier({ replayStore });
    await refusal(
      verifier.verify({
        proof: await proof({ htm: 'POST' }),
        method: 'GET',
        url: URL_,
      })
    );
    expect(replayStore.size).toBe(0);
  });

  it('refuses the proof when the replay store fails, is full or is slow', async () => {
    const full = new MemoryDpopReplayStore({ maxEntries: 1 });
    const fullVerifier = new DpopProofVerifier({ replayStore: full });
    await fullVerifier.verify({
      proof: await proof(),
      method: 'GET',
      url: URL_,
    });
    for (const verifier of [
      fullVerifier,
      new DpopProofVerifier({
        replayStore: { record: async () => Promise.reject(new Error('down')) },
      }),
      new DpopProofVerifier({
        replayStore: { record: () => new Promise(() => undefined) },
      }),
    ]) {
      const error = await refusal(
        verifier.verify({ proof: await proof(), method: 'GET', url: URL_ })
      );
      expect((error as DpopProofError).reason).toBe('replay-store-unavailable');
    }
  });

  it('refuses an access token without the thumbprint it is bound to', async () => {
    const token = await accessToken({ cnf: { jkt: keyA.jkt } });
    const verifier = new DpopProofVerifier({
      replayStore: new MemoryDpopReplayStore(),
    });
    await expect(
      verifier.verify({
        proof: await proof({ token }),
        method: 'GET',
        url: URL_,
        accessToken: token,
      })
    ).rejects.toBeInstanceOf(TypeError);
  });

  it('refuses the proof when the nonce source fails, is slow or hands out no nonce', async () => {
    const sources = [
      {
        current: () => 'n-1',
        accepts: async () => Promise.reject(new Error('down')),
      },
      {
        current: () => 'n-1',
        accepts: () => new Promise<boolean>(() => undefined),
      },
      {
        current: async () => Promise.reject(new Error('down')),
        accepts: () => false,
      },
      { current: () => 'two\r\nlines', accepts: () => false },
      { current: () => '', accepts: () => false },
    ];
    for (const nonces of sources) {
      const verifier = new DpopProofVerifier({
        replayStore: new MemoryDpopReplayStore(),
        nonces,
      });
      const error = await refusal(
        verifier.verify({
          proof: await proof({ nonce: 'n-0' }),
          method: 'GET',
          url: URL_,
        })
      );
      expect((error as DpopProofError).reason).toBe('nonce-source-unavailable');
      expect((error as DpopProofError).nonce).toBeUndefined();
    }
  });

  it('takes only an explicit first use as one', async () => {
    const verifier = new DpopProofVerifier({
      replayStore: { record: async () => 'yes' as unknown as boolean },
    });
    const error = await refusal(
      verifier.verify({ proof: await proof(), method: 'GET', url: URL_ })
    );
    expect((error as DpopProofError).reason).toBe('replayed');
  });

  it('refuses an allowlist that is empty or names a MAC or none', () => {
    for (const algorithms of [[], ['HS256'], ['none']]) {
      expect(() => new DpopProofVerifier({ algorithms })).toThrow(
        ResourceGuardConfigError
      );
    }
  });
});

describe('MemoryDpopReplayStore', () => {
  it('forgets a proof once its time is up', async () => {
    vi.useFakeTimers();
    const store = new MemoryDpopReplayStore();
    expect(await store.record('k', 1000)).toBe(true);
    expect(await store.record('k', 1000)).toBe(false);
    vi.advanceTimersByTime(1001);
    expect(await store.record('k', 1000)).toBe(true);
    expect(store.size).toBe(1);
  });

  it('refuses a maxEntries that is not a positive whole number', () => {
    expect(() => new MemoryDpopReplayStore({ maxEntries: 0 })).toThrow(
      ResourceGuardConfigError
    );
  });
});

describe('createDpopNonceSource', () => {
  const secret = new Uint8Array(32).fill(7);

  it('accepts the current and the previous nonce, and no older one', async () => {
    vi.useFakeTimers();
    vi.setSystemTime(1_767_225_600_000);
    const source = createDpopNonceSource({ secret, rotateSeconds: 60 });
    const first = await source.current();
    expect(first).toMatch(/^[A-Za-z0-9_-]{43}$/);
    vi.advanceTimersByTime(60_000);
    expect(await source.accepts(first)).toBe(true);
    expect(await source.current()).not.toBe(first);
    vi.advanceTimersByTime(60_000);
    expect(await source.accepts(first)).toBe(false);
    expect(await source.accepts('made-up')).toBe(false);
  });

  it('is the same on every instance with the same secret', async () => {
    const one = createDpopNonceSource({ secret });
    const two = createDpopNonceSource({ secret: new Uint8Array(32).fill(7) });
    expect(await two.accepts(await one.current())).toBe(true);
  });

  it('refuses a short secret', () => {
    expect(() => createDpopNonceSource({ secret: new Uint8Array(31) })).toThrow(
      ResourceGuardConfigError
    );
  });
});

describe('ResourceGuard dpop: accept', () => {
  it('accepts a DPoP-bound token under the DPoP scheme with a proof of its key', async () => {
    const guard = guardWith({ dpop: 'accept' });
    const token = await accessToken({ cnf: { jkt: keyA.jkt } });
    const validated = await guard.authenticate(
      `DPoP ${token}`,
      [],
      getNotes(await proof({ token }))
    );
    expect(validated.cnf).toEqual({ jkt: keyA.jkt });
    expect(validated.sub).toBe('user-1');
    expect(validated.actors).toEqual([]);
  });

  it('refuses a DPoP-bound token sent as Bearer (RFC 9449 §7.2)', async () => {
    const guard = guardWith({ dpop: 'accept' });
    const token = await accessToken({ cnf: { jkt: keyA.jkt } });
    const error = await refusal(
      guard.authenticate(
        `Bearer ${token}`,
        [],
        getNotes(await proof({ token }))
      )
    );
    expect(error).toBeInstanceOf(InvalidTokenError);
    expect((error as InvalidTokenError).reason).toBe(
      'sender-constrained (DPoP-bound) token presented without a proof'
    );
    expect(guard.challengeHeader(error as InvalidTokenError)).toBe(
      `Bearer error="invalid_token", error_description="sender-constrained (DPoP-bound) token presented without a proof", resource_metadata="${METADATA_URL}", ` +
        `DPoP resource_metadata="${METADATA_URL}", algs="${ALGS}"`
    );
  });

  it('lets a bearer token pass under the Bearer scheme', async () => {
    const guard = guardWith({ dpop: 'accept' });
    const validated = await guard.authenticate(`Bearer ${await accessToken()}`);
    expect(validated.cnf).toBeUndefined();
  });

  it('refuses an unbound token under the DPoP scheme', async () => {
    const guard = guardWith({ dpop: 'accept' });
    const token = await accessToken();
    const error = await refusal(
      guard.authenticate(`DPoP ${token}`, [], getNotes(await proof({ token })))
    );
    expect(error).toBeInstanceOf(InvalidTokenError);
    expect((error as InvalidTokenError).scheme).toBe('DPoP');
  });

  it('refuses a key-A token with a key-B proof', async () => {
    const guard = guardWith({ dpop: 'accept' });
    const token = await accessToken({ cnf: { jkt: keyA.jkt } });
    const error = await refusal(
      guard.authenticate(
        `DPoP ${token}`,
        [],
        getNotes(await proof({ token, key: keyB }))
      )
    );
    expect(error).toBeInstanceOf(DpopProofError);
    expect((error as DpopProofError).reason).toBe('key-mismatch');
    expect(guard.challengeHeader(error as DpopProofError)).toBe(
      `Bearer resource_metadata="${METADATA_URL}", ` +
        `DPoP error="invalid_dpop_proof", error_description="Invalid DPoP proof", resource_metadata="${METADATA_URL}", algs="${ALGS}"`
    );
  });

  it('refuses a replayed proof', async () => {
    const guard = guardWith({ dpop: 'accept' });
    const token = await accessToken({ cnf: { jkt: keyA.jkt } });
    const once = await proof({ token });
    await guard.authenticate(`DPoP ${token}`, [], getNotes(once));
    const error = await refusal(
      guard.authenticate(`DPoP ${token}`, [], getNotes(once))
    );
    expect((error as DpopProofError).reason).toBe('replayed');
  });

  it('refuses a proof for another URL, and a request target not in origin form', async () => {
    const guard = guardWith({ dpop: 'accept' });
    const token = await accessToken({ cnf: { jkt: keyA.jkt } });
    const other = await refusal(
      guard.authenticate(`DPoP ${token}`, [], {
        dpop: await proof({ token }),
        method: 'GET',
        url: '/admin',
      })
    );
    expect((other as DpopProofError).reason).toBe('htu');
    const absolute = await refusal(
      guard.authenticate(`DPoP ${token}`, [], {
        dpop: await proof({ token, htu: 'https://evil.example/notes' }),
        method: 'GET',
        url: 'https://evil.example/notes',
      })
    );
    expect((absolute as DpopProofError).reason).toBe('htu');
  });

  it('checks htu against the resource origin, never the Host header, and ignores the query', async () => {
    const guard = guardWith({ dpop: 'accept' });
    const token = await accessToken({ cnf: { jkt: keyA.jkt } });
    await expect(
      guard.authenticate(`DPoP ${token}`, [], {
        dpop: await proof({ token }),
        method: 'GET',
        url: '/notes?limit=5',
      })
    ).resolves.toMatchObject({ cnf: { jkt: keyA.jkt } });
  });

  it('refuses a certificate-bound token under either scheme', async () => {
    const guard = guardWith({ dpop: 'accept' });
    const token = await accessToken({
      cnf: { 'x5t#S256': 'bwcK0esc3ACC3DB2Y5_lESsXE8o9ltc05O89jdN-dg2' },
    });
    for (const authorization of [`Bearer ${token}`, `DPoP ${token}`]) {
      const error = await refusal(
        guard.authenticate(authorization, [], getNotes(await proof({ token })))
      );
      expect(error).toBeInstanceOf(InvalidTokenError);
      expect((error as InvalidTokenError).reason).toBe(
        'sender-constrained token presented without a proof'
      );
    }
  });

  it('refuses a token whose cnf carries more than jkt, or a malformed jkt', async () => {
    const guard = guardWith({ dpop: 'accept' });
    for (const cnf of [
      { jkt: keyA.jkt, 'x5t#S256': 'abc' },
      { jkt: 'short' },
      { jkt: 42 },
    ]) {
      const token = await accessToken({ cnf });
      const error = await refusal(
        guard.authenticate(
          `DPoP ${token}`,
          [],
          getNotes(await proof({ token }))
        )
      );
      expect(error).toBeInstanceOf(InvalidTokenError);
    }
  });

  it('names both schemes on a request without credentials, with no error code', async () => {
    const guard = guardWith({ dpop: 'accept', requiredScopes: ['mcp:read'] });
    const error = await refusal(guard.authenticate(undefined));
    expect(error).toBeInstanceOf(MissingTokenError);
    expect(guard.challengeHeader(error as MissingTokenError)).toBe(
      `Bearer scope="mcp:read", resource_metadata="${METADATA_URL}", ` +
        `DPoP scope="mcp:read", resource_metadata="${METADATA_URL}", algs="${ALGS}"`
    );
  });

  it('sends the step-up challenge of a DPoP-bound token under the DPoP scheme', async () => {
    const guard = guardWith({ dpop: 'accept' });
    const token = await accessToken({ cnf: { jkt: keyA.jkt } });
    const error = await refusal(
      guard.authenticate(
        `DPoP ${token}`,
        ['mcp:admin'],
        getNotes(await proof({ token }))
      )
    );
    expect(error).toBeInstanceOf(InsufficientScopeError);
    expect((error as InsufficientScopeError).scheme).toBe('DPoP');
    expect(guard.challengeHeader(error as InsufficientScopeError)).toBe(
      `Bearer scope="mcp:admin", resource_metadata="${METADATA_URL}", ` +
        `DPoP error="insufficient_scope", scope="mcp:admin", resource_metadata="${METADATA_URL}", algs="${ALGS}"`
    );
  });

  it('throws a configuration error when the request lacks the method or the target', async () => {
    const guard = guardWith({ dpop: 'accept' });
    const token = await accessToken({ cnf: { jkt: keyA.jkt } });
    await expect(
      guard.authenticate(`DPoP ${token}`, [], { dpop: await proof({ token }) })
    ).rejects.toBeInstanceOf(ResourceGuardConfigError);
  });

  it('lists the proof algorithms in its metadata', () => {
    const metadata = guardWith({
      dpop: 'accept',
      dpopAlgorithms: ['ES256'],
    }).getProtectedResourceMetadata();
    expect(metadata.dpop_signing_alg_values_supported).toEqual(['ES256']);
    expect(metadata.dpop_bound_access_tokens_required).toBeUndefined();
  });
});

describe('ResourceGuard dpop: required', () => {
  it('refuses the Bearer scheme with a bare DPoP challenge', async () => {
    const guard = guardWith({ dpop: 'required' });
    const error = await refusal(
      guard.authenticate(`Bearer ${await accessToken()}`)
    );
    expect(error).toBeInstanceOf(MissingTokenError);
    expect(guard.challengeHeader(error as MissingTokenError)).toBe(
      `DPoP resource_metadata="${METADATA_URL}", algs="${ALGS}"`
    );
  });

  it('accepts a DPoP-bound token with its proof', async () => {
    const guard = guardWith({ dpop: 'required' });
    const token = await accessToken({ cnf: { jkt: keyA.jkt } });
    await expect(
      guard.authenticate(`DPoP ${token}`, [], getNotes(await proof({ token })))
    ).resolves.toMatchObject({ cnf: { jkt: keyA.jkt } });
  });

  it('puts the error on its one challenge', async () => {
    const guard = guardWith({ dpop: 'required' });
    const token = await accessToken(
      { cnf: { jkt: keyA.jkt } },
      'https://other.example.com'
    );
    const error = await refusal(
      guard.authenticate(`DPoP ${token}`, [], getNotes(await proof({ token })))
    );
    expect(guard.challengeHeader(error as InvalidTokenError)).toBe(
      `DPoP error="invalid_token", error_description="token audience does not match this resource", resource_metadata="${METADATA_URL}", algs="${ALGS}"`
    );
  });

  it('says in its metadata that it requires DPoP-bound tokens', () => {
    const metadata = guardWith({
      dpop: 'required',
    }).getProtectedResourceMetadata();
    expect(metadata.dpop_bound_access_tokens_required).toBe(true);
    expect(metadata.dpop_signing_alg_values_supported).toEqual(ALGS.split(' '));
  });
});

describe('ResourceGuard dpop: off', () => {
  it('refuses a DPoP-bound token and the DPoP scheme as 0.2.0 did', async () => {
    const guard = guardWith();
    const token = await accessToken({ cnf: { jkt: keyA.jkt } });
    const bound = await refusal(guard.authenticate(`Bearer ${token}`));
    expect((bound as InvalidTokenError).reason).toBe(
      'sender-constrained (DPoP-bound) token presented without a proof'
    );
    const scheme = await refusal(
      guard.authenticate(`DPoP ${token}`, [], getNotes(await proof({ token })))
    );
    expect(scheme).toBeInstanceOf(MissingTokenError);
    expect(guard.challengeHeader(scheme as MissingTokenError)).toBe(
      `Bearer resource_metadata="${METADATA_URL}"`
    );
    expect(
      guard.getProtectedResourceMetadata().dpop_signing_alg_values_supported
    ).toBeUndefined();
  });

  it('refuses a certificate-bound token', async () => {
    const guard = guardWith();
    const token = await accessToken({
      cnf: { 'x5t#S256': 'bwcK0esc3ACC3DB2Y5_lESsXE8o9ltc05O89jdN-dg2' },
    });
    const error = await refusal(guard.authenticate(`Bearer ${token}`));
    expect((error as InvalidTokenError).reason).toBe(
      'sender-constrained token presented without a proof'
    );
  });

  it('refuses a DPoP option it would not read', () => {
    for (const option of [
      { dpopAlgorithms: ['ES256'] },
      { dpopReplayStore: new MemoryDpopReplayStore() },
      { dpopNonces: createDpopNonceSource({ secret: new Uint8Array(32) }) },
    ]) {
      expect(() => guardWith(option)).toThrow(ResourceGuardConfigError);
    }
    expect(() => guardWith({ dpop: 'sometimes' as never })).toThrow(
      ResourceGuardConfigError
    );
  });
});

describe('ResourceGuard dpop: server-provided nonce', () => {
  it('answers use_dpop_nonce with a nonce, and accepts the retry that carries it', async () => {
    const guard = guardWith({
      dpop: 'required',
      dpopNonces: createDpopNonceSource({ secret: new Uint8Array(32).fill(1) }),
    });
    const token = await accessToken({ cnf: { jkt: keyA.jkt } });
    const first = await refusal(
      guard.authenticate(`DPoP ${token}`, [], getNotes(await proof({ token })))
    );
    expect(first).toBeInstanceOf(DpopProofError);
    const nonceError = first as DpopProofError;
    expect(nonceError.bearerError).toBe('use_dpop_nonce');
    expect(nonceError.nonce).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(guard.challengeHeader(nonceError)).toBe(
      `DPoP error="use_dpop_nonce", error_description="Resource server requires nonce in DPoP proof", resource_metadata="${METADATA_URL}", algs="${ALGS}"`
    );
    const retried = await guard.authenticate(
      `DPoP ${token}`,
      [],
      getNotes(await proof({ token, nonce: nonceError.nonce }))
    );
    expect(retried.cnf).toEqual({ jkt: keyA.jkt });
  });

  it('answers a stale nonce with a fresh one', async () => {
    const guard = guardWith({
      dpop: 'accept',
      dpopNonces: createDpopNonceSource({ secret: new Uint8Array(32).fill(1) }),
    });
    const token = await accessToken({ cnf: { jkt: keyA.jkt } });
    const error = await refusal(
      guard.authenticate(
        `DPoP ${token}`,
        [],
        getNotes(await proof({ token, nonce: 'stale' }))
      )
    );
    expect((error as DpopProofError).reason).toBe('nonce-invalid');
    expect((error as DpopProofError).nonce).toBeDefined();
  });
});

describe('ResourceGuard dpop: introspection mode', () => {
  function introspectingGuard(
    answer: (token: string) => Record<string, unknown>,
    calls: { n: number },
    config: Partial<ResourceGuardConfig> & { jwksDown?: boolean } = {}
  ) {
    const { jwksDown, ...rest } = config;
    const fetch = (async (input: string | URL, init?: { body?: string }) => {
      if (String(input).endsWith('/jwks.json')) {
        if (jwksDown === true) {
          return {
            ok: false,
            status: 503,
            json: async () => ({}),
            text: async () => '',
          };
        }
        return jwksFetch()(input);
      }
      calls.n += 1;
      const token = new URLSearchParams(init?.body).get('token') as string;
      const body = answer(token);
      return {
        ok: true,
        status: 200,
        json: async () => body,
        text: async () => JSON.stringify(body),
      };
    }) as FetchLike;
    return guardWith({
      dpop: 'accept',
      validationMode: 'introspection',
      introspectionClient: { clientId: 'rs', clientSecret: 'secret' },
      fetch,
      ...rest,
    });
  }

  it('accepts a bound token the answer reports as DPoP with the same key', async () => {
    const calls = { n: 0 };
    const guard = introspectingGuard(
      () => ({
        active: true,
        aud: RESOURCE,
        scope: 'mcp:read',
        token_type: 'DPoP',
        cnf: { jkt: keyA.jkt },
      }),
      calls
    );
    const token = await accessToken({ cnf: { jkt: keyA.jkt } });
    const validated = await guard.authenticate(
      `DPoP ${token}`,
      [],
      getNotes(await proof({ token }))
    );
    expect(validated.cnf).toEqual({ jkt: keyA.jkt });
    expect(calls.n).toBe(1);
  });

  it('refuses a bound token sent as Bearer without spending an introspection call', async () => {
    const calls = { n: 0 };
    const guard = introspectingGuard(
      () => ({ active: true, aud: RESOURCE }),
      calls
    );
    const token = await accessToken({ cnf: { jkt: keyA.jkt } });
    await expect(guard.authenticate(`Bearer ${token}`)).rejects.toBeInstanceOf(
      InvalidTokenError
    );
    expect(calls.n).toBe(0);
  });

  it('refuses a token whose answer reports another binding', async () => {
    const calls = { n: 0 };
    const guard = introspectingGuard(
      () => ({
        active: true,
        aud: RESOURCE,
        token_type: 'DPoP',
        cnf: { jkt: keyB.jkt },
      }),
      calls
    );
    const token = await accessToken({ cnf: { jkt: keyA.jkt } });
    const error = await refusal(
      guard.authenticate(`DPoP ${token}`, [], getNotes(await proof({ token })))
    );
    expect((error as InvalidTokenError).reason).toBe(
      'introspection reports another binding than the token carries'
    );
  });

  it("takes the actors from the token when the answer names none, as QAuth's does", async () => {
    const calls = { n: 0 };
    const guard = introspectingGuard(
      () => ({ active: true, aud: RESOURCE, token_type: 'Bearer' }),
      calls
    );
    const token = await accessToken({ act: { sub: 'agent-1', iss: ISSUER } });
    const validated = await guard.authenticate(`Bearer ${token}`);
    expect(validated.actors).toEqual([{ sub: 'agent-1', iss: ISSUER }]);
  });

  it('reads the chain from the token where the answer alone decides', async () => {
    const answer = () => ({
      active: true,
      aud: RESOURCE,
      token_type: 'Bearer',
    });
    const deep = { sub: 'a', act: { sub: 'b', act: { sub: 'c' } } };
    // With `introspectionLocalCheck: false`, and through a JWKS outage.
    for (const path of [
      { introspectionLocalCheck: false, pqc: 'off' as const },
      { jwksDown: true, pqc: 'off' as const },
    ]) {
      const calls = { n: 0 };
      const open = introspectingGuard(answer, calls, path);
      const token = await accessToken({ act: deep });
      expect(
        (await open.authenticate(`Bearer ${token}`)).actors.map((a) => a.sub)
      ).toEqual(['a', 'b', 'c']);
      for (const policy of [{ allowDelegation: false }, { maxActDepth: 2 }]) {
        const closed = introspectingGuard(answer, calls, {
          ...path,
          ...policy,
        });
        await expect(
          closed.authenticate(`Bearer ${token}`)
        ).rejects.toBeInstanceOf(InvalidTokenError);
      }
      const otherChain = introspectingGuard(
        () => ({ ...answer(), act: { sub: 'someone-else' } }),
        calls,
        path
      );
      const error = await refusal(otherChain.authenticate(`Bearer ${token}`));
      expect((error as InvalidTokenError).reason).toBe(
        'introspection reports another delegation chain than the token carries'
      );
    }
  });

  it('takes the chain from the answer for a token that is not a JWS', async () => {
    const calls = { n: 0 };
    const guard = introspectingGuard(
      () => ({ active: true, aud: RESOURCE, act: { sub: 'agent-1' } }),
      calls,
      { introspectionLocalCheck: false, pqc: 'off' }
    );
    const validated = await guard.authenticate('Bearer opaque-token-value');
    expect(validated.actors).toEqual([{ sub: 'agent-1' }]);
  });
});

describe('ResourceGuard act chain', () => {
  const chain = (...subs: string[]): Record<string, unknown> | undefined =>
    subs.reduceRight<Record<string, unknown> | undefined>(
      (inner, sub) => (inner === undefined ? { sub } : { sub, act: inner }),
      undefined
    );

  it('lists the actors, the current one first', async () => {
    const guard = guardWith();
    const validated = await guard.authenticate(
      `Bearer ${await accessToken({ act: { sub: 'agent-b', iss: ISSUER, act: { sub: 'agent-a' } } })}`
    );
    expect(validated.actors).toEqual([
      { sub: 'agent-b', iss: ISSUER },
      { sub: 'agent-a' },
    ]);
  });

  it('lists both agents of an Authority Tree, each with its sub and its iss (#1700)', async () => {
    const agent = (sub: string) => ({
      iss: ISSUER,
      sub,
      sub_profile: 'ai_agent',
    });
    const act = { ...agent('reviewer'), act: agent('lead') };
    const validated = await guardWith().authenticate(
      `Bearer ${await accessToken({ act })}`
    );
    expect(validated.actors).toEqual([
      { sub: 'reviewer', iss: ISSUER },
      { sub: 'lead', iss: ISSUER },
    ]);
    // The root of the tree names its own agent, and is refused with the rest.
    const error = await refusal(
      guardWith({ allowDelegation: false }).authenticate(
        `Bearer ${await accessToken({ act: agent('lead') })}`
      )
    );
    expect((error as InvalidTokenError).reason).toBe(
      'delegated token (act) not accepted by this resource'
    );
  });

  it('accepts four actors and refuses five by default', async () => {
    const guard = guardWith();
    await expect(
      guard.authenticate(
        `Bearer ${await accessToken({ act: chain('a', 'b', 'c', 'd') })}`
      )
    ).resolves.toMatchObject({
      actors: [{ sub: 'a' }, { sub: 'b' }, { sub: 'c' }, { sub: 'd' }],
    });
    const error = await refusal(
      guard.authenticate(
        `Bearer ${await accessToken({ act: chain('a', 'b', 'c', 'd', 'e') })}`
      )
    );
    expect((error as InvalidTokenError).reason).toBe(
      'delegation chain is deeper than this resource allows'
    );
  });

  it('refuses a chain deeper than maxActDepth', async () => {
    const guard = guardWith({ maxActDepth: 1 });
    await expect(
      guard.authenticate(`Bearer ${await accessToken({ act: chain('a') })}`)
    ).resolves.toMatchObject({ actors: [{ sub: 'a' }] });
    await expect(
      guard.authenticate(
        `Bearer ${await accessToken({ act: chain('a', 'b') })}`
      )
    ).rejects.toBeInstanceOf(InvalidTokenError);
  });

  it('refuses any act when delegation is not allowed', async () => {
    const guard = guardWith({ allowDelegation: false });
    await expect(
      guard.authenticate(`Bearer ${await accessToken()}`)
    ).resolves.toMatchObject({
      actors: [],
    });
    const error = await refusal(
      guard.authenticate(`Bearer ${await accessToken({ act: chain('a') })}`)
    );
    expect((error as InvalidTokenError).reason).toBe(
      'delegated token (act) not accepted by this resource'
    );
  });

  it('refuses a link that names no actor rather than skip it', async () => {
    const guard = guardWith();
    for (const act of [
      { act: { sub: 'a' } },
      { sub: 'b', act: 'a' },
      [{ sub: 'a' }],
      { sub: '' },
    ]) {
      const error = await refusal(
        guard.authenticate(`Bearer ${await accessToken({ act })}`)
      );
      expect((error as InvalidTokenError).reason).toBe(
        'delegation chain (act) is malformed'
      );
    }
  });

  it('refuses a maxActDepth that is not a whole number from 1', () => {
    for (const maxActDepth of [0, 1.5, -1]) {
      expect(() => guardWith({ maxActDepth })).toThrow(
        ResourceGuardConfigError
      );
    }
  });

  it('reads a chain as the server does for its audit log', () => {
    expect(readActChain(undefined)).toEqual({ actors: [], depth: 0 });
    expect(readActChain(chain('a', 'b', 'c', 'd', 'e', 'f'))).toEqual({
      actors: [{ sub: 'a' }, { sub: 'b' }, { sub: 'c' }, { sub: 'd' }],
      depth: 6,
    });
    expect(readActChain({ sub: 'a', act: { act: { sub: 'c' } } })).toEqual({
      actors: [{ sub: 'a' }, { sub: 'c' }],
      depth: 3,
    });
  });
});
