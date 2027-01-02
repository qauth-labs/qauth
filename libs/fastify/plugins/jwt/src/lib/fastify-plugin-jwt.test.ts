import {
  createPublicKey,
  generateKeyPairSync,
  KeyObject,
  verify as nodeVerify,
  type webcrypto,
} from 'node:crypto';

import {
  jwsSigningInputDigest,
  type SignatureAlgorithm,
} from '@qauth-labs/core-crypto';
import {
  createTestSigner,
  type TestSigner,
} from '@qauth-labs/fastify-plugin-signer/src/testing/memory-signer';
import type { Signer, VerificationKey } from '@qauth-labs/server-keys';
import {
  JWTExpiredError,
  JWTInvalidError,
  JWTKeyUncheckedError,
  MissingAccessTokenError,
  PqcSignatureUnavailableError,
  ResourceRegistrationsUnavailableError,
  TemporarilyUnavailableError,
} from '@qauth-labs/shared-errors';
import type { FastifyInstance, FastifyRequest } from 'fastify';
import Fastify from 'fastify';
import {
  createLocalJWKSet,
  decodeJwt,
  decodeProtectedHeader,
  importPKCS8,
  type JSONWebKeySet,
  jwtVerify,
  SignJWT,
} from 'jose';
import { afterEach, assert, describe, expect, it, vi } from 'vitest';

import type {
  JwtPluginOptions,
  PqcSignatureLookupKeys,
  StoredPqcSignature,
  TokenRealm,
} from '../types';
import { jwtPlugin } from './fastify-plugin-jwt';

/** Operator-enabled algorithm set (SIGNING_ALGORITHM_MODE=ed25519+ml-dsa-65). */
const PQC_ENABLED = ['EdDSA', 'ML-DSA-65', 'ML-DSA-87'] as const;

const ISSUER_A = 'https://a.test.example.com';
const ISSUER_B = 'https://b.test.example.com';

/** An Ed25519 private key, PKCS#8 PEM, as `JWT_PRIVATE_KEY` holds one. */
function ed25519Pem(): string {
  return generateKeyPairSync('ed25519')
    .privateKey.export({ type: 'pkcs8', format: 'pem' })
    .toString();
}

/**
 * Minimal error handler for tests - maps JWT errors to 401.
 * Kept local (not imported from auth-server) to avoid pulling in auth-server
 * dependencies into the fastify-plugin-jwt library.
 */
async function registerTestErrorHandler(app: FastifyInstance) {
  app.setErrorHandler((error, _request, reply) => {
    if (
      error instanceof JWTExpiredError ||
      error instanceof JWTInvalidError ||
      error instanceof MissingAccessTokenError
    ) {
      return reply.code(401).send({
        error: error.message,
        code: error.code,
        statusCode: 401,
      });
    }
    throw error;
  });
}

/** Two realms with keys of their own; realm A's EdDSA key is `realmAKey`. */
interface TestRealms {
  readonly signer: TestSigner;
  readonly a: TokenRealm;
  readonly b: TokenRealm;
  /** The PEM of realm A's EdDSA `token_signing` key, imported as a variable would be. */
  readonly realmAKey: string;
  /** Its `kid`, which a token without a `kid` may be verified with; none for a hybrid realm. */
  readonly realmAKeyKid?: string;
}

async function createRealms(
  options: {
    hybridSigning?: boolean;
    rs256?: boolean;
    refreshIntervalMs?: number;
    /** The second key of realm A's token pair, with hybrid signing on (#1198). */
    hybridCompanion?: 'ML-DSA-65' | 'ML-DSA-87';
    /** Realm A's keys of plain ML-DSA tokens (#1241); the mode then enables ML-DSA. */
    mlDsaTokenKeys?: readonly ('ML-DSA-44' | 'ML-DSA-65' | 'ML-DSA-87')[];
    /** An SLH-DSA-SHA2-128f key in realm A's token set, with hybrid signing on (#1248). */
    hashBased?: boolean;
  } = {}
): Promise<TestRealms> {
  const signer = createTestSigner({
    hybridSigning: options.hybridSigning === true,
    mlDsa: options.mlDsaTokenKeys !== undefined,
    ...(options.refreshIntervalMs === undefined
      ? {}
      : { refreshIntervalMs: options.refreshIntervalMs }),
  });
  // A hybrid realm's EdDSA key is half a pair, which a variable cannot import
  // alone; such a realm gets generated keys.
  const realmAKey = ed25519Pem();
  const a = {
    id: await signer.addRealm({
      issuer: ISSUER_A,
      rs256: options.rs256 === true,
      ...(options.hybridSigning === true
        ? {}
        : { ed25519PrivateKey: realmAKey }),
      ...(options.hybridCompanion === undefined
        ? {}
        : { hybridCompanion: options.hybridCompanion }),
      ...(options.mlDsaTokenKeys === undefined
        ? {}
        : { mlDsaTokenKeys: options.mlDsaTokenKeys }),
      ...(options.hashBased === true ? { hashBased: true } : {}),
    }),
    issuer: ISSUER_A,
  };
  const b = {
    id: await signer.addRealm({ issuer: ISSUER_B }),
    issuer: ISSUER_B,
  };
  const realmAKeyKid =
    options.hybridSigning === true
      ? undefined
      : (
          await signer.signer.getVerificationKeys(
            'local',
            a.id,
            'token_signing'
          )
        ).find((key) => key.algorithm === 'EdDSA')?.kid;
  return {
    signer,
    a,
    b,
    realmAKey,
    ...(realmAKeyKid === undefined ? {} : { realmAKeyKid }),
  };
}

/**
 * A server whose requests belong to realm A, or to realm B when they send
 * `x-test-realm: b`.
 */
async function buildTestApp(
  realms: TestRealms,
  options: Partial<JwtPluginOptions> = {}
): Promise<FastifyInstance> {
  const app = Fastify({ logger: false });
  await app.register(jwtPlugin, {
    signer: realms.signer.signer,
    requestRealm: (request) =>
      request.headers['x-test-realm'] === 'b' ? realms.b : realms.a,
    accessTokenLifespan: 900,
    refreshTokenLifespan: 86400,
    // Realm A's key came from a key variable, as before #491.
    ...(realms.realmAKeyKid === undefined
      ? {}
      : { kidlessKeyIds: [realms.realmAKeyKid] }),
    // Hybrid signing needs the store of the ML-DSA-65 halves (#1187): an empty
    // one, unless the test passes its own.
    ...(options.hybridSigningEnabled === true
      ? { pqcSignatureLookup: async () => undefined }
      : {}),
    ...options,
  });
  await registerTestErrorHandler(app);
  app.get('/protected', { preHandler: app.requireJwt }, async (request) => ({
    sub: request.jwtPayload?.sub,
    email: request.jwtPayload?.email,
    iss: request.jwtPayload?.iss,
    cnf: request.jwtPayload?.cnf ?? null,
  }));
  return app;
}

/** The `kid` of the realm's active key of `algorithm`, as the signer lists it. */
async function activeKid(
  realms: TestRealms,
  realm: TokenRealm,
  algorithm: string
): Promise<string> {
  const keys = await realms.signer.signer.getVerificationKeys(
    'local',
    realm.id,
    'token_signing'
  );
  const key = keys.find((candidate) => candidate.algorithm === algorithm);
  if (key === undefined) throw new Error(`no ${algorithm} key`);
  return key.kid;
}

/** A token signed with `pem` the way a release before the key store signed one: no `kid`. */
async function signWithPem(
  pem: string,
  claims: {
    iss?: string;
    typ?: string;
    kid?: string;
    jti?: string;
    exp?: number;
    aud?: string;
  } = {}
): Promise<string> {
  const now = Math.floor(Date.now() / 1000);
  const jwt = new SignJWT({
    sub: 'user-1',
    client_id: 'client-1',
    jti: claims.jti ?? 'jti-1',
  })
    .setProtectedHeader({
      alg: 'EdDSA',
      ...(claims.typ === undefined ? {} : { typ: claims.typ }),
      ...(claims.kid === undefined ? {} : { kid: claims.kid }),
    })
    .setIssuedAt(now - 60)
    .setExpirationTime(claims.exp ?? now + 900);
  if (claims.iss !== undefined) jwt.setIssuer(claims.iss);
  if (claims.aud !== undefined) jwt.setAudience(claims.aud);
  return jwt.sign(await importPKCS8(pem, 'EdDSA'));
}

function header(token: string): Record<string, unknown> {
  return { ...decodeProtectedHeader(token) };
}

function payload(token: string): Record<string, unknown> {
  return JSON.parse(
    Buffer.from(token.split('.')[1] ?? '', 'base64url').toString('utf-8')
  ) as Record<string, unknown>;
}

afterEach(() => {
  vi.restoreAllMocks();
});

describe('requireJwt middleware', () => {
  it('allows a token of the request realm and sets jwtPayload', async () => {
    const realms = await createRealms();
    const app = await buildTestApp(realms);
    try {
      const token = await app.jwtUtils.signAccessToken(realms.a, {
        sub: 'user-1',
        email: 'user@example.com',
        email_verified: true,
        clientId: 'client-1',
      });

      const response = await app.inject({
        method: 'GET',
        url: '/protected',
        headers: { authorization: `Bearer ${token}` },
      });

      expect(response.statusCode).toBe(200);
      expect(response.json()).toEqual({
        sub: 'user-1',
        email: 'user@example.com',
        iss: ISSUER_A,
        cnf: null,
      });
    } finally {
      await app.close();
    }
  });

  it('refuses a token of another realm outright (ADR-019 Decision 1)', async () => {
    const realms = await createRealms();
    const app = await buildTestApp(realms);
    try {
      const tokenOfB = await app.jwtUtils.signAccessToken(realms.b, {
        sub: 'user-1',
        clientId: 'client-1',
      });

      const atA = await app.inject({
        method: 'GET',
        url: '/protected',
        headers: { authorization: `Bearer ${tokenOfB}` },
      });
      expect(atA.statusCode).toBe(401);
      expect(atA.json()).toMatchObject({ code: 'INVALID_ACCESS_TOKEN' });

      const atB = await app.inject({
        method: 'GET',
        url: '/protected',
        headers: { authorization: `Bearer ${tokenOfB}`, 'x-test-realm': 'b' },
      });
      expect(atB.statusCode).toBe(200);
      expect(atB.json()).toMatchObject({ iss: ISSUER_B });
    } finally {
      await app.close();
    }
  });

  it('returns 401 for an expired token', async () => {
    const realms = await createRealms();
    const app = await buildTestApp(realms);
    try {
      const token = await signWithPem(realms.realmAKey, {
        iss: ISSUER_A,
        exp: Math.floor(Date.now() / 1000) - 60,
      });

      const response = await app.inject({
        method: 'GET',
        url: '/protected',
        headers: { authorization: `Bearer ${token}` },
      });

      expect(response.statusCode).toBe(401);
      expect(response.json()).toMatchObject({
        statusCode: 401,
        code: 'ACCESS_TOKEN_EXPIRED',
        error: expect.any(String),
      });
    } finally {
      await app.close();
    }
  });

  it('returns 401 for a signature by another key under the realm key id', async () => {
    const realms = await createRealms();
    const app = await buildTestApp(realms);
    try {
      const token = await signWithPem(ed25519Pem(), {
        iss: ISSUER_A,
        typ: 'at+jwt',
        kid: await activeKid(realms, realms.a, 'EdDSA'),
      });

      const response = await app.inject({
        method: 'GET',
        url: '/protected',
        headers: { authorization: `Bearer ${token}` },
      });

      expect(response.statusCode).toBe(401);
      expect(response.json()).toMatchObject({
        statusCode: 401,
        code: 'INVALID_ACCESS_TOKEN',
        error: expect.any(String),
      });
    } finally {
      await app.close();
    }
  });

  it('returns 401 for missing token', async () => {
    const realms = await createRealms();
    const app = await buildTestApp(realms);
    try {
      const response = await app.inject({ method: 'GET', url: '/protected' });

      expect(response.statusCode).toBe(401);
      expect(response.json()).toMatchObject({
        statusCode: 401,
        // No credential is not a refused token (RFC 6750 §3.1).
        code: 'UNAUTHORIZED',
        error: 'Missing or malformed Authorization header',
      });
    } finally {
      await app.close();
    }
  });

  it('returns 401 for malformed Authorization header', async () => {
    const realms = await createRealms();
    const app = await buildTestApp(realms);
    try {
      for (const authorization of ['Basic abc', 'Bearer', 'Bearer not-a-jwt']) {
        const response = await app.inject({
          method: 'GET',
          url: '/protected',
          headers: { authorization },
        });
        expect(response.statusCode).toBe(401);
      }
    } finally {
      await app.close();
    }
  });
});

describe('signing through the signer (#491)', () => {
  it('signs access tokens with the realm issuer and the kid of its active EdDSA key', async () => {
    const realms = await createRealms();
    const app = await buildTestApp(realms);
    try {
      const tokenA = await app.jwtUtils.signAccessToken(realms.a, {
        sub: 'user-1',
        clientId: 'client-1',
      });
      const tokenB = await app.jwtUtils.signAccessToken(realms.b, {
        sub: 'user-1',
        clientId: 'client-1',
      });

      expect(header(tokenA)).toEqual({
        alg: 'EdDSA',
        kid: await activeKid(realms, realms.a, 'EdDSA'),
        typ: 'at+jwt',
      });
      expect(header(tokenB)['kid']).toBe(
        await activeKid(realms, realms.b, 'EdDSA')
      );
      expect(header(tokenA)['kid']).not.toBe(header(tokenB)['kid']);
      expect(payload(tokenA)).toMatchObject({
        iss: ISSUER_A,
        sub: 'user-1',
        client_id: 'client-1',
        aud: 'client-1',
        token_use: 'access',
      });
      expect(payload(tokenB)['iss']).toBe(ISSUER_B);
    } finally {
      await app.close();
    }
  });

  it('gives a token the configured lifespan, or the shorter override', async () => {
    const realms = await createRealms();
    const app = await buildTestApp(realms);
    try {
      const token = await app.jwtUtils.signAccessToken(realms.a, {
        sub: 'user-1',
        clientId: 'client-1',
      });
      const clamped = await app.jwtUtils.signAccessToken(realms.a, {
        sub: 'user-1',
        clientId: 'client-1',
        expiresInOverride: 60,
      });

      const claims = payload(token);
      expect((claims['exp'] as number) - (claims['iat'] as number)).toBe(900);
      const clampedClaims = payload(clamped);
      expect(
        (clampedClaims['exp'] as number) - (clampedClaims['iat'] as number)
      ).toBe(60);
    } finally {
      await app.close();
    }
  });

  it('caps exp at expiresNotAfter, read against the clock at signing, and never makes it a claim', async () => {
    const realms = await createRealms();
    const app = await buildTestApp(realms);
    try {
      const now = Math.floor(Date.now() / 1000);
      const capped = await app.jwtUtils.signAccessToken(realms.a, {
        sub: 'user-1',
        clientId: 'client-1',
        expiresInOverride: 120,
        expiresNotAfter: now + 30,
      });
      const later = await app.jwtUtils.signAccessToken(realms.a, {
        sub: 'user-1',
        clientId: 'client-1',
        expiresInOverride: 120,
        expiresNotAfter: now + 3_600,
      });

      expect(payload(capped)['exp']).toBe(now + 30);
      const laterClaims = payload(later);
      expect(
        (laterClaims['exp'] as number) - (laterClaims['iat'] as number)
      ).toBe(120);
      expect(payload(capped)).not.toHaveProperty('expiresNotAfter');
    } finally {
      await app.close();
    }
  });

  it("gives an ID token the configured lifespan, or the override, a realm's lifetime that may be longer (#527)", async () => {
    const realms = await createRealms();
    const app = await buildTestApp(realms);
    try {
      const configured = await app.jwtUtils.signIdToken(realms.a, {
        sub: 'user-1',
        audience: 'client-1',
      });
      const shorter = await app.jwtUtils.signIdToken(realms.a, {
        sub: 'user-1',
        audience: 'client-1',
        expiresInOverride: 300,
      });
      const longer = await app.jwtUtils.signIdToken(realms.a, {
        sub: 'user-1',
        audience: 'client-1',
        expiresInOverride: 3600,
      });

      const lifetime = (token: string) => {
        const claims = payload(token);
        return (claims['exp'] as number) - (claims['iat'] as number);
      };
      expect(lifetime(configured)).toBe(900);
      expect(lifetime(shorter)).toBe(300);
      expect(lifetime(longer)).toBe(3600);
      // The override sets the lifetime; it is never a claim.
      expect(payload(longer)).not.toHaveProperty('expiresInOverride');
      expect(payload(longer)).not.toHaveProperty('expires_in_override');
    } finally {
      await app.close();
    }
  });

  it("serves each realm's JWKS: a realm's tokens verify with its JWKS and not with another's", async () => {
    const realms = await createRealms();
    const app = await buildTestApp(realms);
    try {
      const jwksA = await app.jwtUtils.getJwks(realms.a);
      const jwksB = await app.jwtUtils.getJwks(realms.b);
      expect(jwksA.keys.map((key) => key.kid)).toEqual([
        await activeKid(realms, realms.a, 'EdDSA'),
      ]);
      for (const key of [...jwksA.keys, ...jwksB.keys]) {
        expect(key).not.toHaveProperty('d');
        expect(key).toMatchObject({ alg: 'EdDSA', use: 'sig' });
      }

      const token = await app.jwtUtils.signAccessToken(realms.a, {
        sub: 'user-1',
        clientId: 'client-1',
      });
      await expect(
        jwtVerify(token, createLocalJWKSet(jwksA as JSONWebKeySet), {
          issuer: ISSUER_A,
        })
      ).resolves.toBeDefined();
      await expect(
        jwtVerify(token, createLocalJWKSet(jwksB as JSONWebKeySet))
      ).rejects.toMatchObject({ code: 'ERR_JWKS_NO_MATCHING_KEY' });
    } finally {
      await app.close();
    }
  });

  it('signs ID tokens with EdDSA, or with RS256 when the realm has an RS256 key, each with its kid', async () => {
    const plain = await createRealms();
    const withRs256 = await createRealms({ rs256: true });
    const plainApp = await buildTestApp(plain);
    const rsaApp = await buildTestApp(withRs256);
    try {
      const edIdToken = await plainApp.jwtUtils.signIdToken(plain.a, {
        sub: 'user-1',
        audience: 'client-1',
      });
      expect(header(edIdToken)).toEqual({
        alg: 'EdDSA',
        kid: await activeKid(plain, plain.a, 'EdDSA'),
        typ: 'JWT',
      });
      expect(
        await plainApp.jwtUtils.getIdTokenSigningAlgValuesSupported(plain.a)
      ).toEqual(['EdDSA']);

      const rsaIdToken = await rsaApp.jwtUtils.signIdToken(withRs256.a, {
        sub: 'user-1',
        audience: 'client-1',
        nonce: 'n-1',
      });
      expect(header(rsaIdToken)).toEqual({
        alg: 'RS256',
        kid: await activeKid(withRs256, withRs256.a, 'RS256'),
        typ: 'JWT',
      });
      expect(payload(rsaIdToken)).toMatchObject({
        iss: ISSUER_A,
        aud: 'client-1',
        nonce: 'n-1',
        token_use: 'id',
      });
      expect(
        await rsaApp.jwtUtils.getIdTokenSigningAlgValuesSupported(withRs256.a)
      ).toEqual(['RS256', 'EdDSA']);
      // The other realm has no RS256 key: EdDSA ID tokens there.
      expect(
        await rsaApp.jwtUtils.getIdTokenSigningAlgValuesSupported(withRs256.b)
      ).toEqual(['EdDSA']);

      const jwks = await rsaApp.jwtUtils.getJwks(withRs256.a);
      await expect(
        jwtVerify(rsaIdToken, createLocalJWKSet(jwks as JSONWebKeySet), {
          issuer: ISSUER_A,
          audience: 'client-1',
        })
      ).resolves.toBeDefined();
    } finally {
      await plainApp.close();
      await rsaApp.close();
    }
  });

  it("signs an access token with the realm's RS256 key when asked, which the realm JWKS verifies and its own verifiers refuse (#1177)", async () => {
    const realms = await createRealms({ rs256: true });
    const app = await buildTestApp(realms);
    try {
      const token = await app.jwtUtils.signAccessToken(
        realms.a,
        {
          sub: 'user-1',
          clientId: 'client-1',
          aud: 'https://legacy.example/api',
        },
        { algorithm: 'RS256' }
      );
      expect(header(token)).toEqual({
        alg: 'RS256',
        kid: await activeKid(realms, realms.a, 'RS256'),
        typ: 'at+jwt',
      });
      expect(payload(token)).toMatchObject({
        iss: ISSUER_A,
        aud: 'https://legacy.example/api',
        token_use: 'access',
      });
      // The resource that asked for it verifies it at the realm JWKS, as an
      // RFC 9068 access token, though the set holds the EdDSA key too.
      const jwks = (await app.jwtUtils.getJwks(realms.a)) as JSONWebKeySet;
      expect(jwks.keys.map((key) => key.kty).sort()).toEqual(['OKP', 'RSA']);
      await expect(
        jwtVerify(token, createLocalJWKSet(jwks), {
          issuer: ISSUER_A,
          audience: 'https://legacy.example/api',
          typ: 'at+jwt',
          algorithms: ['RS256'],
        })
      ).resolves.toBeDefined();

      // QAuth's own verifiers take no RS256 access token: not as a bearer,
      // not in introspection's check.
      await expect(
        app.jwtUtils.verifyAccessToken(realms.a, token)
      ).rejects.toThrow(JWTInvalidError);
      await expect(
        app.jwtUtils.verifyOwnAccessToken(realms.a, token)
      ).rejects.toThrow(JWTInvalidError);
      const response = await app.inject({
        method: 'GET',
        url: '/protected',
        headers: { authorization: `Bearer ${token}` },
      });
      expect(response.statusCode).toBe(401);
      expect(response.json()).toMatchObject({ code: 'INVALID_ACCESS_TOKEN' });

      // Without the option, the realm's own algorithm, as before.
      const own = await app.jwtUtils.signAccessToken(realms.a, {
        sub: 'user-1',
        clientId: 'client-1',
      });
      expect(header(own)['alg']).toBe('EdDSA');
    } finally {
      await app.close();
    }
  });

  it('signs no RS256 access token for a realm without an active RS256 key, nor falls back (#1177)', async () => {
    const realms = await createRealms();
    const app = await buildTestApp(realms);
    try {
      await expect(
        app.jwtUtils.signAccessToken(
          realms.a,
          { sub: 'user-1', clientId: 'client-1' },
          { algorithm: 'RS256' }
        )
      ).rejects.toMatchObject({ name: 'SignerKeyNotFoundError' });
    } finally {
      await app.close();
    }
  });

  it('signs with no store read once the signer has the keys', async () => {
    const realms = await createRealms({ rs256: true });
    const app = await buildTestApp(realms);
    try {
      await app.jwtUtils.signAccessToken(realms.a, {
        sub: 'user-1',
        clientId: 'client-1',
      });
      await app.jwtUtils.signIdToken(realms.a, {
        sub: 'user-1',
        audience: 'client-1',
      });
      const reads = realms.signer.storeReads.length;

      await app.jwtUtils.signAccessToken(realms.a, {
        sub: 'user-2',
        clientId: 'client-1',
      });
      await app.jwtUtils.signIdToken(realms.a, {
        sub: 'user-2',
        audience: 'client-1',
      });
      expect(realms.signer.storeReads.slice(reads)).toEqual([]);
    } finally {
      await app.close();
    }
  });
});

describe('verifying with the realm keys (#491)', () => {
  it('verifies a token with no kid, signed before tokens named their key, with the imported key only', async () => {
    const realms = await createRealms();
    const importedKid = await activeKid(realms, realms.a, 'EdDSA');
    expect(realms.realmAKeyKid).toBe(importedKid);
    const app = await buildTestApp(realms, { kidlessKeyIds: [importedKid] });
    try {
      const legacy = await signWithPem(realms.realmAKey, {
        iss: ISSUER_A,
        aud: 'client-1',
      });
      expect(header(legacy)).not.toHaveProperty('kid');

      await expect(
        app.jwtUtils.verifyAccessToken(realms.a, legacy)
      ).resolves.toMatchObject({
        sub: 'user-1',
        iss: ISSUER_A,
      });
      // Not in another realm: its keys did not sign it.
      await expect(
        app.jwtUtils.verifyAccessToken(
          { ...realms.b, issuer: ISSUER_A },
          legacy
        )
      ).rejects.toThrow(JWTInvalidError);
      // A key no variable imported is never tried for a token without a kid.
      const other = await signWithPem(ed25519Pem(), {
        iss: ISSUER_A,
        aud: 'client-1',
      });
      await expect(
        app.jwtUtils.verifyAccessToken(realms.a, other)
      ).rejects.toThrow(JWTInvalidError);
    } finally {
      await app.close();
    }
  });

  it('verifies no token without a kid when no imported key is named, nor with a generated key', async () => {
    const realms = await createRealms();
    const legacy = await signWithPem(realms.realmAKey, {
      iss: ISSUER_A,
      aud: 'client-1',
    });
    // Realm B's key was generated by the store: it never signed a token without a kid.
    const generatedKid = await activeKid(realms, realms.b, 'EdDSA');
    for (const kidlessKeyIds of [[], [generatedKid]]) {
      const app = await buildTestApp(realms, { kidlessKeyIds });
      try {
        await expect(
          app.jwtUtils.verifyAccessToken(realms.a, legacy)
        ).rejects.toThrow('no key of this realm verifies it');
      } finally {
        await app.close();
      }
    }
  });

  it("refuses a kid the realm does not publish, and one naming the realm's RS256 key", async () => {
    const realms = await createRealms({ rs256: true });
    const app = await buildTestApp(realms);
    try {
      const unknownKid = await signWithPem(realms.realmAKey, {
        iss: ISSUER_A,
        kid: 'no-such-key',
      });
      await expect(
        app.jwtUtils.verifyAccessToken(realms.a, unknownKid)
      ).rejects.toThrow('no key of this realm verifies it');

      const rsaKid = await signWithPem(realms.realmAKey, {
        iss: ISSUER_A,
        kid: await activeKid(realms, realms.a, 'RS256'),
      });
      await expect(
        app.jwtUtils.verifyAccessToken(realms.a, rsaKid)
      ).rejects.toThrow(JWTInvalidError);
    } finally {
      await app.close();
    }
  });

  it.each(['compromised', 'next'] as const)(
    'refuses a token whose kid names a %s key, which the realm does not list for verification',
    async (status) => {
      // The signer reads the store on every call, so the status change shows at once.
      const realms = await createRealms({ refreshIntervalMs: 0 });
      const app = await buildTestApp(realms);
      try {
        const token = await app.jwtUtils.signAccessToken(realms.a, {
          sub: 'user-1',
          clientId: 'client-1',
        });
        await expect(
          app.jwtUtils.verifyAccessToken(realms.a, token)
        ).resolves.toBeDefined();

        // The key that made the signature, so only its status can refuse it.
        const kid = await activeKid(realms, realms.a, 'EdDSA');
        expect(header(token)['kid']).toBe(kid);
        realms.signer.setKeyStatus(realms.a.id, kid, status);
        await expect(
          app.jwtUtils.verifyAccessToken(realms.a, token)
        ).rejects.toThrow('no key of this realm verifies it');
      } finally {
        await app.close();
      }
    }
  );

  it("refuses a kid naming the realm's ML-DSA-65 key on an EdDSA token: (kid, alg) finds no key", async () => {
    const realms = await createRealms({ hybridSigning: true });
    const app = await buildTestApp(realms, {
      hybridSigningEnabled: true,
      enabledSignatureAlgorithms: PQC_ENABLED,
    });
    try {
      const mlDsaKid = await activeKid(realms, realms.a, 'ML-DSA-65');
      const token = await signWithPem(ed25519Pem(), {
        iss: ISSUER_A,
        kid: mlDsaKid,
      });
      expect(header(token)).toMatchObject({ alg: 'EdDSA', kid: mlDsaKid });
      // Refused at key selection, before any signature is checked.
      await expect(
        app.jwtUtils.verifyAccessToken(realms.a, token)
      ).rejects.toThrow('no key of this realm verifies it');
    } finally {
      await app.close();
    }
  });

  it('reports an expired ID token of the realm as invalid, never as an expired access token (logout)', async () => {
    const realms = await createRealms();
    const app = await buildTestApp(realms);
    try {
      const now = Math.floor(Date.now() / 1000);
      const expired = (typ: 'at+jwt' | 'JWT') =>
        realms.signer.signer.signJws('local', {
          realmId: realms.a.id,
          purpose: 'token_signing',
          typ,
          claims: {
            sub: 'user-1',
            client_id: 'client-1',
            aud: 'client-1',
            iat: now - 3600,
            exp: now - 1800,
          },
        });
      await expect(
        app.jwtUtils.verifyAccessToken(realms.a, await expired('at+jwt'))
      ).rejects.toBeInstanceOf(JWTExpiredError);
      await expect(
        app.jwtUtils.verifyAccessToken(realms.a, await expired('JWT'))
      ).rejects.toThrow('not an access token');
    } finally {
      await app.close();
    }
  });

  it('pins the realm issuer, whatever the key', async () => {
    const realms = await createRealms();
    const app = await buildTestApp(realms);
    try {
      const foreign = await signWithPem(realms.realmAKey, {
        iss: ISSUER_B,
        typ: 'at+jwt',
      });
      await expect(
        app.jwtUtils.verifyAccessToken(realms.a, foreign)
      ).rejects.toThrow(JWTInvalidError);
    } finally {
      await app.close();
    }
  });

  it('holds the audience to the one asked for', async () => {
    const realms = await createRealms();
    const app = await buildTestApp(realms);
    try {
      const token = await app.jwtUtils.signAccessToken(realms.a, {
        sub: 'user-1',
        clientId: 'client-1',
      });
      await expect(
        app.jwtUtils.verifyAccessToken(realms.a, token, {
          audience: 'client-1',
        })
      ).resolves.toMatchObject({ sub: 'user-1' });
      await expect(
        app.jwtUtils.verifyAccessToken(realms.a, token, {
          audience: 'client-2',
        })
      ).rejects.toThrow(JWTInvalidError);
    } finally {
      await app.close();
    }
  });
});

describe('verifying across a rotation (#492)', () => {
  /** The `kid`s of the realm's JWKS. */
  async function jwksKids(
    app: FastifyInstance,
    realm: TokenRealm
  ): Promise<unknown[]> {
    return (await app.jwtUtils.getJwks(realm)).keys.map((key) => key['kid']);
  }

  it('verifies a token the retired key signed at requireJwt, and signs new tokens with the new kid', async () => {
    // The signer reads the store on every call, so the rotation shows at once.
    const realms = await createRealms({ refreshIntervalMs: 0 });
    const app = await buildTestApp(realms);
    try {
      const before = await app.jwtUtils.signAccessToken(realms.a, {
        sub: 'user-1',
        clientId: 'client-1',
      });
      const oldKid = header(before)['kid'];

      const rotation = await realms.signer.rotateTokenKeys(realms.a.id);
      expect(rotation.retired.map((key) => key.kid)).toEqual([oldKid]);
      const newKid = rotation.activated[0]?.kid;
      assert.isDefined(newKid);

      const response = await app.inject({
        method: 'GET',
        url: '/protected',
        headers: { authorization: `Bearer ${before}` },
      });
      expect(response.statusCode, response.body).toBe(200);
      expect(response.json()).toMatchObject({ sub: 'user-1', iss: ISSUER_A });

      const after = await app.jwtUtils.signAccessToken(realms.a, {
        sub: 'user-1',
        clientId: 'client-1',
      });
      expect(header(after)['kid']).toBe(newKid);
      await expect(
        app.jwtUtils.verifyAccessToken(realms.a, after)
      ).resolves.toBeDefined();
      expect(await jwksKids(app, realms.a)).toEqual(
        expect.arrayContaining([oldKid, newKid])
      );
    } finally {
      await app.close();
    }
  });

  it('refuses a token the retired key signed once its retention has ended', async () => {
    const realms = await createRealms({ refreshIntervalMs: 0 });
    const app = await buildTestApp(realms);
    try {
      const before = await app.jwtUtils.signAccessToken(realms.a, {
        sub: 'user-1',
        clientId: 'client-1',
      });
      await realms.signer.rotateTokenKeys(realms.a.id, {
        retiredRetentionMs: 0,
      });

      await expect(
        app.jwtUtils.verifyAccessToken(realms.a, before)
      ).rejects.toThrow('no key of this realm verifies it');
      expect(await jwksKids(app, realms.a)).not.toContain(
        header(before)['kid']
      );
    } finally {
      await app.close();
    }
  });

  it('verifies a token with no kid against the imported key after that key retired', async () => {
    const realms = await createRealms({ refreshIntervalMs: 0 });
    const app = await buildTestApp(realms);
    try {
      const legacy = await signWithPem(realms.realmAKey, {
        iss: ISSUER_A,
        aud: 'client-1',
      });
      expect(header(legacy)).not.toHaveProperty('kid');
      await realms.signer.rotateTokenKeys(realms.a.id);
      await expect(
        app.jwtUtils.verifyAccessToken(realms.a, legacy)
      ).resolves.toMatchObject({
        sub: 'user-1',
      });
    } finally {
      await app.close();
    }
  });

  it("refuses a token with no kid once the imported key's retention has ended", async () => {
    const realms = await createRealms({ refreshIntervalMs: 0 });
    const app = await buildTestApp(realms);
    try {
      const legacy = await signWithPem(realms.realmAKey, {
        iss: ISSUER_A,
        aud: 'client-1',
      });
      await realms.signer.rotateTokenKeys(realms.a.id, {
        retiredRetentionMs: 0,
      });
      await expect(
        app.jwtUtils.verifyAccessToken(realms.a, legacy)
      ).rejects.toThrow('no key of this realm verifies it');
    } finally {
      await app.close();
    }
  });

  it('verifies both halves of a hybrid token signed before a rotation of the pair', async () => {
    const realms = await createRealms({
      hybridSigning: true,
      refreshIntervalMs: 0,
    });
    const app = await buildTestApp(realms, {
      hybridSigningEnabled: true,
      enabledSignatureAlgorithms: PQC_ENABLED,
    });
    try {
      const before = await app.jwtUtils.signHybridAccessToken(realms.a, {
        sub: 'user-1',
        clientId: 'client-1',
      });
      const rotation = await realms.signer.rotateTokenKeys(realms.a.id);
      // Both keys of the pair rotate together (ADR-005).
      expect(rotation.retired.map((key) => key.kid).sort()).toEqual(
        [header(before.token)['kid'], header(before.token)['pqc_kid']].sort()
      );
      expect(rotation.activated.map((key) => key.algorithm)).toEqual([
        'EdDSA',
        'ML-DSA-65',
      ]);

      await expect(
        app.jwtUtils.verifyHybridAccessToken(realms.a, before, {
          requirePqc: true,
        })
      ).resolves.toMatchObject({ sub: 'user-1' });

      const [activated, activatedPqc] = rotation.activated;
      const after = await app.jwtUtils.signHybridAccessToken(realms.a, {
        sub: 'user-1',
        clientId: 'client-1',
      });
      expect(header(after.token)).toMatchObject({
        kid: activated?.kid,
        pqc_kid: activatedPqc?.kid,
      });
      await expect(
        app.jwtUtils.verifyHybridAccessToken(realms.a, after, {
          requirePqc: true,
        })
      ).resolves.toMatchObject({ sub: 'user-1' });
    } finally {
      await app.close();
    }
  });
});

describe('publishing a next key before it signs (#494)', () => {
  async function jwksOf(
    app: FastifyInstance,
    realm: TokenRealm
  ): Promise<JSONWebKeySet> {
    return (await app.jwtUtils.getJwks(realm)) as JSONWebKeySet;
  }

  function kidsOf(jwks: JSONWebKeySet): unknown[] {
    return jwks.keys.map((key) => key.kid);
  }

  it("lists a pre-published key in its realm's JWKS only, signs with it once activated, and a JWKS read before verifies it", async () => {
    // The signer reads the store on every call, so each change shows at once.
    const realms = await createRealms({ refreshIntervalMs: 0 });
    const app = await buildTestApp(realms);
    try {
      const sign = () =>
        app.jwtUtils.signAccessToken(realms.a, {
          sub: 'user-1',
          clientId: 'client-1',
        });
      const oldKid = header(await sign())['kid'];

      const { prepublished } = await realms.signer.prepublishTokenKeys(
        realms.a.id
      );
      expect(prepublished.map((key) => key.algorithm)).toEqual(['EdDSA']);
      const nextKid = prepublished[0]?.kid;
      assert.isDefined(nextKid);

      // Published at once, in its realm's JWKS only, and signing nothing yet.
      const cached = await jwksOf(app, realms.a);
      expect(kidsOf(cached)).toEqual(expect.arrayContaining([oldKid, nextKid]));
      expect(kidsOf(await jwksOf(app, realms.b))).not.toContain(nextKid);
      expect(header(await sign())['kid']).toBe(oldKid);
      expect(
        await app.jwtUtils.getIdTokenSigningAlgValuesSupported(realms.a)
      ).toEqual(['EdDSA']);

      // The rotation activates it rather than creating another key.
      const rotation = await realms.signer.rotateTokenKeys(realms.a.id);
      expect(rotation.activated).toEqual([
        { kid: nextKid, algorithm: 'EdDSA' },
      ]);
      expect(rotation.retired.map((key) => key.kid)).toEqual([oldKid]);

      const after = await sign();
      expect(header(after)['kid']).toBe(nextKid);
      await expect(
        jwtVerify(after, createLocalJWKSet(cached), { issuer: ISSUER_A })
      ).resolves.toBeDefined();
      await expect(
        app.jwtUtils.verifyAccessToken(realms.a, after)
      ).resolves.toBeDefined();
    } finally {
      await app.close();
    }
  });

  it('refuses a second next key of the same algorithm, and changes nothing', async () => {
    const realms = await createRealms({ refreshIntervalMs: 0 });
    const app = await buildTestApp(realms);
    try {
      await realms.signer.prepublishTokenKeys(realms.a.id);
      const before = kidsOf(await jwksOf(app, realms.a));
      await expect(
        realms.signer.prepublishTokenKeys(realms.a.id)
      ).rejects.toThrow('The realm already has a next EdDSA key');
      expect(kidsOf(await jwksOf(app, realms.a))).toEqual(before);
    } finally {
      await app.close();
    }
  });

  it('advertises RS256 for ID tokens only once its pre-published key is active', async () => {
    const realms = await createRealms({ refreshIntervalMs: 0 });
    const app = await buildTestApp(realms);
    try {
      const { prepublished } = await realms.signer.prepublishTokenKeys(
        realms.a.id,
        {
          algorithm: 'RS256',
        }
      );
      const rs256Kid = prepublished[0]?.kid;
      assert.isDefined(rs256Kid);
      expect(kidsOf(await jwksOf(app, realms.a))).toContain(rs256Kid);
      expect(
        await app.jwtUtils.getIdTokenSigningAlgValuesSupported(realms.a)
      ).toEqual(['EdDSA']);

      const rotation = await realms.signer.rotateTokenKeys(realms.a.id, {
        algorithm: 'RS256',
      });
      expect(rotation.activated).toEqual([
        { kid: rs256Kid, algorithm: 'RS256' },
      ]);
      expect(rotation.retired).toEqual([]);
      expect(
        await app.jwtUtils.getIdTokenSigningAlgValuesSupported(realms.a)
      ).toEqual(['RS256', 'EdDSA']);
      // Realm B never had an RS256 key.
      expect(
        await app.jwtUtils.getIdTokenSigningAlgValuesSupported(realms.b)
      ).toEqual(['EdDSA']);
    } finally {
      await app.close();
    }
  });

  it('pre-publishes and activates both keys of a hybrid pair together', async () => {
    const realms = await createRealms({
      hybridSigning: true,
      refreshIntervalMs: 0,
    });
    const app = await buildTestApp(realms, {
      hybridSigningEnabled: true,
      enabledSignatureAlgorithms: PQC_ENABLED,
    });
    try {
      const { prepublished } = await realms.signer.prepublishTokenKeys(
        realms.a.id
      );
      expect(prepublished.map((key) => key.algorithm)).toEqual([
        'EdDSA',
        'ML-DSA-65',
      ]);
      expect(kidsOf(await jwksOf(app, realms.a))).toEqual(
        expect.arrayContaining(prepublished.map((key) => key.kid))
      );

      const rotation = await realms.signer.rotateTokenKeys(realms.a.id);
      expect(rotation.activated).toEqual(prepublished);
      const [next, nextPqc] = prepublished;
      const after = await app.jwtUtils.signHybridAccessToken(realms.a, {
        sub: 'user-1',
        clientId: 'client-1',
      });
      expect(header(after.token)).toMatchObject({
        kid: next?.kid,
        pqc_kid: nextPqc?.kid,
      });
    } finally {
      await app.close();
    }
  });

  it('refuses to activate a next key that would split the active hybrid pair', async () => {
    const realms = await createRealms({
      hybridSigning: true,
      refreshIntervalMs: 0,
    });
    const { prepublished } = await realms.signer.prepublishTokenKeys(
      realms.a.id
    );
    // Only the EdDSA half is still `next`, as for a key created without
    // hybrid signing: its activation would leave the old ML-DSA-65 key active.
    const [, nextPqc] = prepublished;
    assert.isDefined(nextPqc);
    realms.signer.setKeyStatus(realms.a.id, nextPqc.kid, 'retired');
    const before = await realms.signer.signer.getVerificationKeys(
      'local',
      realms.a.id,
      'token_signing'
    );
    await expect(realms.signer.rotateTokenKeys(realms.a.id)).rejects.toThrow(
      'the rotation would split the active pair'
    );
    expect(
      await realms.signer.signer.getVerificationKeys(
        'local',
        realms.a.id,
        'token_signing'
      )
    ).toEqual(before);
  });
});

describe('the plugin holds no private key (#491)', () => {
  it('takes no key option and imports only public verification keys', async () => {
    const realms = await createRealms({ rs256: true });
    // Warm the signer, which holds the realm's keys by design, so its own
    // imports happen before the watch starts.
    await realms.signer.signer.signJws('local', {
      realmId: realms.a.id,
      purpose: 'token_signing',
      typ: 'at+jwt',
      claims: { sub: 'warm-up' },
    });
    await realms.signer.signer.signJws('local', {
      realmId: realms.a.id,
      purpose: 'token_signing',
      typ: 'JWT',
      algorithm: 'RS256',
      claims: { sub: 'warm-up' },
    });
    const importKey = vi.spyOn(crypto.subtle, 'importKey');

    const app = await buildTestApp(realms);
    try {
      const token = await app.jwtUtils.signAccessToken(realms.a, {
        sub: 'user-1',
        clientId: 'client-1',
      });
      await app.jwtUtils.signIdToken(realms.a, {
        sub: 'user-1',
        audience: 'client-1',
      });
      await app.jwtUtils.verifyAccessToken(realms.a, token);

      // Every key the plugin imported is a public key that only verifies.
      expect(importKey).toHaveBeenCalled();
      for (const [format, keyData, , , usages] of importKey.mock.calls) {
        expect(format).toBe('jwk');
        expect(keyData).not.toHaveProperty('d');
        expect(usages).toEqual(['verify']);
      }

      // Nothing reachable from the decorators is a private key.
      const seen = new Set<unknown>();
      const privateKeys: unknown[] = [];
      const walk = (value: unknown): void => {
        if (value === null || typeof value !== 'object' || seen.has(value))
          return;
        seen.add(value);
        if (
          (value instanceof CryptoKey && value.type === 'private') ||
          (value instanceof KeyObject && value.type === 'private')
        ) {
          privateKeys.push(value);
          return;
        }
        for (const member of Object.values(value)) walk(member);
      };
      walk(app.jwtUtils);
      expect(privateKeys).toEqual([]);
    } finally {
      await app.close();
    }
  });
});

describe('a signer that only reads published keys (a process without the signer role, #495)', () => {
  it("passes the signer's 503 on for every signature and still verifies the realm's tokens", async () => {
    const realms = await createRealms();
    const issuing = await buildTestApp(realms);
    const token = await issuing.jwtUtils.signAccessToken(realms.a, {
      sub: 'user-1',
      clientId: 'client-1',
    });
    await issuing.close();

    const refuse = (): Promise<never> =>
      Promise.reject(
        new TemporarilyUnavailableError(60, {
          reason: 'signer_service_not_reachable',
        })
      );
    const verifyOnly = await buildTestApp({
      ...realms,
      signer: {
        ...realms.signer,
        signer: {
          signJws: refuse,
          signHybrid: refuse,
          getVerificationKeys: realms.signer.signer.getVerificationKeys,
          getJwks: realms.signer.signer.getJwks,
        } as unknown as TestSigner['signer'],
      },
    });
    try {
      await expect(
        verifyOnly.jwtUtils.signAccessToken(realms.a, {
          sub: 'user-1',
          clientId: 'client-1',
        })
      ).rejects.toBeInstanceOf(TemporarilyUnavailableError);
      await expect(
        verifyOnly.jwtUtils.signIdToken(realms.a, {
          sub: 'user-1',
          audience: 'client-1',
        })
      ).rejects.toBeInstanceOf(TemporarilyUnavailableError);

      await expect(
        verifyOnly.jwtUtils.verifyAccessToken(realms.a, token)
      ).resolves.toMatchObject({
        sub: 'user-1',
        iss: ISSUER_A,
      });
      await expect(
        verifyOnly.jwtUtils.verifyAccessToken(realms.b, token)
      ).rejects.toBeInstanceOf(JWTInvalidError);
      const response = await verifyOnly.inject({
        method: 'GET',
        url: '/protected',
        headers: { authorization: `Bearer ${token}` },
      });
      expect(response.statusCode).toBe(200);
      expect(
        (await verifyOnly.jwtUtils.getJwks(realms.a)).keys.length
      ).toBeGreaterThan(0);
    } finally {
      await verifyOnly.close();
    }
  });
});

describe('hybrid issuance through the signer (#275, #491)', () => {
  it('refuses to register hybrid signing that SIGNING_ALGORITHM_MODE does not enable', async () => {
    const realms = await createRealms();
    const app = Fastify({ logger: false });
    await expect(
      app.register(jwtPlugin, {
        signer: realms.signer.signer,
        requestRealm: () => realms.a,
        accessTokenLifespan: 900,
        refreshTokenLifespan: 86400,
        hybridSigningEnabled: true,
        enabledSignatureAlgorithms: ['EdDSA'],
      })
    ).rejects.toThrow(/hybridSigningEnabled requires .*ML-DSA-65/);
    await app.close();
  });

  it('stamps kid and pqc_kid, and round-trips through verification in the realm only', async () => {
    const realms = await createRealms({ hybridSigning: true });
    const app = await buildTestApp(realms, {
      hybridSigningEnabled: true,
      enabledSignatureAlgorithms: PQC_ENABLED,
    });
    try {
      expect(app.jwtUtils.isHybridSigningEnabled()).toBe(true);
      const hybrid = await app.jwtUtils.signHybridAccessToken(realms.a, {
        sub: 'user-1',
        clientId: 'client-1',
      });

      expect(header(hybrid.token)).toEqual({
        alg: 'EdDSA',
        kid: await activeKid(realms, realms.a, 'EdDSA'),
        typ: 'at+jwt',
        pqc_ver: 'urn:qauth:jws:parallel-hybrid:v1-rc.0',
        pqc_alg: 'ML-DSA-65',
        pqc_kid: await activeKid(realms, realms.a, 'ML-DSA-65'),
      });
      expect(payload(hybrid.token)['iss']).toBe(ISSUER_A);

      await expect(
        app.jwtUtils.verifyHybridAccessToken(realms.a, hybrid, {
          requirePqc: true,
        })
      ).resolves.toMatchObject({ sub: 'user-1' });
      await expect(
        app.jwtUtils.verifyHybridAccessToken(
          { ...realms.b, issuer: ISSUER_A },
          hybrid,
          {
            requirePqc: true,
          }
        )
      ).rejects.toThrow();
      // The bearer token is an ordinary Ed25519 JWS that verifies classically too.
      await expect(
        app.jwtUtils.verifyAccessToken(realms.a, hybrid.token)
      ).resolves.toMatchObject({
        sub: 'user-1',
      });
    } finally {
      await app.close();
    }
  });

  it("signs an access token for a resource that registered RS256 with the RS256 key's own set, and no plain ML-DSA one (#1177, #1235)", async () => {
    const realms = await createRealms({ hybridSigning: true, rs256: true });
    const app = await buildTestApp(realms, {
      hybridSigningEnabled: true,
      enabledSignatureAlgorithms: PQC_ENABLED,
    });
    try {
      const hybrid = await app.jwtUtils.signHybridAccessToken(
        realms.a,
        {
          sub: 'user-1',
          clientId: 'client-1',
          aud: 'https://legacy.example/api',
        },
        { algorithm: 'RS256' }
      );
      const keys = await realms.signer.signer.getVerificationKeys(
        'local',
        realms.a.id,
        'token_signing'
      );
      const rs256 = keys.find(
        (key) => key.algorithm === 'RS256' && key.status === 'active'
      );
      const partner = keys.find(
        (key) => key.algorithm === 'ML-DSA-65' && key.pairId === rs256?.pairId
      );
      expect(header(hybrid.token)).toEqual({
        alg: 'RS256',
        kid: rs256?.kid,
        typ: 'at+jwt',
        pqc_ver: 'urn:qauth:jws:parallel-hybrid:v1-rc.0',
        pqc_alg: 'ML-DSA-65',
        pqc_kid: partner?.kid,
      });
      // Its own set, never the EdDSA key's.
      const eddsa = keys.find(
        (key) => key.algorithm === 'EdDSA' && key.status === 'active'
      );
      expect(rs256?.pairId).toEqual(expect.any(String));
      expect(rs256?.pairId).not.toBe(eddsa?.pairId);
      await expect(
        app.jwtUtils.signHybridAccessToken(
          realms.a,
          { sub: 'user-1', clientId: 'client-1' },
          { algorithm: 'ML-DSA-65' }
        )
      ).rejects.toThrow(
        'signHybridAccessToken: ML-DSA-65 signs no hybrid access token'
      );
    } finally {
      await app.close();
    }
  });

  it('refuses a hybrid token of the realm that is not an access token (RFC 9068 typ)', async () => {
    const realms = await createRealms({ hybridSigning: true });
    const app = await buildTestApp(realms, {
      hybridSigningEnabled: true,
      enabledSignatureAlgorithms: PQC_ENABLED,
    });
    try {
      const now = Math.floor(Date.now() / 1000);
      // A hybrid ID token, signed by the realm's own hybrid pair.
      const idToken = await realms.signer.signer.signHybrid('local', {
        realmId: realms.a.id,
        typ: 'JWT',
        claims: { sub: 'user-1', aud: 'client-1', iat: now, exp: now + 900 },
      });
      expect(header(idToken.token)['typ']).toBe('JWT');
      await expect(
        app.jwtUtils.verifyHybridAccessToken(realms.a, idToken, {
          requirePqc: true,
        })
      ).rejects.toThrow('not an access token');
    } finally {
      await app.close();
    }
  });

  it('refuses hybrid issuance when the switch is off, and PQC verification without ML-DSA-65', async () => {
    const realms = await createRealms();
    const app = await buildTestApp(realms);
    try {
      expect(app.jwtUtils.isHybridSigningEnabled()).toBe(false);
      await expect(
        app.jwtUtils.signHybridAccessToken(realms.a, {
          sub: 'user-1',
          clientId: 'client-1',
        })
      ).rejects.toThrow('Hybrid signing is not enabled on this server.');
      await expect(
        app.jwtUtils.verifyHybridAccessToken(
          realms.a,
          { token: 'a.b.c', pqcSignature: 'x', pqcAlg: 'ML-DSA-65' },
          { requirePqc: true }
        )
      ).rejects.toThrow('PQC verification is not configured on this server');
    } finally {
      await app.close();
    }
  });
});

/**
 * THE SERVER CHECKS THE ML-DSA HALF OF ITS OWN TOKENS (ADR-005, #1187, #1198).
 * With hybrid signing on, `verifyOwnAccessToken`, `requireJwt` and
 * `verifyRequestAccessToken` read the signature stored under the digest of the
 * token's JWS Signing Input (ADR-022 §2, #1232), or under its `jti` for a token
 * issued before, and verify both halves with `requirePqc`. A token the realm's Ed25519 key
 * alone signed, which the classical check accepts, is refused: that is the
 * token an attacker who can forge Ed25519 mints.
 */
describe('the server checks the ML-DSA-65 half of its own tokens (#1187)', () => {
  /**
   * The store of the ML-DSA-65 halves, in memory: `entries` by digest, as
   * issuance keeps them since #1232, and `legacy` by `jti`, as it kept them
   * before.
   */
  function signatureStore() {
    const entries = new Map<string, StoredPqcSignature>();
    const legacy = new Map<string, StoredPqcSignature>();
    const lookup = vi.fn(
      async ({ digest, jti }: PqcSignatureLookupKeys) =>
        entries.get(digest) ?? legacy.get(jti)
    );
    return { entries, legacy, lookup };
  }

  async function hybridApp(
    store: ReturnType<typeof signatureStore>,
    options: {
      hybridCompanion?: 'ML-DSA-65' | 'ML-DSA-87';
      enabledSignatureAlgorithms?: readonly SignatureAlgorithm[];
      hashBased?: boolean;
    } = {}
  ) {
    const realms = await createRealms({
      hybridSigning: true,
      ...(options.hybridCompanion === undefined
        ? {}
        : { hybridCompanion: options.hybridCompanion }),
      ...(options.hashBased === true ? { hashBased: true } : {}),
    });
    const app = await buildTestApp(realms, {
      hybridSigningEnabled: true,
      enabledSignatureAlgorithms:
        options.enabledSignatureAlgorithms ?? PQC_ENABLED,
      pqcSignatureLookup: store.lookup,
    });
    return { realms, app };
  }

  /**
   * A hybrid token of `realm`, its ML-DSA-65 half stored under its digest, as
   * issuance stores it, or under its `jti` when `legacy`, as issuance stored
   * it before #1232.
   */
  async function issueHybrid(
    app: FastifyInstance,
    realm: TokenRealm,
    store: ReturnType<typeof signatureStore>,
    options: { legacy?: boolean } = {}
  ): Promise<{
    token: string;
    jti: string;
    digest: string;
    pqcSignature: string;
  }> {
    const hybrid = await app.jwtUtils.signHybridAccessToken(realm, {
      sub: 'user-1',
      clientId: 'client-1',
    });
    const jti = String(payload(hybrid.token)['jti']);
    const digest = jwsSigningInputDigest(hybrid.token);
    const stored = {
      pqcSignature: hybrid.pqcSignature,
      pqcAlg: hybrid.pqcAlg,
      ...(hybrid.pqcHbsSignature === undefined || hybrid.pqcHbsAlg === undefined
        ? {}
        : {
            pqcHbsSignature: hybrid.pqcHbsSignature,
            pqcHbsAlg: hybrid.pqcHbsAlg,
          }),
    };
    if (options.legacy === true) store.legacy.set(jti, stored);
    else store.entries.set(digest, stored);
    return {
      token: hybrid.token,
      jti,
      digest,
      pqcSignature: hybrid.pqcSignature,
    };
  }

  /** An access token signed by the realm's Ed25519 key alone, with `claims`. */
  function ed25519Only(
    realms: TestRealms,
    claims: Record<string, unknown>
  ): Promise<string> {
    const now = Math.floor(Date.now() / 1000);
    return realms.signer.signer.signJws('local', {
      realmId: realms.a.id,
      purpose: 'token_signing',
      typ: 'at+jwt',
      claims: {
        sub: 'user-1',
        client_id: 'client-1',
        aud: 'client-1',
        iat: now,
        exp: now + 600,
        ...claims,
      },
    });
  }

  function callProtected(app: FastifyInstance, token: string) {
    return app.inject({
      method: 'GET',
      url: '/protected',
      headers: { authorization: `Bearer ${token}` },
    });
  }

  it('refuses to register hybrid signing without the signature store', async () => {
    const realms = await createRealms({ hybridSigning: true });
    const app = Fastify({ logger: false });
    await expect(
      app.register(jwtPlugin, {
        signer: realms.signer.signer,
        requestRealm: () => realms.a,
        accessTokenLifespan: 900,
        refreshTokenLifespan: 86400,
        hybridSigningEnabled: true,
        enabledSignatureAlgorithms: PQC_ENABLED,
      })
    ).rejects.toThrow(/hybridSigningEnabled requires pqcSignatureLookup/);
    await app.close();
  });

  it('is the classical check with hybrid signing off, and never reads the store', async () => {
    const realms = await createRealms();
    const store = signatureStore();
    const app = await buildTestApp(realms, {
      pqcSignatureLookup: store.lookup,
    });
    try {
      const token = await app.jwtUtils.signAccessToken(realms.a, {
        sub: 'user-1',
        clientId: 'client-1',
      });
      await expect(
        app.jwtUtils.verifyOwnAccessToken(realms.a, token)
      ).resolves.toMatchObject({
        sub: 'user-1',
      });
      expect((await callProtected(app, token)).statusCode).toBe(200);
      expect(store.lookup).not.toHaveBeenCalled();
    } finally {
      await app.close();
    }
  });

  it('accepts a hybrid token whose stored ML-DSA-65 signature verifies, at every own check', async () => {
    const store = signatureStore();
    const { realms, app } = await hybridApp(store);
    try {
      const { token, jti, digest } = await issueHybrid(app, realms.a, store);
      // The claims are shaped as the classical check shapes them: routes
      // read `clientId`, never the raw `client_id`.
      await expect(
        app.jwtUtils.verifyOwnAccessToken(realms.a, token)
      ).resolves.toMatchObject({
        sub: 'user-1',
        clientId: 'client-1',
        jti,
      });
      const response = await callProtected(app, token);
      expect(response.statusCode, response.body).toBe(200);
      expect(response.json()).toMatchObject({ sub: 'user-1', iss: ISSUER_A });
      expect(store.lookup).toHaveBeenCalledWith({ digest, jti });
    } finally {
      await app.close();
    }
  });

  it('accepts a hybrid token whose signature was stored under its jti before #1232', async () => {
    const store = signatureStore();
    const { realms, app } = await hybridApp(store);
    try {
      const { token, jti } = await issueHybrid(app, realms.a, store, {
        legacy: true,
      });
      expect(store.entries.size).toBe(0);
      await expect(
        app.jwtUtils.verifyOwnAccessToken(realms.a, token)
      ).resolves.toMatchObject({
        sub: 'user-1',
        jti,
      });
      expect((await callProtected(app, token)).statusCode).toBe(200);
    } finally {
      await app.close();
    }
  });

  it("refuses a token of the realm's Ed25519 key alone (no pqc_alg, nothing stored), which the classical check accepts", async () => {
    const store = signatureStore();
    const { realms, app } = await hybridApp(store);
    try {
      const token = await app.jwtUtils.signAccessToken(realms.a, {
        sub: 'user-1',
        clientId: 'client-1',
      });
      expect(header(token)['pqc_alg']).toBeUndefined();
      // The downgrade every route accepted before #1187.
      await expect(
        app.jwtUtils.verifyAccessToken(realms.a, token)
      ).resolves.toBeDefined();

      const refused = app.jwtUtils.verifyOwnAccessToken(realms.a, token);
      await expect(refused).rejects.toBeInstanceOf(JWTInvalidError);
      await expect(refused).rejects.toThrow('no ML-DSA signature is stored');
      expect(store.lookup).toHaveBeenCalledWith({
        digest: jwsSigningInputDigest(token),
        jti: payload(token)['jti'],
      });
      expect((await callProtected(app, token)).statusCode).toBe(401);
    } finally {
      await app.close();
    }
  });

  it("refuses an Ed25519-only token that reuses a real token's jti: the signature stored there before #1232 is another token's", async () => {
    const store = signatureStore();
    const { realms, app } = await hybridApp(store);
    try {
      const real = await issueHybrid(app, realms.a, store, { legacy: true });
      const forged = await ed25519Only(realms, {
        sub: 'someone-else',
        jti: real.jti,
      });
      await expect(
        app.jwtUtils.verifyAccessToken(realms.a, forged)
      ).resolves.toBeDefined();

      const refused = app.jwtUtils.verifyOwnAccessToken(realms.a, forged);
      await expect(refused).rejects.toBeInstanceOf(JWTInvalidError);
      await expect(refused).rejects.toThrow('ML-DSA signature does not verify');
      expect((await callProtected(app, forged)).statusCode).toBe(401);
      // The real token still passes.
      expect((await callProtected(app, real.token)).statusCode).toBe(200);
    } finally {
      await app.close();
    }
  });

  it('refuses a hybrid token when the signature stored under its digest is another hybrid token’s', async () => {
    const store = signatureStore();
    const { realms, app } = await hybridApp(store);
    try {
      const first = await issueHybrid(app, realms.a, store);
      const second = await issueHybrid(app, realms.a, store);
      const secondStored = store.entries.get(second.digest);
      if (secondStored === undefined) throw new Error('nothing stored');
      store.entries.set(first.digest, secondStored);
      await expect(
        app.jwtUtils.verifyOwnAccessToken(realms.a, first.token)
      ).rejects.toThrow('ML-DSA signature does not verify');
    } finally {
      await app.close();
    }
  });

  it('refuses a hybrid token whose stored signature was tampered with', async () => {
    const store = signatureStore();
    const { realms, app } = await hybridApp(store);
    try {
      const { token, digest, pqcSignature } = await issueHybrid(
        app,
        realms.a,
        store
      );
      const bytes = Buffer.from(pqcSignature, 'base64url');
      bytes[0] = (bytes[0] ?? 0) ^ 0xff;
      store.entries.set(digest, {
        pqcSignature: bytes.toString('base64url'),
        pqcAlg: 'ML-DSA-65',
      });
      await expect(
        app.jwtUtils.verifyOwnAccessToken(realms.a, token)
      ).rejects.toBeInstanceOf(JWTInvalidError);
      expect((await callProtected(app, token)).statusCode).toBe(401);
    } finally {
      await app.close();
    }
  });

  it('refuses a token with no jti without reading the store', async () => {
    const store = signatureStore();
    const { realms, app } = await hybridApp(store);
    try {
      const token = await ed25519Only(realms, {});
      expect(payload(token)['jti']).toBeUndefined();
      await expect(
        app.jwtUtils.verifyOwnAccessToken(realms.a, token)
      ).rejects.toThrow('carries no jti');
      expect(store.lookup).not.toHaveBeenCalled();
    } finally {
      await app.close();
    }
  });

  // #1195: a realm whose classical token key has no set yet, as one is while
  // it moves to the set the mode names, signs classical access tokens. The
  // set of that key makes no other signature (ADR-022), so none is required.
  it('accepts a token of a classical key that belongs to no set, without reading the store', async () => {
    const realms = await createRealms();
    const store = signatureStore();
    const app = await buildTestApp(realms, {
      hybridSigningEnabled: true,
      enabledSignatureAlgorithms: PQC_ENABLED,
      pqcSignatureLookup: store.lookup,
    });
    try {
      const token = await app.jwtUtils.signAccessToken(realms.a, {
        sub: 'user-1',
        clientId: 'client-1',
      });
      expect(decodeProtectedHeader(token).kid).toBe(realms.realmAKeyKid);
      await expect(
        app.jwtUtils.verifyOwnAccessToken(realms.a, token)
      ).resolves.toMatchObject({
        sub: 'user-1',
      });
      expect((await callProtected(app, token)).statusCode).toBe(200);
      expect(store.lookup).not.toHaveBeenCalled();
    } finally {
      await app.close();
    }
  });

  it('still requires the stored signature of a token whose classical key is in a set', async () => {
    const store = signatureStore();
    const { realms, app } = await hybridApp(store);
    try {
      const token = await ed25519Only(realms, { jti: 'forged-1' });
      await expect(
        app.jwtUtils.verifyOwnAccessToken(realms.a, token)
      ).rejects.toThrow('no ML-DSA signature is stored');
      expect(store.lookup).toHaveBeenCalledTimes(1);
    } finally {
      await app.close();
    }
  });

  it('answers an expired token as expired, from its Ed25519 half, without reading the store', async () => {
    const store = signatureStore();
    const { realms, app } = await hybridApp(store);
    try {
      const now = Math.floor(Date.now() / 1000);
      const token = await ed25519Only(realms, {
        jti: 'expired-1',
        iat: now - 3600,
        exp: now - 60,
      });
      await expect(
        app.jwtUtils.verifyOwnAccessToken(realms.a, token)
      ).rejects.toBeInstanceOf(JWTExpiredError);
      expect(store.lookup).not.toHaveBeenCalled();
    } finally {
      await app.close();
    }
  });

  it('fails closed when the store cannot be read: never an Ed25519-only answer', async () => {
    const store = signatureStore();
    const { realms, app } = await hybridApp(store);
    try {
      const { token } = await issueHybrid(app, realms.a, store);
      const outage = new Error('connection refused');
      store.lookup.mockRejectedValue(outage);

      const failure = await app.jwtUtils
        .verifyOwnAccessToken(realms.a, token)
        .then(
          () => undefined,
          (error: unknown) => error
        );
      expect(failure).toBeInstanceOf(PqcSignatureUnavailableError);
      expect((failure as Error).cause).toBe(outage);
      // requireJwt lets it through: the route answers 503, not 200.
      expect((await callProtected(app, token)).statusCode).toBe(503);

      // An error the store already raised as this one passes as it is.
      const tagged = new PqcSignatureUnavailableError();
      store.lookup.mockRejectedValue(tagged);
      await expect(
        app.jwtUtils.verifyOwnAccessToken(realms.a, token)
      ).rejects.toBe(tagged);
    } finally {
      await app.close();
    }
  });

  it('checks the ML-DSA-65 half under a route issuer rule too (verifyRequestAccessToken, #509)', async () => {
    const store = signatureStore();
    const { realms, app } = await hybridApp(store);
    try {
      const request = (token: string) =>
        ({ headers: { authorization: `Bearer ${token}` } }) as FastifyRequest;
      const policy = { acceptIssuer: () => true };
      const { token } = await issueHybrid(app, realms.a, store);
      await expect(
        app.verifyRequestAccessToken(request(token), policy)
      ).resolves.toMatchObject({
        sub: 'user-1',
      });
      const classical = await app.jwtUtils.signAccessToken(realms.a, {
        sub: 'user-1',
        clientId: 'client-1',
      });
      await expect(
        app.verifyRequestAccessToken(request(classical), policy)
      ).rejects.toThrow('no ML-DSA signature is stored');
    } finally {
      await app.close();
    }
  });

  it('checks the ML-DSA-87 half of a realm whose pair has an ML-DSA-87 partner (#1198)', async () => {
    const store = signatureStore();
    const { realms, app } = await hybridApp(store, {
      hybridCompanion: 'ML-DSA-87',
    });
    try {
      const { token, digest } = await issueHybrid(app, realms.a, store);
      const pqcKid = header(token)['pqc_kid'];
      expect(header(token)).toMatchObject({ pqc_alg: 'ML-DSA-87' });
      expect(store.entries.get(digest)?.pqcAlg).toBe('ML-DSA-87');
      // FIPS 204: 4627 bytes, 6170 characters of base64url.
      expect(store.entries.get(digest)?.pqcSignature).toHaveLength(6170);
      const keys = await realms.signer.signer.getVerificationKeys(
        'local',
        realms.a.id,
        'token_signing'
      );
      expect(keys.find((key) => key.kid === pqcKid)).toMatchObject({
        algorithm: 'ML-DSA-87',
        publicJwk: { kty: 'AKP', alg: 'ML-DSA-87' },
      });

      await expect(
        app.jwtUtils.verifyOwnAccessToken(realms.a, token)
      ).resolves.toMatchObject({
        sub: 'user-1',
      });
      expect((await callProtected(app, token)).statusCode).toBe(200);
    } finally {
      await app.close();
    }
  });

  it('refuses a token whose stored signature names another parameter set than its signed pqc_alg (#1198)', async () => {
    const store = signatureStore();
    const { realms, app } = await hybridApp(store, {
      hybridCompanion: 'ML-DSA-87',
    });
    try {
      const { token, digest } = await issueHybrid(app, realms.a, store);
      const stored = store.entries.get(digest);
      if (stored === undefined) throw new Error('nothing stored');

      store.entries.set(digest, { ...stored, pqcAlg: 'ML-DSA-65' });
      await expect(
        app.jwtUtils.verifyOwnAccessToken(realms.a, token)
      ).rejects.toBeInstanceOf(JWTInvalidError);
      store.entries.set(digest, { ...stored, pqcAlg: 'ML-DSA-44' });
      await expect(
        app.jwtUtils.verifyOwnAccessToken(realms.a, token)
      ).rejects.toThrow('of no ML-DSA parameter set this server verifies');
      expect((await callProtected(app, token)).statusCode).toBe(401);
    } finally {
      await app.close();
    }
  });

  it('refuses, and never answers 500, an ML-DSA-87 half the operator did not enable (#1198)', async () => {
    const store = signatureStore();
    const { realms, app } = await hybridApp(store, {
      hybridCompanion: 'ML-DSA-87',
      enabledSignatureAlgorithms: ['EdDSA', 'ML-DSA-65'],
    });
    try {
      const { token } = await issueHybrid(app, realms.a, store);
      await expect(
        app.jwtUtils.verifyOwnAccessToken(realms.a, token)
      ).rejects.toBeInstanceOf(JWTInvalidError);
      expect((await callProtected(app, token)).statusCode).toBe(401);
    } finally {
      await app.close();
    }
  });

  /** The algorithms of a mode that names the hash-based set (#1248). */
  const HASH_BASED_ENABLED = [...PQC_ENABLED, 'SLH-DSA-SHA2-128f'] as const;

  it('accepts a token of a three-key set with both stored signatures, which carries v1-rc.1 (#1248)', async () => {
    const store = signatureStore();
    const { realms, app } = await hybridApp(store, {
      hashBased: true,
      enabledSignatureAlgorithms: HASH_BASED_ENABLED,
    });
    try {
      const { token, digest } = await issueHybrid(app, realms.a, store);
      expect(header(token)).toMatchObject({
        pqc_ver: 'urn:qauth:jws:parallel-hybrid:v1-rc.1',
        pqc_hbs_alg: 'SLH-DSA-SHA2-128f',
      });
      // FIPS 205: 17088 bytes, 22784 characters of base64url.
      expect(store.entries.get(digest)?.pqcHbsSignature).toHaveLength(22784);
      expect(store.entries.get(digest)?.pqcHbsAlg).toBe('SLH-DSA-SHA2-128f');
      await expect(
        app.jwtUtils.verifyOwnAccessToken(realms.a, token)
      ).resolves.toMatchObject({
        sub: 'user-1',
      });
      expect((await callProtected(app, token)).statusCode).toBe(200);
    } finally {
      await app.close();
    }
  });

  it('refuses a token of a three-key set whose hash-based signature is missing, bad or of another algorithm (#1248)', async () => {
    const store = signatureStore();
    const { realms, app } = await hybridApp(store, {
      hashBased: true,
      enabledSignatureAlgorithms: HASH_BASED_ENABLED,
    });
    try {
      const { token, digest } = await issueHybrid(app, realms.a, store);
      const other = await issueHybrid(app, realms.a, store);
      const stored = store.entries.get(digest);
      const otherStored = store.entries.get(other.digest);
      if (stored === undefined || otherStored === undefined)
        throw new Error('nothing stored');
      const {
        pqcHbsSignature: _signature,
        pqcHbsAlg: _alg,
        ...withoutHbs
      } = stored;

      // Missing: the ML-DSA signature alone is not enough.
      store.entries.set(digest, withoutHbs);
      await expect(
        app.jwtUtils.verifyOwnAccessToken(realms.a, token)
      ).rejects.toBeInstanceOf(JWTInvalidError);
      expect((await callProtected(app, token)).statusCode).toBe(401);
      // Bad: another token's hash-based signature.
      store.entries.set(digest, {
        ...stored,
        pqcHbsSignature: otherStored.pqcHbsSignature,
      });
      await expect(
        app.jwtUtils.verifyOwnAccessToken(realms.a, token)
      ).rejects.toBeInstanceOf(JWTInvalidError);
      // Of an algorithm this server does not verify.
      store.entries.set(digest, { ...stored, pqcHbsAlg: 'SLH-DSA-SHAKE-128f' });
      await expect(
        app.jwtUtils.verifyOwnAccessToken(realms.a, token)
      ).rejects.toThrow('of no SLH-DSA parameter set this server verifies');
      // The entry restored, the token verifies again.
      store.entries.set(digest, stored);
      await expect(
        app.jwtUtils.verifyOwnAccessToken(realms.a, token)
      ).resolves.toMatchObject({
        sub: 'user-1',
      });
    } finally {
      await app.close();
    }
  });

  it('fails closed, as unavailable, when the store of a three-key set cannot be read (#1248)', async () => {
    const store = signatureStore();
    const { realms, app } = await hybridApp(store, {
      hashBased: true,
      enabledSignatureAlgorithms: HASH_BASED_ENABLED,
    });
    try {
      const { token } = await issueHybrid(app, realms.a, store);
      store.lookup.mockRejectedValueOnce(new Error('ECONNREFUSED'));
      await expect(
        app.jwtUtils.verifyOwnAccessToken(realms.a, token)
      ).rejects.toBeInstanceOf(PqcSignatureUnavailableError);
    } finally {
      await app.close();
    }
  });

  it("finds the key set from the token's kid: a set with an SLH-DSA key requires its signature, whatever the header names (#1248)", async () => {
    const store = signatureStore();
    const realms = await createRealms({ hybridSigning: true });
    // The realm's keys as the signer lists them, plus `extra`: an SLH-DSA
    // key the test puts in a set.
    const signer = realms.signer.signer;
    let extra: VerificationKey[] = [];
    const listing: Signer = {
      ...signer,
      getVerificationKeys: async (...args) => [
        ...(await signer.getVerificationKeys(...args)),
        ...extra,
      ],
    };
    const app = await buildTestApp(realms, {
      signer: listing,
      hybridSigningEnabled: true,
      enabledSignatureAlgorithms: HASH_BASED_ENABLED,
      pqcSignatureLookup: store.lookup,
    });
    try {
      // A v1-rc.0 token of a set of two keys: its header names no hash-based
      // signature.
      const { token } = await issueHybrid(app, realms.a, store);
      expect(header(token)).not.toHaveProperty('pqc_hbs_alg');
      await expect(
        app.jwtUtils.verifyOwnAccessToken(realms.a, token)
      ).resolves.toMatchObject({
        sub: 'user-1',
      });

      const keys = await signer.getVerificationKeys(
        'local',
        realms.a.id,
        'token_signing'
      );
      const pairId = keys.find(
        (key) => key.kid === header(token)['kid']
      )?.pairId;
      if (pairId === undefined || pairId === null)
        throw new Error('the token key has no set');
      const slhKey = (set: string): VerificationKey => ({
        kid: 'slh-of-the-set',
        algorithm: 'SLH-DSA-SHA2-128f',
        status: 'active',
        publicJwk: {
          kty: 'AKP',
          alg: 'SLH-DSA-SHA2-128f',
          kid: 'slh-of-the-set',
          pub: 'AA',
        },
        pairId: set,
      });

      // The realm's keys now list an SLH-DSA key in the set of the token's
      // `kid`: the token lacks a signature its set makes, and is refused.
      extra = [slhKey(pairId)];
      await expect(
        app.jwtUtils.verifyOwnAccessToken(realms.a, token)
      ).rejects.toBeInstanceOf(JWTInvalidError);
      // An SLH-DSA key of another set does not bind it.
      extra = [slhKey('0193a3c0-0000-7000-8000-000000000000')];
      await expect(
        app.jwtUtils.verifyOwnAccessToken(realms.a, token)
      ).resolves.toMatchObject({
        sub: 'user-1',
      });
    } finally {
      await app.close();
    }
  });
});

/**
 * DPoP at the routes `requireJwt` protects (RFC 9449 §7, #480). The plugin
 * applies the two rules that need no verifier: a DPoP-bound token is never a
 * Bearer token (§7.2), and the DPoP scheme needs a bound token. The proof
 * itself is the host app's `verifyDpopProof`, stubbed here.
 */
describe('requireJwt and DPoP (RFC 9449 §7, #480)', () => {
  const JKT = '0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I';

  async function buildDpopApp(
    verifyDpopProof?: (
      request: unknown,
      token: string,
      claims: { cnf?: unknown }
    ) => Promise<void>
  ) {
    const realms = await createRealms();
    const app = await buildTestApp(
      realms,
      verifyDpopProof === undefined ? {} : { verifyDpopProof }
    );
    const sign = async (bound: boolean) =>
      app.jwtUtils.signAccessToken(realms.a, {
        sub: 'user-1',
        clientId: 'client-1',
        ...(bound ? { cnf: { jkt: JKT } } : {}),
      });
    return { app, sign };
  }

  it('refuses a DPoP-bound token sent as Bearer, with DPoP on or off (§7.2)', async () => {
    for (const verify of [undefined, async () => undefined]) {
      const { app, sign } = await buildDpopApp(verify);
      try {
        const response = await app.inject({
          method: 'GET',
          url: '/protected',
          headers: { authorization: `Bearer ${await sign(true)}` },
        });
        expect(response.statusCode).toBe(401);
        expect(response.json().error).toBe(
          'A DPoP-bound access token cannot be used as a Bearer token'
        );
      } finally {
        await app.close();
      }
    }
  });

  it('reads the DPoP scheme as no credential when the app verifies no proofs', async () => {
    const { app, sign } = await buildDpopApp();
    try {
      const response = await app.inject({
        method: 'GET',
        url: '/protected',
        headers: { authorization: `DPoP ${await sign(true)}` },
      });
      expect(response.statusCode).toBe(401);
      expect(response.json()).toMatchObject({
        code: 'UNAUTHORIZED',
        error: 'Missing or malformed Authorization header',
      });
      expect(app.jwtUtils.extractCredentialFromHeader('DPoP abc')).toBeNull();
    } finally {
      await app.close();
    }
  });

  it('accepts a bound token under the DPoP scheme once the proof check passes', async () => {
    const calls: Array<{ token: string; cnf: unknown }> = [];
    const { app, sign } = await buildDpopApp(
      async (_request, token, claims) => {
        calls.push({ token, cnf: claims.cnf });
      }
    );
    try {
      const token = await sign(true);
      const response = await app.inject({
        method: 'GET',
        url: '/protected',
        headers: { authorization: `DPoP ${token}` },
      });
      expect(response.statusCode).toBe(200);
      expect(response.json()).toMatchObject({
        sub: 'user-1',
        cnf: { jkt: JKT },
      });
      expect(calls).toEqual([{ token, cnf: { jkt: JKT } }]);
    } finally {
      await app.close();
    }
  });

  it('refuses the request when the proof check throws', async () => {
    const { app, sign } = await buildDpopApp(async () => {
      throw new JWTInvalidError('proof refused');
    });
    try {
      const response = await app.inject({
        method: 'GET',
        url: '/protected',
        headers: { authorization: `DPoP ${await sign(true)}` },
      });
      expect(response.statusCode).toBe(401);
      expect(response.json().error).toBe('proof refused');
    } finally {
      await app.close();
    }
  });

  it('refuses an unbound token under the DPoP scheme without checking a proof', async () => {
    let called = false;
    const { app, sign } = await buildDpopApp(async () => {
      called = true;
    });
    try {
      const response = await app.inject({
        method: 'GET',
        url: '/protected',
        headers: { authorization: `DPoP ${await sign(false)}` },
      });
      expect(response.statusCode).toBe(401);
      expect(response.json().error).toBe(
        'The access token is not bound to a DPoP key'
      );
      expect(called).toBe(false);
    } finally {
      await app.close();
    }
  });

  describe('a route that checks its own proofs (`requireDpop`, #520)', () => {
    /** A request of realm A carrying `token` under `scheme`. */
    const requestWith = (scheme: string, token: string) =>
      ({ headers: { authorization: `${scheme} ${token}` } }) as FastifyRequest;

    it("checks the proof with the route's check, not the plugin's", async () => {
      const plugin = vi.fn(async () => undefined);
      const route = vi.fn(async () => undefined);
      for (const verify of [undefined, plugin]) {
        const { app, sign } = await buildDpopApp(verify);
        try {
          const token = await sign(true);
          await expect(
            app.verifyRequestAccessToken(requestWith('DPoP', token), {
              requireDpop: route,
            })
          ).resolves.toMatchObject({ cnf: { jkt: JKT } });
          expect(route).toHaveBeenLastCalledWith(
            expect.anything(),
            token,
            expect.objectContaining({ cnf: { jkt: JKT } })
          );
        } finally {
          await app.close();
        }
      }
      expect(route).toHaveBeenCalledTimes(2);
      expect(plugin).not.toHaveBeenCalled();
    });

    it('refuses a Bearer token, bound or not, without checking a proof', async () => {
      const route = vi.fn(async () => undefined);
      const { app, sign } = await buildDpopApp(async () => undefined);
      try {
        for (const bound of [true, false]) {
          await expect(
            app.verifyRequestAccessToken(
              requestWith('Bearer', await sign(bound)),
              {
                requireDpop: route,
              }
            )
          ).rejects.toThrow(
            'This resource takes a DPoP-bound access token only'
          );
        }
        expect(route).not.toHaveBeenCalled();
      } finally {
        await app.close();
      }
    });

    it('refuses an unbound token under the DPoP scheme without checking a proof', async () => {
      const route = vi.fn(async () => undefined);
      const { app, sign } = await buildDpopApp();
      try {
        await expect(
          app.verifyRequestAccessToken(requestWith('DPoP', await sign(false)), {
            requireDpop: route,
          })
        ).rejects.toThrow('The access token is not bound to a DPoP key');
        expect(route).not.toHaveBeenCalled();
      } finally {
        await app.close();
      }
    });

    it("refuses the request when the route's proof check throws", async () => {
      const { app, sign } = await buildDpopApp(async () => undefined);
      try {
        await expect(
          app.verifyRequestAccessToken(requestWith('DPoP', await sign(true)), {
            requireDpop: async () => {
              throw new JWTInvalidError('proof refused');
            },
          })
        ).rejects.toThrow('proof refused');
      } finally {
        await app.close();
      }
    });
  });

  it('still accepts an unbound Bearer token with DPoP on', async () => {
    const { app, sign } = await buildDpopApp(async () => undefined);
    try {
      const response = await app.inject({
        method: 'GET',
        url: '/protected',
        headers: { authorization: `Bearer ${await sign(false)}` },
      });
      expect(response.statusCode).toBe(200);
      expect(response.json()).toMatchObject({ sub: 'user-1', cnf: null });
    } finally {
      await app.close();
    }
  });
});

describe('RFC 9068 typ rollout switch (#283)', () => {
  it('signs access tokens with typ: at+jwt and ID tokens with typ: JWT', async () => {
    const realms = await createRealms();
    const app = await buildTestApp(realms);
    try {
      // Both are signed with the SAME key and verify against the SAME JWKS
      // entry — the reason #283 exists. Assert them together so the pair can
      // never drift into being indistinguishable.
      const accessToken = await app.jwtUtils.signAccessToken(realms.a, {
        sub: 'user-1',
        clientId: 'client-1',
      });
      const idToken = await app.jwtUtils.signIdToken(realms.a, {
        sub: 'user-1',
        audience: 'client-1',
      });

      expect(header(accessToken)['typ']).toBe('at+jwt');
      expect(header(idToken)['typ']).toBe('JWT');
      expect(header(accessToken)['kid']).toBe(header(idToken)['kid']);
    } finally {
      await app.close();
    }
  });

  it('rejects an ID token presented as an access token, audience held constant', async () => {
    const realms = await createRealms();
    const app = await buildTestApp(realms);
    try {
      // `aud` is `client-1` on BOTH tokens, so the audience check is satisfied
      // either way and cannot be what rejects — only `typ` can.
      const idToken = await app.jwtUtils.signIdToken(realms.a, {
        sub: 'user-1',
        audience: 'client-1',
      });
      const accessToken = await app.jwtUtils.signAccessToken(realms.a, {
        sub: 'user-1',
        clientId: 'client-1',
      });

      await expect(
        app.jwtUtils.verifyAccessToken(realms.a, accessToken, {
          audience: 'client-1',
        })
      ).resolves.toMatchObject({ sub: 'user-1' });
      await expect(
        app.jwtUtils.verifyAccessToken(realms.a, idToken, {
          audience: 'client-1',
        })
      ).rejects.toThrow(/typ is not at\+jwt/);
    } finally {
      await app.close();
    }
  });

  it('accepts a legacy typ-less token when the switch is off (default)', async () => {
    const realms = await createRealms();
    const app = await buildTestApp(realms);
    try {
      const legacy = await signWithPem(realms.realmAKey, { iss: ISSUER_A });
      await expect(
        app.jwtUtils.verifyAccessToken(realms.a, legacy)
      ).resolves.toMatchObject({
        sub: 'user-1',
      });
    } finally {
      await app.close();
    }
  });

  it('rejects a legacy typ-less token when the operator flips the switch on', async () => {
    const realms = await createRealms();
    const app = await buildTestApp(realms, { requireAccessTokenTyp: true });
    try {
      const legacy = await signWithPem(realms.realmAKey, { iss: ISSUER_A });
      await expect(
        app.jwtUtils.verifyAccessToken(realms.a, legacy)
      ).rejects.toThrow(JWTInvalidError);

      // ...and strict mode does not over-reject: a properly typed token still
      // passes under the same setting.
      const good = await app.jwtUtils.signAccessToken(realms.a, {
        sub: 'user-1',
        clientId: 'client-1',
      });
      await expect(
        app.jwtUtils.verifyAccessToken(realms.a, good)
      ).resolves.toMatchObject({
        sub: 'user-1',
      });
    } finally {
      await app.close();
    }
  });
});

describe('RFC 9068 typ rollout switch at requireJwt (#283)', () => {
  it('applies the switch at the plugin seam, so requireJwt refuses a typ-less token too', async () => {
    const realms = await createRealms();
    const strict = await buildTestApp(realms, { requireAccessTokenTyp: true });
    const lenient = await buildTestApp(realms);
    try {
      const legacy = await signWithPem(realms.realmAKey, { iss: ISSUER_A });
      const typed = await strict.jwtUtils.signAccessToken(realms.a, {
        sub: 'user-1',
        clientId: 'client-1',
      });
      const call = (app: FastifyInstance, token: string) =>
        app.inject({
          method: 'GET',
          url: '/protected',
          headers: { authorization: `Bearer ${token}` },
        });

      expect((await call(lenient, legacy)).statusCode).toBe(200);
      const refused = await call(strict, legacy);
      expect(refused.statusCode).toBe(401);
      expect(refused.json()).toMatchObject({ code: 'INVALID_ACCESS_TOKEN' });
      expect((await call(strict, typed)).statusCode).toBe(200);
    } finally {
      await strict.close();
      await lenient.close();
    }
  });
});

/**
 * `verifyRequestAccessToken` under a route's own policy (#509): the API family
 * guards require `typ` whatever the rollout switch says, and take the issuer
 * rule as a hook. Neither may skip a check `requireJwt` makes.
 */
describe('verifyRequestAccessToken policy (#509)', () => {
  const OTHER_ISSUER = 'https://other.test.example.com';

  async function appWith(options: { revoked?: string } = {}) {
    const realms = await createRealms();
    const app = await buildTestApp(realms, {
      isTokenRevoked: (jti) => jti !== undefined && jti === options.revoked,
    });
    return { app, realms };
  }

  /** A request of realm A carrying `token` as a Bearer credential. */
  function requestWith(token: string): FastifyRequest {
    return { headers: { authorization: `Bearer ${token}` } } as FastifyRequest;
  }

  it('requires typ: at+jwt when the policy asks, though the rollout switch is off', async () => {
    const { app, realms } = await appWith();
    try {
      const typless = await signWithPem(realms.realmAKey, { iss: ISSUER_A });
      await expect(
        app.verifyRequestAccessToken(requestWith(typless))
      ).resolves.toMatchObject({
        sub: 'user-1',
      });
      await expect(
        app.verifyRequestAccessToken(requestWith(typless), { requireTyp: true })
      ).rejects.toThrow(JWTInvalidError);

      const typed = await signWithPem(realms.realmAKey, {
        iss: ISSUER_A,
        typ: 'at+jwt',
      });
      await expect(
        app.verifyRequestAccessToken(requestWith(typed), { requireTyp: true })
      ).resolves.toMatchObject({ sub: 'user-1' });
    } finally {
      await app.close();
    }
  });

  it('pins the realm issuer when the policy names no issuer rule', async () => {
    const { app, realms } = await appWith();
    try {
      const foreign = await signWithPem(realms.realmAKey, {
        iss: OTHER_ISSUER,
        typ: 'at+jwt',
      });
      await expect(
        app.verifyRequestAccessToken(requestWith(foreign))
      ).rejects.toThrow(JWTInvalidError);
    } finally {
      await app.close();
    }
  });

  // For a route that records whom it refuses (#1716). Only a route that says so
  // gets a revoked token, and it gets no other check less.
  it('leaves a revoked token to a route that checks revocation itself, and to no other', async () => {
    const jti = 'a-revoked-token';
    const { app, realms } = await appWith({ revoked: jti });
    try {
      const request = requestWith(
        await signWithPem(realms.realmAKey, { iss: ISSUER_A, jti })
      );
      for (const routeChecksRevocation of [undefined, false])
        await expect(
          app.verifyRequestAccessToken(request, { routeChecksRevocation })
        ).rejects.toThrow('Token has been revoked');
      await expect(
        app.verifyRequestAccessToken(request, { routeChecksRevocation: true })
      ).resolves.toMatchObject({ jti });

      const foreign = await signWithPem(realms.realmAKey, {
        iss: OTHER_ISSUER,
        jti,
      });
      await expect(
        app.verifyRequestAccessToken(requestWith(foreign), {
          routeChecksRevocation: true,
        })
      ).rejects.toThrow(JWTInvalidError);
    } finally {
      await app.close();
    }
  });

  it('lets the issuer rule decide, with the verified iss and the request', async () => {
    const { app, realms } = await appWith();
    try {
      const seen: [string, FastifyRequest][] = [];
      const acceptOther = (issuer: string, request: FastifyRequest) => {
        seen.push([issuer, request]);
        return issuer === OTHER_ISSUER;
      };
      const request = requestWith(
        await signWithPem(realms.realmAKey, { iss: OTHER_ISSUER })
      );
      await expect(
        app.verifyRequestAccessToken(request, { acceptIssuer: acceptOther })
      ).resolves.toMatchObject({ iss: OTHER_ISSUER });
      expect(seen).toEqual([[OTHER_ISSUER, request]]);

      const own = await signWithPem(realms.realmAKey, { iss: ISSUER_A });
      await expect(
        app.verifyRequestAccessToken(requestWith(own), {
          acceptIssuer: acceptOther,
        })
      ).rejects.toThrow('Access token issuer is not accepted here');
    } finally {
      await app.close();
    }
  });

  it("verifies with the request realm's keys whatever the issuer rule", async () => {
    const { app, realms } = await appWith();
    try {
      let calls = 0;
      const acceptAny = async () => {
        calls += 1;
        return true;
      };
      const tokenOfB = await app.jwtUtils.signAccessToken(realms.b, {
        sub: 'user-1',
        clientId: 'client-1',
      });
      await expect(
        app.verifyRequestAccessToken(requestWith(tokenOfB), {
          acceptIssuer: acceptAny,
        })
      ).rejects.toThrow(JWTInvalidError);
      expect(calls).toBe(0);
    } finally {
      await app.close();
    }
  });

  it('refuses a token with no iss, or a bad signature, before the issuer rule runs', async () => {
    const { app, realms } = await appWith();
    try {
      let calls = 0;
      const acceptAny = async () => {
        calls += 1;
        return true;
      };
      const noIssuer = await signWithPem(realms.realmAKey, {});
      await expect(
        app.verifyRequestAccessToken(requestWith(noIssuer), {
          acceptIssuer: acceptAny,
        })
      ).rejects.toThrow(JWTInvalidError);

      const forged = await signWithPem(ed25519Pem(), { iss: ISSUER_A });
      await expect(
        app.verifyRequestAccessToken(requestWith(forged), {
          acceptIssuer: acceptAny,
        })
      ).rejects.toThrow(JWTInvalidError);
      expect(calls).toBe(0);
    } finally {
      await app.close();
    }
  });

  it('still refuses a revoked token and a missing credential under a policy', async () => {
    const { app, realms } = await appWith({ revoked: 'jti-revoked' });
    const policy = { acceptIssuer: () => true, requireTyp: true };
    try {
      const revoked = await signWithPem(realms.realmAKey, {
        iss: ISSUER_A,
        typ: 'at+jwt',
        jti: 'jti-revoked',
      });
      await expect(
        app.verifyRequestAccessToken(requestWith(revoked), policy)
      ).rejects.toThrow('Token has been revoked');
      // No credential is not a refused token (RFC 6750 §3.1), under a policy too.
      await expect(
        app.verifyRequestAccessToken({ headers: {} } as FastifyRequest, policy)
      ).rejects.toBeInstanceOf(MissingAccessTokenError);
    } finally {
      await app.close();
    }
  });

  it('leaves request.jwtPayload to the caller', async () => {
    const { app, realms } = await appWith();
    try {
      const request = requestWith(
        await signWithPem(realms.realmAKey, { iss: ISSUER_A, typ: 'at+jwt' })
      );
      await app.verifyRequestAccessToken(request);
      expect(request.jwtPayload).toBeUndefined();
    } finally {
      await app.close();
    }
  });
});

describe('verifyIdTokenHint (RP-Initiated Logout 1.0 §2, #675)', () => {
  /** A token the realm's signer signs, so it carries the realm key's `kid`. */
  function signed(
    realms: TestRealms,
    realm: TokenRealm,
    options: {
      typ?: string;
      algorithm?: 'EdDSA' | 'RS256';
      claims?: Record<string, unknown>;
    } = {}
  ): Promise<string> {
    const now = Math.floor(Date.now() / 1000);
    return realms.signer.signer.signJws('local', {
      realmId: realm.id,
      purpose: 'token_signing',
      typ: options.typ ?? 'JWT',
      ...(options.algorithm === undefined
        ? {}
        : { algorithm: options.algorithm }),
      claims: {
        sub: 'user-1',
        aud: 'client-1',
        iat: now,
        exp: now + 900,
        ...options.claims,
      },
    });
  }

  function expiredClaims(): { iat: number; exp: number } {
    const now = Math.floor(Date.now() / 1000);
    return { iat: now - 3600, exp: now - 1800 };
  }

  async function refused(
    promise: Promise<unknown>,
    message?: string
  ): Promise<void> {
    const error = await promise.then(
      () => undefined,
      (caught: unknown) => caught
    );
    expect(error).toBeInstanceOf(JWTInvalidError);
    expect(error).not.toBeInstanceOf(JWTExpiredError);
    if (message !== undefined)
      expect((error as Error).message).toContain(message);
  }

  it('verifies an EdDSA ID token signIdToken made, with its sid', async () => {
    const realms = await createRealms();
    const app = await buildTestApp(realms);
    try {
      const idToken = await app.jwtUtils.signIdToken(realms.a, {
        sub: 'user-1',
        audience: 'client-1',
        sid: 'session-1',
      });
      expect(header(idToken)['alg']).toBe('EdDSA');
      await expect(
        app.jwtUtils.verifyIdTokenHint(realms.a, idToken)
      ).resolves.toMatchObject({
        sub: 'user-1',
        aud: ['client-1'],
        sid: 'session-1',
        expired: false,
      });
    } finally {
      await app.close();
    }
  });

  it('verifies an RS256 ID token of a realm with an RS256 key, without a sid', async () => {
    const realms = await createRealms({ rs256: true });
    const app = await buildTestApp(realms);
    try {
      const idToken = await app.jwtUtils.signIdToken(realms.a, {
        sub: 'user-1',
        audience: 'client-1',
      });
      expect(header(idToken)).toMatchObject({
        alg: 'RS256',
        kid: await activeKid(realms, realms.a, 'RS256'),
      });
      const hint = await app.jwtUtils.verifyIdTokenHint(realms.a, idToken);
      expect(hint).toMatchObject({
        sub: 'user-1',
        aud: ['client-1'],
        expired: false,
      });
      expect('sid' in hint).toBe(false);
      // Twice: the second call takes the imported RSA key from the cache.
      await expect(
        app.jwtUtils.verifyIdTokenHint(realms.a, idToken)
      ).resolves.toBeDefined();
    } finally {
      await app.close();
    }
  });

  it('accepts an expired ID token, EdDSA or RS256, with expired: true', async () => {
    const realms = await createRealms({ rs256: true });
    const app = await buildTestApp(realms);
    try {
      for (const algorithm of ['EdDSA', 'RS256'] as const) {
        const claims = {
          ...expiredClaims(),
          aud: ['client-1', 'client-2'],
          sid: 'session-1',
        };
        const token = await signed(realms, realms.a, { algorithm, claims });
        await expect(
          app.jwtUtils.verifyIdTokenHint(realms.a, token)
        ).resolves.toEqual({
          sub: 'user-1',
          aud: ['client-1', 'client-2'],
          sid: 'session-1',
          iat: claims.iat,
          exp: claims.exp,
          expired: true,
          fullyVerified: true,
        });
      }
    } finally {
      await app.close();
    }
  });

  it("refuses another realm's ID token, and a wrong issuer, expired or not", async () => {
    const realms = await createRealms();
    const app = await buildTestApp(realms);
    try {
      for (const claims of [{}, expiredClaims()]) {
        // Realm B's keys signed it: realm A has no key of that kid.
        const fromB = await signed(realms, realms.b, { claims });
        await refused(app.jwtUtils.verifyIdTokenHint(realms.a, fromB));
        // Realm B's key, checked under realm A's issuer.
        await refused(
          app.jwtUtils.verifyIdTokenHint(
            { id: realms.b.id, issuer: ISSUER_A },
            fromB
          )
        );
      }
    } finally {
      await app.close();
    }
  });

  it('refuses a bad signature, expired or not', async () => {
    const realms = await createRealms();
    const app = await buildTestApp(realms);
    try {
      const kid = await activeKid(realms, realms.a, 'EdDSA');
      for (const exp of [undefined, Math.floor(Date.now() / 1000) - 1800]) {
        // Another key, under realm A's kid and issuer.
        const forged = await signWithPem(ed25519Pem(), {
          iss: ISSUER_A,
          typ: 'JWT',
          kid,
          aud: 'client-1',
          ...(exp === undefined ? {} : { exp }),
        });
        await refused(app.jwtUtils.verifyIdTokenHint(realms.a, forged));
      }
    } finally {
      await app.close();
    }
  });

  it("refuses an unknown kid, and a kid naming the realm's key of another algorithm", async () => {
    const realms = await createRealms({ rs256: true });
    const app = await buildTestApp(realms);
    try {
      const unknown = await signWithPem(realms.realmAKey, {
        iss: ISSUER_A,
        typ: 'JWT',
        kid: 'no-such-key',
      });
      await refused(
        app.jwtUtils.verifyIdTokenHint(realms.a, unknown),
        'no key of this realm verifies it'
      );
      const rsaKid = await signWithPem(realms.realmAKey, {
        iss: ISSUER_A,
        typ: 'JWT',
        kid: await activeKid(realms, realms.a, 'RS256'),
      });
      await refused(
        app.jwtUtils.verifyIdTokenHint(realms.a, rsaKid),
        'no key of this realm verifies it'
      );
    } finally {
      await app.close();
    }
  });

  it('verifies a kid-less EdDSA ID token with the key kidlessKeyIds names only', async () => {
    const realms = await createRealms();
    const legacy = await signWithPem(realms.realmAKey, {
      iss: ISSUER_A,
      typ: 'JWT',
      aud: 'client-1',
    });
    const app = await buildTestApp(realms);
    try {
      await expect(
        app.jwtUtils.verifyIdTokenHint(realms.a, legacy)
      ).resolves.toMatchObject({
        sub: 'user-1',
        expired: false,
      });
    } finally {
      await app.close();
    }
    const strict = await buildTestApp(realms, { kidlessKeyIds: [] });
    try {
      await refused(strict.jwtUtils.verifyIdTokenHint(realms.a, legacy));
    } finally {
      await strict.close();
    }
  });

  it('refuses alg none, HS256 and ES256 before any key is tried', async () => {
    const realms = await createRealms();
    const app = await buildTestApp(realms);
    try {
      const encode = (value: unknown) =>
        Buffer.from(JSON.stringify(value)).toString('base64url');
      const claims = encode({ iss: ISSUER_A, sub: 'user-1', aud: 'client-1' });
      const kid = await activeKid(realms, realms.a, 'EdDSA');
      for (const alg of ['none', 'HS256', 'ES256', 'ML-DSA-65']) {
        const token = `${encode({ alg, typ: 'JWT', kid })}.${claims}.c2ln`;
        await refused(
          app.jwtUtils.verifyIdTokenHint(realms.a, token),
          'an ID token is signed with RS256, EdDSA or ES384'
        );
      }
      await refused(app.jwtUtils.verifyIdTokenHint(realms.a, 'not-a-jwt'));
    } finally {
      await app.close();
    }
  });

  it('refuses an access token, an ID-JAG, a logout token and a typ-less token, expired or not', async () => {
    const realms = await createRealms();
    const app = await buildTestApp(realms);
    try {
      // Realm A's own key signs them all, under its kid and issuer: only `typ` differs.
      const kid = await activeKid(realms, realms.a, 'EdDSA');
      for (const exp of [undefined, Math.floor(Date.now() / 1000) - 1800]) {
        for (const typ of [
          'at+jwt',
          'oauth-id-jag+jwt',
          'logout+jwt',
          undefined,
        ]) {
          const token = await signWithPem(realms.realmAKey, {
            iss: ISSUER_A,
            kid,
            aud: 'client-1',
            ...(typ === undefined ? {} : { typ }),
            ...(exp === undefined ? {} : { exp }),
          });
          await refused(
            app.jwtUtils.verifyIdTokenHint(realms.a, token),
            'not an ID token'
          );
        }
        // The control: the same token typed `JWT` passes.
        const idToken = await signWithPem(realms.realmAKey, {
          iss: ISSUER_A,
          kid,
          aud: 'client-1',
          typ: 'JWT',
          ...(exp === undefined ? {} : { exp }),
        });
        await expect(
          app.jwtUtils.verifyIdTokenHint(realms.a, idToken)
        ).resolves.toMatchObject({
          expired: exp !== undefined,
        });
      }
      const accessToken = await app.jwtUtils.signAccessToken(realms.a, {
        sub: 'user-1',
        clientId: 'client-1',
      });
      await refused(
        app.jwtUtils.verifyIdTokenHint(realms.a, accessToken),
        'not an ID token'
      );
    } finally {
      await app.close();
    }
  });

  it('refuses malformed claims', async () => {
    const realms = await createRealms();
    const app = await buildTestApp(realms);
    try {
      for (const claims of [{ sub: '' }, { aud: [] }, { aud: 7 }, { sid: 1 }]) {
        await refused(
          app.jwtUtils.verifyIdTokenHint(
            realms.a,
            await signed(realms, realms.a, { claims })
          ),
          'malformed claims'
        );
      }
    } finally {
      await app.close();
    }
  });
});

describe('the kid denylist of emergency key retirement (ADR-019 Decision 9, #551)', () => {
  /** A copy of the denylist the test drives: the `realm kid` pairs it denies, and whether it is current. */
  function denylist() {
    const denied = new Set<string>();
    const state = { current: true };
    return {
      denied,
      state,
      check: {
        isDenied: (realmId: string, kid: string) =>
          denied.has(`${realmId} ${kid}`),
        isCurrent: () => state.current,
      },
    };
  }

  async function invalid(
    promise: Promise<unknown>,
    message: string
  ): Promise<void> {
    const error = await promise.then(
      () => undefined,
      (caught: unknown) => caught
    );
    expect(error).toBeInstanceOf(JWTInvalidError);
    expect((error as Error).message).toContain(message);
  }

  it('refuses an access token of a denied key after its signature verified, everywhere it is checked', async () => {
    const realms = await createRealms();
    const list = denylist();
    const app = await buildTestApp(realms, { keyDenylist: list.check });
    try {
      const token = await app.jwtUtils.signAccessToken(realms.a, {
        sub: 'user-1',
        clientId: 'client-1',
      });
      await expect(
        app.jwtUtils.verifyAccessToken(realms.a, token)
      ).resolves.toMatchObject({
        sub: 'user-1',
      });
      const kid = String(header(token)['kid']);
      list.denied.add(`${realms.a.id} ${kid}`);

      await invalid(
        app.jwtUtils.verifyAccessToken(realms.a, token),
        'was retired'
      );
      const response = await app.inject({
        method: 'GET',
        url: '/protected',
        headers: { authorization: `Bearer ${token}` },
      });
      expect(response.statusCode).toBe(401);
      expect(response.json()).toMatchObject({ code: 'INVALID_ACCESS_TOKEN' });
      // The same kid in another realm is another key.
      const other = await app.jwtUtils.signAccessToken(realms.b, {
        sub: 'user-2',
        clientId: 'c',
      });
      list.denied.add(`${realms.b.id} ${kid}`);
      await expect(
        app.jwtUtils.verifyAccessToken(realms.b, other)
      ).resolves.toMatchObject({
        sub: 'user-2',
      });
    } finally {
      await app.close();
    }
  });

  it("checks the key that verified a token without a kid: the imported key's", async () => {
    const realms = await createRealms();
    const list = denylist();
    const app = await buildTestApp(realms, { keyDenylist: list.check });
    try {
      const token = await signWithPem(realms.realmAKey, { iss: ISSUER_A });
      await expect(
        app.jwtUtils.verifyAccessToken(realms.a, token)
      ).resolves.toMatchObject({
        sub: 'user-1',
      });
      list.denied.add(`${realms.a.id} ${String(realms.realmAKeyKid)}`);
      await invalid(
        app.jwtUtils.verifyAccessToken(realms.a, token),
        'was retired'
      );
    } finally {
      await app.close();
    }
  });

  it('refuses every token while the copy is not current: it fails closed', async () => {
    const realms = await createRealms();
    const list = denylist();
    const app = await buildTestApp(realms, { keyDenylist: list.check });
    try {
      const token = await app.jwtUtils.signAccessToken(realms.a, {
        sub: 'user-1',
        clientId: 'client-1',
      });
      list.state.current = false;
      await invalid(
        app.jwtUtils.verifyAccessToken(realms.a, token),
        'cannot be checked'
      );
      const response = await app.inject({
        method: 'GET',
        url: '/protected',
        headers: { authorization: `Bearer ${token}` },
      });
      expect(response.statusCode).toBe(401);
      // Told apart from a token that is not valid, for a caller that must not
      // answer that the token is dead.
      await expect(
        app.jwtUtils.verifyAccessToken(realms.a, token)
      ).rejects.toBeInstanceOf(JWTKeyUncheckedError);
      list.state.current = true;
      await expect(
        app.jwtUtils.verifyAccessToken(realms.a, token)
      ).resolves.toBeDefined();
    } finally {
      await app.close();
    }
  });

  it('refuses an ID token hint of a denied key, expired or not', async () => {
    const realms = await createRealms();
    const list = denylist();
    const app = await buildTestApp(realms, { keyDenylist: list.check });
    try {
      const idToken = await app.jwtUtils.signIdToken(realms.a, {
        sub: 'user-1',
        audience: 'client-1',
        sid: 'session-1',
      });
      await expect(
        app.jwtUtils.verifyIdTokenHint(realms.a, idToken)
      ).resolves.toMatchObject({
        sub: 'user-1',
      });
      list.denied.add(`${realms.a.id} ${String(header(idToken)['kid'])}`);
      await invalid(
        app.jwtUtils.verifyIdTokenHint(realms.a, idToken),
        'was retired'
      );
    } finally {
      await app.close();
    }
  });

  it('refuses a hybrid access token whose Ed25519 key is denied', async () => {
    const realms = await createRealms({ hybridSigning: true });
    const list = denylist();
    const app = await buildTestApp(realms, {
      hybridSigningEnabled: true,
      enabledSignatureAlgorithms: PQC_ENABLED,
      keyDenylist: list.check,
    });
    try {
      const hybrid = await app.jwtUtils.signHybridAccessToken(realms.a, {
        sub: 'user-1',
        clientId: 'client-1',
      });
      await expect(
        app.jwtUtils.verifyHybridAccessToken(realms.a, hybrid, {
          requirePqc: true,
        })
      ).resolves.toMatchObject({ sub: 'user-1' });
      list.denied.add(`${realms.a.id} ${String(header(hybrid.token)['kid'])}`);
      await invalid(
        app.jwtUtils.verifyHybridAccessToken(realms.a, hybrid, {
          requirePqc: true,
        }),
        'was retired'
      );
    } finally {
      await app.close();
    }
  });

  it('refuses an expired token as expired only once its key passed the denylist, so a logout never reads a denied key as expired', async () => {
    const realms = await createRealms();
    const list = denylist();
    const app = await buildTestApp(realms, { keyDenylist: list.check });
    try {
      const token = await signWithPem(realms.realmAKey, {
        iss: ISSUER_A,
        exp: Math.floor(Date.now() / 1000) - 60,
      });
      await expect(
        app.jwtUtils.verifyAccessToken(realms.a, token)
      ).rejects.toBeInstanceOf(JWTExpiredError);
      list.state.current = false;
      await invalid(
        app.jwtUtils.verifyAccessToken(realms.a, token),
        'cannot be checked'
      );
      list.state.current = true;
      list.denied.add(`${realms.a.id} ${String(realms.realmAKeyKid)}`);
      await invalid(
        app.jwtUtils.verifyAccessToken(realms.a, token),
        'was retired'
      );
    } finally {
      await app.close();
    }
  });
});

describe('a realm that signs with ES384 (#1245)', () => {
  /** Realm A signs with P-384 keys, realm B with Ed25519 ones. */
  async function es384Realms(
    options: { hybridSigning?: boolean } = {}
  ): Promise<TestRealms> {
    const signer = createTestSigner({
      hybridSigning: options.hybridSigning === true,
    });
    const a = {
      id: await signer.addRealm({ issuer: ISSUER_A, es384: true }),
      issuer: ISSUER_A,
    };
    const b = {
      id: await signer.addRealm({ issuer: ISSUER_B }),
      issuer: ISSUER_B,
    };
    return { signer, a, b, realmAKey: '' };
  }

  function callProtected(
    app: FastifyInstance,
    token: string,
    realm: 'a' | 'b' = 'a'
  ) {
    return app.inject({
      method: 'GET',
      url: '/protected',
      headers: {
        authorization: `Bearer ${token}`,
        ...(realm === 'b' ? { 'x-test-realm': 'b' } : {}),
      },
    });
  }

  it('signs and verifies access tokens with ES384, beside a realm that keeps EdDSA', async () => {
    const realms = await es384Realms();
    const app = await buildTestApp(realms);
    try {
      const token = await app.jwtUtils.signAccessToken(realms.a, {
        sub: 'user-1',
        clientId: 'client-1',
      });
      expect(header(token)).toMatchObject({
        alg: 'ES384',
        kid: await activeKid(realms, realms.a, 'ES384'),
        typ: 'at+jwt',
      });
      await expect(
        app.jwtUtils.verifyAccessToken(realms.a, token)
      ).resolves.toMatchObject({
        sub: 'user-1',
      });
      await expect(
        app.jwtUtils.verifyOwnAccessToken(realms.a, token)
      ).resolves.toMatchObject({
        sub: 'user-1',
      });
      const response = await callProtected(app, token);
      expect(response.statusCode, response.body).toBe(200);

      const edToken = await app.jwtUtils.signAccessToken(realms.b, {
        sub: 'user-2',
        clientId: 'client-1',
      });
      expect(header(edToken)['alg']).toBe('EdDSA');
      expect((await callProtected(app, edToken, 'b')).statusCode).toBe(200);
      // Each realm's token verifies only with its own keys.
      expect((await callProtected(app, token, 'b')).statusCode).toBe(401);
    } finally {
      await app.close();
    }
  });

  it('publishes the P-384 key and stock JOSE verifies the token with it', async () => {
    const realms = await es384Realms();
    const app = await buildTestApp(realms);
    try {
      const token = await app.jwtUtils.signAccessToken(realms.a, {
        sub: 'user-1',
        clientId: 'client-1',
      });
      const jwks = await app.jwtUtils.getJwks(realms.a);
      const jwk = jwks.keys.find((key) => key.kid === header(token)['kid']);
      expect(jwk).toMatchObject({
        kty: 'EC',
        crv: 'P-384',
        alg: 'ES384',
        use: 'sig',
      });
      expect(jwk).not.toHaveProperty('d');
      const verified = await jwtVerify(
        token,
        createLocalJWKSet(jwks as JSONWebKeySet),
        {
          issuer: ISSUER_A,
          algorithms: ['ES384'],
        }
      );
      expect(verified.payload['sub']).toBe('user-1');
    } finally {
      await app.close();
    }
  });

  it("refuses an EdDSA token that names the realm's P-384 key", async () => {
    const realms = await es384Realms();
    const app = await buildTestApp(realms);
    try {
      const kid = await activeKid(realms, realms.a, 'ES384');
      const forged = await signWithPem(ed25519Pem(), {
        iss: ISSUER_A,
        kid,
        typ: 'at+jwt',
      });
      await expect(
        app.jwtUtils.verifyAccessToken(realms.a, forged)
      ).rejects.toThrow('no key of this realm verifies it');
      expect((await callProtected(app, forged)).statusCode).toBe(401);
    } finally {
      await app.close();
    }
  });

  it('signs ID tokens with ES384 and verifies them as hints', async () => {
    const realms = await es384Realms();
    const app = await buildTestApp(realms);
    try {
      const idToken = await app.jwtUtils.signIdToken(realms.a, {
        sub: 'user-1',
        audience: 'client-1',
        sid: 'session-1',
      });
      expect(header(idToken)).toMatchObject({ alg: 'ES384', typ: 'JWT' });
      await expect(
        app.jwtUtils.verifyIdTokenHint(realms.a, idToken)
      ).resolves.toMatchObject({
        expired: false,
      });
    } finally {
      await app.close();
    }
  });

  it('advertises the classical algorithms the realm has a key for, its active one first', async () => {
    const realms = await es384Realms();
    const { signer } = realms.signer;
    const app = await buildTestApp(realms);
    // Realm A as it is after a move to P-384 (#1195): an Ed25519 key it
    // replaced still verifies in its retention window.
    const moved = await buildTestApp(realms, {
      signer: {
        ...signer,
        async getVerificationKeys(caller, realmId, purpose) {
          const keys = await signer.getVerificationKeys(
            caller,
            realmId,
            purpose
          );
          if (realmId !== realms.a.id) return keys;
          const replaced = await signer.getVerificationKeys(
            caller,
            realms.b.id,
            purpose
          );
          return [
            ...keys,
            ...replaced.map((key) => ({ ...key, status: 'retired' as const })),
          ];
        },
      },
    });
    try {
      // No key, no algorithm: a realm advertises ES384 only once it holds a
      // P-384 key, and an Ed25519 realm's document does not change.
      expect(
        await app.jwtUtils.getIdTokenSigningAlgValuesSupported(realms.a)
      ).toEqual(['ES384']);
      expect(
        await app.jwtUtils.getIdTokenSigningAlgValuesSupported(realms.b)
      ).toEqual(['EdDSA']);
      expect(
        await moved.jwtUtils.getIdTokenSigningAlgValuesSupported(realms.a)
      ).toEqual(['ES384', 'EdDSA']);
    } finally {
      await app.close();
      await moved.close();
    }
  });

  it.each(['ML-DSA-65', 'ML-DSA-87'] as const)(
    'checks both halves of an ES384 hybrid token with %s at its own check',
    async (pqcAlg) => {
      const signer = createTestSigner({ hybridSigning: true });
      const realms: TestRealms = {
        signer,
        a: {
          id: await signer.addRealm({
            issuer: ISSUER_A,
            es384: true,
            hybridCompanion: pqcAlg,
          }),
          issuer: ISSUER_A,
        },
        b: {
          id: await signer.addRealm({ issuer: ISSUER_B }),
          issuer: ISSUER_B,
        },
        realmAKey: '',
      };
      const entries = new Map<string, StoredPqcSignature>();
      const app = await buildTestApp(realms, {
        hybridSigningEnabled: true,
        enabledSignatureAlgorithms: PQC_ENABLED,
        pqcSignatureLookup: async ({ digest }) => entries.get(digest),
      });
      try {
        const hybrid = await app.jwtUtils.signHybridAccessToken(realms.a, {
          sub: 'user-1',
          clientId: 'client-1',
        });
        expect(header(hybrid.token)).toMatchObject({
          alg: 'ES384',
          pqc_alg: pqcAlg,
        });
        expect(hybrid.pqcAlg).toBe(pqcAlg);
        await expect(
          app.jwtUtils.verifyHybridAccessToken(realms.a, hybrid, {
            requirePqc: true,
          })
        ).resolves.toMatchObject({ sub: 'user-1' });

        // Nothing stored: the ES384 half alone is never enough here.
        await expect(
          app.jwtUtils.verifyOwnAccessToken(realms.a, hybrid.token)
        ).rejects.toThrow();
        entries.set(jwsSigningInputDigest(hybrid.token), {
          pqcSignature: hybrid.pqcSignature,
          pqcAlg: hybrid.pqcAlg,
        });
        await expect(
          app.jwtUtils.verifyOwnAccessToken(realms.a, hybrid.token)
        ).resolves.toMatchObject({ sub: 'user-1' });
        // A stored signature that is not this token's is refused.
        const other = await app.jwtUtils.signHybridAccessToken(realms.a, {
          sub: 'user-1',
          clientId: 'client-1',
        });
        entries.set(jwsSigningInputDigest(other.token), {
          pqcSignature: hybrid.pqcSignature,
          pqcAlg: hybrid.pqcAlg,
        });
        await expect(
          app.jwtUtils.verifyOwnAccessToken(realms.a, other.token)
        ).rejects.toThrow(JWTInvalidError);
      } finally {
        await app.close();
      }
    }
  );
});

describe('plain ML-DSA tokens (#1241)', () => {
  /** SIGNING_ALGORITHM_MODE=ed25519+ml-dsa-65: every ML-DSA set is enabled. */
  const ML_DSA_ENABLED: readonly SignatureAlgorithm[] = [
    'EdDSA',
    'ML-DSA-65',
    'ML-DSA-87',
    'ML-DSA-44',
    'ES384',
  ];

  async function mlDsaKid(
    realms: TestRealms,
    realm: TokenRealm,
    algorithm: string
  ) {
    const keys = await realms.signer.signer.getVerificationKeys(
      'local',
      realm.id,
      'ml_dsa_token_signing'
    );
    const key = keys.find((candidate) => candidate.algorithm === algorithm);
    if (key === undefined) throw new Error(`no ${algorithm} key`);
    return key.kid;
  }

  it("signs a client's ML-DSA-65 ID token that OpenSSL verifies against the realm JWKS", async () => {
    const realms = await createRealms({ mlDsaTokenKeys: ['ML-DSA-65'] });
    const app = await buildTestApp(realms, {
      enabledSignatureAlgorithms: ML_DSA_ENABLED,
    });
    try {
      const idToken = await app.jwtUtils.signIdToken(
        realms.a,
        { sub: 'user-1', audience: 'client-1', nonce: 'n-1' },
        { algorithm: 'ML-DSA-65' }
      );
      const kid = await mlDsaKid(realms, realms.a, 'ML-DSA-65');
      expect(header(idToken)).toEqual({ alg: 'ML-DSA-65', kid, typ: 'JWT' });
      expect(payload(idToken)).toMatchObject({
        iss: ISSUER_A,
        aud: 'client-1',
        nonce: 'n-1',
      });

      const jwks = await app.jwtUtils.getJwks(realms.a);
      const jwk = jwks.keys.find((candidate) => candidate.kid === kid);
      expect(jwk).toMatchObject({ kty: 'AKP', alg: 'ML-DSA-65', use: 'sig' });
      const [encodedHeader, encodedPayload, signature] = idToken.split('.');
      assert.isDefined(signature);
      const publicKey = createPublicKey({
        key: {
          kty: 'AKP',
          alg: 'ML-DSA-65',
          pub: jwk?.['pub'],
        } as webcrypto.JsonWebKey,
        format: 'jwk',
      });
      expect(
        nodeVerify(
          null,
          Buffer.from(`${encodedHeader}.${encodedPayload}`),
          publicKey,
          Buffer.from(signature, 'base64url')
        )
      ).toBe(true);

      // The end-session endpoint takes it back as an id_token_hint.
      const hint = await app.jwtUtils.verifyIdTokenHint(realms.a, idToken);
      expect(hint).toMatchObject({
        sub: 'user-1',
        aud: ['client-1'],
        expired: false,
      });
    } finally {
      await app.close();
    }
  });

  it('signs the realm ID token, header unchanged, for a client that names no algorithm', async () => {
    const realms = await createRealms({ mlDsaTokenKeys: ['ML-DSA-65'] });
    const app = await buildTestApp(realms, {
      enabledSignatureAlgorithms: ML_DSA_ENABLED,
    });
    try {
      const idToken = await app.jwtUtils.signIdToken(realms.a, {
        sub: 'user-1',
        audience: 'client-1',
      });
      expect(header(idToken)).toEqual({
        alg: 'EdDSA',
        kid: await activeKid(realms, realms.a, 'EdDSA'),
        typ: 'JWT',
      });
    } finally {
      await app.close();
    }
  });

  it('refuses an algorithm the realm holds no key of, never signing with another', async () => {
    const realms = await createRealms({ mlDsaTokenKeys: ['ML-DSA-65'] });
    const app = await buildTestApp(realms, {
      enabledSignatureAlgorithms: ML_DSA_ENABLED,
    });
    try {
      for (const algorithm of ['ES384', 'RS256', 'ML-DSA-87'] as const) {
        await expect(
          app.jwtUtils.signIdToken(
            realms.a,
            { sub: 'user-1', audience: 'client-1' },
            { algorithm }
          )
        ).rejects.toThrow();
      }
    } finally {
      await app.close();
    }
  });

  it('lists the ML-DSA sets the realm signs ID tokens with, after its classical ones', async () => {
    const realms = await createRealms({
      mlDsaTokenKeys: ['ML-DSA-87', 'ML-DSA-44'],
    });
    const app = await buildTestApp(realms, {
      enabledSignatureAlgorithms: ML_DSA_ENABLED,
    });
    const without = await buildTestApp(realms, {
      enabledSignatureAlgorithms: ['EdDSA'],
    });
    try {
      expect(
        await app.jwtUtils.getIdTokenSigningAlgValuesSupported(realms.a)
      ).toEqual(['EdDSA', 'ML-DSA-44', 'ML-DSA-87']);
      expect(await app.jwtUtils.getIdTokenSigningAlgorithms(realms.a)).toEqual([
        'EdDSA',
        'ML-DSA-44',
        'ML-DSA-87',
      ]);
      // A realm with no such key lists what it did before.
      expect(
        await app.jwtUtils.getIdTokenSigningAlgValuesSupported(realms.b)
      ).toEqual(['EdDSA']);
      // An operator mode that enables no ML-DSA lists none.
      expect(
        await without.jwtUtils.getIdTokenSigningAlgValuesSupported(realms.a)
      ).toEqual(['EdDSA']);
    } finally {
      await app.close();
      await without.close();
    }
  });

  it("verifies a resource's ML-DSA-87 access token as one of its own, with no stored signature, hybrid signing on", async () => {
    const realms = await createRealms({
      hybridSigning: true,
      mlDsaTokenKeys: ['ML-DSA-87'],
    });
    const lookup = vi.fn(async () => undefined);
    const app = await buildTestApp(realms, {
      hybridSigningEnabled: true,
      enabledSignatureAlgorithms: ML_DSA_ENABLED,
      pqcSignatureLookup: lookup,
      audiencesTakeAlgorithm: async () => true,
    });
    try {
      const token = await app.jwtUtils.signAccessToken(
        realms.a,
        { sub: 'user-1', clientId: 'client-1', aud: 'https://rs.example' },
        { algorithm: 'ML-DSA-87' }
      );
      expect(header(token)).toEqual({
        alg: 'ML-DSA-87',
        kid: await mlDsaKid(realms, realms.a, 'ML-DSA-87'),
        typ: 'at+jwt',
      });
      const claims = await app.jwtUtils.verifyOwnAccessToken(realms.a, token);
      expect(claims).toMatchObject({
        sub: 'user-1',
        clientId: 'client-1',
        iss: ISSUER_A,
      });
      expect(lookup).not.toHaveBeenCalled();
      // Never as the classical half of a hybrid token.
      await expect(
        app.jwtUtils.verifyHybridAccessToken(
          realms.a,
          { token, pqcSignature: 'AAAA', pqcAlg: 'ML-DSA-87' },
          { requirePqc: true }
        )
      ).rejects.toThrow(JWTInvalidError);
      // Not in another realm, and not where the operator enables no ML-DSA.
      await expect(
        app.jwtUtils.verifyOwnAccessToken(realms.b, token)
      ).rejects.toThrow(JWTInvalidError);
    } finally {
      await app.close();
    }
    const classicalOnly = await buildTestApp(
      await createRealms({ mlDsaTokenKeys: ['ML-DSA-87'] }),
      {
        enabledSignatureAlgorithms: ['EdDSA'],
        audiencesTakeAlgorithm: async () => true,
      }
    );
    try {
      const signing = await createRealms({ mlDsaTokenKeys: ['ML-DSA-87'] });
      const signingApp = await buildTestApp(signing, {
        enabledSignatureAlgorithms: ML_DSA_ENABLED,
      });
      const token = await signingApp.jwtUtils.signAccessToken(
        signing.a,
        { sub: 'user-1', clientId: 'client-1' },
        { algorithm: 'ML-DSA-87' }
      );
      await signingApp.close();
      await expect(
        classicalOnly.jwtUtils.verifyAccessToken(signing.a, token)
      ).rejects.toThrow(JWTInvalidError);
    } finally {
      await classicalOnly.close();
    }
  });

  /**
   * A plain ML-DSA access token rests on one key, so the plugin takes it only
   * where the host app says that its audiences asked for one (#1850).
   */
  describe('an access token, only for audiences that asked for it (#1850)', () => {
    const RESOURCE = 'https://rs.example';
    type AudienceCheck = NonNullable<
      JwtPluginOptions['audiencesTakeAlgorithm']
    >;

    /** Realm A with an ML-DSA-65 key, hybrid signing on unless told otherwise. */
    async function appWith(
      check: AudienceCheck | undefined,
      options: { readonly hybridSigning?: boolean } = {}
    ) {
      const hybridSigning = options.hybridSigning ?? true;
      const realms = await createRealms({
        hybridSigning,
        mlDsaTokenKeys: ['ML-DSA-65'],
      });
      const app = await buildTestApp(realms, {
        hybridSigningEnabled: hybridSigning,
        enabledSignatureAlgorithms: ML_DSA_ENABLED,
        ...(check === undefined ? {} : { audiencesTakeAlgorithm: check }),
      });
      const sign = (
        claims: { aud?: string | string[]; expiresInOverride?: number } = {
          aud: RESOURCE,
        }
      ) =>
        app.jwtUtils.signAccessToken(
          realms.a,
          { sub: 'user-1', clientId: 'client-1', ...claims },
          { algorithm: 'ML-DSA-65' }
        );
      const protectedStatus = async (token: string) =>
        (
          await app.inject({
            method: 'GET',
            url: '/protected',
            headers: { authorization: `Bearer ${token}` },
          })
        ).statusCode;
      return { app, realms, sign, protectedStatus };
    }

    it.each([true, false])(
      'verifies none with no check given to the plugin (hybrid signing %s)',
      async (hybridSigning) => {
        const { app, realms, sign, protectedStatus } = await appWith(
          undefined,
          { hybridSigning }
        );
        try {
          const token = await sign();
          await expect(
            app.jwtUtils.verifyAccessToken(realms.a, token)
          ).rejects.toThrow(JWTInvalidError);
          await expect(
            app.jwtUtils.verifyOwnAccessToken(realms.a, token)
          ).rejects.toThrow(JWTInvalidError);
          expect(await protectedStatus(token)).toBe(401);
        } finally {
          await app.close();
        }
      }
    );

    it('asks with the realm, every audience and the algorithm, and takes the token on true alone', async () => {
      const check = vi.fn<AudienceCheck>(async () => true);
      const { app, realms, sign, protectedStatus } = await appWith(check);
      try {
        const audiences = [RESOURCE, 'https://other.example'];
        await expect(
          app.jwtUtils.verifyOwnAccessToken(
            realms.a,
            await sign({ aud: audiences })
          )
        ).resolves.toMatchObject({ sub: 'user-1', aud: audiences });
        expect(check).toHaveBeenCalledExactlyOnceWith(
          expect.objectContaining({ id: realms.a.id }),
          audiences,
          'ML-DSA-65'
        );
        // One audience reaches it as a list too.
        const token = await sign();
        expect(await protectedStatus(token)).toBe(200);
        expect(check).toHaveBeenLastCalledWith(
          expect.objectContaining({ id: realms.a.id }),
          [RESOURCE],
          'ML-DSA-65'
        );

        for (const answer of [false, undefined, 'yes']) {
          check.mockResolvedValue(answer as boolean);
          await expect(
            app.jwtUtils.verifyAccessToken(realms.a, token)
          ).rejects.toThrow(JWTInvalidError);
          await expect(
            app.jwtUtils.verifyOwnAccessToken(realms.a, token)
          ).rejects.toThrow(JWTInvalidError);
          expect(await protectedStatus(token)).toBe(401);
        }
      } finally {
        await app.close();
      }
    });

    it('asks nothing for a token whose signature, expiry, issuer or realm does not hold', async () => {
      const check = vi.fn<AudienceCheck>(async () => true);
      const { app, realms, sign } = await appWith(check);
      try {
        const token = await sign();
        const [head, body, signature] = token.split('.') as [
          string,
          string,
          string,
        ];
        const forged = `${head}.${Buffer.from(
          JSON.stringify({ ...decodeJwt(token), sub: 'someone-else' })
        ).toString('base64url')}.${signature}`;
        const altered = `${head}.${body}.${
          signature.startsWith('A') ? 'B' : 'A'
        }${signature.slice(1)}`;
        for (const refused of [forged, altered]) {
          await expect(
            app.jwtUtils.verifyOwnAccessToken(realms.a, refused)
          ).rejects.toThrow(JWTInvalidError);
        }
        await expect(
          app.jwtUtils.verifyOwnAccessToken(realms.b, token)
        ).rejects.toThrow(JWTInvalidError);
        await expect(
          app.jwtUtils.verifyOwnAccessToken(
            { ...realms.a, issuer: ISSUER_B },
            token
          )
        ).rejects.toThrow(JWTInvalidError);
        await expect(
          app.jwtUtils.verifyOwnAccessToken(
            realms.a,
            await sign({ aud: RESOURCE, expiresInOverride: -60 })
          )
        ).rejects.toThrow(JWTExpiredError);
        expect(check).not.toHaveBeenCalled();
      } finally {
        await app.close();
      }
    });

    it('asks nothing for a hybrid or a classical token', async () => {
      const check = vi.fn<AudienceCheck>(async () => false);
      const classical = await appWith(check, { hybridSigning: false });
      const entries = new Map<string, StoredPqcSignature>();
      const realms = await createRealms({ hybridSigning: true });
      const hybrid = await buildTestApp(realms, {
        hybridSigningEnabled: true,
        enabledSignatureAlgorithms: ML_DSA_ENABLED,
        pqcSignatureLookup: async ({ digest }) => entries.get(digest),
        audiencesTakeAlgorithm: check,
      });
      try {
        const claims = { sub: 'user-1', clientId: 'client-1', aud: RESOURCE };
        const token = await classical.app.jwtUtils.signAccessToken(
          classical.realms.a,
          claims
        );
        await expect(
          classical.app.jwtUtils.verifyOwnAccessToken(classical.realms.a, token)
        ).resolves.toMatchObject({ sub: 'user-1' });
        const signed = await hybrid.jwtUtils.signHybridAccessToken(
          realms.a,
          claims
        );
        entries.set(jwsSigningInputDigest(signed.token), {
          pqcSignature: signed.pqcSignature,
          pqcAlg: signed.pqcAlg,
        });
        await expect(
          hybrid.jwtUtils.verifyOwnAccessToken(realms.a, signed.token)
        ).resolves.toMatchObject({ sub: 'user-1' });
        expect(check).not.toHaveBeenCalled();
      } finally {
        await classical.app.close();
        await hybrid.close();
      }
    });

    it('fails closed when the check cannot answer: a 503, never the token', async () => {
      const outage = new Error('connection refused');
      const check = vi.fn<AudienceCheck>(async () => {
        throw outage;
      });
      const { app, realms, sign, protectedStatus } = await appWith(check);
      try {
        const token = await sign();
        const failure = await app.jwtUtils
          .verifyOwnAccessToken(realms.a, token)
          .then(
            () => undefined,
            (error: unknown) => error
          );
        expect(failure).toBeInstanceOf(ResourceRegistrationsUnavailableError);
        expect((failure as Error).cause).toBe(outage);
        expect(await protectedStatus(token)).toBe(503);

        // One the host app raised as this error passes as it is.
        const tagged = new ResourceRegistrationsUnavailableError();
        check.mockRejectedValue(tagged);
        await expect(
          app.jwtUtils.verifyOwnAccessToken(realms.a, token)
        ).rejects.toBe(tagged);
      } finally {
        await app.close();
      }
    });

    it('leaves the ID token of a client that registered ML-DSA to its own check', async () => {
      const { app, realms } = await appWith(undefined, {
        hybridSigning: false,
      });
      try {
        const idToken = await app.jwtUtils.signIdToken(
          realms.a,
          { sub: 'user-1', audience: 'client-1' },
          { algorithm: 'ML-DSA-65' }
        );
        await expect(
          app.jwtUtils.verifyIdTokenHint(realms.a, idToken)
        ).resolves.toMatchObject({ sub: 'user-1', fullyVerified: true });
      } finally {
        await app.close();
      }
    });
  });
});

/**
 * AN ID TOKEN HINT'S POST-QUANTUM HALF (ADR-022 §5, #1235). With hybrid
 * signing on, `verifyIdTokenHint` checks the signature kept under the digest
 * of the hint's signing input as well, and says whether it verified: a hint
 * that passes the classical check alone is still accepted, as one that names
 * its client and nothing else.
 */
describe('verifyIdTokenHint — the post-quantum half (#1235)', () => {
  const ENABLED = [...PQC_ENABLED, 'SLH-DSA-SHA2-128f'] as const;

  async function hybridHintApp(
    options: {
      rs256?: boolean;
      lookup?: JwtPluginOptions['pqcSignatureLookup'];
    } = {}
  ) {
    const realms = await createRealms({
      hybridSigning: true,
      ...(options.rs256 === true ? { rs256: true } : {}),
    });
    const entries = new Map<string, StoredPqcSignature>();
    const app = await buildTestApp(realms, {
      hybridSigningEnabled: true,
      enabledSignatureAlgorithms: ENABLED,
      pqcSignatureLookup:
        options.lookup ?? (async ({ digest }) => entries.get(digest)),
    });
    return { realms, app, entries };
  }

  function keep(
    entries: Map<string, StoredPqcSignature>,
    token: string,
    signed: {
      pqcSignature: string;
      pqcAlg: string;
      pqcHbsSignature?: string;
      pqcHbsAlg?: string;
    }
  ): void {
    entries.set(jwsSigningInputDigest(token), {
      pqcSignature: signed.pqcSignature,
      pqcAlg: signed.pqcAlg,
      ...(signed.pqcHbsSignature === undefined || signed.pqcHbsAlg === undefined
        ? {}
        : {
            pqcHbsSignature: signed.pqcHbsSignature,
            pqcHbsAlg: signed.pqcHbsAlg,
          }),
    });
  }

  it.each([
    ['EdDSA', false],
    ['RS256', true],
  ] as const)(
    'a hybrid %s hint whose signature is kept is fully verified, and without it names its client only',
    async (alg, rs256) => {
      const { realms, app, entries } = await hybridHintApp({ rs256 });
      try {
        const signed = await app.jwtUtils.signHybridIdToken(realms.a, {
          sub: 'user-1',
          audience: 'client-1',
          sid: 'session-1',
        });
        expect(header(signed.token)).toMatchObject({
          alg,
          pqc_alg: signed.pqcAlg,
        });
        expect(typeof decodeJwt(signed.token).jti).toBe('string');

        // Nothing kept: the classical check passes, the hint names its client.
        await expect(
          app.jwtUtils.verifyIdTokenHint(realms.a, signed.token)
        ).resolves.toMatchObject({
          sub: 'user-1',
          aud: ['client-1'],
          sid: 'session-1',
          fullyVerified: false,
        });

        keep(entries, signed.token, signed);
        await expect(
          app.jwtUtils.verifyIdTokenHint(realms.a, signed.token)
        ).resolves.toMatchObject({ sub: 'user-1', fullyVerified: true });

        // Another token's signature, kept under this token's digest, does not verify.
        const other = await app.jwtUtils.signHybridIdToken(realms.a, {
          sub: 'user-1',
          audience: 'client-1',
        });
        keep(entries, other.token, signed);
        await expect(
          app.jwtUtils.verifyIdTokenHint(realms.a, other.token)
        ).resolves.toMatchObject({
          fullyVerified: false,
        });
      } finally {
        await app.close();
      }
    }
  );

  it('a classical hint of a key of a set, signed while hybrid signing was off or forged, names its client only', async () => {
    const { realms, app } = await hybridHintApp();
    try {
      const now = Math.floor(Date.now() / 1000);
      // What an attacker who can forge the classical signature mints: no
      // pqc_* member, which the signer of a set never leaves out.
      const classical = await realms.signer.signer.signJws('local', {
        realmId: realms.a.id,
        purpose: 'token_signing',
        typ: 'JWT',
        claims: {
          sub: 'user-1',
          aud: 'client-1',
          iat: now,
          exp: now + 900,
          jti: 'j-1',
        },
      });
      expect(header(classical)['pqc_alg']).toBeUndefined();
      await expect(
        app.jwtUtils.verifyIdTokenHint(realms.a, classical)
      ).resolves.toMatchObject({
        sub: 'user-1',
        fullyVerified: false,
      });
    } finally {
      await app.close();
    }
  });

  // #1195, as for an access token: a key that belongs to no set, as a realm's
  // is while it moves to its set, an RS256 key's included, makes no
  // signature beside its own (`pqc_algs: []`), so its hint needs none, and
  // the store is never read for it.
  it.each([
    ['EdDSA', false],
    ['RS256', true],
  ] as const)(
    'a %s hint of a key without a set is fully verified, expired or not, without reading the store',
    async (alg, rs256) => {
      const realms = await createRealms({ rs256 });
      const lookup = vi.fn<NonNullable<JwtPluginOptions['pqcSignatureLookup']>>(
        async () => undefined
      );
      const app = await buildTestApp(realms, {
        hybridSigningEnabled: true,
        enabledSignatureAlgorithms: ENABLED,
        pqcSignatureLookup: lookup,
      });
      try {
        const keys = await realms.signer.signer.getVerificationKeys(
          'local',
          realms.a.id,
          'token_signing'
        );
        expect(keys.find((key) => key.algorithm === alg)?.pairId).toBeNull();
        const now = Math.floor(Date.now() / 1000);
        for (const [iat, exp, expired] of [
          [now, now + 900, false],
          [now - 3600, now - 1800, true],
        ] as const) {
          const token = await realms.signer.signer.signJws('local', {
            realmId: realms.a.id,
            purpose: 'token_signing',
            typ: 'JWT',
            algorithm: alg,
            claims: {
              sub: 'user-1',
              aud: 'client-1',
              sid: 'session-1',
              iat,
              exp,
            },
          });
          expect(header(token)).toMatchObject({ alg });
          await expect(
            app.jwtUtils.verifyIdTokenHint(realms.a, token)
          ).resolves.toMatchObject({
            sub: 'user-1',
            sid: 'session-1',
            expired,
            fullyVerified: true,
          });
        }
        expect(lookup).not.toHaveBeenCalled();
      } finally {
        await app.close();
      }
    }
  );

  it('an expired hint of a key of a set is never fully verified, even with its signature kept', async () => {
    const { realms, app, entries } = await hybridHintApp();
    try {
      const now = Math.floor(Date.now() / 1000);
      const signed = await realms.signer.signer.signHybrid('local', {
        realmId: realms.a.id,
        typ: 'JWT',
        claims: {
          sub: 'user-1',
          aud: 'client-1',
          iat: now - 3600,
          exp: now - 1800,
          jti: 'j-2',
        },
      });
      keep(entries, signed.token, signed);
      await expect(
        app.jwtUtils.verifyIdTokenHint(realms.a, signed.token)
      ).resolves.toMatchObject({
        expired: true,
        fullyVerified: false,
      });
    } finally {
      await app.close();
    }
  });

  it('fails closed when the store cannot be read: the hint names its client only', async () => {
    const lookup = vi.fn(async () => {
      throw new Error('the store is down');
    });
    const { realms, app } = await hybridHintApp({ lookup });
    try {
      const signed = await app.jwtUtils.signHybridIdToken(realms.a, {
        sub: 'user-1',
        audience: 'client-1',
      });
      await expect(
        app.jwtUtils.verifyIdTokenHint(realms.a, signed.token)
      ).resolves.toMatchObject({
        fullyVerified: false,
      });
      expect(lookup).toHaveBeenCalled();
    } finally {
      await app.close();
    }
  });

  it('is always fully verified while hybrid signing is off', async () => {
    const realms = await createRealms();
    const app = await buildTestApp(realms);
    try {
      const idToken = await app.jwtUtils.signIdToken(realms.a, {
        sub: 'user-1',
        audience: 'client-1',
      });
      await expect(
        app.jwtUtils.verifyIdTokenHint(realms.a, idToken)
      ).resolves.toMatchObject({
        fullyVerified: true,
      });
    } finally {
      await app.close();
    }
  });
});
