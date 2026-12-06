import {
  CryptoVerificationError,
  extractJwsSigningInput,
  getSignatureBackend,
  type HybridSignedToken,
  jwsSigningInputDigest,
  PQC_ALG_ML_DSA_65,
  PQC_ALG_ML_DSA_87,
  PQC_PARALLEL_HYBRID_ID,
} from '@qauth-labs/core-crypto';
import { jwtPlugin, type TokenRealm } from '@qauth-labs/fastify-plugin-jwt';
import {
  createTestSigner,
  type TestSigner,
} from '@qauth-labs/fastify-plugin-signer/src/testing/memory-signer';
import { JWTInvalidError, PqcSignatureUnavailableError } from '@qauth-labs/shared-errors';
import type { FastifyInstance } from 'fastify';
import Fastify from 'fastify';
import { beforeEach, describe, expect, it, vi } from 'vitest';

import { REDIS_KEYS } from '../constants/redis-keys';
import {
  getPqcSignature,
  issueAccessToken,
  lookupPqcSignature,
  PQC_SIGNATURE_STORE_UNAVAILABLE_EVENT,
} from './hybrid-token';
import { readPublishedPqcSignature } from './pqc-signature-store';
import { failureData } from './user-events';

/**
 * End-to-end coverage for live hybrid issuance + PQC-aware verification
 * (ADR-005 / #275). Everything below runs the REAL crypto stack — the real
 * in-process signer over a realm's real Ed25519 and ML-DSA-65 keys (#491), the
 * real `jwtPlugin` — against an in-memory Redis double, so the assertions are
 * about actual signatures rather than mocks.
 */

const ISSUER = 'https://auth.test.example.com';
/** Operator-enabled algorithm set (SIGNING_ALGORITHM_MODE=ed25519+ml-dsa-65, #1198). */
const PQC_ENABLED = ['EdDSA', 'ML-DSA-65', 'ML-DSA-87'] as const;
const noble = getSignatureBackend('ML-DSA-65', ['ML-DSA-65']);

/** Minimal in-memory stand-in for the `fastify.redis` decorator (no TTL clock). */
function createRedisDouble() {
  const store = new Map<string, string>();
  return {
    store,
    setex: vi.fn(async (key: string, _ttl: number, value: string) => {
      store.set(key, value);
      return 'OK';
    }),
    get: vi.fn(async (key: string) => store.get(key) ?? null),
    exists: vi.fn(async (key: string) => (store.has(key) ? 1 : 0)),
  };
}

/** The key issuance keeps `token`'s signature under: its digest (ADR-022 §2, #1232). */
const digestKey = (token: string) => REDIS_KEYS.PQC_SIGNATURE(jwsSigningInputDigest(token));

/**
 * Move `token`'s entry to its `jti`, holding the signature alone, as issuance
 * kept it before #1232.
 */
function keepAsBeforeTheUpgrade(
  redis: ReturnType<typeof createRedisDouble>,
  token: string,
  jti: string
): void {
  const entry = redis.store.get(digestKey(token));
  if (entry === undefined) throw new Error('nothing kept under the digest');
  const { pqcSignature, pqcAlg } = JSON.parse(entry) as { pqcSignature: string; pqcAlg: string };
  redis.store.delete(digestKey(token));
  redis.store.set(REDIS_KEYS.PQC_SIGNATURE(jti), JSON.stringify({ pqcSignature, pqcAlg }));
}

/**
 * A server whose one realm holds the keys of `opts`: a hybrid pair when
 * `hybrid`, EdDSA with an ML-DSA-65 partner unless `companion` names
 * ML-DSA-87 (#1198), otherwise an EdDSA key alone.
 */
async function buildApp(opts: { hybrid: boolean; companion?: 'ML-DSA-65' | 'ML-DSA-87' }): Promise<{
  app: FastifyInstance;
  redis: ReturnType<typeof createRedisDouble>;
  realm: TokenRealm;
  signer: TestSigner;
}> {
  const signer = createTestSigner({ hybridSigning: opts.hybrid });
  const realm = {
    id: await signer.addRealm({
      issuer: ISSUER,
      ...(opts.companion === undefined ? {} : { hybridCompanion: opts.companion }),
    }),
    issuer: ISSUER,
  };

  const app = Fastify();
  const redis = createRedisDouble();
  app.decorate('redis', redis as never);

  await app.register(jwtPlugin, {
    signer: signer.signer,
    requestRealm: () => realm,
    accessTokenLifespan: 900,
    refreshTokenLifespan: 3600,
    ...(opts.hybrid
      ? {
          hybridSigningEnabled: true,
          enabledSignatureAlgorithms: PQC_ENABLED,
          pqcSignatureLookup: (keys) => lookupPqcSignature(app, keys),
        }
      : {}),
  });
  await app.ready();
  return { app, redis, realm, signer };
}

/** The `kid` of the realm's active `token_signing` key of `algorithm`, as the signer lists it. */
async function activeKid(
  signer: TestSigner,
  realm: TokenRealm,
  algorithm: string
): Promise<string> {
  const keys = await signer.signer.getVerificationKeys('local', realm.id, 'token_signing');
  const key = keys.find(
    (candidate) => candidate.algorithm === algorithm && candidate.status === 'active'
  );
  if (key === undefined) throw new Error(`no active ${algorithm} key`);
  return key.kid;
}

const PAYLOAD = { sub: 'user-1', clientId: 'client-1', scope: 'read' };

describe('#275 — live hybrid issuance', () => {
  it('classical deployment: issues a plain token and stores no PQC material', async () => {
    const { app, redis, realm } = await buildApp({ hybrid: false });
    const token = await issueAccessToken(app, realm, PAYLOAD);

    expect(app.jwtUtils.isHybridSigningEnabled()).toBe(false);
    expect(token.split('.')).toHaveLength(3);
    expect(redis.setex).not.toHaveBeenCalled();

    // The classical verify path is untouched.
    const claims = await app.jwtUtils.verifyAccessToken(realm, token);
    expect(claims.sub).toBe('user-1');
    expect(claims.iss).toBe(ISSUER);
    await app.close();
  });

  it('refuses to issue a hybrid token whose PQC signature cannot be stored (#248 F1)', async () => {
    // storePqcSignature must FAIL CLOSED, not return quietly. After F1 made a
    // signed `pqc_alg` binding, a hybrid token with no retrievable signature is
    // not degraded — it is unverifiable at every PQC-aware verifier. Returning
    // it would be exactly the silent downgrade this module prevents.
    const { app, realm } = await buildApp({ hybrid: true });
    // A token carrying no jti has nothing to key the store entry on.
    app.jwtUtils.decodeTokenUnsafe = () =>
      ({ jti: undefined, exp: undefined }) as ReturnType<
        FastifyInstance['jwtUtils']['decodeTokenUnsafe']
      >;

    await expect(issueAccessToken(app, realm, PAYLOAD)).rejects.toThrow(/no jti/);
    await app.close();
  });

  it('refuses to issue a hybrid token that is already expired', async () => {
    const { app, realm } = await buildApp({ hybrid: true });
    app.jwtUtils.decodeTokenUnsafe = () =>
      ({
        jti: 'jti-expired',
        exp: Math.floor(Date.now() / 1000) - 60,
      }) as ReturnType<FastifyInstance['jwtUtils']['decodeTokenUnsafe']>;

    await expect(issueAccessToken(app, realm, PAYLOAD)).rejects.toThrow(/already expired/);
    await app.close();
  });

  it('hybrid deployment: the BEARER stays a small classical JWS (reference delivery, #247)', async () => {
    const { app, realm } = await buildApp({ hybrid: true });
    const token = await issueAccessToken(app, realm, PAYLOAD);

    expect(app.jwtUtils.isHybridSigningEnabled()).toBe(true);
    expect(token.split('.')).toHaveLength(3);
    // The ~4.4 KB PQC signature is NOT inlined; the bearer stays budget-safe.
    expect(token.length).toBeLessThan(1500);
    // And it still verifies with zero PQC awareness (AC#2 compatibility).
    const claims = await app.jwtUtils.verifyAccessToken(realm, token);
    expect(claims.sub).toBe('user-1');
    await app.close();
  });

  it('hybrid deployment: stamps the SIGNED pqc_ver / pqc_alg / pqc_kid protected header', async () => {
    const { app, realm, signer } = await buildApp({ hybrid: true });
    const token = await issueAccessToken(app, realm, PAYLOAD);

    const header = JSON.parse(
      Buffer.from(token.split('.')[0], 'base64url').toString('utf-8')
    ) as Record<string, unknown>;
    expect(header['alg']).toBe('EdDSA');
    // Both keys are the realm's own hybrid pair (#491).
    expect(header['kid']).toBe(await activeKid(signer, realm, 'EdDSA'));
    // The carrier's versioned identifier (#740, ADR-018 §5).
    expect(header['pqc_ver']).toBe(PQC_PARALLEL_HYBRID_ID);
    expect(header['pqc_alg']).toBe(PQC_ALG_ML_DSA_65);
    expect(header['pqc_kid']).toBe(await activeKid(signer, realm, 'ML-DSA-65'));
    // Non-critical, so stock verifiers keep working.
    expect(header['crit']).toBeUndefined();
    await app.close();
  });

  it('the stored PQC signature verifies over the token JWS signing-input', async () => {
    const { app, realm, signer } = await buildApp({ hybrid: true });
    const token = await issueAccessToken(app, realm, PAYLOAD);
    const jti = app.jwtUtils.decodeTokenUnsafe(token).jti;

    const stored = await getPqcSignature(app, token, jti);
    expect(stored?.pqcAlg).toBe(PQC_ALG_ML_DSA_65);

    // Verify with the ML-DSA public key the server publishes in the realm's
    // JWKS — i.e. exactly the material an external verifier can actually
    // obtain.
    const jwks = await app.jwtUtils.getJwks(realm);
    const akp = jwks.keys.find((k) => (k as { kty?: string }).kty === 'AKP');
    expect(akp).toBeDefined();
    expect((akp as unknown as { kid?: string }).kid).toBe(
      await activeKid(signer, realm, 'ML-DSA-65')
    );

    const mlDsaPublic = noble.importKey((akp as unknown as { pub: string }).pub, 'public');
    expect(() =>
      noble.verify(
        mlDsaPublic,
        extractJwsSigningInput(token),
        new Uint8Array(Buffer.from(stored?.pqcSignature ?? '', 'base64url'))
      )
    ).not.toThrow();
    await app.close();
  });

  it('keeps the entry under the digest of the signing input, never the jti, for the token lifetime (#1232)', async () => {
    const { app, redis, realm } = await buildApp({ hybrid: true });
    const token = await issueAccessToken(app, realm, PAYLOAD);
    const { jti, exp } = app.jwtUtils.decodeTokenUnsafe(token);

    expect(redis.setex).toHaveBeenCalledTimes(1);
    const [key, ttl, value] = redis.setex.mock.calls[0];
    const digest = jwsSigningInputDigest(token);
    expect(digest).toHaveLength(43);
    expect(key).toBe(`pqc-signature:${digest}`);
    expect(redis.store.has(`pqc-signature:${jti}`)).toBe(false);
    expect(ttl).toBeGreaterThan(0);
    expect(ttl).toBeLessThanOrEqual(900);
    // The realm and expiry the reference endpoint serves it under.
    expect(JSON.parse(value)).toEqual({
      pqcSignature: expect.any(String),
      pqcAlg: PQC_ALG_ML_DSA_65,
      realmId: realm.id,
      exp,
    });
    await app.close();
  });

  it('registering with hybridSigningEnabled but no ML-DSA-65 enabled fails fast', async () => {
    const signer = createTestSigner();
    const realm = { id: await signer.addRealm({ issuer: ISSUER }), issuer: ISSUER };
    const app = Fastify();
    await expect(
      app
        .register(jwtPlugin, {
          signer: signer.signer,
          requestRealm: () => realm,
          accessTokenLifespan: 900,
          refreshTokenLifespan: 3600,
          hybridSigningEnabled: true,
        })
        .ready()
    ).rejects.toThrow(/hybridSigningEnabled requires .*ML-DSA-65/);
  });
});

describe('#1198 — a realm whose pair has an ML-DSA-87 partner', () => {
  const noble87 = getSignatureBackend('ML-DSA-87', ['ML-DSA-87']);

  it('issues hybrid tokens that verify, and publishes the AKP key with alg ML-DSA-87', async () => {
    const { app, realm, signer } = await buildApp({ hybrid: true, companion: 'ML-DSA-87' });
    const token = await issueAccessToken(app, realm, PAYLOAD);

    // The signed header names the partner's parameter set and key.
    const header = JSON.parse(
      Buffer.from(token.split('.')[0], 'base64url').toString('utf-8')
    ) as Record<string, unknown>;
    expect(header['pqc_alg']).toBe(PQC_ALG_ML_DSA_87);
    expect(header['pqc_kid']).toBe(await activeKid(signer, realm, 'ML-DSA-87'));
    // The bearer is the same small Ed25519 JWS: the larger signature travels apart.
    expect(token.length).toBeLessThan(1500);

    // The server's own check reads the stored ML-DSA-87 half and accepts it.
    const claims = await app.jwtUtils.verifyOwnAccessToken(realm, token);
    expect(claims.sub).toBe('user-1');

    // The JWKS publishes the partner as AKP with alg ML-DSA-87, and no ML-DSA-65 key.
    const jwks = await app.jwtUtils.getJwks(realm);
    const akp = jwks.keys.filter((k) => (k as { kty?: string }).kty === 'AKP') as unknown as {
      kid: string;
      alg: string;
      pub: string;
    }[];
    expect(akp).toHaveLength(1);
    expect(akp[0]).toMatchObject({ alg: 'ML-DSA-87', kid: header['pqc_kid'] });
    // FIPS 204, Table 2: a 2592-byte key and a 4627-byte signature.
    expect(Buffer.from(akp[0]?.pub ?? '', 'base64url')).toHaveLength(2592);

    // A verifier that holds only the JWKS checks the stored signature with it.
    const stored = await getPqcSignature(app, token, app.jwtUtils.decodeTokenUnsafe(token).jti);
    expect(stored?.pqcAlg).toBe(PQC_ALG_ML_DSA_87);
    const signature = new Uint8Array(Buffer.from(stored?.pqcSignature ?? '', 'base64url'));
    expect(signature).toHaveLength(4627);
    expect(() =>
      noble87.verify(
        noble87.importKey(akp[0]?.pub ?? '', 'public'),
        extractJwsSigningInput(token),
        signature
      )
    ).not.toThrow();

    // And the whole token verifies as a resource server reassembles it.
    await expect(
      app.jwtUtils.verifyHybridAccessToken(
        realm,
        { token, pqcSignature: stored?.pqcSignature ?? '', pqcAlg: PQC_ALG_ML_DSA_87 },
        { requirePqc: true }
      )
    ).resolves.toMatchObject({ sub: 'user-1' });
    await app.close();
  });

  it('refuses a token whose stored half is ML-DSA-65 while its signed pqc_alg is ML-DSA-87', async () => {
    const { app, redis, realm } = await buildApp({ hybrid: true, companion: 'ML-DSA-87' });
    const token = await issueAccessToken(app, realm, PAYLOAD);
    const entry = JSON.parse(redis.store.get(digestKey(token)) ?? '{}') as Record<string, unknown>;
    redis.store.set(digestKey(token), JSON.stringify({ ...entry, pqcAlg: PQC_ALG_ML_DSA_65 }));

    await expect(app.jwtUtils.verifyOwnAccessToken(realm, token)).rejects.toBeInstanceOf(
      JWTInvalidError
    );
    await app.close();
  });
});

describe('#275 — end-to-end: issue a hybrid token, validate it via introspection', () => {
  let app: FastifyInstance;
  let realm: TokenRealm;

  beforeEach(async () => {
    ({ app, realm } = await buildApp({ hybrid: true }));
  });

  it('a resource server reassembles and fully verifies the hybrid token from introspection', async () => {
    // 1. Authorization server issues the token (what the token endpoint does).
    const token = await issueAccessToken(app, realm, PAYLOAD);
    const jti = app.jwtUtils.decodeTokenUnsafe(token).jti;

    // 2. Resource server receives ONLY the bearer, then introspects to fetch
    //    the detached PQC component (the `pqc_signature` field introspect.ts
    //    returns).
    const pqc = await getPqcSignature(app, token, jti);
    expect(pqc).toBeDefined();

    // 3. It reassembles the hybrid token and verifies BOTH components. This is
    //    the full post-quantum validation an RS performs.
    const reassembled: HybridSignedToken = {
      token,
      pqcSignature: pqc?.pqcSignature ?? '',
      pqcAlg: PQC_ALG_ML_DSA_65,
    };
    const claims = await app.jwtUtils.verifyHybridAccessToken(realm, reassembled, {
      requirePqc: true,
    });
    expect(claims.sub).toBe('user-1');
    expect(claims.scope).toBe('read');
    expect(claims.iss).toBe(ISSUER);
  });

  it('F1 e2e: a bearer whose PQC signature was withheld is REJECTED even with requirePqc=false', async () => {
    const token = await issueAccessToken(app, realm, PAYLOAD);

    // An attacker (or a lazy RS) skips introspection and presents the bearer
    // alone. The Ed25519-signed `pqc_alg` header makes that a downgrade, and it
    // must fail regardless of the caller's policy flag.
    await expect(
      app.jwtUtils.verifyHybridAccessToken(
        realm,
        { token, pqcSignature: '', pqcAlg: PQC_ALG_ML_DSA_65 },
        { requirePqc: false }
      )
    ).rejects.toThrow(CryptoVerificationError);

    // Meanwhile the CLASSICAL path still accepts it — that is the deliberate
    // AC#2 compatibility guarantee, and precisely why the PQC-aware path must
    // not be permissive.
    await expect(app.jwtUtils.verifyAccessToken(realm, token)).resolves.toBeDefined();
  });

  it('F5 e2e: a signature from a foreign ML-DSA key does not verify', async () => {
    const token = await issueAccessToken(app, realm, PAYLOAD);
    const attacker = noble.generateKeyPair({ extractable: true });
    const forged = Buffer.from(
      noble.sign(attacker.privateKey, extractJwsSigningInput(token))
    ).toString('base64url');

    await expect(
      app.jwtUtils.verifyHybridAccessToken(
        realm,
        { token, pqcSignature: forged, pqcAlg: PQC_ALG_ML_DSA_65 },
        { requirePqc: true }
      )
    ).rejects.toThrow(CryptoVerificationError);
  });

  it('a PQC signature bound to a DIFFERENT token is rejected (no replay across tokens)', async () => {
    const tokenA = await issueAccessToken(app, realm, PAYLOAD);
    const tokenB = await issueAccessToken(app, realm, { ...PAYLOAD, sub: 'user-2' });
    const pqcB = await getPqcSignature(app, tokenB, app.jwtUtils.decodeTokenUnsafe(tokenB).jti);

    await expect(
      app.jwtUtils.verifyHybridAccessToken(
        realm,
        { token: tokenA, pqcSignature: pqcB?.pqcSignature ?? '', pqcAlg: PQC_ALG_ML_DSA_65 },
        { requirePqc: true }
      )
    ).rejects.toThrow(CryptoVerificationError);
  });

  it('getPqcSignature returns undefined for a token nothing is kept for', async () => {
    const token = await issueAccessToken(app, realm, PAYLOAD);
    const { jti } = app.jwtUtils.decodeTokenUnsafe(token);
    (app.redis as unknown as ReturnType<typeof createRedisDouble>).store.delete(digestKey(token));
    await expect(getPqcSignature(app, token, jti)).resolves.toBeUndefined();
  });

  it('getPqcSignature skips the store entirely for a token with no signed pqc_alg', async () => {
    // The retrieval gate is a per-TOKEN fact (does its verified header
    // advertise PQC?), never the deployment's current issuance posture — that
    // is what keeps a HYBRID_SIGNING_ENABLED rollback graceful while still
    // costing a classical token zero store round-trips.
    const classical = await buildApp({ hybrid: false });
    const classicalToken = await issueAccessToken(classical.app, classical.realm, PAYLOAD);
    const jti = classical.app.jwtUtils.decodeTokenUnsafe(classicalToken).jti;

    await expect(getPqcSignature(classical.app, classicalToken, jti)).resolves.toBeUndefined();
    expect(classical.redis.get).not.toHaveBeenCalled();
    await classical.app.close();
  });

  it('getPqcSignature still serves a token signed before #740, whose header has no pqc_ver', async () => {
    // A token in flight across the upgrade carries pqc_alg / pqc_kid only. Its
    // stored signature must stay retrievable for the token's lifetime; whether
    // a verifier accepts the old header is the verifier's rule, not the store's.
    const { app, redis } = await buildApp({ hybrid: true });
    const encode = (value: unknown) => Buffer.from(JSON.stringify(value)).toString('base64url');
    const legacy = `${encode({ alg: 'EdDSA', pqc_alg: 'ML-DSA-65', pqc_kid: 'mldsa-1' })}.${encode({ jti: 'jti-legacy' })}.c2ln`;
    redis.store.set(
      REDIS_KEYS.PQC_SIGNATURE('jti-legacy'),
      JSON.stringify({ pqcSignature: 'c2ln', pqcAlg: PQC_ALG_ML_DSA_65 })
    );

    await expect(getPqcSignature(app, legacy, 'jti-legacy')).resolves.toEqual({
      pqcSignature: 'c2ln',
      pqcAlg: PQC_ALG_ML_DSA_65,
    });
    await app.close();
  });
});

describe('#1187 — the server checks the ML-DSA-65 half of its own tokens', () => {
  it('accepts a token issueAccessToken minted, with its stored signature verified', async () => {
    const { app, redis, realm } = await buildApp({ hybrid: true });
    const token = await issueAccessToken(app, realm, PAYLOAD);
    const jti = app.jwtUtils.decodeTokenUnsafe(token).jti;

    // Shaped as the classical check shapes them: introspection, revocation
    // and logout read `clientId`.
    await expect(app.jwtUtils.verifyOwnAccessToken(realm, token)).resolves.toMatchObject({
      sub: 'user-1',
      clientId: 'client-1',
      scope: 'read',
      jti,
    });
    // Found under the digest, so the `jti` is never read.
    expect(redis.get.mock.calls).toEqual([[digestKey(token)]]);
    await app.close();
  });

  it("refuses a token of the realm's Ed25519 key alone: no pqc_alg and nothing stored", async () => {
    const { app, realm } = await buildApp({ hybrid: true });
    // Signed without the hybrid path, as a forger of Ed25519 would mint it.
    const forged = await app.jwtUtils.signAccessToken(realm, PAYLOAD);
    await expect(app.jwtUtils.verifyAccessToken(realm, forged)).resolves.toBeDefined();
    await expect(app.jwtUtils.verifyOwnAccessToken(realm, forged)).rejects.toBeInstanceOf(
      JWTInvalidError
    );
    await app.close();
  });

  it('refuses a token whose stored entry is unreadable, as if nothing were stored', async () => {
    const { app, redis, realm } = await buildApp({ hybrid: true });
    const token = await issueAccessToken(app, realm, PAYLOAD);
    const jti = String(app.jwtUtils.decodeTokenUnsafe(token).jti);
    redis.store.set(digestKey(token), '{not json');

    await expect(
      lookupPqcSignature(app, { digest: jwsSigningInputDigest(token), jti })
    ).resolves.toBeUndefined();
    await expect(app.jwtUtils.verifyOwnAccessToken(realm, token)).rejects.toThrow(
      'no ML-DSA signature is stored'
    );
    await app.close();
  });

  it('fails closed when the store cannot be read: an error, an event, never a classical answer', async () => {
    const { app, redis, realm } = await buildApp({ hybrid: true });
    const token = await issueAccessToken(app, realm, PAYLOAD);
    const jti = String(app.jwtUtils.decodeTokenUnsafe(token).jti);
    const outage = new Error('ECONNREFUSED');
    redis.get.mockRejectedValue(outage);
    const logged = vi.spyOn(app.log, 'error');

    const failure = await lookupPqcSignature(app, {
      digest: jwsSigningInputDigest(token),
      jti,
    }).then(
      () => undefined,
      (error: unknown) => error
    );
    expect(failure).toBeInstanceOf(PqcSignatureUnavailableError);
    expect((failure as Error).cause).toBe(outage);
    // The routes' failure events name why.
    expect(failureData(failure)).toEqual({
      error: 'temporarily_unavailable',
      reason: 'pqc_signature_unavailable',
    });
    // The operator sees it in the log, under a name to alert on.
    expect(logged).toHaveBeenCalledWith(
      expect.objectContaining({ event: PQC_SIGNATURE_STORE_UNAVAILABLE_EVENT, err: outage }),
      expect.any(String)
    );

    // Through the plugin: the same error, and the token is not accepted.
    await expect(app.jwtUtils.verifyOwnAccessToken(realm, token)).rejects.toBeInstanceOf(
      PqcSignatureUnavailableError
    );
    await app.close();
  });

  it('is the classical check on a classical deployment, and reads no store', async () => {
    const { app, redis, realm } = await buildApp({ hybrid: false });
    const token = await issueAccessToken(app, realm, PAYLOAD);
    await expect(app.jwtUtils.verifyOwnAccessToken(realm, token)).resolves.toMatchObject({
      sub: 'user-1',
    });
    expect(redis.get).not.toHaveBeenCalled();
    await app.close();
  });
});

/**
 * THE UPGRADE WINDOW (#1232, ADR-022 §5): an entry written under the token's
 * `jti` before the store moved to the digest is still read by introspection
 * and the own check until it expires, one access-token lifetime.
 */
describe('#1232 — an entry kept under the jti before the upgrade', () => {
  it('is still found by introspection and the own check, and verifies', async () => {
    const { app, redis, realm } = await buildApp({ hybrid: true });
    const token = await issueAccessToken(app, realm, PAYLOAD);
    const jti = String(app.jwtUtils.decodeTokenUnsafe(token).jti);
    const kept = await getPqcSignature(app, token, jti);
    keepAsBeforeTheUpgrade(redis, token, jti);

    await expect(getPqcSignature(app, token, jti)).resolves.toEqual(kept);
    await expect(
      lookupPqcSignature(app, { digest: jwsSigningInputDigest(token), jti })
    ).resolves.toEqual(kept);
    await expect(app.jwtUtils.verifyOwnAccessToken(realm, token)).resolves.toMatchObject({
      sub: 'user-1',
    });
    // The digest first, then the `jti`.
    expect(redis.get).toHaveBeenLastCalledWith(REDIS_KEYS.PQC_SIGNATURE(jti));
    await app.close();
  });

  it('is not served by the reference endpoint, which has no jti', async () => {
    const { app, redis, realm } = await buildApp({ hybrid: true });
    const token = await issueAccessToken(app, realm, PAYLOAD);
    const jti = String(app.jwtUtils.decodeTokenUnsafe(token).jti);
    keepAsBeforeTheUpgrade(redis, token, jti);

    await expect(
      readPublishedPqcSignature(app, realm.id, jwsSigningInputDigest(token), Date.now() / 1000)
    ).resolves.toBeUndefined();
    await app.close();
  });

  it('gives way to an entry under the digest', async () => {
    const { app, redis, realm } = await buildApp({ hybrid: true });
    const token = await issueAccessToken(app, realm, PAYLOAD);
    const jti = String(app.jwtUtils.decodeTokenUnsafe(token).jti);
    redis.store.set(
      REDIS_KEYS.PQC_SIGNATURE(jti),
      JSON.stringify({ pqcSignature: 'c2ln', pqcAlg: PQC_ALG_ML_DSA_65 })
    );

    const found = await getPqcSignature(app, token, jti);
    expect(found?.pqcSignature).not.toBe('c2ln');
    await expect(app.jwtUtils.verifyOwnAccessToken(realm, token)).resolves.toBeDefined();
    await app.close();
  });

  it("refuses a token that finds another token's signature under its jti", async () => {
    const { app, redis, realm } = await buildApp({ hybrid: true });
    const lender = await issueAccessToken(app, realm, PAYLOAD);
    const borrower = await issueAccessToken(app, realm, PAYLOAD);
    const borrowerJti = String(app.jwtUtils.decodeTokenUnsafe(borrower).jti);
    keepAsBeforeTheUpgrade(redis, lender, borrowerJti);
    redis.store.delete(digestKey(borrower));

    await expect(app.jwtUtils.verifyOwnAccessToken(realm, borrower)).rejects.toThrow(
      'ML-DSA signature does not verify'
    );
    await app.close();
  });
});

/**
 * What the reference endpoint serves (ADR-022 §2, #1232): a signature kept
 * under the digest by the realm asked, until the token's `exp`.
 */
describe('#1232 — readPublishedPqcSignature', () => {
  it("serves the signature kept for the digest on its own realm's issuer, with its exp", async () => {
    const { app, realm } = await buildApp({ hybrid: true });
    const token = await issueAccessToken(app, realm, PAYLOAD);
    const { jti, exp } = app.jwtUtils.decodeTokenUnsafe(token);
    const kept = await getPqcSignature(app, token, jti);

    await expect(
      readPublishedPqcSignature(app, realm.id, jwsSigningInputDigest(token), Date.now() / 1000)
    ).resolves.toEqual({ ...kept, realmId: realm.id, exp });
    await app.close();
  });

  it("serves nothing on another realm's issuer, at or after exp, or for an unknown digest", async () => {
    const { app, realm } = await buildApp({ hybrid: true });
    const token = await issueAccessToken(app, realm, PAYLOAD);
    const { exp } = app.jwtUtils.decodeTokenUnsafe(token);
    const digest = jwsSigningInputDigest(token);
    const now = Date.now() / 1000;

    await expect(readPublishedPqcSignature(app, 'another-realm', digest, now)).resolves.toBe(
      undefined
    );
    await expect(readPublishedPqcSignature(app, realm.id, digest, Number(exp))).resolves.toBe(
      undefined
    );
    await expect(
      readPublishedPqcSignature(app, realm.id, jwsSigningInputDigest(`x${token}`), now)
    ).resolves.toBeUndefined();
    await expect(
      readPublishedPqcSignature(app, realm.id, 'A'.repeat(43), now)
    ).resolves.toBeUndefined();
    await app.close();
  });

  it('rejects when the store cannot be read', async () => {
    const { app, redis, realm } = await buildApp({ hybrid: true });
    redis.get.mockRejectedValue(new Error('ECONNREFUSED'));
    await expect(
      readPublishedPqcSignature(app, realm.id, 'A'.repeat(43), Date.now() / 1000)
    ).rejects.toThrow('ECONNREFUSED');
    await app.close();
  });
});
