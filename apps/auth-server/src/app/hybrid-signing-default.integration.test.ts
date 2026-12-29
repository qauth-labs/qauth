import { randomBytes } from 'node:crypto';

import {
  extractJwsSigningInput,
  getSignatureBackend,
  jwsSigningInputDigest,
  PQC_ALG_ML_DSA_87,
  PQC_HBS_ALG_SLH_DSA_SHA2_128F,
  PQC_HBS_HEADER_ALG_MEMBER,
  PQC_HBS_HEADER_KID_MEMBER,
  PQC_HBS_SIGNATURE_MEMBER,
  PQC_HEADER_ALG_MEMBER,
  PQC_HEADER_KID_MEMBER,
  PQC_HEADER_VERSION_MEMBER,
  PQC_PARALLEL_HYBRID_ID,
  PQC_SIGNATURE_MEMBER,
} from '@qauth-labs/core-crypto';
import {
  requireDockerOrSkip,
  truncateDomainTablesStatement,
} from '@qauth-labs/shared-testing';
import type { FastifyInstance } from 'fastify';
import { decodeProtectedHeader } from 'jose';
import {
  afterAll,
  afterEach,
  beforeAll,
  beforeEach,
  describe,
  expect,
  it,
} from 'vitest';

import {
  baseEnvironment,
  bootAuthServer,
  type BootAuthServerOptions,
  type BootedAuthServer,
  E2E_REALM_NAME,
  type E2eInfrastructure,
  generateJwtPem,
  type PemKeyPair,
  startE2eInfrastructure,
} from '../testing/e2e-harness';

/**
 * HYBRID SIGNING ON BY DEFAULT (ADR-005 and ADR-022, the 2026-12-05
 * amendments; issue #1195), through the real auth-server against a real
 * Postgres and Redis.
 *
 * - A deployment that sets no PQC setting signs ES384 hybrid access tokens
 *   with ML-DSA-87 and SLH-DSA-SHA2-128f signatures (`v1-rc.1`).
 * - A deployment upgraded from a release that signed with an Ed25519 key
 *   alone starts, publishes a new P-384, ML-DSA-87 and SLH-DSA-SHA2-128f key
 *   set ahead of the switch, signs classical tokens with the old key until
 *   the scheduled rotation switches, and hybrid tokens after it; the old
 *   key's tokens verify while the key is retained.
 * - A realm on an Ed25519 and ML-DSA-65 pair moves to the same set, once:
 *   it signs hybrid `v1-rc.0` tokens with the pair until the switch, and
 *   the pair's tokens verify on both their signatures after it.
 * - `HYBRID_SIGNING_ENABLED=false` signs classical tokens, as before.
 *
 * The switch comes once the pre-publication window (`KEY_PREPUBLISH_DAYS`,
 * 7 days) has run, and takes effect the activation delay (2 minutes) after
 * the rotation writes it. The suite does not wait for either: it moves the
 * realm's token keys' times back past the window and runs the server's own
 * scheduled rotation (`fastify.keyRotation`) with a clock one activation
 * delay behind, so the switch it writes is in effect at once. The signer
 * keeps a realm's key list for a minute, so a new server on the same
 * databases signs after the switch, as a node that starts after it does.
 *
 * Locally the suite skips when no Docker daemon is reachable; on CI it fails
 * (`requireDockerOrSkip`).
 */

const FORM = { 'content-type': 'application/x-www-form-urlencoded' };
const DAY_MS = 86_400_000;
const MACHINE_ID = 'hybrid-default-machine';
const MACHINE_SECRET = 'hybrid-default-machine-secret-of-sufficient-length';
const ACCESS_TOKEN_SIGNATURE = 'access_token_pqc_signature';
/** The JWK member that names the post-quantum algorithms of a classical key's set (#1195). */
const PQC_ALGS = 'pqc_algs';
/** The settings a deployment that chose nothing about post-quantum signing leaves unset. */
const PQC_SETTINGS = [
  'HYBRID_SIGNING_ENABLED',
  'SIGNING_ALGORITHM_MODE',
  'JWT_PRIVATE_KEY',
  'JWT_PUBLIC_KEY',
] as const;
/** The key set a realm gets, or moves to, under the default mode. */
const DEFAULT_SET = ['ES384', PQC_ALG_ML_DSA_87, PQC_HBS_ALG_SLH_DSA_SHA2_128F];

/** A `token_signing` key as the realm's key store holds it. */
interface StoredTokenKey {
  readonly kid: string;
  readonly algorithm: string;
  readonly status: string;
  readonly pair_id: string | null;
  /** `bigint`, which the driver reads as a string. */
  readonly activate_at: string | null;
}

/** A pino log line of the server. */
interface LogLine {
  readonly msg: string;
  readonly [field: string]: unknown;
}

describe('hybrid signing on by default (#1195)', () => {
  let infra: E2eInfrastructure | undefined;
  let jwt: PemKeyPair | undefined;
  let dockerUp = false;
  const booted: BootedAuthServer[] = [];

  beforeAll(async () => {
    dockerUp = await requireDockerOrSkip();
    if (!dockerUp) return;
    infra = await startE2eInfrastructure();
    jwt = await generateJwtPem();
  }, 240_000);

  afterAll(async () => {
    await infra?.teardown();
  });

  beforeEach(async (ctx) => {
    if (!dockerUp) {
      ctx.skip();
      return;
    }
    // A throwaway server only to reach the stores: every test starts with
    // none of the realm's keys, so its first boot is a first one. It holds no
    // key variable: a realm an earlier test left with a planned ES384 set
    // would refuse the harness's Ed25519 key.
    const environment = baseEnvironment(requireInfra(), requireJwt());
    delete environment['JWT_PRIVATE_KEY'];
    delete environment['JWT_PUBLIC_KEY'];
    const server = await bootAuthServer(environment);
    await server.app.dbPool.query(truncateDomainTablesStatement());
    await server.app.redis.flushdb();
    await server.close();
  }, 120_000);

  afterEach(async () => {
    await closeAll();
  });

  function requireInfra(): E2eInfrastructure {
    if (!infra) throw new Error('infrastructure not started');
    return infra;
  }

  function requireJwt(): PemKeyPair {
    if (!jwt) throw new Error('infrastructure not started');
    return jwt;
  }

  /** A deployment that sets no PQC setting and no key variable, plus `extra`. */
  function noPqcSettings(
    extra: Record<string, string> = {}
  ): Record<string, string> {
    const environment: Record<string, string> = baseEnvironment(
      requireInfra(),
      requireJwt()
    );
    for (const name of PQC_SETTINGS) delete environment[name];
    return { ...environment, ...extra };
  }

  async function boot(
    environment: Record<string, string>,
    options: BootAuthServerOptions = {}
  ): Promise<FastifyInstance> {
    const server = await bootAuthServer(environment, options);
    booted.push(server);
    return server.app;
  }

  async function closeAll(): Promise<void> {
    await Promise.all(booted.splice(0).map(async (server) => server.close()));
  }

  /** Collect the server's log lines of `level` and up. */
  function logTo(
    lines: LogLine[],
    level: BootAuthServerOptions['logLevel'] = 'warn'
  ): BootAuthServerOptions {
    return {
      logLevel: level,
      logStream: {
        write: (line: string) => lines.push(JSON.parse(line) as LogLine),
      },
    };
  }

  async function realmId(app: FastifyInstance): Promise<string> {
    const realm = await app.repositories.realms.findByName(E2E_REALM_NAME);
    if (!realm) throw new Error(`no realm ${E2E_REALM_NAME}`);
    return realm.id;
  }

  async function storedTokenKeys(
    app: FastifyInstance
  ): Promise<StoredTokenKey[]> {
    const { rows } = await app.dbPool.query<StoredTokenKey>(
      `SELECT kid, algorithm, status, pair_id, activate_at FROM realm_keys
        WHERE realm_id = $1 AND purpose = 'token_signing' ORDER BY algorithm, kid`,
      [await realmId(app)]
    );
    return rows;
  }

  function keyOf(
    keys: readonly StoredTokenKey[],
    algorithm: string,
    status: string
  ) {
    const key = keys.find(
      (row) => row.algorithm === algorithm && row.status === status
    );
    if (!key) throw new Error(`no ${status} ${algorithm} token key`);
    return key;
  }

  async function seedMachineClient(app: FastifyInstance): Promise<void> {
    await app.repositories.oauthClients.create({
      realmId: await realmId(app),
      clientId: MACHINE_ID,
      clientSecretHash: await app.passwordHasher.hashPassword(MACHINE_SECRET),
      tokenEndpointAuthMethod: 'client_secret_post',
      name: 'Hybrid default test machine',
      redirectUris: [],
      scopes: ['reports:read'],
      grantTypes: ['client_credentials'],
      enabled: true,
    });
  }

  /** The client credentials grant's token response body. */
  async function machineTokenResponse(
    app: FastifyInstance
  ): Promise<Record<string, unknown>> {
    const response = await app.inject({
      method: 'POST',
      url: '/oauth/token',
      headers: FORM,
      payload: new URLSearchParams({
        grant_type: 'client_credentials',
        client_id: MACHINE_ID,
        client_secret: MACHINE_SECRET,
        scope: 'reports:read',
      }).toString(),
    });
    expect(response.statusCode, response.body).toBe(200);
    return response.json<Record<string, unknown>>();
  }

  /** RFC 7662 introspection by the machine client, which every token here was issued to. */
  async function introspect(
    app: FastifyInstance,
    token: string
  ): Promise<Record<string, unknown>> {
    const response = await app.inject({
      method: 'POST',
      url: '/oauth/introspect',
      headers: FORM,
      payload: new URLSearchParams({
        token,
        client_id: MACHINE_ID,
        client_secret: MACHINE_SECRET,
      }).toString(),
    });
    expect(response.statusCode, response.body).toBe(200);
    return response.json<Record<string, unknown>>();
  }

  /** The realm's JWKS, by `kid`, as any verifier fetches it. */
  async function jwksByKid(
    app: FastifyInstance
  ): Promise<Map<string, Record<string, unknown>>> {
    const response = await app.inject({
      method: 'GET',
      url: '/.well-known/jwks.json',
    });
    expect(response.statusCode).toBe(200);
    const { keys } = response.json<{ keys: Record<string, unknown>[] }>();
    return new Map(keys.map((key) => [String(key['kid']), key]));
  }

  /**
   * Check that `body` hands out an ES384 hybrid access token of the default
   * set (`v1-rc.1`): its header names the set's keys, the ML-DSA-87
   * signature beside the token and the SLH-DSA-SHA2-128f signature the
   * reference endpoint serves (no body carries that one: it is too long)
   * each verify over the token with the key the JWKS publishes, and the
   * JWKS marks the ES384 key with both algorithms. Returns the token's
   * header.
   */
  async function expectDefaultHybridToken(
    app: FastifyInstance,
    body: Record<string, unknown>
  ): Promise<Record<string, unknown>> {
    const token = String(body['access_token']);
    const header = decodeProtectedHeader(token) as Record<string, unknown>;
    expect(header).toMatchObject({
      alg: 'ES384',
      [PQC_HEADER_VERSION_MEMBER]: PQC_PARALLEL_HYBRID_ID,
      [PQC_HEADER_ALG_MEMBER]: PQC_ALG_ML_DSA_87,
      [PQC_HBS_HEADER_ALG_MEMBER]: PQC_HBS_ALG_SLH_DSA_SHA2_128F,
    });
    const jwks = await jwksByKid(app);
    expect(jwks.get(String(header['kid']))).toMatchObject({
      kty: 'EC',
      crv: 'P-384',
      [PQC_ALGS]: [PQC_ALG_ML_DSA_87, PQC_HBS_ALG_SLH_DSA_SHA2_128F],
    });
    const mlDsaKey = jwks.get(String(header[PQC_HEADER_KID_MEMBER]));
    expect(mlDsaKey).toMatchObject({ kty: 'AKP', alg: PQC_ALG_ML_DSA_87 });
    const slhDsaKey = jwks.get(String(header[PQC_HBS_HEADER_KID_MEMBER]));
    expect(slhDsaKey).toMatchObject({
      kty: 'AKP',
      alg: PQC_HBS_ALG_SLH_DSA_SHA2_128F,
    });

    const signingInput = extractJwsSigningInput(token);
    const signature = body[ACCESS_TOKEN_SIGNATURE];
    expect(typeof signature).toBe('string');
    const mlDsa = getSignatureBackend(PQC_ALG_ML_DSA_87, [PQC_ALG_ML_DSA_87]);
    expect(() =>
      mlDsa.verify(
        mlDsa.importKey(String(mlDsaKey?.['pub']), 'public'),
        signingInput,
        new Uint8Array(Buffer.from(String(signature), 'base64url'))
      )
    ).not.toThrow();

    const reference = await app.inject({
      method: 'GET',
      url: `/pqc/signature?digest=${jwsSigningInputDigest(token)}`,
    });
    expect(reference.statusCode, reference.body).toBe(200);
    const published = reference.json<Record<string, unknown>>();
    expect(published[PQC_SIGNATURE_MEMBER]).toBe(signature);
    expect(published[PQC_HBS_HEADER_ALG_MEMBER]).toBe(
      PQC_HBS_ALG_SLH_DSA_SHA2_128F
    );
    const slhDsa = getSignatureBackend(PQC_HBS_ALG_SLH_DSA_SHA2_128F, [
      PQC_HBS_ALG_SLH_DSA_SHA2_128F,
    ]);
    await expect(
      Promise.resolve(
        slhDsa.verify(
          slhDsa.importKey(String(slhDsaKey?.['pub']), 'public'),
          signingInput,
          new Uint8Array(
            Buffer.from(
              String(published[PQC_HBS_SIGNATURE_MEMBER]),
              'base64url'
            )
          )
        )
      )
    ).resolves.toBeUndefined();

    // The server's own check requires both post-quantum halves (#1187).
    expect(await introspect(app, token)).toMatchObject({ active: true });
    return header;
  }

  /** Check that `body` hands out a classical access token, with nothing post-quantum beside it. */
  function expectClassicalToken(
    body: Record<string, unknown>,
    alg: string
  ): string {
    const token = String(body['access_token']);
    const header = decodeProtectedHeader(token);
    expect(header['alg']).toBe(alg);
    expect(
      Object.keys(header).filter((name) => name.startsWith('pqc_'))
    ).toEqual([]);
    expect(Object.keys(body).filter((name) => name.includes('pqc'))).toEqual(
      []
    );
    return token;
  }

  /** The warning the key boot step logs when it plans a realm's move (#1195). */
  function plannedMoves(
    lines: readonly LogLine[],
    purpose = 'token_signing'
  ): LogLine[] {
    // The event key moves to a set of its own as well (#1235), logged apart.
    return lines.filter(
      (line) =>
        line['purpose'] === purpose &&
        line['fromKid'] !== undefined &&
        Array.isArray(line['keys'])
    );
  }

  it('signs ES384 hybrid tokens with ML-DSA-87 and SLH-DSA-SHA2-128f signatures on a fresh deployment with no PQC settings', async () => {
    const app = await boot(noPqcSettings());
    expect(app.jwtUtils.isHybridSigningEnabled()).toBe(true);
    await seedMachineClient(app);

    const header = await expectDefaultHybridToken(
      app,
      await machineTokenResponse(app)
    );

    // One set, made at the first boot: its three keys sign under one pair_id.
    const keys = await storedTokenKeys(app);
    const lead = keyOf(keys, 'ES384', 'active');
    const set = keys.filter(
      (key) => key.status === 'active' && key.pair_id === lead.pair_id
    );
    expect(set.map((key) => key.algorithm).sort()).toEqual(
      [...DEFAULT_SET].sort()
    );
    expect(new Set(set.map((key) => key.pair_id)).size).toBe(1);
    expect(set[0]?.pair_id).not.toBeNull();
    expect(set.map((key) => key.kid).sort()).toEqual(
      [
        header['kid'],
        header[PQC_HEADER_KID_MEMBER],
        header[PQC_HBS_HEADER_KID_MEMBER],
      ]
        .map(String)
        .sort()
    );
    // The RS256 key leads a set of its own, with partners of the same
    // algorithms (ADR-022 §5, #1235).
    const rs256 = keyOf(keys, 'RS256', 'active');
    expect(rs256.pair_id).not.toBeNull();
    expect(rs256.pair_id).not.toBe(lead.pair_id);
    expect(
      keys
        .filter(
          (key) => key.status === 'active' && key.pair_id === rs256.pair_id
        )
        .map((key) => key.algorithm)
        .sort()
    ).toEqual(['ML-DSA-87', 'RS256', 'SLH-DSA-SHA2-128f']);
  }, 180_000);

  it('moves an upgraded Ed25519-only realm to a pre-published P-384, ML-DSA-87 and SLH-DSA-SHA2-128f set, and keeps the old tokens verifying', async () => {
    // A release before 0.2.11: hybrid signing off, and the token key in
    // JWT_PRIVATE_KEY, which the first boot imports into the key store.
    const old = await boot(baseEnvironment(requireInfra(), requireJwt()));
    await seedMachineClient(old);
    const oldToken = expectClassicalToken(
      await machineTokenResponse(old),
      'EdDSA'
    );
    const edKey = keyOf(await storedTokenKeys(old), 'EdDSA', 'active');
    expect(edKey.pair_id).toBeNull();
    const edKid = edKey.kid;
    await closeAll();

    // The upgrade: the key variables removed, and every PQC setting left to
    // its default. The server starts and plans the move.
    const lines: LogLine[] = [];
    const bootedAt = Date.now();
    const upgraded = await boot(noPqcSettings(), logTo(lines));
    const plannedBy = Date.now();
    expect(upgraded.jwtUtils.isHybridSigningEnabled()).toBe(true);
    const rotation = upgraded.keyRotation;
    if (rotation === null) throw new Error('the server holds no key rotation');

    const before = await storedTokenKeys(upgraded);
    expect(keyOf(before, 'EdDSA', 'active').kid).toBe(edKid);
    const next = before.filter((key) => key.status === 'next');
    expect(next.map((key) => key.algorithm).sort()).toEqual(
      [...DEFAULT_SET].sort()
    );
    const [pairId] = new Set(next.map((key) => key.pair_id));
    expect(new Set(next.map((key) => key.pair_id)).size).toBe(1);
    expect(pairId).not.toBeNull();
    // Planned to sign once the pre-publication window, 7 days by default, has run.
    const { prepublishMs } = rotation.settings;
    expect(prepublishMs).toBe(7 * DAY_MS);
    for (const key of next) {
      expect(Number(key.activate_at)).toBeGreaterThanOrEqual(
        bootedAt + prepublishMs
      );
      expect(Number(key.activate_at)).toBeLessThanOrEqual(
        plannedBy + prepublishMs
      );
    }
    expect(plannedMoves(lines)).toEqual([
      expect.objectContaining({
        fromKid: edKid,
        fromAlgorithm: 'EdDSA',
        keys: next
          .map((key) => ({ kid: key.kid, algorithm: key.algorithm }))
          .sort(
            (a, b) =>
              DEFAULT_SET.indexOf(a.algorithm) -
              DEFAULT_SET.indexOf(b.algorithm)
          ),
      }),
    ]);

    // Published at once: the JWKS has the new set beside the old key, and
    // marks each classical key with the post-quantum algorithms of its set.
    const prepublished = await jwksByKid(upgraded);
    for (const key of next)
      expect(prepublished.has(key.kid), key.algorithm).toBe(true);
    expect(prepublished.get(edKid)?.[PQC_ALGS]).toEqual([]);
    expect(prepublished.get(keyOf(next, 'ES384', 'next').kid)).toMatchObject({
      kty: 'EC',
      crv: 'P-384',
      [PQC_ALGS]: [PQC_ALG_ML_DSA_87, PQC_HBS_ALG_SLH_DSA_SHA2_128F],
    });

    // Until the switch the old key signs classical tokens, and the server's
    // own check accepts them: the old key has no set to require signatures of.
    const beforeSwitchToken = expectClassicalToken(
      await machineTokenResponse(upgraded),
      'EdDSA'
    );
    expect(decodeProtectedHeader(beforeSwitchToken)['kid']).toBe(edKid);
    expect(await introspect(upgraded, beforeSwitchToken)).toMatchObject({
      active: true,
    });
    expect(await introspect(upgraded, oldToken)).toMatchObject({
      active: true,
    });

    // The window has run: the realm's token keys were made a window and a
    // day earlier. The scheduled rotation, on a clock one activation delay
    // behind, writes the switch for now.
    const shiftMs = prepublishMs + DAY_MS;
    await upgraded.dbPool.query(
      `UPDATE realm_keys
          SET created_at = created_at - $2,
              publish_at = publish_at - $2,
              activate_at = activate_at - $2
        WHERE realm_id = $1 AND purpose = 'token_signing'`,
      [await realmId(upgraded), shiftMs]
    );
    const rotatedAt = Date.now() - rotation.settings.activationDelayMs - 1_000;
    const report = await rotation.run({
      now: () => rotatedAt,
      lifetimeOf: async () => DAY_MS,
    });
    expect(report.failures).toEqual([]);
    const tokenSteps = report.steps.filter(
      (step) => step.purpose === 'token_signing'
    );
    expect(tokenSteps).toEqual([
      expect.objectContaining({
        kind: 'rotated',
        retired: [{ kid: edKid, algorithm: 'EdDSA' }],
      }),
    ]);
    const [switched] = tokenSteps;
    expect(
      switched?.kind === 'rotated'
        ? switched.activated.map((key) => key.kid).sort()
        : []
    ).toEqual(next.map((key) => key.kid).sort());
    await closeAll();

    // A node that starts after the switch signs with the new set.
    const after = await boot(noPqcSettings());
    const header = await expectDefaultHybridToken(
      after,
      await machineTokenResponse(after)
    );
    const set = new Map(next.map((key) => [key.algorithm, key.kid]));
    expect(header['kid']).toBe(set.get('ES384'));
    expect(header[PQC_HEADER_KID_MEMBER]).toBe(set.get(PQC_ALG_ML_DSA_87));
    expect(header[PQC_HBS_HEADER_KID_MEMBER]).toBe(
      set.get(PQC_HBS_ALG_SLH_DSA_SHA2_128F)
    );

    // The old key retired like a rotated key: published, and its tokens
    // verifying, for as long as its tokens live (a day: it is outside any
    // set, so it does not stay for the 14-day retention).
    const switchedKeys = await storedTokenKeys(after);
    expect(keyOf(switchedKeys, 'EdDSA', 'retired').kid).toBe(edKid);
    for (const key of next) {
      expect(switchedKeys.find((row) => row.kid === key.kid)?.status).toBe(
        'active'
      );
    }
    expect((await jwksByKid(after)).get(edKid)?.[PQC_ALGS]).toEqual([]);
    expect(await introspect(after, oldToken)).toMatchObject({ active: true });
    expect(await introspect(after, beforeSwitchToken)).toMatchObject({
      active: true,
    });
  }, 240_000);

  it('moves a realm on an Ed25519 and ML-DSA-65 pair to a new P-384, ML-DSA-87 and SLH-DSA-SHA2-128f set, once, and keeps the pair tokens verifying', async () => {
    // A hybrid deployment of before 0.2.11: an Ed25519 key and an ML-DSA-65 seed
    // in the key variables, imported as one pair. `ecdsa-p384+ml-dsa-65`
    // names no hash-based set, so the import stores the pair as such a
    // release left it, without an SLH-DSA key beside it.
    const pair = await generateJwtPem();
    const first = await boot(
      noPqcSettings({
        HYBRID_SIGNING_ENABLED: 'true',
        SIGNING_ALGORITHM_MODE: 'ecdsa-p384+ml-dsa-65',
        JWT_PRIVATE_KEY: pair.privateKey,
        JWT_PUBLIC_KEY: pair.publicKey,
        JWT_MLDSA_PRIVATE_KEY: randomBytes(32).toString('base64url'),
      })
    );
    const imported = await storedTokenKeys(first);
    expect(imported.map((key) => `${key.algorithm}/${key.status}`)).toEqual([
      'EdDSA/active',
      'ML-DSA-65/active',
    ]);
    const oldPairId = imported[0]?.pair_id;
    expect(oldPairId).not.toBeNull();
    expect(imported[1]?.pair_id).toBe(oldPairId);
    await closeAll();

    // The upgrade: the variables removed, the settings left to their
    // defaults. The boot plans the new set, under a pair_id of its own.
    const lines: LogLine[] = [];
    const upgraded = await boot(noPqcSettings(), logTo(lines));
    const planned = await storedTokenKeys(upgraded);
    expect(planned.filter((key) => key.status === 'active')).toEqual(imported);
    const next = planned.filter((key) => key.status === 'next');
    expect(next.map((key) => key.algorithm).sort()).toEqual(
      [...DEFAULT_SET].sort()
    );
    expect(new Set(next.map((key) => key.pair_id)).size).toBe(1);
    expect(next[0]?.pair_id).not.toBeNull();
    expect(next[0]?.pair_id).not.toBe(oldPairId);
    expect(plannedMoves(lines)).toEqual([
      expect.objectContaining({
        fromKid: keyOf(imported, 'EdDSA', 'active').kid,
        fromAlgorithm: 'EdDSA',
      }),
    ]);
    const jwks = await jwksByKid(upgraded);
    for (const key of next) expect(jwks.has(key.kid), key.algorithm).toBe(true);
    expect(
      jwks.get(keyOf(imported, 'EdDSA', 'active').kid)?.[PQC_ALGS]
    ).toEqual(['ML-DSA-65']);
    await closeAll();

    // Another boot finds the set waiting for its switch, and plans nothing more.
    const again: LogLine[] = [];
    const third = await boot(noPqcSettings(), logTo(again, 'info'));
    expect(await storedTokenKeys(third)).toEqual(planned);
    expect(plannedMoves(again)).toEqual([]);
    expect(again).toContainEqual(
      expect.objectContaining({
        fromKid: keyOf(imported, 'EdDSA', 'active').kid,
        nextKid: keyOf(next, 'ES384', 'next').kid,
      })
    );

    // Until the switch the pair signs hybrid tokens, as it did before: its
    // Ed25519 signature with its ML-DSA-65 one, and no hash-based one.
    const edKid = keyOf(imported, 'EdDSA', 'active').kid;
    const mlDsaKid = keyOf(imported, 'ML-DSA-65', 'active').kid;
    await seedMachineClient(third);
    const pairToken = String(
      (await machineTokenResponse(third))['access_token']
    );
    const pairHeader = decodeProtectedHeader(pairToken) as Record<
      string,
      unknown
    >;
    expect(pairHeader).toMatchObject({
      alg: 'EdDSA',
      kid: edKid,
      [PQC_HEADER_KID_MEMBER]: mlDsaKid,
    });
    expect(pairHeader).not.toHaveProperty(PQC_HBS_HEADER_ALG_MEMBER);
    expect(await introspect(third, pairToken)).toMatchObject({ active: true });

    // The window has run, as for a key alone: the scheduled rotation switches
    // the realm to the new set.
    const rotation = third.keyRotation;
    if (rotation === null) throw new Error('the server holds no key rotation');
    await third.dbPool.query(
      `UPDATE realm_keys
          SET created_at = created_at - $2,
              publish_at = publish_at - $2,
              activate_at = activate_at - $2
        WHERE realm_id = $1 AND purpose = 'token_signing'`,
      [await realmId(third), rotation.settings.prepublishMs + DAY_MS]
    );
    const rotatedAt = Date.now() - rotation.settings.activationDelayMs - 1_000;
    const report = await rotation.run({
      now: () => rotatedAt,
      lifetimeOf: async () => DAY_MS,
    });
    expect(report.failures).toEqual([]);
    const tokenSteps = report.steps.filter(
      (step) => step.purpose === 'token_signing'
    );
    expect(tokenSteps.map((step) => step.kind)).toEqual(['rotated']);
    const [switched] = tokenSteps;
    expect(
      switched?.kind === 'rotated'
        ? switched.activated.map((key) => key.kid).sort()
        : []
    ).toEqual(next.map((key) => key.kid).sort());
    await closeAll();

    // A node that starts after the switch signs with the new set.
    const after = await boot(noPqcSettings());
    const header = await expectDefaultHybridToken(
      after,
      await machineTokenResponse(after)
    );
    expect(header['kid']).toBe(keyOf(next, 'ES384', 'next').kid);

    // Both keys of the pair retired like a rotated set: still published, the
    // classical one still naming its ML-DSA-65 partner, and the pair's
    // tokens verifying on both their signatures for the retention.
    const switchedKeys = await storedTokenKeys(after);
    expect(
      switchedKeys
        .filter((key) => key.pair_id === oldPairId)
        .map((key) => `${key.algorithm}/${key.status}`)
        .sort()
    ).toEqual(['EdDSA/retired', 'ML-DSA-65/retired']);
    const jwksAfter = await jwksByKid(after);
    expect(jwksAfter.get(edKid)?.[PQC_ALGS]).toEqual(['ML-DSA-65']);
    expect(jwksAfter.has(mlDsaKid)).toBe(true);
    expect(await introspect(after, pairToken)).toMatchObject({ active: true });
  }, 240_000);

  it('signs classical tokens with nothing post-quantum beside them when HYBRID_SIGNING_ENABLED=false', async () => {
    const app = await boot(noPqcSettings({ HYBRID_SIGNING_ENABLED: 'false' }));
    expect(app.jwtUtils.isHybridSigningEnabled()).toBe(false);
    await seedMachineClient(app);

    // The classical key a new realm gets is P-384 since #1195, alone.
    const token = expectClassicalToken(
      await machineTokenResponse(app),
      'ES384'
    );
    expect(await introspect(app, token)).toMatchObject({ active: true });
    const keys = await storedTokenKeys(app);
    expect(keys.map((key) => `${key.algorithm}/${key.status}`)).toEqual([
      'ES384/active',
      'RS256/active',
    ]);
    expect(keys.every((key) => key.pair_id === null)).toBe(true);
    const reference = await app.inject({
      method: 'GET',
      url: `/pqc/signature?digest=${jwsSigningInputDigest(token)}`,
    });
    expect(reference.statusCode).toBe(404);
  }, 180_000);
});
