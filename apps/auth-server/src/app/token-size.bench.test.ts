import {
  getSignatureBackend,
  jwsSigningInputDigest,
  PQC_ALG_ML_DSA_65,
  PQC_ALG_ML_DSA_87,
  PQC_PARALLEL_HYBRID_ID,
  PQC_PARALLEL_HYBRID_ID_V1_RC_0,
} from '@qauth-labs/core-crypto';
import { jwtPlugin, type TokenRealm } from '@qauth-labs/fastify-plugin-jwt';
import {
  createTestSigner,
  type TestSigner,
} from '@qauth-labs/fastify-plugin-signer/src/testing/memory-signer';
import type { FastifyInstance } from 'fastify';
import Fastify from 'fastify';
import {
  serializerCompiler,
  validatorCompiler,
} from 'fastify-type-provider-zod';
import { describe, expect, it, vi } from 'vitest';

import { clientSecretsStub } from '../testing/client-secrets';
import { supplyRequestRealm, testRealm } from '../testing/request-realm';
import { REDIS_KEYS } from './constants/redis-keys';
import {
  issueAccessToken,
  issueAccessTokenWithSignature,
  issueIdTokenWithSignature,
  lookupPqcSignature,
} from './helpers/hybrid-token';

// The introspection route reads its rate limit from the environment, waits out
// a minimum response time and records an event per request. None of that
// changes a byte of the response.
vi.mock('../config/env', () => ({
  env: {
    DATABASE_URL: 'postgresql://test:test@localhost:5432/test',
    EMAIL_FROM_ADDRESS: 'noreply@example.com',
    EMAIL_BASE_URL: 'http://localhost:3000',
    INTROSPECT_RATE_LIMIT: 60,
    INTROSPECT_RATE_WINDOW: 60,
  },
}));
vi.mock('./helpers/timing', () => ({
  ensureMinimumResponseTime: vi.fn().mockResolvedValue(undefined),
}));
vi.mock('./helpers/user-events', async (importOriginal) => {
  const actual = await importOriginal<typeof import('./helpers/user-events')>();
  return { ...actual, emitUserEvent: vi.fn().mockResolvedValue(undefined) };
});

import introspectRoute from './routes/oauth/introspect';
import pqcSignatureRoute from './routes/pqc/signature';

/**
 * Size measurement for ADR-005 (#247, re-measured by #1194, for an ML-DSA-87
 * partner by #1198, and for a realm whose classical key is P-384 by #1245).
 *
 * Every number comes from the path a deployment with hybrid signing on runs
 * today, once for a realm whose pair has an ML-DSA-65 partner and once for
 * one whose pair has an ML-DSA-87 partner: the realm's own keys in the
 * in-process signer (#491), the signer's
 * `signHybrid` and `signJws` through the real JWT plugin, `issueAccessToken`
 * writing the ML-DSA signature to the store, the real `/oauth/introspect`
 * route answering with `pqc_signature`, the reference endpoint answering the
 * same signature by digest (ADR-022 §2, #1232), and the realm JWKS after a rotation
 * has retired one hybrid pair (#492). So the measured tokens carry what the
 * 2026-07-18 measurement did not: the realm issuer and key ids, the `typ`
 * (#283) and `pqc_ver` (#740) header members, and the `client_name` claim
 * (#1148).
 *
 * The test prints the table and fails when a number passes its budget. The
 * budgets leave headroom over the 2026-12-04 measurement, so a claim or a
 * header member added later fails here, and the ADR-005 table is measured
 * again, rather than growing unseen. Run:
 *   pnpm nx test auth-server -- token-size.bench
 */

// Ceilings a token meets in transit. Conservative real-world values, not spec
// maxima:
// - 8 KiB: common reverse-proxy request-header ceiling (nginx default
//   `large_client_header_buffers` 8k; many CDNs and load balancers cap all
//   headers at 8-16 KiB).
// - 4 KiB: per-cookie ceiling of mainstream browsers (RFC 6265 §6.1).
// - 2048: URL length that is safe across browsers and proxies.
const HEADER_CEILING = 8 * 1024;
const COOKIE_CEILING = 4 * 1024;
const URL_CEILING = 2048;

/** The ML-DSA partner of a realm's hybrid pair (#1198). */
type Companion = typeof PQC_ALG_ML_DSA_65 | typeof PQC_ALG_ML_DSA_87;

/**
 * The budget of each measured number, in bytes, per partner, over the
 * 2026-12-04 measurement (ADR-005, #1194 amendment) for ML-DSA-65 and the
 * 2026-12-05 one (#1198) for ML-DSA-87:
 *
 * - The tokens have about a quarter of headroom. The agent token's covers an
 *   `act` chain of the full depth 4 as well, and both bearer tokens stay well
 *   under {@link URL_CEILING}. They are the same for either partner: the
 *   signed header names the set, not its size.
 * - The introspection responses, the reference endpoint's answer (#1232) and
 *   the store entry are mostly the fixed signature: 4412 characters for
 *   ML-DSA-65, 6170 for ML-DSA-87. Their budgets leave room for about as much
 *   again as their other members take, not for a second signature: the
 *   signature and 708 bytes, rounded up to 256 for ML-DSA-87.
 * - The JWKS budgets have about a quarter of headroom.
 */
const BUDGETS = Object.freeze({
  'ML-DSA-65': Object.freeze({
    userAccessToken: 1280,
    agentAccessToken: 1280,
    idTokenEdDsa: 896,
    idTokenRs256: 1280,
    introspectionUser: 5120,
    introspectionAgent: 5120,
    referenceAnswer: 5120,
    jwksOnePair: 3584,
    jwksActiveAndRetiredPair: 7168,
    storeEntry: 5120,
  }),
  'ML-DSA-87': Object.freeze({
    userAccessToken: 1280,
    agentAccessToken: 1280,
    idTokenEdDsa: 896,
    idTokenRs256: 1280,
    introspectionUser: 6912,
    introspectionAgent: 6912,
    referenceAnswer: 6912,
    jwksOnePair: 4608,
    jwksActiveAndRetiredPair: 9216,
    storeEntry: 6912,
  }),
} satisfies Record<Companion, Record<string, number>>);

/** The hash-based algorithm of a set of three keys (ADR-022, the 2026-12-05 amendment). */
const SLH_DSA = 'SLH-DSA-SHA2-128f';

/** FIPS 205 Table 2: an SLH-DSA-SHA2-128f signature is 17088 bytes, 22784 characters. */
const SLH_DSA_SIGNATURE_BYTES = 17088;

/**
 * The budgets of a realm whose set has an SLH-DSA key (#1248), with a P-384
 * classical key as #1195 moves each realm to, over the 2026-12-07
 * measurement:
 *
 * - The bearer tokens keep the budgets of a pair: the header names two more
 *   members and the version `v1-rc.1`, about 80 bytes.
 * - The introspection responses, the reference endpoint's answer and the
 *   store entry carry both signatures: 22784 characters more than a pair's.
 *   Their budgets are a pair's plus that signature and 256 bytes.
 * - A set's JWKS publishes the SLH-DSA key too, a 32-byte public key: the
 *   pair's budgets hold it.
 * - The pool makes at least {@link MIN_POOL_SIGNATURES_PER_SECOND} signatures
 *   a second over its threads: a floor far under the ~40 per thread a free
 *   core gives, so a loaded CI runner passes. It catches a pool that stalls,
 *   not one that is slow; the printed numbers are what ADR-005 records.
 */
// 22784 characters: the unpadded base64url form of 17088 bytes.
const HASH_BASED_EXTRA = Math.ceil((SLH_DSA_SIGNATURE_BYTES * 4) / 3) + 256;
const HASH_BASED_BUDGETS = Object.freeze({
  'ML-DSA-65': Object.freeze({
    userAccessToken: BUDGETS['ML-DSA-65'].userAccessToken,
    agentAccessToken: BUDGETS['ML-DSA-65'].agentAccessToken,
    introspectionUser:
      BUDGETS['ML-DSA-65'].introspectionUser + HASH_BASED_EXTRA,
    introspectionAgent:
      BUDGETS['ML-DSA-65'].introspectionAgent + HASH_BASED_EXTRA,
    referenceAnswer: BUDGETS['ML-DSA-65'].referenceAnswer + HASH_BASED_EXTRA,
    jwksOneSet: BUDGETS['ML-DSA-65'].jwksOnePair,
    jwksActiveAndRetiredSet: BUDGETS['ML-DSA-65'].jwksActiveAndRetiredPair,
    storeEntry: BUDGETS['ML-DSA-65'].storeEntry + HASH_BASED_EXTRA,
  }),
  'ML-DSA-87': Object.freeze({
    userAccessToken: BUDGETS['ML-DSA-87'].userAccessToken,
    agentAccessToken: BUDGETS['ML-DSA-87'].agentAccessToken,
    introspectionUser:
      BUDGETS['ML-DSA-87'].introspectionUser + HASH_BASED_EXTRA,
    introspectionAgent:
      BUDGETS['ML-DSA-87'].introspectionAgent + HASH_BASED_EXTRA,
    referenceAnswer: BUDGETS['ML-DSA-87'].referenceAnswer + HASH_BASED_EXTRA,
    jwksOneSet: BUDGETS['ML-DSA-87'].jwksOnePair,
    jwksActiveAndRetiredSet: BUDGETS['ML-DSA-87'].jwksActiveAndRetiredPair,
    storeEntry: BUDGETS['ML-DSA-87'].storeEntry + HASH_BASED_EXTRA,
  }),
} satisfies Record<Companion, Record<string, number>>);

/** The threads of the measured pool, and the tokens it signs at once. */
const POOL_THREADS = 2;
const POOL_TOKENS = 40;
/**
 * A floor that catches a stalled pool, not a slow one: the repository's test
 * run shares the host's cores with every other suite, and two threads made 9
 * signatures a second there under load 36 on 12 cores.
 */
const MIN_POOL_SIGNATURES_PER_SECOND = 2;

/** RFC 7518 §3.4: an ES384 signature is R || S, 48 bytes each. */
const ES384_SIGNATURE_BYTES = 96;

/**
 * FIPS 204 Table 2: an ML-DSA-65 signature is 3309 bytes, so its unpadded
 * base64url form is always 4412 characters; an ML-DSA-87 one is 4627 bytes,
 * 6170 characters.
 */
const SIGNATURE_BYTES: Readonly<Record<Companion, number>> = Object.freeze({
  'ML-DSA-65': 3309,
  'ML-DSA-87': 4627,
});

/** The length of the unpadded base64url encoding of `bytes` bytes. */
const base64urlLength = (bytes: number): number => Math.ceil((bytes * 4) / 3);

const utf8 = (text: string): number => Buffer.byteLength(text, 'utf8');

// A realm on a host of its own, as a deployment with several realms names it.
const ISSUER = 'https://acme.auth.example.com';
const RS256_ISSUER = 'https://beta.auth.example.com';

const USER_ID = '018f4e6a-7b2c-7d3e-9f10-2a3b4c5d6e7f';
const PORTAL_CLIENT_ID = 'portal-web-018f4e6a7b2c';
// Dynamically registered clients get a random UUID as their client id.
const AGENT_CLIENT_ID = '0193a8f2-4c1d-7e5b-8a29-6f0d3b7c1e42';
const UPSTREAM_AGENT_CLIENT_ID = '0193a8f2-51e0-7a64-9c13-2b8e4d6f0a95';
const CLIENT_SECRET = 'introspection-secret';
const SESSION_ID = '0193a8f2-6d27-7f30-b4a1-5c9e2d8b3f16';

/**
 * A user's access token from the authorization code grant: identity claims
 * under the `email` scope, the declared client name, and how the user signed
 * in (#662).
 */
const USER_TOKEN = Object.freeze({
  sub: USER_ID,
  email: 'alexandra.henderson@enterprise.example.com',
  email_verified: true,
  clientId: PORTAL_CLIENT_ID,
  clientName: 'Acme Customer Portal',
  scope: 'openid profile email offline_access mcp:tools mcp:resources',
  aud: 'https://api.example.com',
  authTime: 1_800_000_000_000,
  amr: ['pwd', 'otp'],
});

/**
 * An agent's token from RFC 8693 token exchange on the user's behalf, after an
 * upstream agent's exchange: `sub` stays the user, and the `act` chain names
 * the acting agent with the agent it acts for nested beneath (depth 2 of the
 * 4 that `MAX_DELEGATION_DEPTH` allows).
 */
const AGENT_TOKEN = Object.freeze({
  sub: USER_ID,
  clientId: AGENT_CLIENT_ID,
  clientName: 'Acme Research Assistant',
  scope: 'mcp:tools mcp:resources',
  aud: 'https://mcp.example.com/mcp',
  act: { sub: AGENT_CLIENT_ID, act: { sub: UPSTREAM_AGENT_CLIENT_ID } },
});

/**
 * The ID token of the same sign-in. ID tokens stay classical (ADR-005, #1187
 * amendment): EdDSA, or RS256 for a realm with an RS256 key (#309).
 */
const ID_TOKEN = Object.freeze({
  sub: USER_ID,
  audience: PORTAL_CLIENT_ID,
  email: 'alexandra.henderson@enterprise.example.com',
  email_verified: true,
  name: 'Alexandra Henderson',
  nonce: 'n-0S6_WzA2Mj',
  authTime: 1_800_000_000_000,
  amr: ['pwd', 'otp'],
  sid: SESSION_ID,
});

/** The store entries `issueAccessToken` writes, as a stand-in for `fastify.redis`. */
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

/**
 * A server with hybrid signing on, whose realm holds a token pair of
 * `classical` (EdDSA unless named, ES384 for #1245) with a `companion`
 * partner, the introspection route and the reference endpoint. Every client
 * authenticates and every user is enabled: the bench measures the answer,
 * not the checks.
 */
async function buildApp(
  companion: Companion,
  classical: 'EdDSA' | 'ES384' = 'EdDSA',
  /** A set of three keys, its SLH-DSA signatures made on a pool of this many threads (#1248). */
  hashBasedThreads?: number
): Promise<{
  app: FastifyInstance;
  redis: ReturnType<typeof createRedisDouble>;
  realm: TokenRealm;
  rs256Realm: TokenRealm;
  signer: TestSigner;
}> {
  // A refresh interval of 0, so the JWKS shows a rotation at once.
  const signer = createTestSigner({
    hybridSigning: true,
    refreshIntervalMs: 0,
    ...(hashBasedThreads === undefined
      ? {}
      : {
          hashBasedSigningThreads: hashBasedThreads,
          // A throughput measurement queues every signature at once; the
          // pool's 1 s wait deadline would cut it short on a loaded host.
          hashBasedSigningMaxWaitMs: 60_000,
        }),
  });
  const realm = {
    id: await signer.addRealm({
      issuer: ISSUER,
      hybridCompanion: companion,
      ...(classical === 'ES384' ? { es384: true } : {}),
      ...(hashBasedThreads === undefined ? {} : { hashBased: true }),
    }),
    issuer: ISSUER,
  };
  const rs256Realm = {
    id: await signer.addRealm({ issuer: RS256_ISSUER, rs256: true }),
    issuer: RS256_ISSUER,
  };

  const app = Fastify();
  app.setValidatorCompiler(validatorCompiler);
  app.setSerializerCompiler(serializerCompiler);
  const redis = createRedisDouble();
  app.decorate('redis', redis as never);
  app.decorate('repositories', {
    oauthClientSecrets: clientSecretsStub(),
    oauthClients: {
      findByClientId: vi.fn(async (_realmId: string, clientId: string) => ({
        id: clientId,
        clientId,
        clientSecretHash: 'hashed-secret',
        enabled: true,
      })),
    },
    users: {
      findById: vi.fn(async (realmId: string, id: string) => ({
        id,
        realmId,
        enabled: true,
      })),
    },
  } as never);
  app.decorate('passwordHasher', {
    verifyPassword: vi.fn().mockResolvedValue(true),
  } as never);
  supplyRequestRealm(app, testRealm({ id: realm.id, issuer: ISSUER }));

  await app.register(jwtPlugin, {
    signer: signer.signer,
    requestRealm: () => realm,
    accessTokenLifespan: 900,
    refreshTokenLifespan: 3600,
    hybridSigningEnabled: true,
    // The order of the realm's SIGNING_ALGORITHM_MODE: its classical algorithm first.
    enabledSignatureAlgorithms:
      classical === 'ES384'
        ? ['ES384', PQC_ALG_ML_DSA_65, PQC_ALG_ML_DSA_87, 'EdDSA', SLH_DSA]
        : ['EdDSA', PQC_ALG_ML_DSA_65, PQC_ALG_ML_DSA_87, 'ES384', SLH_DSA],
    pqcSignatureLookup: (keys) => lookupPqcSignature(app, keys),
  });
  await app.register(introspectRoute, { prefix: '/oauth' });
  await app.register(pqcSignatureRoute, { prefix: '/pqc' });
  await app.ready();
  return { app, redis, realm, rs256Realm, signer };
}

/** The introspection response for `token`, asked by the client it was issued to. */
async function introspect(
  app: FastifyInstance,
  token: string,
  clientId: string,
  companion: Companion
) {
  const response = await app.inject({
    method: 'POST',
    url: '/oauth/introspect',
    payload: { token, client_id: clientId, client_secret: CLIENT_SECRET },
  });
  expect(response.statusCode).toBe(200);
  const body = response.json() as Record<string, unknown>;
  // Only an active hybrid token's answer carries the signature.
  expect(body['active']).toBe(true);
  expect(body['pqc_alg']).toBe(companion);
  return {
    bytes: utf8(response.body),
    pqcSignature: body['pqc_signature'] as string,
  };
}

/**
 * The reference endpoint's answer for `token`, fetched by the digest of its
 * signing input with no credentials (ADR-022 §2): the body's bytes.
 */
async function referenceAnswer(
  app: FastifyInstance,
  token: string,
  companion: Companion
) {
  const response = await app.inject({
    method: 'GET',
    url: `/pqc/signature?digest=${jwsSigningInputDigest(token)}`,
  });
  expect(response.statusCode).toBe(200);
  const body = response.json() as Record<string, unknown>;
  expect(body['pqc_alg']).toBe(companion);
  return {
    bytes: utf8(response.body),
    pqcSignature: body['pqc_signature'] as string,
  };
}

/** A part of a compact JWS, decoded. The token was signed here a moment ago. */
function jwsPart(token: string, part: 0 | 1): Record<string, unknown> {
  const encoded = token.split('.')[part] ?? '';
  return JSON.parse(
    Buffer.from(encoded, 'base64url').toString('utf8')
  ) as Record<string, unknown>;
}

const protectedHeaderOf = (token: string) => jwsPart(token, 0);
const claimsOf = (token: string) => jwsPart(token, 1);

/** The store entry `issueAccessToken` wrote for `token`, under its digest (ADR-022 §2). */
function storeEntryOf(
  redis: ReturnType<typeof createRedisDouble>,
  token: string
) {
  const key = REDIS_KEYS.PQC_SIGNATURE(jwsSigningInputDigest(token));
  const value = redis.store.get(key);
  if (value === undefined) throw new Error('no store entry for the token');
  return { key, value, bytes: utf8(key) + utf8(value) };
}

/** The JWKS document as `/.well-known/jwks.json` sends it. */
async function jwksOf(app: FastifyInstance, realm: TokenRealm) {
  const jwks = await app.jwtUtils.getJwks(realm);
  return { jwks, bytes: utf8(JSON.stringify(jwks)) };
}

/** A row of the printed table: the label, the number and what it is held to. */
function row(label: string, bytes: number | string, note = ''): string {
  return `${label.padEnd(46)}: ${String(bytes).padStart(9)}${note === '' ? '' : `   ${note}`}`;
}

const budget = (bytes: number, limit: number) =>
  `budget ${limit} ${bytes <= limit ? 'OK' : 'OVER'}`;

const fits = (bytes: number) =>
  [
    `URL ${bytes <= URL_CEILING ? 'fits' : 'over'}`,
    `cookie ${bytes <= COOKIE_CEILING ? 'fits' : 'over'}`,
    `header ${bytes <= HEADER_CEILING ? 'fits' : 'over'}`,
  ].join(', ');

const mib = (bytes: number) => `${(bytes / (1024 * 1024)).toFixed(1)} MiB`;

describe('token sizes on the per-realm signer path (ADR-005, #247, #1194, #1198)', () => {
  it.each([PQC_ALG_ML_DSA_65, PQC_ALG_ML_DSA_87] as const)(
    'measures tokens, the detached signature, introspection, the reference endpoint, the JWKS and the store, within budget, for an %s partner',
    async (companion) => {
      const BUDGET = BUDGETS[companion];
      const { app, redis, realm, rs256Realm, signer } =
        await buildApp(companion);

      // Tokens, as the token endpoint issues them.
      const userToken = await issueAccessToken(app, realm, USER_TOKEN);
      const agentToken = await issueAccessToken(app, realm, AGENT_TOKEN);
      const idTokenEdDsa = await app.jwtUtils.signIdToken(realm, ID_TOKEN);
      const idTokenRs256 = await app.jwtUtils.signIdToken(rs256Realm, ID_TOKEN);

      // The measured tokens are what a realm signs today: the hybrid access
      // token's header names its version, the ML-DSA key and the `typ`, and
      // its claims carry the realm issuer and the client name; the ID tokens
      // stay classical.
      for (const token of [userToken, agentToken]) {
        expect(protectedHeaderOf(token)).toEqual({
          alg: 'EdDSA',
          kid: expect.any(String),
          typ: 'at+jwt',
          pqc_ver: PQC_PARALLEL_HYBRID_ID_V1_RC_0,
          pqc_alg: companion,
          pqc_kid: expect.any(String),
        });
      }
      expect(claimsOf(userToken)).toMatchObject({
        iss: ISSUER,
        client_name: USER_TOKEN.clientName,
        auth_time: expect.any(Number),
      });
      expect(claimsOf(agentToken)).toMatchObject({
        client_name: AGENT_TOKEN.clientName,
        act: AGENT_TOKEN.act,
      });
      expect(protectedHeaderOf(idTokenEdDsa)).toEqual({
        alg: 'EdDSA',
        kid: expect.any(String),
        typ: 'JWT',
      });
      expect(protectedHeaderOf(idTokenRs256)).toMatchObject({
        alg: 'RS256',
        typ: 'JWT',
      });

      // The store entry of each live access token, and the signature in it.
      const userEntry = storeEntryOf(redis, userToken);
      const agentEntry = storeEntryOf(redis, agentToken);
      const pqcSignature = (
        JSON.parse(userEntry.value) as { pqcSignature: string }
      ).pqcSignature;

      // What a resource server receives when it introspects each token.
      const userIntrospection = await introspect(
        app,
        userToken,
        PORTAL_CLIENT_ID,
        companion
      );
      const agentIntrospection = await introspect(
        app,
        agentToken,
        AGENT_CLIENT_ID,
        companion
      );
      expect(userIntrospection.pqcSignature).toBe(pqcSignature);

      // What a verifier without credentials receives from the reference endpoint.
      const userReference = await referenceAnswer(app, userToken, companion);
      expect(userReference.pqcSignature).toBe(pqcSignature);

      // The realm JWKS with its one pair, then after a rotation: the new pair
      // active and the old one retired, published until its retention ends.
      // The rotation keeps the partner's parameter set, as the rotation job does.
      const onePair = await jwksOf(app, realm);
      await signer.rotateTokenKeys(realm.id);
      const twoPairs = await jwksOf(app, realm);
      expect(twoPairs.jwks.keys.map((key) => key['kty'])).toEqual(
        expect.arrayContaining(['OKP', 'OKP', 'AKP', 'AKP'])
      );
      expect(twoPairs.jwks.keys).toHaveLength(4);
      expect(
        twoPairs.jwks.keys
          .filter((key) => key['kty'] === 'AKP')
          .map((key) => key['alg'])
      ).toEqual([companion, companion]);

      const sizes = {
        userAccessToken: utf8(userToken),
        agentAccessToken: utf8(agentToken),
        idTokenEdDsa: utf8(idTokenEdDsa),
        idTokenRs256: utf8(idTokenRs256),
        pqcSignature: utf8(pqcSignature),
        introspectionUser: userIntrospection.bytes,
        introspectionAgent: agentIntrospection.bytes,
        referenceAnswer: userReference.bytes,
        jwksOnePair: onePair.bytes,
        jwksActiveAndRetiredPair: twoPairs.bytes,
        storeEntry: Math.max(userEntry.bytes, agentEntry.bytes),
      };
      const storeKey = utf8(userEntry.key);
      const storeValue = utf8(userEntry.value);
      const compound = sizes.userAccessToken + sizes.pqcSignature;

      console.log(
        [
          '',
          `=== ADR-005 sizes on the per-realm signer path, hybrid signing on, ${companion} partner (bytes) ===`,
          row(
            'user access token (bearer JWS)',
            sizes.userAccessToken,
            `${budget(sizes.userAccessToken, BUDGET.userAccessToken)}; ${fits(sizes.userAccessToken)}`
          ),
          row(
            'agent access token, act chain of depth 2',
            sizes.agentAccessToken,
            `${budget(sizes.agentAccessToken, BUDGET.agentAccessToken)}; ${fits(sizes.agentAccessToken)}`
          ),
          row(
            'ID token, EdDSA (classical, #1187)',
            sizes.idTokenEdDsa,
            budget(sizes.idTokenEdDsa, BUDGET.idTokenEdDsa)
          ),
          row(
            'ID token, RS256 (classical, #309)',
            sizes.idTokenRs256,
            budget(sizes.idTokenRs256, BUDGET.idTokenRs256)
          ),
          row(
            `detached ${companion} signature`,
            sizes.pqcSignature,
            `FIPS 204; ${fits(sizes.pqcSignature)}`
          ),
          row(
            `bearer + ${companion} signature, if inlined`,
            compound,
            fits(compound)
          ),
          row(
            'introspection response, user token',
            sizes.introspectionUser,
            budget(sizes.introspectionUser, BUDGET.introspectionUser)
          ),
          row(
            'introspection response, agent token',
            sizes.introspectionAgent,
            budget(sizes.introspectionAgent, BUDGET.introspectionAgent)
          ),
          row(
            'reference endpoint answer (GET /pqc/signature)',
            sizes.referenceAnswer,
            budget(sizes.referenceAnswer, BUDGET.referenceAnswer)
          ),
          row(
            'JWKS, one active hybrid pair',
            sizes.jwksOnePair,
            budget(sizes.jwksOnePair, BUDGET.jwksOnePair)
          ),
          row(
            'JWKS, one active + one retired hybrid pair',
            sizes.jwksActiveAndRetiredPair,
            budget(
              sizes.jwksActiveAndRetiredPair,
              BUDGET.jwksActiveAndRetiredPair
            )
          ),
          row(
            'store entry per live access token',
            sizes.storeEntry,
            `key ${storeKey} + value ${storeValue}; ${budget(sizes.storeEntry, BUDGET.storeEntry)}`
          ),
          row(
            '  10 000 live access tokens',
            mib(sizes.storeEntry * 10_000),
            'entries alone'
          ),
          row(
            '  100 000 live access tokens',
            mib(sizes.storeEntry * 100_000),
            'entries alone'
          ),
          '==============================================================================',
          '',
        ].join('\n')
      );

      // The detached signature has the fixed FIPS 204 size, in every token.
      expect(sizes.pqcSignature).toBe(
        base64urlLength(SIGNATURE_BYTES[companion])
      );
      expect(utf8(agentIntrospection.pqcSignature)).toBe(sizes.pqcSignature);

      // The bearer tokens are plain Ed25519 JWSs that fit every channel, the
      // point of the detached design (#245), while the signature alone is over
      // a cookie, so it can never travel inline (#247, #875).
      expect(sizes.userAccessToken).toBeLessThanOrEqual(URL_CEILING);
      expect(sizes.agentAccessToken).toBeLessThanOrEqual(URL_CEILING);
      expect(sizes.pqcSignature).toBeGreaterThan(COOKIE_CEILING);
      expect(compound).toBeGreaterThan(COOKIE_CEILING);

      // Each number within its budget. The store budget bounds the memory for
      // 10 000 and 100 000 live tokens too, which is that entry times the count.
      for (const name of Object.keys(BUDGET) as (keyof typeof BUDGET)[]) {
        expect(sizes[name], `${name} passed its budget`).toBeLessThanOrEqual(
          BUDGET[name]
        );
      }

      await app.close();
    }
  );
});

describe('token sizes of a realm that signs with ES384 (ADR-005, #1245)', () => {
  it.each([PQC_ALG_ML_DSA_65, PQC_ALG_ML_DSA_87] as const)(
    'measures its hybrid tokens, its ID token and its JWKS with P-384 pairs, within budget, for an %s partner',
    async (companion) => {
      // Held to the budgets of an EdDSA realm (#1194, #1198): measured
      // 2026-12-06, a P-384 signature's 42 more characters and a P-384 key's
      // `y` leave every number under its budget.
      const EDDSA_BUDGET = BUDGETS[companion];
      const BUDGET = {
        userAccessToken: EDDSA_BUDGET.userAccessToken,
        agentAccessToken: EDDSA_BUDGET.agentAccessToken,
        idTokenEs384: EDDSA_BUDGET.idTokenEdDsa,
        introspectionUser: EDDSA_BUDGET.introspectionUser,
        jwksOnePair: EDDSA_BUDGET.jwksOnePair,
        jwksActiveAndRetiredPair: EDDSA_BUDGET.jwksActiveAndRetiredPair,
      };
      const { app, realm, signer } = await buildApp(companion, 'ES384');

      const userToken = await issueAccessToken(app, realm, USER_TOKEN);
      const agentToken = await issueAccessToken(app, realm, AGENT_TOKEN);
      const idToken = await app.jwtUtils.signIdToken(realm, ID_TOKEN);

      // The same carrier as an EdDSA token's, with ES384 as its alg.
      for (const token of [userToken, agentToken]) {
        expect(protectedHeaderOf(token)).toEqual({
          alg: 'ES384',
          kid: expect.any(String),
          typ: 'at+jwt',
          pqc_ver: PQC_PARALLEL_HYBRID_ID_V1_RC_0,
          pqc_alg: companion,
          pqc_kid: expect.any(String),
        });
        expect(token.split('.')[2]).toHaveLength(
          base64urlLength(ES384_SIGNATURE_BYTES)
        );
      }
      expect(protectedHeaderOf(idToken)).toEqual({
        alg: 'ES384',
        kid: expect.any(String),
        typ: 'JWT',
      });

      const userIntrospection = await introspect(
        app,
        userToken,
        PORTAL_CLIENT_ID,
        companion
      );

      // The realm JWKS with its one P-384 pair, then after a rotation that
      // keeps the realm on P-384: the new pair active, the old one retired.
      const onePair = await jwksOf(app, realm);
      expect(onePair.jwks.keys.map((key) => [key['kty'], key['alg']])).toEqual(
        expect.arrayContaining([
          ['EC', 'ES384'],
          ['AKP', companion],
        ])
      );
      expect(onePair.jwks.keys).toHaveLength(2);
      expect(
        onePair.jwks.keys.find((key) => key['kty'] === 'EC')
      ).toMatchObject({
        crv: 'P-384',
        use: 'sig',
      });
      await signer.rotateTokenKeys(realm.id, { algorithm: 'ES384' });
      const twoPairs = await jwksOf(app, realm);
      expect(twoPairs.jwks.keys.map((key) => key['kty']).sort()).toEqual([
        'AKP',
        'AKP',
        'EC',
        'EC',
      ]);

      const sizes = {
        userAccessToken: utf8(userToken),
        agentAccessToken: utf8(agentToken),
        idTokenEs384: utf8(idToken),
        introspectionUser: userIntrospection.bytes,
        jwksOnePair: onePair.bytes,
        jwksActiveAndRetiredPair: twoPairs.bytes,
      };

      console.log(
        [
          '',
          `=== ADR-005 sizes of a realm that signs with ES384, ${companion} partner (bytes, #1245) ===`,
          row(
            'user access token (bearer JWS)',
            sizes.userAccessToken,
            `${budget(sizes.userAccessToken, BUDGET.userAccessToken)}; ${fits(sizes.userAccessToken)}`
          ),
          row(
            'agent access token, act chain of depth 2',
            sizes.agentAccessToken,
            `${budget(sizes.agentAccessToken, BUDGET.agentAccessToken)}; ${fits(sizes.agentAccessToken)}`
          ),
          row(
            'ID token, ES384',
            sizes.idTokenEs384,
            budget(sizes.idTokenEs384, BUDGET.idTokenEs384)
          ),
          row(
            'introspection response, user token',
            sizes.introspectionUser,
            budget(sizes.introspectionUser, BUDGET.introspectionUser)
          ),
          row(
            'JWKS, one active P-384 pair',
            sizes.jwksOnePair,
            budget(sizes.jwksOnePair, BUDGET.jwksOnePair)
          ),
          row(
            'JWKS, one active + one retired P-384 pair',
            sizes.jwksActiveAndRetiredPair,
            budget(
              sizes.jwksActiveAndRetiredPair,
              BUDGET.jwksActiveAndRetiredPair
            )
          ),
          '==============================================================================',
          '',
        ].join('\n')
      );

      // A P-384 bearer token still fits every channel, the point of the
      // detached design (#245).
      expect(sizes.userAccessToken).toBeLessThanOrEqual(URL_CEILING);
      expect(sizes.agentAccessToken).toBeLessThanOrEqual(URL_CEILING);
      for (const name of Object.keys(BUDGET) as (keyof typeof BUDGET)[]) {
        expect(sizes[name], `${name} passed its budget`).toBeLessThanOrEqual(
          BUDGET[name]
        );
      }

      await app.close();
    }
  );
});

/** The hash-based members of an answer, beside the ML-DSA ones. */
function hashBasedMembersOf(body: string): { signature: string; alg: unknown } {
  const parsed = JSON.parse(body) as Record<string, unknown>;
  return {
    signature: String(parsed['pqc_hbs_signature']),
    alg: parsed['pqc_hbs_alg'],
  };
}

describe('token sizes and signing throughput of a set of three keys (ADR-005, #1248)', () => {
  it.each([PQC_ALG_ML_DSA_87, PQC_ALG_ML_DSA_65] as const)(
    'measures a P-384 + %s + SLH-DSA-SHA2-128f set: tokens, both signatures, introspection, the reference endpoint, the JWKS, the store and the pool',
    async (companion) => {
      const BUDGET = HASH_BASED_BUDGETS[companion];
      const { app, redis, realm, signer } = await buildApp(
        companion,
        'ES384',
        POOL_THREADS
      );
      const pool = signer.hashBasedPool;
      if (pool === undefined) throw new Error('no signing pool');

      try {
        const userToken = await issueAccessToken(app, realm, USER_TOKEN);
        const agentToken = await issueAccessToken(app, realm, AGENT_TOKEN);
        for (const token of [userToken, agentToken]) {
          expect(protectedHeaderOf(token)).toEqual({
            alg: 'ES384',
            kid: expect.any(String),
            typ: 'at+jwt',
            pqc_ver: PQC_PARALLEL_HYBRID_ID,
            pqc_alg: companion,
            pqc_kid: expect.any(String),
            pqc_hbs_alg: SLH_DSA,
            pqc_hbs_kid: expect.any(String),
          });
        }

        const userEntry = storeEntryOf(redis, userToken);
        const agentEntry = storeEntryOf(redis, agentToken);
        const entry = JSON.parse(userEntry.value) as {
          pqcHbsSignature: string;
        };

        const userIntrospection = await introspect(
          app,
          userToken,
          PORTAL_CLIENT_ID,
          companion
        );
        const agentIntrospection = await introspect(
          app,
          agentToken,
          AGENT_CLIENT_ID,
          companion
        );
        const userReference = await referenceAnswer(app, userToken, companion);
        const introspected = await app.inject({
          method: 'POST',
          url: '/oauth/introspect',
          payload: {
            token: userToken,
            client_id: PORTAL_CLIENT_ID,
            client_secret: CLIENT_SECRET,
          },
        });
        const referenced = await app.inject({
          method: 'GET',
          url: `/pqc/signature?digest=${jwsSigningInputDigest(userToken)}`,
        });
        for (const body of [introspected.body, referenced.body]) {
          expect(hashBasedMembersOf(body)).toEqual({
            signature: entry.pqcHbsSignature,
            alg: SLH_DSA,
          });
        }

        // The JWKS of the set, then after a rotation that keeps the realm on
        // P-384: the new set active and the old one retired, whole.
        const oneSet = await jwksOf(app, realm);
        expect(oneSet.jwks.keys.map((key) => [key['kty'], key['alg']])).toEqual(
          expect.arrayContaining([
            ['EC', 'ES384'],
            ['AKP', companion],
            ['AKP', SLH_DSA],
          ])
        );
        expect(oneSet.jwks.keys).toHaveLength(3);
        await signer.rotateTokenKeys(realm.id, { algorithm: 'ES384' });
        const twoSets = await jwksOf(app, realm);
        expect(
          twoSets.jwks.keys.filter((key) => key['alg'] === SLH_DSA)
        ).toHaveLength(2);
        expect(twoSets.jwks.keys).toHaveLength(6);

        // The pool's throughput: tokens issued at once, each with its
        // hash-based signature, within the realm's queue.
        const signedBefore = pool.stats().signed;
        const started = performance.now();
        const issued = await Promise.all(
          Array.from({ length: POOL_TOKENS }, () =>
            issueAccessToken(app, realm, USER_TOKEN)
          )
        );
        const seconds = (performance.now() - started) / 1000;
        expect(pool.stats().signed - signedBefore).toBe(POOL_TOKENS);
        expect(pool.stats().refused).toBe(0);
        for (const token of issued) {
          expect(protectedHeaderOf(token)['pqc_hbs_alg']).toBe(SLH_DSA);
        }
        const perSecond = POOL_TOKENS / seconds;

        // The pool alone: as many signatures of the same message, at once.
        const slh = getSignatureBackend(SLH_DSA, [SLH_DSA]).generateKeyPair();
        const message = new TextEncoder().encode(userToken);
        const poolStarted = performance.now();
        await Promise.all(
          Array.from({ length: POOL_TOKENS }, () =>
            pool.sign(realm.id, slh.privateKey, message)
          )
        );
        const poolPerSecond =
          POOL_TOKENS / ((performance.now() - poolStarted) / 1000);

        const sizes = {
          userAccessToken: utf8(userToken),
          agentAccessToken: utf8(agentToken),
          introspectionUser: userIntrospection.bytes,
          introspectionAgent: agentIntrospection.bytes,
          referenceAnswer: userReference.bytes,
          jwksOneSet: oneSet.bytes,
          jwksActiveAndRetiredSet: twoSets.bytes,
          storeEntry: Math.max(userEntry.bytes, agentEntry.bytes),
        };
        const hbsSignature = utf8(entry.pqcHbsSignature);
        // The same entry with the hash-based signature as raw bytes (#1248
        // keeps base64url): what raw storage would save.
        const rawEntry =
          sizes.storeEntry - hbsSignature + SLH_DSA_SIGNATURE_BYTES;

        console.log(
          [
            '',
            `=== ADR-005 sizes of a P-384 + ${companion} + ${SLH_DSA} set (bytes, #1248) ===`,
            row(
              'user access token (bearer JWS)',
              sizes.userAccessToken,
              `${budget(sizes.userAccessToken, BUDGET.userAccessToken)}; ${fits(sizes.userAccessToken)}`
            ),
            row(
              'agent access token, act chain of depth 2',
              sizes.agentAccessToken,
              `${budget(sizes.agentAccessToken, BUDGET.agentAccessToken)}; ${fits(sizes.agentAccessToken)}`
            ),
            row(
              `detached ${SLH_DSA} signature`,
              hbsSignature,
              `FIPS 205; ${fits(hbsSignature)}`
            ),
            row(
              'introspection response, user token',
              sizes.introspectionUser,
              budget(sizes.introspectionUser, BUDGET.introspectionUser)
            ),
            row(
              'introspection response, agent token',
              sizes.introspectionAgent,
              budget(sizes.introspectionAgent, BUDGET.introspectionAgent)
            ),
            row(
              'reference endpoint answer (GET /pqc/signature)',
              sizes.referenceAnswer,
              budget(sizes.referenceAnswer, BUDGET.referenceAnswer)
            ),
            row(
              'JWKS, one active set of three keys',
              sizes.jwksOneSet,
              budget(sizes.jwksOneSet, BUDGET.jwksOneSet)
            ),
            row(
              'JWKS, one active + one retired set',
              sizes.jwksActiveAndRetiredSet,
              budget(
                sizes.jwksActiveAndRetiredSet,
                BUDGET.jwksActiveAndRetiredSet
              )
            ),
            row(
              'store entry per live access token',
              sizes.storeEntry,
              budget(sizes.storeEntry, BUDGET.storeEntry)
            ),
            row(
              '  the same entry, its SLH-DSA signature raw',
              rawEntry,
              'not kept so'
            ),
            row(
              '  10 000 live access tokens',
              mib(sizes.storeEntry * 10_000),
              'entries alone'
            ),
            row(
              '  100 000 live access tokens',
              mib(sizes.storeEntry * 100_000),
              'entries alone'
            ),
            row(
              `pool of ${POOL_THREADS} threads, ${POOL_TOKENS} signatures at once`,
              `${poolPerSecond.toFixed(1)}/s`,
              `${(poolPerSecond / POOL_THREADS).toFixed(1)}/s per thread; floor ${MIN_POOL_SIGNATURES_PER_SECOND}/s`
            ),
            row(
              `  ${POOL_TOKENS} access tokens issued at once`,
              `${perSecond.toFixed(1)}/s`,
              'all three signatures, the store write'
            ),
            '==============================================================================',
            '',
          ].join('\n')
        );

        expect(hbsSignature).toBe(base64urlLength(SLH_DSA_SIGNATURE_BYTES));
        expect(sizes.userAccessToken).toBeLessThanOrEqual(URL_CEILING);
        expect(sizes.agentAccessToken).toBeLessThanOrEqual(URL_CEILING);
        // The hash-based signature is over every header ceiling: no request
        // header carries it (ADR-022, the 2026-12-05 amendment).
        expect(hbsSignature).toBeGreaterThan(HEADER_CEILING);
        for (const name of Object.keys(BUDGET) as (keyof typeof BUDGET)[]) {
          expect(sizes[name], `${name} passed its budget`).toBeLessThanOrEqual(
            BUDGET[name]
          );
        }
        expect(poolPerSecond).toBeGreaterThanOrEqual(
          MIN_POOL_SIGNATURES_PER_SECOND
        );
      } finally {
        await pool.close();
        await app.close();
      }
    },
    // Two threads sign 80 SLH-DSA signatures: seconds, not the default 5.
    60_000
  );
});

/**
 * The budgets of #1235's measurement (ADR-022 §5), over the 2026-12-08 one,
 * for a realm whose EdDSA and RS256 token keys each lead an ML-DSA-65 pair:
 *
 * - The JWKS with both pairs (6256 bytes) and with both rotated, four pairs
 *   through the retention window (12502), and the SSF JWKS with the event
 *   key's pair (2901): about a quarter of headroom each.
 * - The hybrid RS256 ID token (1361): about a quarter of headroom.
 * - The store of one sign-in (9150): an access token's entry and an ID
 *   token's, 4575 bytes each, nearly all of it the 4412-character ML-DSA-65
 *   signature, with about 1 KB for a claim or a member added later.
 */
const SET_BUDGETS = Object.freeze({
  jwksEdDsaAndRs256Pairs: 7680,
  jwksEdDsaAndRs256PairsRotated: 15360,
  ssfJwksOnePair: 3584,
  idTokenRs256Hybrid: 1792,
  storePerSignIn: 10240,
});

describe('the key sets of every token key, and the store per sign-in (ADR-022 §5, #1235)', () => {
  it('measures the realm JWKS with an EdDSA and an RS256 pair, active and retired, the SSF JWKS and the store per sign-in, within budget', async () => {
    const { app, redis, signer } = await buildApp(PQC_ALG_ML_DSA_65);
    // A realm with an EdDSA and an RS256 token key, each leading an
    // ML-DSA-65 pair of its own, and an event key with its own pair.
    const issuer = 'https://gamma.auth.example.com';
    const realm = {
      id: await signer.addRealm({
        issuer,
        hybridCompanion: PQC_ALG_ML_DSA_65,
        rs256: true,
      }),
      issuer,
    };

    const twoPairs = await jwksOf(app, realm);
    const byAlg = (keys: readonly Record<string, unknown>[], alg: string) =>
      keys.filter((key) => key['alg'] === alg);
    expect(twoPairs.jwks.keys).toHaveLength(4);
    expect(byAlg(twoPairs.jwks.keys, PQC_ALG_ML_DSA_65)).toHaveLength(2);
    for (const alg of ['EdDSA', 'RS256']) {
      expect(byAlg(twoPairs.jwks.keys, alg)[0]?.['pqc_algs']).toEqual([
        PQC_ALG_ML_DSA_65,
      ]);
    }

    await signer.rotateTokenKeys(realm.id);
    await signer.rotateTokenKeys(realm.id, { algorithm: 'RS256' });
    const fourPairs = await jwksOf(app, realm);
    expect(fourPairs.jwks.keys).toHaveLength(8);
    expect(byAlg(fourPairs.jwks.keys, PQC_ALG_ML_DSA_65)).toHaveLength(4);

    // The SSF JWKS: the event key and its partner, which the realm JWKS never
    // publishes (#865).
    const ssf = await signer.signer.getJwks('api', realm.id, 'event_signing');
    const ssfBytes = utf8(JSON.stringify(ssf));
    expect(ssf.keys).toHaveLength(2);
    expect(byAlg(ssf.keys, PQC_ALG_ML_DSA_65)).toHaveLength(1);
    const tokenKids = new Set(fourPairs.jwks.keys.map((key) => key['kid']));
    for (const key of ssf.keys) expect(tokenKids.has(key['kid'])).toBe(false);

    // One sign-in: the access token and the ID token, RS256 by the realm's
    // rule (#309), each kept under its digest until its `exp`.
    const accessToken = await issueAccessTokenWithSignature(
      app,
      realm,
      USER_TOKEN
    );
    const idToken = await issueIdTokenWithSignature(app, realm, ID_TOKEN);
    expect(protectedHeaderOf(idToken.token)).toEqual({
      alg: 'RS256',
      kid: expect.any(String),
      typ: 'JWT',
      // A pair's version; a set with an SLH-DSA key names v1-rc.1.
      pqc_ver: PQC_PARALLEL_HYBRID_ID_V1_RC_0,
      pqc_alg: PQC_ALG_ML_DSA_65,
      pqc_kid: expect.any(String),
    });
    expect(claimsOf(idToken.token)['jti']).toEqual(expect.any(String));
    const accessEntry = storeEntryOf(redis, accessToken.token);
    const idEntry = storeEntryOf(redis, idToken.token);

    const sizes = {
      jwksEdDsaAndRs256Pairs: twoPairs.bytes,
      jwksEdDsaAndRs256PairsRotated: fourPairs.bytes,
      ssfJwksOnePair: ssfBytes,
      idTokenRs256Hybrid: utf8(idToken.token),
      storePerSignIn: accessEntry.bytes + idEntry.bytes,
    };

    console.log(
      [
        '',
        '=== ADR-022 §5 sizes: every token key in a set of its own, ML-DSA-65 partners (bytes) ===',
        row(
          'JWKS, an EdDSA and an RS256 pair',
          sizes.jwksEdDsaAndRs256Pairs,
          budget(
            sizes.jwksEdDsaAndRs256Pairs,
            SET_BUDGETS.jwksEdDsaAndRs256Pairs
          )
        ),
        row(
          'JWKS, both pairs active + retired',
          sizes.jwksEdDsaAndRs256PairsRotated,
          budget(
            sizes.jwksEdDsaAndRs256PairsRotated,
            SET_BUDGETS.jwksEdDsaAndRs256PairsRotated
          )
        ),
        row(
          'SSF JWKS, the event key pair',
          sizes.ssfJwksOnePair,
          budget(sizes.ssfJwksOnePair, SET_BUDGETS.ssfJwksOnePair)
        ),
        row(
          'ID token, RS256 hybrid',
          sizes.idTokenRs256Hybrid,
          `${budget(sizes.idTokenRs256Hybrid, SET_BUDGETS.idTokenRs256Hybrid)}; ${fits(sizes.idTokenRs256Hybrid)}`
        ),
        row(
          'store per sign-in: access + ID token entries',
          sizes.storePerSignIn,
          `${accessEntry.bytes} + ${idEntry.bytes}; ${budget(sizes.storePerSignIn, SET_BUDGETS.storePerSignIn)}`
        ),
        row(
          '  10 000 sign-ins live',
          mib(sizes.storePerSignIn * 10_000),
          'entries alone'
        ),
        '==============================================================================',
        '',
      ].join('\n')
    );

    for (const name of Object.keys(
      SET_BUDGETS
    ) as (keyof typeof SET_BUDGETS)[]) {
      expect(sizes[name], `${name} passed its budget`).toBeLessThanOrEqual(
        SET_BUDGETS[name]
      );
    }

    await app.close();
    // Two 3072-bit RSA keys and two rotations: seconds on a loaded runner.
  }, 60_000);
});
