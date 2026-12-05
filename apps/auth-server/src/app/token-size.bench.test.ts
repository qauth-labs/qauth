import {
  jwsSigningInputDigest,
  PQC_ALG_ML_DSA_65,
  PQC_PARALLEL_HYBRID_ID,
} from '@qauth-labs/core-crypto';
import { jwtPlugin, type TokenRealm } from '@qauth-labs/fastify-plugin-jwt';
import {
  createTestSigner,
  type TestSigner,
} from '@qauth-labs/fastify-plugin-signer/src/testing/memory-signer';
import type { FastifyInstance } from 'fastify';
import Fastify from 'fastify';
import { serializerCompiler, validatorCompiler } from 'fastify-type-provider-zod';
import { describe, expect, it, vi } from 'vitest';

import { supplyRequestRealm, testRealm } from '../testing/request-realm';
import { REDIS_KEYS } from './constants/redis-keys';
import { issueAccessToken, lookupPqcSignature } from './helpers/hybrid-token';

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
 * Size measurement for ADR-005 (#247, re-measured by #1194).
 *
 * Every number comes from the path a deployment with hybrid signing on runs
 * today: the realm's own keys in the in-process signer (#491), the signer's
 * `signHybrid` and `signJws` through the real JWT plugin, `issueAccessToken`
 * writing the ML-DSA-65 signature to the store, the real `/oauth/introspect`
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

/**
 * The budget of each measured number, in bytes, over the 2026-12-04
 * measurement (ADR-005, #1194 amendment):
 *
 * - The tokens have about a quarter of headroom. The agent token's covers an
 *   `act` chain of the full depth 4 as well, and both bearer tokens stay well
 *   under {@link URL_CEILING}.
 * - The introspection responses, the reference endpoint's answer (#1232) and
 *   the store entry are mostly the fixed 4412-character signature. Their budgets leave room for about as much
 *   again as their other members take, not for a second signature.
 * - The JWKS budgets have about a quarter of headroom.
 */
const BUDGET = Object.freeze({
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
});

/**
 * FIPS 204 Table 2: an ML-DSA-65 signature is 3309 bytes, so its unpadded
 * base64url form is always 4412 characters. ML-DSA-87's 4627 bytes would be
 * 6170 characters; the realm signer cannot sign with it until #1198.
 */
const ML_DSA_65_SIGNATURE_BYTES = 3309;
const ML_DSA_87_SIGNATURE_BYTES = 4627;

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
 * A server with hybrid signing on, whose realm holds an EdDSA + ML-DSA-65
 * token pair, the introspection route and the reference endpoint. Every client authenticates and
 * every user is enabled: the bench measures the answer, not the checks.
 */
async function buildApp(): Promise<{
  app: FastifyInstance;
  redis: ReturnType<typeof createRedisDouble>;
  realm: TokenRealm;
  rs256Realm: TokenRealm;
  signer: TestSigner;
}> {
  // A refresh interval of 0, so the JWKS shows a rotation at once.
  const signer = createTestSigner({ hybridSigning: true, refreshIntervalMs: 0 });
  const realm = { id: await signer.addRealm({ issuer: ISSUER }), issuer: ISSUER };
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
    oauthClients: {
      findByClientId: vi.fn(async (_realmId: string, clientId: string) => ({
        id: clientId,
        clientId,
        clientSecretHash: 'hashed-secret',
        enabled: true,
      })),
    },
    users: {
      findById: vi.fn(async (realmId: string, id: string) => ({ id, realmId, enabled: true })),
    },
  } as never);
  app.decorate('passwordHasher', { verifyPassword: vi.fn().mockResolvedValue(true) } as never);
  supplyRequestRealm(app, testRealm({ id: realm.id, issuer: ISSUER }));

  await app.register(jwtPlugin, {
    signer: signer.signer,
    requestRealm: () => realm,
    accessTokenLifespan: 900,
    refreshTokenLifespan: 3600,
    hybridSigningEnabled: true,
    enabledSignatureAlgorithms: ['EdDSA', PQC_ALG_ML_DSA_65],
    pqcSignatureLookup: (keys) => lookupPqcSignature(app, keys),
  });
  await app.register(introspectRoute, { prefix: '/oauth' });
  await app.register(pqcSignatureRoute, { prefix: '/pqc' });
  await app.ready();
  return { app, redis, realm, rs256Realm, signer };
}

/** The introspection response for `token`, asked by the client it was issued to. */
async function introspect(app: FastifyInstance, token: string, clientId: string) {
  const response = await app.inject({
    method: 'POST',
    url: '/oauth/introspect',
    payload: { token, client_id: clientId, client_secret: CLIENT_SECRET },
  });
  expect(response.statusCode).toBe(200);
  const body = response.json() as Record<string, unknown>;
  // Only an active hybrid token's answer carries the signature.
  expect(body['active']).toBe(true);
  expect(body['pqc_alg']).toBe(PQC_ALG_ML_DSA_65);
  return { bytes: utf8(response.body), pqcSignature: body['pqc_signature'] as string };
}

/**
 * The reference endpoint's answer for `token`, fetched by the digest of its
 * signing input with no credentials (ADR-022 §2): the body's bytes.
 */
async function referenceAnswer(app: FastifyInstance, token: string) {
  const response = await app.inject({
    method: 'GET',
    url: `/pqc/signature?digest=${jwsSigningInputDigest(token)}`,
  });
  expect(response.statusCode).toBe(200);
  const body = response.json() as Record<string, unknown>;
  expect(body['pqc_alg']).toBe(PQC_ALG_ML_DSA_65);
  return { bytes: utf8(response.body), pqcSignature: body['pqc_signature'] as string };
}

/** A part of a compact JWS, decoded. The token was signed here a moment ago. */
function jwsPart(token: string, part: 0 | 1): Record<string, unknown> {
  const encoded = token.split('.')[part] ?? '';
  return JSON.parse(Buffer.from(encoded, 'base64url').toString('utf8')) as Record<string, unknown>;
}

const protectedHeaderOf = (token: string) => jwsPart(token, 0);
const claimsOf = (token: string) => jwsPart(token, 1);

/** The store entry `issueAccessToken` wrote for `token`, under its digest (ADR-022 §2). */
function storeEntryOf(redis: ReturnType<typeof createRedisDouble>, token: string) {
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

describe('token sizes on the per-realm signer path (ADR-005, #247, #1194)', () => {
  it('measures tokens, the detached signature, introspection, the reference endpoint, the JWKS and the store, within budget', async () => {
    const { app, redis, realm, rs256Realm, signer } = await buildApp();

    // Tokens, as the token endpoint issues them.
    const userToken = await issueAccessToken(app, realm, USER_TOKEN);
    const agentToken = await issueAccessToken(app, realm, AGENT_TOKEN);
    const idTokenEdDsa = await app.jwtUtils.signIdToken(realm, ID_TOKEN);
    const idTokenRs256 = await app.jwtUtils.signIdToken(rs256Realm, ID_TOKEN);

    // The measured tokens are what a realm signs today: the hybrid access
    // token's header names its version, the ML-DSA-65 key and the `typ`, and
    // its claims carry the realm issuer and the client name; the ID tokens
    // stay classical.
    for (const token of [userToken, agentToken]) {
      expect(protectedHeaderOf(token)).toEqual({
        alg: 'EdDSA',
        kid: expect.any(String),
        typ: 'at+jwt',
        pqc_ver: PQC_PARALLEL_HYBRID_ID,
        pqc_alg: PQC_ALG_ML_DSA_65,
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
    expect(protectedHeaderOf(idTokenRs256)).toMatchObject({ alg: 'RS256', typ: 'JWT' });

    // The store entry of each live access token, and the signature in it.
    const userEntry = storeEntryOf(redis, userToken);
    const agentEntry = storeEntryOf(redis, agentToken);
    const pqcSignature = (JSON.parse(userEntry.value) as { pqcSignature: string }).pqcSignature;

    // What a resource server receives when it introspects each token.
    const userIntrospection = await introspect(app, userToken, PORTAL_CLIENT_ID);
    const agentIntrospection = await introspect(app, agentToken, AGENT_CLIENT_ID);
    expect(userIntrospection.pqcSignature).toBe(pqcSignature);

    // What a verifier without credentials receives from the reference endpoint.
    const userReference = await referenceAnswer(app, userToken);
    expect(userReference.pqcSignature).toBe(pqcSignature);

    // The realm JWKS with its one pair, then after a rotation: the new pair
    // active and the old one retired, published until its retention ends.
    const onePair = await jwksOf(app, realm);
    await signer.rotateTokenKeys(realm.id);
    const twoPairs = await jwksOf(app, realm);
    expect(twoPairs.jwks.keys.map((key) => key['kty'])).toEqual(
      expect.arrayContaining(['OKP', 'OKP', 'AKP', 'AKP'])
    );
    expect(twoPairs.jwks.keys).toHaveLength(4);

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
        '=== ADR-005 sizes on the per-realm signer path, hybrid signing on (bytes) ===',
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
          'detached ML-DSA-65 signature',
          sizes.pqcSignature,
          `FIPS 204; ${fits(sizes.pqcSignature)}`
        ),
        row(
          'detached ML-DSA-87 signature',
          base64urlLength(ML_DSA_87_SIGNATURE_BYTES),
          'FIPS 204 size, not measured: the signer has no ML-DSA-87 key until #1198'
        ),
        row('bearer + ML-DSA-65 signature, if inlined', compound, fits(compound)),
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
          budget(sizes.jwksActiveAndRetiredPair, BUDGET.jwksActiveAndRetiredPair)
        ),
        row(
          'store entry per live access token',
          sizes.storeEntry,
          `key ${storeKey} + value ${storeValue}; ${budget(sizes.storeEntry, BUDGET.storeEntry)}`
        ),
        row('  10 000 live access tokens', mib(sizes.storeEntry * 10_000), 'entries alone'),
        row('  100 000 live access tokens', mib(sizes.storeEntry * 100_000), 'entries alone'),
        '==============================================================================',
        '',
      ].join('\n')
    );

    // The detached signature has the fixed FIPS 204 size, in every token.
    expect(sizes.pqcSignature).toBe(base64urlLength(ML_DSA_65_SIGNATURE_BYTES));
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
      expect(sizes[name], `${name} passed its budget`).toBeLessThanOrEqual(BUDGET[name]);
    }

    await app.close();
  });
});
