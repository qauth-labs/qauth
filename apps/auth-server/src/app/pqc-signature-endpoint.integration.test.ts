import {
  extractJwsSigningInput,
  getSignatureBackend,
  jwsSigningInputDigest,
  PQC_ALG_ML_DSA_65,
} from '@qauth-labs/core-crypto';
import { requireDockerOrSkip, truncateDomainTablesStatement } from '@qauth-labs/shared-testing';
import type { FastifyInstance, LightMyRequestResponse } from 'fastify';
import { decodeProtectedHeader } from 'jose';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import {
  baseEnvironment,
  bootAuthServer,
  type BootedAuthServer,
  decodeJwtClaims,
  E2E_REALM_NAME,
  type E2eInfrastructure,
  generateJwtPem,
  type PemKeyPair,
  startE2eInfrastructure,
} from '../testing/e2e-harness';
import { REDIS_KEYS } from './constants/redis-keys';

/**
 * THE REFERENCE ENDPOINT OF HYBRID TOKENS' POST-QUANTUM SIGNATURES (ADR-022
 * §2, issue #1232), against a real Postgres and Redis.
 *
 * A token from the token endpoint, signed hybrid, has its ML-DSA-65 signature
 * served at `GET /pqc/signature?digest=<d>` with no credentials, and the
 * signature verifies over the token's JWS Signing Input with the ML-DSA-65
 * key the realm's JWKS publishes under the token's `pqc_kid`. An unknown
 * digest and an expired token's digest answer 404, a malformed digest 400,
 * and a cache may keep an answer no longer than the token lives. The
 * discovery documents name the endpoint while hybrid signing is on, and not
 * while it is off.
 *
 * Locally the suite skips when no Docker daemon is reachable; on CI it fails
 * (`requireDockerOrSkip`).
 */

const FORM = { 'content-type': 'application/x-www-form-urlencoded' };
const HYBRID = { HYBRID_SIGNING_ENABLED: 'true', SIGNING_ALGORITHM_MODE: 'ed25519+ml-dsa-65' };
const MACHINE_ID = 'pqc-reference-machine';
const MACHINE_SECRET = 'pqc-reference-machine-secret-of-sufficient-length';
const ML_DSA_65 = getSignatureBackend(PQC_ALG_ML_DSA_65, [PQC_ALG_ML_DSA_65]);
const METADATA_PATHS = [
  '/.well-known/oauth-authorization-server',
  '/.well-known/openid-configuration',
];

describe('GET /pqc/signature serves a hybrid token signature by reference (#1232)', () => {
  let infra: E2eInfrastructure | undefined;
  let jwt: PemKeyPair | undefined;
  let booted: BootedAuthServer | undefined;
  let dockerUp = false;

  beforeAll(async () => {
    dockerUp = await requireDockerOrSkip();
    if (!dockerUp) return;
    infra = await startE2eInfrastructure();
    jwt = await generateJwtPem();
  }, 240_000);

  afterAll(async () => {
    await booted?.close();
    await infra?.teardown();
  });

  beforeEach((ctx) => {
    if (!dockerUp) ctx.skip();
  });

  /**
   * Boot a deployment with `extra` on an empty database, with no key variable:
   * with hybrid signing on, the key boot step generates the realm's hybrid
   * pair. Seeds a machine client.
   */
  async function bootFresh(extra: Record<string, string>): Promise<void> {
    if (!infra || !jwt) throw new Error('infrastructure not started');
    await booted?.close();
    booted = undefined;
    const throwaway = await bootAuthServer(baseEnvironment(infra, jwt));
    await throwaway.app.dbPool.query(truncateDomainTablesStatement());
    await throwaway.app.redis.flushdb();
    await throwaway.close();

    const environment: Record<string, string> = { ...baseEnvironment(infra, jwt), ...extra };
    delete environment['JWT_PRIVATE_KEY'];
    delete environment['JWT_PUBLIC_KEY'];
    booted = await bootAuthServer(environment);

    const realmId = (await realm()).id;
    await app().repositories.oauthClients.create({
      realmId,
      clientId: MACHINE_ID,
      clientSecretHash: await app().passwordHasher.hashPassword(MACHINE_SECRET),
      tokenEndpointAuthMethod: 'client_secret_post',
      name: 'Reference endpoint test machine',
      redirectUris: [],
      scopes: ['reports:read'],
      grantTypes: ['client_credentials'],
      enabled: true,
    });
  }

  function app(): FastifyInstance {
    if (!booted) throw new Error('server not booted');
    return booted.app;
  }

  async function realm(): Promise<{ id: string }> {
    const found = await app().repositories.realms.findByName(E2E_REALM_NAME);
    if (!found) throw new Error(`no realm ${E2E_REALM_NAME}`);
    return { id: found.id };
  }

  /** A token of the machine client, from the token endpoint. */
  async function machineToken(): Promise<string> {
    const response = await app().inject({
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
    return response.json<{ access_token: string }>().access_token;
  }

  /** The reference endpoint's answer for `digest`, asked with no credentials. */
  function reference(digest: string | undefined): Promise<LightMyRequestResponse> {
    const query = digest === undefined ? '' : `?digest=${encodeURIComponent(digest)}`;
    return app().inject({ method: 'GET', url: `/pqc/signature${query}` });
  }

  /** The `max-age` of a 200 answer, after checking the rest of its Cache-Control. */
  function maxAgeOf(response: LightMyRequestResponse): number {
    const cacheControl = String(response.headers['cache-control']);
    expect(cacheControl).toMatch(/^public, max-age=\d+, immutable$/);
    return Number(/max-age=(\d+)/.exec(cacheControl)?.[1]);
  }

  /** Assert a problem document of `status` that no cache keeps. */
  function expectProblem(response: LightMyRequestResponse, status: number): void {
    expect(response.statusCode, response.body).toBe(status);
    expect(String(response.headers['content-type'])).toMatch(/^application\/problem\+json/);
    expect(response.headers['cache-control']).toBe('no-store');
    expect(response.json<{ status: number }>().status).toBe(status);
  }

  describe('with hybrid signing on', () => {
    beforeAll(async () => {
      if (!dockerUp) return;
      await bootFresh(HYBRID);
    }, 120_000);

    it('serves, with no credentials, a signature that verifies with the realm ML-DSA-65 key', async () => {
      const token = await machineToken();
      const header = decodeProtectedHeader(token);
      expect(header['pqc_alg']).toBe(PQC_ALG_ML_DSA_65);

      const response = await reference(jwsSigningInputDigest(token));

      expect(response.statusCode, response.body).toBe(200);
      expect(String(response.headers['content-type'])).toMatch(/^application\/json/);
      const body = response.json<Record<string, unknown>>();
      expect(Object.keys(body).sort()).toEqual(['pqc_alg', 'pqc_signature']);
      expect(body['pqc_alg']).toBe(PQC_ALG_ML_DSA_65);

      // The key any verifier obtains: the realm's JWKS, under the token's
      // signed `pqc_kid`.
      const jwks = await app().inject({ method: 'GET', url: '/.well-known/jwks.json' });
      expect(jwks.statusCode).toBe(200);
      const key = jwks
        .json<{ keys: Record<string, unknown>[] }>()
        .keys.find((candidate) => candidate['kid'] === header['pqc_kid']);
      expect(key?.['kty']).toBe('AKP');
      expect(key?.['alg']).toBe(PQC_ALG_ML_DSA_65);
      const publicKey = ML_DSA_65.importKey(String(key?.['pub']), 'public');
      const signature = new Uint8Array(Buffer.from(String(body['pqc_signature']), 'base64url'));
      expect(() =>
        ML_DSA_65.verify(publicKey, extractJwsSigningInput(token), signature)
      ).not.toThrow();
      // And it is the signature introspection hands out for the same token.
      expect(
        await app().redis.get(REDIS_KEYS.PQC_SIGNATURE(jwsSigningInputDigest(token)))
      ).toContain(String(body['pqc_signature']));
    });

    it('lets a cache keep the answer no longer than the token lives', async () => {
      const token = await machineToken();
      const exp = Number(decodeJwtClaims(token)['exp']);

      // The server reads its clock after this one, so the token's remaining
      // lifetime it sees is at most this.
      const remainingBefore = exp - Date.now() / 1000;
      const response = await reference(jwsSigningInputDigest(token));

      expect(response.statusCode, response.body).toBe(200);
      const maxAge = maxAgeOf(response);
      expect(maxAge).toBeGreaterThan(0);
      expect(maxAge).toBeLessThanOrEqual(remainingBefore);
    });

    it('answers 404 for a digest no token of the realm has', async () => {
      const unknown = jwsSigningInputDigest('eyJhbGciOiJFZERTQSJ9.eyJzdWIiOiJub2JvZHkifQ.sig');

      expectProblem(await reference(unknown), 404);
    });

    it('answers 404 once the token has expired', async () => {
      const { issueAccessToken } = await import('./helpers/hybrid-token');
      const token = await issueAccessToken(app(), await realm(), {
        sub: MACHINE_ID,
        clientId: MACHINE_ID,
        scope: 'reports:read',
        expiresInOverride: 1,
      });
      const digest = jwsSigningInputDigest(token);
      const exp = Number(decodeJwtClaims(token)['exp']);

      // While it lives, a cache may keep the answer only until its `exp`. The
      // token lives a second at most, so it may be gone already.
      const live = await reference(digest);
      if (Date.now() / 1000 < exp - 0.1) {
        expect(live.statusCode, live.body).toBe(200);
        expect(maxAgeOf(live)).toBeLessThanOrEqual(1);
      }

      // Past its `exp`, nothing is served, whether or not the entry is gone yet.
      const wait = Math.max(0, exp * 1000 - Date.now()) + 1_100;
      await new Promise((resolve) => setTimeout(resolve, wait));
      expectProblem(await reference(digest), 404);
    });

    it.each([
      ['no digest', undefined],
      ['an empty digest', ''],
      ['a digest of 42 characters', 'A'.repeat(42)],
      ['a digest of 44 characters', 'A'.repeat(44)],
      ['a padded digest', `${'A'.repeat(43)}=`],
      ['a digest in the standard alphabet', `${'A'.repeat(42)}+`],
    ])('answers 400 for %s', async (_name, digest) => {
      expectProblem(await reference(digest), 400);
    });

    it.each(METADATA_PATHS)('%s names the endpoint on the realm issuer', async (url) => {
      const response = await app().inject({ method: 'GET', url });

      expect(response.statusCode, response.body).toBe(200);
      const metadata = response.json<Record<string, unknown>>();
      const issuer = String(metadata['issuer']).replace(/\/+$/, '');
      expect(metadata['pqc_signature_endpoint']).toBe(`${issuer}/pqc/signature`);
    });
  });

  describe('with hybrid signing off', () => {
    beforeAll(async () => {
      if (!dockerUp) return;
      await bootFresh({});
    }, 120_000);

    it.each(METADATA_PATHS)('%s does not name the endpoint', async (url) => {
      const response = await app().inject({ method: 'GET', url });

      expect(response.statusCode, response.body).toBe(200);
      expect(response.json()).not.toHaveProperty('pqc_signature_endpoint');
    });

    it('answers 404 for a classical token, which has no post-quantum half', async () => {
      const token = await machineToken();
      expect(decodeProtectedHeader(token)).not.toHaveProperty('pqc_alg');

      expectProblem(await reference(jwsSigningInputDigest(token)), 404);
    });
  });
});
