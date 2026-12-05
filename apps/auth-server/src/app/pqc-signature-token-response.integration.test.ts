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
  allowConsentScreen,
  baseEnvironment,
  bootAuthServer,
  type BootedAuthServer,
  E2E_PASSWORD,
  E2E_REALM_NAME,
  type E2eInfrastructure,
  generateJwtPem,
  type PemKeyPair,
  pkcePair,
  registerPasswordAccount,
  signInWithPassword,
  startE2eInfrastructure,
} from '../testing/e2e-harness';

/**
 * THE ACCESS TOKEN'S SIGNATURE BESIDE IT IN EVERY TOKEN RESPONSE (ADR-022 §3,
 * issue #1233), against a real Postgres and Redis.
 *
 * With hybrid signing on, each body that hands out an access token carries
 * `access_token_pqc_signature`, its detached ML-DSA-65 signature: the token
 * endpoint for the client credentials, authorization code, refresh token and
 * token exchange (RFC 8693) grants, and `/auth/login`. Each signature
 * verifies over its own access token with the ML-DSA-65 key the realm's JWKS
 * publishes under the token's `pqc_kid`, is the one the reference endpoint
 * serves for the token, and is set in no cookie, URL or other header. The ID
 * token is classical until #1235, so no member sits beside it. With hybrid
 * signing off, no response carries the member.
 *
 * Locally the suite skips when no Docker daemon is reachable; on CI it fails
 * (`requireDockerOrSkip`).
 */

const FORM = { 'content-type': 'application/x-www-form-urlencoded' };
const HYBRID = { HYBRID_SIGNING_ENABLED: 'true', SIGNING_ALGORITHM_MODE: 'ed25519+ml-dsa-65' };
const TOKEN_EXCHANGE = 'urn:ietf:params:oauth:grant-type:token-exchange';
const ACCESS_TOKEN_TYPE = 'urn:ietf:params:oauth:token-type:access_token';
const SIGNATURE_MEMBER = 'access_token_pqc_signature';
const ML_DSA_65 = getSignatureBackend(PQC_ALG_ML_DSA_65, [PQC_ALG_ML_DSA_65]);
const USER_SCOPES = ['openid', 'notes:read'];

interface TestClient {
  readonly id: string;
  readonly secret: string;
  readonly redirectUri: string;
}

/** A machine client: client credentials, and the actor of the token exchange. */
const MACHINE: TestClient = {
  id: 'pqc-body-machine',
  secret: 'pqc-body-machine-secret-of-sufficient-length',
  redirectUri: '',
};
/** An app client: the authorization code and refresh token grants. */
const APP: TestClient = {
  id: 'pqc-body-app',
  secret: 'pqc-body-app-secret-of-sufficient-length-42',
  redirectUri: 'https://app.example.com/callback',
};
/** An agent client: the code flow for its subject token, then token exchange. */
const AGENT: TestClient = {
  id: 'pqc-body-agent',
  secret: 'pqc-body-agent-secret-of-sufficient-length-42',
  redirectUri: 'https://agent.example.com/callback',
};

/** The grants and the route whose answers hand out an access token. */
const ANSWERED_BY = [
  'client_credentials',
  'authorization_code',
  'refresh_token',
  'token-exchange',
  '/auth/login',
] as const;

type AnsweredBy = (typeof ANSWERED_BY)[number];

/** Each answer that hands out an access token, by the grant or route that gave it. */
type Answers = Readonly<Record<AnsweredBy, LightMyRequestResponse>>;

describe('the token response carries the access token signature beside it (#1233)', () => {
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
   * pair. Seeds the three clients.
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
    await seedClients();
  }

  function app(): FastifyInstance {
    if (!booted) throw new Error('server not booted');
    return booted.app;
  }

  async function realmId(): Promise<string> {
    const found = await app().repositories.realms.findByName(E2E_REALM_NAME);
    if (!found) throw new Error(`no realm ${E2E_REALM_NAME}`);
    return found.id;
  }

  async function seedClients(): Promise<void> {
    const realm = await realmId();
    const hash = (secret: string) => app().passwordHasher.hashPassword(secret);
    await app().repositories.oauthClients.create({
      realmId: realm,
      clientId: MACHINE.id,
      clientSecretHash: await hash(MACHINE.secret),
      tokenEndpointAuthMethod: 'client_secret_post',
      name: 'Signature body test machine',
      redirectUris: [],
      scopes: ['reports:read'],
      grantTypes: ['client_credentials'],
      enabled: true,
    });
    await app().repositories.oauthClients.create({
      realmId: realm,
      clientId: APP.id,
      clientSecretHash: await hash(APP.secret),
      tokenEndpointAuthMethod: 'client_secret_post',
      name: 'Signature body test app',
      redirectUris: [APP.redirectUri],
      scopes: USER_SCOPES,
      grantTypes: ['authorization_code', 'refresh_token'],
      enabled: true,
      requirePkce: true,
    });
    await app().repositories.oauthClients.create({
      realmId: realm,
      clientId: AGENT.id,
      clientSecretHash: await hash(AGENT.secret),
      tokenEndpointAuthMethod: 'client_secret_post',
      name: 'Signature body test agent',
      redirectUris: [AGENT.redirectUri],
      scopes: USER_SCOPES,
      grantTypes: ['authorization_code', TOKEN_EXCHANGE],
      isAgent: true,
      enabled: true,
      requirePkce: true,
    });
  }

  function tokenRequest(form: Record<string, string>): Promise<LightMyRequestResponse> {
    return app().inject({
      method: 'POST',
      url: '/oauth/token',
      headers: FORM,
      payload: new URLSearchParams(form).toString(),
    });
  }

  /** The code flow of `client` for the signed-in user of `cookie`, to its token response. */
  async function codeFlow(client: TestClient, cookie: string): Promise<LightMyRequestResponse> {
    const pkce = pkcePair();
    const authorize = await app().inject({
      method: 'GET',
      url: `/oauth/authorize?${new URLSearchParams({
        response_type: 'code',
        client_id: client.id,
        redirect_uri: client.redirectUri,
        scope: USER_SCOPES.join(' '),
        code_challenge: pkce.challenge,
        code_challenge_method: 'S256',
        state: 'pqc-body-state',
      }).toString()}`,
      headers: { cookie },
    });
    expect(authorize.statusCode, authorize.body).toBe(302);
    let location = String(authorize.headers['location']);
    // An agent always gets the consent screen (ADR-015 Decision 11).
    if (location.startsWith('/ui/consent?')) {
      location = await allowConsentScreen(app(), cookie, location);
    }
    const code = new URL(location).searchParams.get('code');
    if (code === null) throw new Error(`authorize returned no code: ${location}`);
    return tokenRequest({
      grant_type: 'authorization_code',
      code,
      redirect_uri: client.redirectUri,
      client_id: client.id,
      client_secret: client.secret,
      code_verifier: pkce.verifier,
    });
  }

  /** The body of a `200` answer. */
  function bodyOf(response: LightMyRequestResponse): Record<string, unknown> {
    expect(response.statusCode, response.body).toBe(200);
    return response.json<Record<string, unknown>>();
  }

  /**
   * A new user signs in, consents to the app and the agent, and every grant
   * and route that hands out an access token answers once.
   */
  async function answers(email: string): Promise<Answers> {
    const realm = await realmId();
    const userId = await registerPasswordAccount(app(), email);
    for (const { id } of [APP, AGENT]) {
      const client = await app().repositories.oauthClients.findByClientId(realm, id);
      if (!client) throw new Error(`client ${id} missing`);
      await app().repositories.oauthConsents.upsertGrant(realm, userId, client.id, USER_SCOPES);
    }
    const cookie = (await signInWithPassword(app(), email, E2E_PASSWORD)).header() as string;

    const clientCredentials = await tokenRequest({
      grant_type: 'client_credentials',
      client_id: MACHINE.id,
      client_secret: MACHINE.secret,
      scope: 'reports:read',
    });

    const authorizationCode = await codeFlow(APP, cookie);
    const refreshToken = bodyOf(authorizationCode)['refresh_token'];
    if (typeof refreshToken !== 'string') {
      throw new Error(`the code exchange issued no refresh token: ${authorizationCode.body}`);
    }
    const refreshed = await tokenRequest({
      grant_type: 'refresh_token',
      refresh_token: refreshToken,
      client_id: APP.id,
      client_secret: APP.secret,
    });

    const subject = String(bodyOf(await codeFlow(AGENT, cookie))['access_token']);
    const actor = String(bodyOf(clientCredentials)['access_token']);
    const exchanged = await tokenRequest({
      grant_type: TOKEN_EXCHANGE,
      subject_token: subject,
      subject_token_type: ACCESS_TOKEN_TYPE,
      actor_token: actor,
      actor_token_type: ACCESS_TOKEN_TYPE,
      client_id: AGENT.id,
      client_secret: AGENT.secret,
      scope: 'notes:read',
    });

    const login = await app().inject({
      method: 'POST',
      url: '/auth/login',
      payload: { email, password: E2E_PASSWORD },
    });

    return {
      client_credentials: clientCredentials,
      authorization_code: authorizationCode,
      refresh_token: refreshed,
      'token-exchange': exchanged,
      '/auth/login': login,
    };
  }

  /** The realm's JWKS, as any verifier fetches it. */
  async function jwks(): Promise<Record<string, unknown>[]> {
    const response = await app().inject({ method: 'GET', url: '/.well-known/jwks.json' });
    expect(response.statusCode).toBe(200);
    return response.json<{ keys: Record<string, unknown>[] }>().keys;
  }

  /** Whether `signature` verifies over `token` under the ML-DSA-65 key its signed `pqc_kid` names. */
  async function verifies(token: string, signature: string): Promise<boolean> {
    const header = decodeProtectedHeader(token);
    expect(header['pqc_alg']).toBe(PQC_ALG_ML_DSA_65);
    const key = (await jwks()).find((candidate) => candidate['kid'] === header['pqc_kid']);
    expect(key?.['kty']).toBe('AKP');
    expect(key?.['alg']).toBe(PQC_ALG_ML_DSA_65);
    try {
      ML_DSA_65.verify(
        ML_DSA_65.importKey(String(key?.['pub']), 'public'),
        extractJwsSigningInput(token),
        new Uint8Array(Buffer.from(signature, 'base64url'))
      );
      return true;
    } catch {
      return false;
    }
  }

  describe('with hybrid signing on', () => {
    let answered: Answers | undefined;

    beforeAll(async () => {
      if (!dockerUp) return;
      await bootFresh(HYBRID);
      expect(app().jwtUtils.isHybridSigningEnabled()).toBe(true);
      answered = await answers('pqc-body-hybrid@example.test');
    }, 180_000);

    function answer(by: AnsweredBy): LightMyRequestResponse {
      if (!answered) throw new Error('no answers');
      return answered[by];
    }

    it.each(ANSWERED_BY)(
      'the %s answer carries a signature that verifies over its own access token',
      async (by) => {
        const body = bodyOf(answer(by));
        const token = String(body['access_token']);
        const signature = body[SIGNATURE_MEMBER];
        expect(typeof signature, `${by}: ${JSON.stringify(Object.keys(body))}`).toBe('string');

        expect(await verifies(token, String(signature))).toBe(true);
        // The signature the reference endpoint serves for the same token.
        const reference = await app().inject({
          method: 'GET',
          url: `/pqc/signature?digest=${jwsSigningInputDigest(token)}`,
        });
        expect(reference.statusCode, reference.body).toBe(200);
        expect(reference.json<Record<string, unknown>>()['pqc_signature']).toBe(signature);
      },
      60_000
    );

    it("binds each signature to its own token: none verifies over another answer's token", async () => {
      const tokens = ANSWERED_BY.map((by) => {
        const body = bodyOf(answer(by));
        return {
          by,
          token: String(body['access_token']),
          signature: String(body[SIGNATURE_MEMBER]),
        };
      });
      expect(new Set(tokens.map(({ signature }) => signature)).size).toBe(tokens.length);
      for (const [index, { by, signature }] of tokens.entries()) {
        const other = tokens[(index + 1) % tokens.length];
        expect(await verifies(other?.token ?? '', signature), `${by} over ${other?.by}`).toBe(
          false
        );
      }
    }, 60_000);

    it.each(ANSWERED_BY)('the %s answer sets the signature in no cookie, URL or header', (by) => {
      const response = answer(by);
      const signature = String(bodyOf(response)[SIGNATURE_MEMBER]);
      expect(response.headers['location']).toBeUndefined();
      for (const [name, value] of Object.entries(response.headers)) {
        expect(String(value).includes(signature), name).toBe(false);
        // Not even a piece of it, as a cut cookie or URL would hold.
        expect(String(value).includes(signature.slice(0, 64)), name).toBe(false);
      }
      expect(response.headers['cache-control']).toMatch(/no-store/);
    });

    it('puts no signature member beside the ID token, which is classical until #1235', () => {
      const body = bodyOf(answer('authorization_code'));
      expect(typeof body['id_token']).toBe('string');
      expect(decodeProtectedHeader(String(body['id_token']))).not.toHaveProperty('pqc_alg');
      expect(body).not.toHaveProperty('id_token_pqc_signature');
    });
  });

  describe('with hybrid signing off', () => {
    let answered: Answers | undefined;

    beforeAll(async () => {
      if (!dockerUp) return;
      await bootFresh({});
      expect(app().jwtUtils.isHybridSigningEnabled()).toBe(false);
      answered = await answers('pqc-body-classical@example.test');
    }, 180_000);

    it.each(ANSWERED_BY)('the %s answer carries no signature member', (by) => {
      if (!answered) throw new Error('no answers');
      const body = bodyOf(answered[by]);
      expect(decodeProtectedHeader(String(body['access_token']))).not.toHaveProperty('pqc_alg');
      expect(body).not.toHaveProperty(SIGNATURE_MEMBER);
      expect(Object.keys(body).filter((name) => name.includes('pqc'))).toEqual([]);
    });
  });
});
