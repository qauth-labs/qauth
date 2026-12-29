import { requireDockerOrSkip } from '@qauth-labs/shared-testing';
import type { FastifyInstance, LightMyRequestResponse } from 'fastify';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import {
  baseEnvironment,
  bootAuthServer,
  type BootedAuthServer,
  E2E_REALM_NAME,
  type E2eInfrastructure,
  generateJwtPem,
  type PemKeyPair,
  resetE2eState,
  startE2eInfrastructure,
} from '../testing/e2e-harness';

/**
 * EACH RESOURCE SERVER HAS ITS OWN INTROSPECTION BUDGET (#750), against a real
 * Postgres and Redis. Two resource servers call `POST /oauth/introspect` from
 * one address, as two services behind one NAT or on one host do. The
 * endpoint counts each authenticated client against its own budget, so one
 * resource server that introspects many real tokens, or bursts past its
 * budget, never makes the other's introspection fail; the address is counted
 * only for refused client authentications (`INTROSPECT_RATE_LIMIT`, 30 a
 * minute by default), which neither makes.
 *
 * Locally the suite skips when no Docker daemon is reachable; on CI it fails
 * (`requireDockerOrSkip`).
 */

const FORM = { 'content-type': 'application/x-www-form-urlencoded' };
const RESOURCE_A = 'https://notes.example.com/mcp';
const RESOURCE_B = 'https://calendar.example.com/mcp';
/** The one address both resource servers call from. */
const SHARED_ADDRESS = '203.0.113.50';

interface Seeded {
  readonly clientId: string;
  readonly secret: string;
}

let infra: E2eInfrastructure | undefined;
let jwt: PemKeyPair | undefined;
let dockerUp = false;

beforeAll(async () => {
  dockerUp = await requireDockerOrSkip();
  if (!dockerUp) return;
  infra = await startE2eInfrastructure();
  jwt = await generateJwtPem();
}, 240_000);

afterAll(async () => {
  await infra?.teardown();
});

describe('per-client introspection budgets (#750, real containers)', () => {
  let booted: BootedAuthServer | undefined;

  beforeAll(async () => {
    if (!dockerUp || !infra || !jwt) return;
    booted = await bootAuthServer({
      ...baseEnvironment(infra, jwt),
      // The suite mints a hundred tokens from one address; the token limit is
      // not what it tests. The introspection limits keep their defaults.
      TOKEN_RATE_LIMIT: '1000',
    });
  }, 240_000);

  afterAll(async () => {
    await booted?.close();
  });

  beforeEach(async (ctx) => {
    if (!dockerUp || !booted) {
      ctx.skip();
      return;
    }
    await resetE2eState(booted.app);
  });

  function app(): FastifyInstance {
    if (!booted) throw new Error('server not booted');
    return booted.app;
  }

  async function realmId(): Promise<string> {
    const realm = await app().repositories.realms.findByName(E2E_REALM_NAME);
    if (!realm) throw new Error('default realm missing');
    return realm.id;
  }

  /**
   * A confidential client whose tokens carry `audience`, and which is
   * authoritative for it at introspection.
   */
  async function seedClient(
    clientId: string,
    audience: string,
    extra: { introspectionRateLimit?: number } = {}
  ): Promise<Seeded> {
    const secret = `${clientId}-secret-0123456789abcdef`;
    await app().repositories.oauthClients.create({
      realmId: await realmId(),
      clientId,
      clientSecretHash: await app().passwordHasher.hashPassword(secret),
      tokenEndpointAuthMethod: 'client_secret_post',
      name: `E2E ${clientId}`,
      redirectUris: [],
      // A machine token needs a scope (RFC 9700): one of its own.
      scopes: ['notes:read'],
      grantTypes: ['client_credentials'],
      audience: [audience],
      enabled: true,
      requirePkce: false,
      ...extra,
    });
    return { clientId, secret };
  }

  /** A real access token of `client`, from the token endpoint. */
  async function mint(client: Seeded): Promise<string> {
    const response = await app().inject({
      method: 'POST',
      url: '/oauth/token',
      headers: FORM,
      payload: new URLSearchParams({
        grant_type: 'client_credentials',
        client_id: client.clientId,
        client_secret: client.secret,
        scope: 'notes:read',
      }).toString(),
    });
    expect(response.statusCode, response.body).toBe(200);
    return response.json<{ access_token: string }>().access_token;
  }

  /** `token` introspected by the resource server `client`, from the shared address. */
  function introspect(
    client: Seeded,
    token: string
  ): Promise<LightMyRequestResponse> {
    return app().inject({
      method: 'POST',
      url: '/oauth/introspect',
      headers: FORM,
      remoteAddress: SHARED_ADDRESS,
      payload: new URLSearchParams({
        token,
        client_id: client.clientId,
        client_secret: client.secret,
      }).toString(),
    });
  }

  it("lets one resource server introspect 100 distinct real tokens without failing another's introspection", async () => {
    const appA = await seedClient('notes-agent', RESOURCE_A);
    const appB = await seedClient('calendar-agent', RESOURCE_B);
    const serverA = await seedClient('notes-rs', RESOURCE_A);
    const serverB = await seedClient('calendar-rs', RESOURCE_B);

    const tokens: string[] = [];
    for (let minted = 0; minted < 100; minted += 1)
      tokens.push(await mint(appA));
    expect(new Set(tokens).size).toBe(100);
    const tokenB = await mint(appB);

    // A hundred calls from one address, past the 30 a minute the address
    // limit allowed: each counts against notes-rs alone.
    for (const token of tokens) {
      const answer = await introspect(serverA, token);
      expect(answer.statusCode, answer.body).toBe(200);
      expect(answer.json()).toMatchObject({ active: true, aud: RESOURCE_A });
    }

    const answerB = await introspect(serverB, tokenB);
    expect(answerB.statusCode, answerB.body).toBe(200);
    expect(answerB.json()).toMatchObject({ active: true, aud: RESOURCE_B });
  }, 180_000);

  it('answers a burst past one client’s budget with 429 for that client only', async () => {
    const appA = await seedClient('notes-agent', RESOURCE_A);
    const appB = await seedClient('calendar-agent', RESOURCE_B);
    // An admin gave notes-rs a budget of its own: 5 a window.
    const serverA = await seedClient('notes-rs', RESOURCE_A, {
      introspectionRateLimit: 5,
    });
    const serverB = await seedClient('calendar-rs', RESOURCE_B);
    const tokenA = await mint(appA);
    const tokenB = await mint(appB);

    for (let call = 0; call < 5; call += 1) {
      const answer = await introspect(serverA, tokenA);
      expect(answer.statusCode, answer.body).toBe(200);
    }
    const over = await introspect(serverA, tokenA);
    expect(over.statusCode, over.body).toBe(429);
    expect(Number(over.headers['retry-after'])).toBeGreaterThan(0);

    // calendar-rs, from the same address, keeps its whole budget.
    for (let call = 0; call < 5; call += 1) {
      const answer = await introspect(serverB, tokenB);
      expect(answer.statusCode, answer.body).toBe(200);
      expect(answer.json()).toMatchObject({ active: true });
    }
    // notes-rs stays refused for the rest of its window.
    expect((await introspect(serverA, tokenA)).statusCode).toBe(429);

    // Each client has its own count, and the address none: no client
    // authentication failed.
    const realm = await realmId();
    const rowA = await app().repositories.oauthClients.findByClientId(
      realm,
      'notes-rs'
    );
    const rowB = await app().repositories.oauthClients.findByClientId(
      realm,
      'calendar-rs'
    );
    const keys = await app().redis.keys('*introspect:*');
    expect(
      keys.some((key) => key.endsWith(`introspect:client:${realm}:${rowA?.id}`))
    ).toBe(true);
    expect(
      keys.some((key) => key.endsWith(`introspect:client:${realm}:${rowB?.id}`))
    ).toBe(true);
    expect(keys.some((key) => key.includes('introspect:refusals:'))).toBe(
      false
    );
  }, 120_000);
});
