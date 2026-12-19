import {
  createFixtureNetwork,
  type EgressTransport,
  type FixtureNetwork,
  type FixtureServer,
} from '@qauth-labs/fastify-plugin-egress/src/testing/egress-fixtures';
import { requireDockerOrSkip } from '@qauth-labs/shared-testing';
import type { FastifyInstance, LightMyRequestResponse } from 'fastify';
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';

import {
  baseEnvironment,
  bootAuthServer,
  type BootedAuthServer,
  E2E_PASSWORD,
  type E2eInfrastructure,
  generateJwtPem,
  type PemKeyPair,
  registerPasswordAccount,
  resetE2eState,
  startE2eInfrastructure,
} from '../testing/e2e-harness';

/**
 * THE CIMD VALIDATOR OF THE DEVELOPER API, END TO END (#604, ADR-020 §3).
 *
 * The real app boots with Postgres and Redis. The egress client refuses every
 * address that is not public, so, as the egress library's own tests do, this
 * suite replaces only its two network edges: a DNS table and a dialler that
 * routes the addresses below to local HTTPS servers. Every check between, the
 * address checks included, is the production code.
 *
 * Covers the acceptance criteria of #604 that need a server: a URL that
 * resolves to a private, loopback or link-local address is refused, nothing is
 * fetched from it and the finding says why; an anonymous caller is refused;
 * the per-developer limit answers 429; and the answer never holds the
 * document or its answer's headers.
 *
 * Locally the suite skips when no Docker daemon is reachable; on CI it fails
 * (`requireDockerOrSkip`).
 */

const network = vi.hoisted(() => ({ current: undefined as EgressTransport | undefined }));

// The production client's network edges: the fixture network while a test
// sets one, the real ones otherwise.
vi.mock('../../../../libs/server/egress/src/lib/transport', async (importOriginal) => {
  const actual = await importOriginal<Record<string, unknown>>();
  const real = actual['NODE_TRANSPORT'] as EgressTransport;
  const current = (): EgressTransport => network.current ?? real;
  return {
    ...actual,
    NODE_TRANSPORT: {
      resolveHost: (...args: Parameters<EgressTransport['resolveHost']>) =>
        current().resolveHost(...args),
      exchange: (...args: Parameters<EgressTransport['exchange']>) => current().exchange(...args),
    },
  };
});

const VALIDATE = '/developer/v1-rc.0/cimd/validate';
/** The most validations one developer may make per window in this suite. */
const PER_DEVELOPER = 4;

/** A host on a public address, serving the document. */
const PUBLIC_ADDRESS = '93.184.215.14';
const DOCUMENT_URL = 'https://client.egress.test/oauth/client.json';

/** Hosts on addresses QAuth never fetches from, each with a server that must see nothing. */
const PRIVATE = { host: 'private.egress.test', address: '10.0.0.9' };
const LOOPBACK = { host: 'loopback.egress.test', address: '127.0.0.1' };
const LINK_LOCAL = { host: 'metadata.egress.test', address: '169.254.169.254' };

/** A value the document carries that no answer may hold. */
const MARKER = 'never-echo-7f3a';

describe('the CIMD validator of the developer API (#604, real containers)', () => {
  let infra: E2eInfrastructure | undefined;
  let jwt: PemKeyPair | undefined;
  let net: FixtureNetwork | undefined;
  let booted: BootedAuthServer | undefined;
  let publicServer: FixtureServer;
  let refusedServers: FixtureServer[] = [];
  let dockerUp = false;
  let accounts = 0;

  beforeAll(async () => {
    dockerUp = await requireDockerOrSkip();
    if (!dockerUp) return;
    infra = await startE2eInfrastructure();
    jwt = await generateJwtPem();
    net = await createFixtureNetwork();
    publicServer = await net.serve(PUBLIC_ADDRESS, () => undefined);
    const fixtures = net;
    refusedServers = await Promise.all(
      [PRIVATE, LOOPBACK, LINK_LOCAL].map(({ address }) =>
        fixtures.serve(address, (_req, _body, res) => {
          res.writeHead(200, { 'content-type': 'application/json' });
          res.end(JSON.stringify({ secret: MARKER }));
        })
      )
    );
    booted = await bootAuthServer({
      ...baseEnvironment(infra, jwt),
      REGISTRATION_RATE_LIMIT: '10000',
      CIMD_VALIDATE_RATE_LIMIT: '10000',
      CIMD_VALIDATE_USER_RATE_LIMIT: String(PER_DEVELOPER),
    });
  }, 240_000);

  afterAll(async () => {
    network.current = undefined;
    await booted?.close();
    await net?.close();
    await infra?.teardown();
  });

  beforeEach(async (ctx) => {
    if (!dockerUp || !booted || !net) {
      ctx.skip();
      return;
    }
    await resetE2eState(booted.app);
    net.dns.clear();
    net.dns.set('client.egress.test', [PUBLIC_ADDRESS]);
    for (const { host, address } of [PRIVATE, LOOPBACK, LINK_LOCAL]) net.dns.set(host, [address]);
    // A name with one public and one private address: refused all the same.
    net.dns.set('mixed.egress.test', [PUBLIC_ADDRESS, PRIVATE.address]);
    for (const server of [publicServer, ...refusedServers]) server.requests.length = 0;
    publicServer.handler = (_req, _body, res) => {
      res.writeHead(200, {
        'content-type': 'application/json',
        'set-cookie': `session=${MARKER}`,
        'x-internal-token': MARKER,
      });
      res.end(
        JSON.stringify({
          client_id: DOCUMENT_URL,
          client_name: MARKER,
          redirect_uris: [`https://client.egress.test/cb#${MARKER}`],
          logo_uri: `https://client.egress.test/${MARKER}.png`,
          [MARKER]: MARKER,
        })
      );
    };
    network.current = net.transport;
  });

  function app(): FastifyInstance {
    if (!booted) throw new Error('server not booted');
    return booted.app;
  }

  /** A verified account's token, from `/auth/login` as the portal signs in. */
  async function developerToken(): Promise<string> {
    const email = `cimd-${++accounts}-${Date.now()}@example.com`;
    await registerPasswordAccount(app(), email);
    const login = await app().inject({
      method: 'POST',
      url: '/auth/login',
      payload: { email, password: E2E_PASSWORD },
    });
    expect(login.statusCode, login.body).toBe(200);
    return login.json<{ access_token: string }>().access_token;
  }

  function validate(url: string, token?: string): Promise<LightMyRequestResponse> {
    return app().inject({
      method: 'POST',
      url: VALIDATE,
      headers: token === undefined ? {} : { authorization: `Bearer ${token}` },
      payload: { url },
    });
  }

  it.each([
    ['a private address', `https://${PRIVATE.host}/client.json`],
    ['a loopback address', `https://${LOOPBACK.host}/client.json`],
    ['a link-local address', `https://${LINK_LOCAL.host}/latest/meta-data`],
    ['a public and a private address', 'https://mixed.egress.test/client.json'],
    ['a literal private address', `https://${PRIVATE.address}/client.json`],
  ])('refuses a URL that resolves to %s, fetches nothing, and says why', async (_name, url) => {
    const response = await validate(url, await developerToken());

    expect(response.statusCode, response.body).toBe(200);
    const body = response.json<{
      verdict: string;
      findings: { code: string; message: string }[];
    }>();
    expect(body.verdict).toBe('refused');
    expect(body.findings).toEqual([
      expect.objectContaining({
        code: 'fetch_address_not_public',
        severity: 'error',
        field: 'url',
        message: expect.stringMatching(/not public: a private, loopback, link-local/),
      }),
    ]);
    for (const server of [publicServer, ...refusedServers]) expect(server.requests).toHaveLength(0);
    expect(response.body).not.toContain(MARKER);
  });

  it('refuses an anonymous caller before anything is fetched', async () => {
    const response = await validate(DOCUMENT_URL);

    expect(response.statusCode).toBe(401);
    expect(response.json()).toMatchObject({ code: 'unauthorized' });
    expect(publicServer.requests).toHaveLength(0);
  });

  it('answers 429 with Retry-After past the per-developer limit, and fetches nothing more', async () => {
    const token = await developerToken();
    for (let call = 0; call < PER_DEVELOPER; call += 1) {
      expect((await validate(DOCUMENT_URL, token)).statusCode).toBe(200);
    }

    const limited = await validate(DOCUMENT_URL, token);

    expect(limited.statusCode).toBe(429);
    expect(Number(limited.headers['retry-after'])).toBeGreaterThan(0);
    expect(publicServer.requests).toHaveLength(PER_DEVELOPER);
    // Another developer has a count of their own.
    expect((await validate(DOCUMENT_URL, await developerToken())).statusCode).toBe(200);
  });

  it('answers findings only: never the document, its members or its headers', async () => {
    const response = await validate(DOCUMENT_URL, await developerToken());

    expect(response.statusCode, response.body).toBe(200);
    expect(publicServer.requests).toHaveLength(1);
    expect(publicServer.requests[0]?.headers['accept']).toContain('application/json');
    const body = response.json<{ verdict: string; findings: { code: string; field: string }[] }>();
    expect(Object.keys(body).sort()).toEqual(['findings', 'verdict']);
    expect(body.verdict).toBe('refused');
    expect(body.findings).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ code: 'redirect_uri_fragment', field: 'redirect_uris[0]' }),
      ])
    );
    expect(response.body).not.toContain(MARKER);
    expect(response.headers['set-cookie']).toBeUndefined();
    expect(response.headers['x-internal-token']).toBeUndefined();
    expect(response.headers['cache-control']).toBe('no-store');
  });

  it("stores nothing, and leaves authorization's document cache alone", async () => {
    const before = await app().redis.keys('cimd:*');

    await validate(DOCUMENT_URL, await developerToken());

    expect(await app().redis.keys('cimd:*')).toEqual(before);
  });
});
