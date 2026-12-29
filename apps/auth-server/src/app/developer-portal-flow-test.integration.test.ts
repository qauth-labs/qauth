import path from 'node:path';
import { pathToFileURL } from 'node:url';

import { requireDockerOrSkip } from '@qauth-labs/shared-testing';
import type { FastifyInstance } from 'fastify';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import {
  baseEnvironment,
  bootAuthServer,
  type BootedAuthServer,
  CookieJar,
  developerPortalToken,
  E2E_PASSWORD,
  type E2eInfrastructure,
  generateJwtPem,
  provisionRealmKeys,
  realmKeyProvisioner,
  registerPasswordAccount,
  resetE2eState,
  startE2eInfrastructure,
} from '../testing/e2e-harness';
import { createSandboxRealm } from './helpers/sandbox-realm';

/**
 * THE DEVELOPER PORTAL'S FLOW TEST CONSOLE AGAINST A RUNNING AUTH SERVER
 * (#715; ADR-008, ADR-019 Decision 11), on real Postgres and Redis.
 *
 * One deployment holds a live realm, whose ceiling lets its clients be
 * development clients, and its paired sandbox. The portal's console server
 * (`apps/developer-portal/src/server/flow-test.ts`) runs here as the
 * portal's server runs it: it reads the developer's client and the realm's
 * rule from the developer API with the developer's token, sends the browser
 * to `/oauth/authorize`, checks the answer, and exchanges the code at
 * `/oauth/token`.
 *
 * - a production client in the live realm is refused by the server, at the
 *   start and again at the exchange, and gets no token;
 * - a production client of the sandbox runs, to its tokens;
 * - a wrong `state` or `iss` stops the run, and its code is never used;
 * - a development client runs the whole code + PKCE flow, and its tokens
 *   decode as the page decodes them (`components/jwt-decode.ts`);
 * - no secret, code verifier, code or token is logged, and the run keeps
 *   none of them once it is exchanged; the session's end drops the run.
 *
 * The portal's modules are loaded by path at run time, as the sign-in suite
 * loads them, and reach the auth server through `inject`, each request with
 * the host of the URL it names. Locally the suite skips when no Docker daemon
 * is reachable; on CI it fails (`requireDockerOrSkip`).
 */

const REPO_ROOT = path.resolve(__dirname, '../../../..');
const HOST_LIVE = 'live.example.com';
const HOST_SANDBOX = 'sandbox.live.example.com';
const LIVE_ISSUER = `https://${HOST_LIVE}`;
const SANDBOX_ISSUER = `https://${HOST_SANDBOX}`;
const PORTAL = 'https://portal.example.com';
const CALLBACK = `${PORTAL}/flow-test/callback`;
const SESSION = 'portal-session-1';
const DEVELOPER = '/developer/v1-rc.1';

type Fetch = (input: string, init?: RequestInit) => Promise<Response>;
type Logger = (
  level: string,
  message: string,
  fields?: Record<string, unknown>
) => void;

interface FlowTestFailure {
  readonly stage: string;
  readonly error: string;
  readonly description?: string;
}

interface RunView {
  readonly authorizationUrl: string;
  readonly step: string;
  readonly failure: FlowTestFailure | null;
  readonly checks: { readonly state: string; readonly iss: string } | null;
}

type StartAnswer =
  | { readonly kind: 'started'; readonly run: RunView }
  | { readonly kind: 'refused'; readonly failure: FlowTestFailure }
  | { readonly kind: 'unauthenticated' | 'forbidden' };

type ExchangeAnswer =
  | {
      readonly kind: 'exchanged';
      readonly run: RunView;
      readonly response: Record<string, unknown>;
    }
  | { readonly kind: 'failed' | 'needs-secret'; readonly run: RunView }
  | { readonly kind: 'no-code'; readonly run: RunView | null }
  | { readonly kind: 'unauthenticated' | 'forbidden' };

interface DeveloperApi {
  realm(): Promise<{
    ok: boolean;
    data?: Record<string, unknown>;
    reason?: string;
  }>;
  client(
    id: string
  ): Promise<{ ok: boolean; data?: Record<string, unknown>; reason?: string }>;
}

interface FlowTestConsole {
  start(
    request: Request,
    api: DeveloperApi,
    input: { clientId: string; scopes: string[] }
  ): Promise<StartAnswer>;
  callback(request: Request): Promise<Response>;
  exchange(
    request: Request,
    api: DeveloperApi,
    secret: string | undefined
  ): Promise<ExchangeAnswer>;
  view(request: Request): Promise<RunView | null>;
}

interface Runs {
  get(sessionId: string): Record<string, unknown> | undefined;
  drop(sessionId: string): void;
  size(): number;
}

/** The part of the portal's `server/flow-test.ts` this suite drives. */
interface FlowTestModule {
  createFlowTestConsole(options: Record<string, unknown>): FlowTestConsole;
  developerApiOver(
    send: Fetch,
    baseUrl: string,
    accessToken: string,
    headers?: Record<string, string>
  ): DeveloperApi;
}

interface RunsModule {
  createFlowTestRuns(): Runs;
}

interface DecodeModule {
  decodeToken(token: string):
    | {
        kind: 'jws';
        header: Record<string, unknown>;
        payload: Record<string, unknown>;
      }
    | { kind: 'jwe'; header: Record<string, unknown> }
    | { kind: 'opaque' };
}

/** A module of the repository, by its path from the root. */
async function loadByPath<T>(relative: string): Promise<T> {
  return (await import(
    /* @vite-ignore */ pathToFileURL(path.join(REPO_ROOT, relative)).href
  )) as T;
}

describe("the developer portal's flow test console (#715, real containers)", () => {
  let infra: E2eInfrastructure | undefined;
  let booted: BootedAuthServer | undefined;
  let flowTest: FlowTestModule;
  let runsModule: RunsModule;
  let decode: DecodeModule;
  let liveId: string;
  let sandboxId: string;
  let accounts = 0;
  let dockerUp = false;

  beforeAll(async () => {
    dockerUp = await requireDockerOrSkip();
    if (!dockerUp) return;
    infra = await startE2eInfrastructure();
    booted = await bootAuthServer(
      baseEnvironment(infra, await generateJwtPem())
    );
    const { app } = booted;
    await resetE2eState(app);
    flowTest = await loadByPath<FlowTestModule>(
      'apps/developer-portal/src/server/flow-test.ts'
    );
    runsModule = await loadByPath<RunsModule>(
      'apps/developer-portal/src/server/flow-test-runs.ts'
    );
    decode = await loadByPath<DecodeModule>(
      'apps/developer-portal/src/components/jwt-decode.ts'
    );

    const { realm: live } = await app.repositories.realms.createWithPrimaryHost(
      { name: 'live', issuer: LIVE_ISSUER, enabled: true },
      HOST_LIVE
    );
    await provisionRealmKeys(app, 'live');
    const { realm: sandbox } = await createSandboxRealm(
      {
        db: app.db,
        realms: app.repositories.realms,
        policies: app.policyStore,
        provisionKeys: realmKeyProvisioner(app),
      },
      live.id,
      { name: 'live-sandbox', issuer: SANDBOX_ISSUER }
    );
    liveId = live.id;
    sandboxId = sandbox.id;
    // The live realm lets its clients be development clients, so each
    // client's own environment is its effective one; the sandbox keeps its
    // staging ceiling.
    await app.dbPool.query(
      `UPDATE realms SET max_environment_laxity = 'development' WHERE id = $1`,
      [live.id]
    );
    app.realmHostCache.clear();
  }, 240_000);

  afterAll(async () => {
    await booted?.close();
    await infra?.teardown();
  });

  beforeEach((ctx) => {
    if (!dockerUp || !booted) ctx.skip();
  });

  function app(): FastifyInstance {
    if (!booted) throw new Error('server not booted');
    return booted.app;
  }

  /** What the portal's server fetches with: each request answered through `inject` at its URL's host. */
  function fetchThrough(sent: string[] = []): Fetch {
    return async (input, init = {}) => {
      const url = new URL(input);
      if (url.host !== HOST_LIVE && url.host !== HOST_SANDBOX) {
        throw new Error(`the portal fetched ${url.href}`);
      }
      const method = (init.method ?? 'GET').toUpperCase();
      sent.push(`${method} ${url.host}${url.pathname}`);
      const response = await app().inject({
        method: method === 'POST' ? 'POST' : 'GET',
        url: `${url.pathname}${url.search}`,
        headers: {
          ...Object.fromEntries(new Headers(init.headers)),
          host: url.host,
        },
        ...(typeof init.body === 'string' ? { payload: init.body } : {}),
      });
      const headers = new Headers();
      for (const [name, value] of Object.entries(response.headers)) {
        if (value === undefined) continue;
        for (const item of Array.isArray(value) ? value : [String(value)]) {
          headers.append(name, item);
        }
      }
      return new Response(
        response.statusCode === 204 || response.statusCode === 304
          ? null
          : new Uint8Array(response.rawPayload),
        { status: response.statusCode, headers }
      );
    };
  }

  interface Developer {
    readonly userId: string;
    /** The developer-audience token the portal holds for its session. */
    readonly token: string;
    /** The browser, signed in at the realm. */
    readonly jar: CookieJar;
  }

  const developers = new Map<string, Promise<Developer>>();

  /**
   * The developer of the realm at `host`, one per realm for the whole file.
   * Each test makes clients of its own.
   */
  function developer(host: string): Promise<Developer> {
    let dev = developers.get(host);
    if (dev === undefined) {
      dev = signUp(host);
      developers.set(host, dev);
    }
    return dev;
  }

  /** A verified account of the realm at `host`, signed in as the portal and as a browser. */
  async function signUp(host: string): Promise<Developer> {
    const email = `flow-test-${++accounts}@example.com`;
    const userId = await registerPasswordAccount(app(), email, E2E_PASSWORD, {
      host,
    });

    // The browser's session, as a password sign-in of the realm starts it.
    const { signSessionCookie, SESSION_COOKIE_NAME } =
      await import('./helpers/session-cookie');
    const realmId = (await app().repositories.realms.findByHost(host))?.realm
      .id;
    if (realmId === undefined) throw new Error(`no realm answers at ${host}`);
    const { sid } = await app().sessionService.create({
      realmId,
      userId,
      authTime: Date.now(),
      amr: ['pwd'],
      ipAddress: '192.0.2.10',
      userAgent: 'Browser/1',
    });
    const jar = new CookieJar();
    jar.absorb(
      `${SESSION_COOKIE_NAME}=${await signSessionCookie(app(), { sid, realmId })}`
    );
    return {
      userId,
      token: await developerPortalToken(app(), userId, { host }),
      jar,
    };
  }

  interface Client {
    readonly id: string;
    readonly clientId: string;
    readonly secret?: string;
  }

  /**
   * A client of `dev` at `host`, made through the developer API, listing the
   * console's redirect URI, with its environment as the operator sets it and
   * the developer's consent to `openid` already given.
   */
  async function client(
    host: string,
    realmId: string,
    dev: Developer,
    options: { environment: string; authMethod?: string }
  ): Promise<Client> {
    const created = await app().inject({
      method: 'POST',
      url: `${DEVELOPER}/clients`,
      headers: { host, authorization: `Bearer ${dev.token}` },
      payload: {
        client_name: `Flow test ${options.environment}`,
        redirect_uris: [CALLBACK],
        scopes: ['openid'],
        grant_types: ['authorization_code'],
        token_endpoint_auth_method: options.authMethod ?? 'none',
      },
    });
    expect(created.statusCode, created.body).toBe(201);
    const body = created.json<{
      id: string;
      client_id: string;
      client_secret?: string;
    }>();
    await app().dbPool.query(
      `UPDATE oauth_clients SET environment = $2 WHERE id = $1`,
      [body.id, options.environment]
    );
    await app().repositories.oauthConsents.upsertGrant(
      realmId,
      dev.userId,
      body.id,
      ['openid']
    );
    return {
      id: body.id,
      clientId: body.client_id,
      ...(body.client_secret === undefined
        ? {}
        : { secret: body.client_secret }),
    };
  }

  interface Console {
    readonly console: FlowTestConsole;
    readonly runs: Runs;
    readonly api: DeveloperApi;
    readonly logged: string[];
    readonly sent: string[];
  }

  /** The console's server of the portal of the realm at `issuer`, for `dev`'s session. */
  function portal(issuer: string, dev: Developer): Console {
    const runs = runsModule.createFlowTestRuns();
    const logged: string[] = [];
    const sent: string[] = [];
    const send = fetchThrough(sent);
    const log: Logger = (level, message, fields) =>
      logged.push(JSON.stringify({ level, message, fields }));
    const console = flowTest.createFlowTestConsole({
      issuer,
      publicOrigin: PORTAL,
      metadata: async () =>
        (await send(`${issuer}/.well-known/oauth-authorization-server`)).json(),
      sessionId: async () => SESSION,
      runs,
      fetch: send,
      log,
    });
    return {
      console,
      runs,
      api: flowTest.developerApiOver(send, issuer, dev.token),
      logged,
      sent,
    };
  }

  /** A POST of the console's page. */
  function post(): Request {
    return new Request(`${PORTAL}/_serverFn/flow-test`, {
      method: 'POST',
      headers: { 'sec-fetch-site': 'same-origin' },
    });
  }

  /** The browser at the authorization request: where the realm sends it back. */
  async function authorize(
    host: string,
    authorizationUrl: string,
    dev: Developer
  ): Promise<string> {
    const url = new URL(authorizationUrl);
    expect(url.host).toBe(host);
    const response = await app().inject({
      method: 'GET',
      url: `${url.pathname}${url.search}`,
      headers: { host, cookie: dev.jar.header() ?? '' },
    });
    expect(response.statusCode, response.body).toBe(302);
    const location = String(response.headers['location']);
    expect(location.startsWith(`${CALLBACK}?`), location).toBe(true);
    return location;
  }

  /** Start a run of `c` and bring the realm's answer back: the answer's URL. */
  async function startAndAuthorize(
    p: Console,
    host: string,
    c: Client,
    dev: Developer
  ): Promise<string> {
    const started = await p.console.start(post(), p.api, {
      clientId: c.id,
      scopes: ['openid'],
    });
    expect(started.kind, JSON.stringify(started)).toBe('started');
    if (started.kind !== 'started') throw new Error('not started');
    return authorize(host, started.run.authorizationUrl, dev);
  }

  it("publishes the realm's rule: a live realm runs development and staging clients, its sandbox every client", async () => {
    const dev = await developer(HOST_LIVE);
    const realm = await portal(LIVE_ISSUER, dev).api.realm();
    expect(realm).toEqual({
      ok: true,
      data: {
        name: 'live',
        issuer: LIVE_ISSUER,
        environmentCeiling: 'development',
        sandbox: false,
        pairedRealm: { name: 'live-sandbox', issuer: SANDBOX_ISSUER },
        flowTestEnvironments: ['development', 'staging'],
      },
    });
    const sandboxDev = await developer(HOST_SANDBOX);
    const sandbox = await portal(SANDBOX_ISSUER, sandboxDev).api.realm();
    expect(sandbox.data).toMatchObject({
      sandbox: true,
      environmentCeiling: 'staging',
      pairedRealm: { name: 'live', issuer: LIVE_ISSUER },
      flowTestEnvironments: ['development', 'staging', 'production'],
    });
  });

  it('refuses a production client in the live realm on the server, and keeps no run', async () => {
    const dev = await developer(HOST_LIVE);
    const production = await client(HOST_LIVE, liveId, dev, {
      environment: 'production',
    });
    const p = portal(LIVE_ISSUER, dev);
    const answer = await p.console.start(post(), p.api, {
      clientId: production.id,
      scopes: ['openid'],
    });
    expect(answer).toEqual({
      kind: 'refused',
      failure: { stage: 'console', error: 'environment_refused' },
    });
    expect(p.runs.size()).toBe(0);
    expect(p.sent.filter((request) => request.includes('/oauth/'))).toEqual([]);
  });

  it('refuses at the exchange a client that became production in the live realm, and never calls the token endpoint', async () => {
    const dev = await developer(HOST_LIVE);
    const c = await client(HOST_LIVE, liveId, dev, {
      environment: 'development',
    });
    const p = portal(LIVE_ISSUER, dev);
    const back = await startAndAuthorize(p, HOST_LIVE, c, dev);
    expect((await p.console.callback(new Request(back))).status).toBe(303);

    await app().dbPool.query(
      `UPDATE oauth_clients SET environment = 'production' WHERE id = $1`,
      [c.id]
    );
    const answer = await p.console.exchange(post(), p.api, undefined);
    expect(answer.kind).toBe('failed');
    expect((await p.console.view(post()))?.failure).toEqual({
      stage: 'console',
      error: 'environment_refused',
    });
    expect(
      p.sent.filter((request) => request.endsWith('/oauth/token'))
    ).toEqual([]);
  });

  it('runs the same production client in the sandbox realm, to its tokens', async () => {
    const dev = await developer(HOST_SANDBOX);
    const production = await client(HOST_SANDBOX, sandboxId, dev, {
      environment: 'production',
    });
    const p = portal(SANDBOX_ISSUER, dev);
    const back = await startAndAuthorize(p, HOST_SANDBOX, production, dev);
    expect(new URL(back).searchParams.get('iss')).toBe(SANDBOX_ISSUER);
    await p.console.callback(new Request(back));
    const answer = await p.console.exchange(post(), p.api, undefined);
    expect(answer.kind, JSON.stringify(answer)).toBe('exchanged');
    if (answer.kind !== 'exchanged') return;
    const access = decode.decodeToken(String(answer.response['access_token']));
    expect(access.kind).toBe('jws');
    if (access.kind === 'jws') {
      expect(access.payload['iss']).toBe(SANDBOX_ISSUER);
      expect(access.payload['client_id']).toBe(production.clientId);
    }
  });

  it('stops the run on a wrong state, and its code is never used', async () => {
    const dev = await developer(HOST_LIVE);
    const c = await client(HOST_LIVE, liveId, dev, {
      environment: 'development',
    });
    const p = portal(LIVE_ISSUER, dev);
    const back = new URL(await startAndAuthorize(p, HOST_LIVE, c, dev));
    back.searchParams.set('state', 'forged');
    const answer = await p.console.callback(new Request(back.href));
    expect(answer.headers.get('location')).toBe('/flow-test');
    expect((await p.console.view(post()))?.failure).toEqual({
      stage: 'callback',
      error: 'state_mismatch',
    });
    expect((await p.console.exchange(post(), p.api, undefined)).kind).toBe(
      'no-code'
    );
    expect(
      p.sent.filter((request) => request.endsWith('/oauth/token'))
    ).toEqual([]);
  });

  it('stops the run on a wrong iss, and its code is never used', async () => {
    const dev = await developer(HOST_LIVE);
    const c = await client(HOST_LIVE, liveId, dev, {
      environment: 'development',
    });
    const p = portal(LIVE_ISSUER, dev);
    const back = new URL(await startAndAuthorize(p, HOST_LIVE, c, dev));
    expect(back.searchParams.get('iss')).toBe(LIVE_ISSUER);
    back.searchParams.set('iss', SANDBOX_ISSUER);
    await p.console.callback(new Request(back.href));
    expect((await p.console.view(post()))?.failure).toEqual({
      stage: 'callback',
      error: 'iss_mismatch',
    });
    expect((await p.console.exchange(post(), p.api, undefined)).kind).toBe(
      'no-code'
    );
    expect(
      p.sent.filter((request) => request.endsWith('/oauth/token'))
    ).toEqual([]);
  });

  it('runs the whole code + PKCE flow against a development client, ending with its tokens decoded', async () => {
    const dev = await developer(HOST_LIVE);
    const c = await client(HOST_LIVE, liveId, dev, {
      environment: 'development',
    });
    const p = portal(LIVE_ISSUER, dev);
    const started = await p.console.start(post(), p.api, {
      clientId: c.id,
      scopes: ['openid'],
    });
    if (started.kind !== 'started') throw new Error(JSON.stringify(started));
    const request = new URL(started.run.authorizationUrl).searchParams;
    expect(request.get('code_challenge_method')).toBe('S256');
    expect(request.get('redirect_uri')).toBe(CALLBACK);
    expect(request.has('code_verifier')).toBe(false);

    const back = await authorize(HOST_LIVE, started.run.authorizationUrl, dev);
    await p.console.callback(new Request(back));
    expect((await p.console.view(post()))?.checks).toEqual({
      state: 'matched',
      iss: 'matched',
    });

    const answer = await p.console.exchange(post(), p.api, undefined);
    expect(answer.kind, JSON.stringify(answer)).toBe('exchanged');
    if (answer.kind !== 'exchanged') return;
    expect(answer.run.step).toBe('finished');
    expect(answer.response['token_type']).toBe('Bearer');

    const access = decode.decodeToken(String(answer.response['access_token']));
    const id = decode.decodeToken(String(answer.response['id_token']));
    expect(access.kind).toBe('jws');
    expect(id.kind).toBe('jws');
    if (access.kind !== 'jws' || id.kind !== 'jws') return;
    expect(access.payload).toMatchObject({
      iss: LIVE_ISSUER,
      sub: dev.userId,
      client_id: c.clientId,
    });
    expect(id.payload).toMatchObject({ iss: LIVE_ISSUER, sub: dev.userId });
    expect([id.payload['aud']].flat()).toContain(c.clientId);

    // The code was used once: a second exchange has none to send.
    expect((await p.console.exchange(post(), p.api, undefined)).kind).toBe(
      'no-code'
    );
    expect(p.sent.filter((line) => line.endsWith('/oauth/token'))).toHaveLength(
      1
    );
  });

  it('logs and keeps no secret, code verifier, code or token, and the run ends with the session', async () => {
    const dev = await developer(HOST_LIVE);
    const c = await client(HOST_LIVE, liveId, dev, {
      environment: 'development',
      authMethod: 'client_secret_basic',
    });
    expect(c.secret).toEqual(expect.any(String));
    const p = portal(LIVE_ISSUER, dev);
    const back = await startAndAuthorize(p, HOST_LIVE, c, dev);
    const code = new URL(back).searchParams.get('code') ?? '';
    const run = p.runs.get(SESSION);
    const verifier = String(run?.['codeVerifier']);
    const state = String(run?.['state']);
    await p.console.callback(new Request(back));

    // A confidential client's run asks for the secret, and keeps its code meanwhile.
    expect((await p.console.exchange(post(), p.api, undefined)).kind).toBe(
      'needs-secret'
    );
    const answer = await p.console.exchange(post(), p.api, c.secret);
    expect(answer.kind, JSON.stringify(answer)).toBe('exchanged');
    if (answer.kind !== 'exchanged') return;
    const tokens = [
      answer.response['access_token'],
      answer.response['id_token'],
    ].map(String);
    // The finished run, read before anything replaces it.
    const finished = JSON.stringify(p.runs.get(SESSION));
    expect(finished).toContain('"finished"');

    // And a run that stops, which logs.
    const second = await startAndAuthorize(p, HOST_LIVE, c, dev);
    const forged = new URL(second);
    forged.searchParams.set('state', 'forged');
    await p.console.callback(new Request(forged.href));

    // No log line carries any of them. The run keeps its state, which is in
    // the authorization request the page shows, and none of the others.
    const secrets = [c.secret ?? '', verifier, code, ...tokens];
    const log = p.logged.join('\n');
    expect(p.logged.length).toBeGreaterThan(0);
    const stopped = JSON.stringify(p.runs.get(SESSION));
    for (const value of [...secrets, state]) {
      expect(value.length).toBeGreaterThan(8);
      expect(log).not.toContain(value);
    }
    for (const value of secrets) {
      expect(finished).not.toContain(value);
      expect(stopped).not.toContain(value);
    }

    // The portal drops a session's run when the session ends (`onSessionEnd`).
    p.runs.drop(SESSION);
    expect(p.runs.size()).toBe(0);
    expect(await p.console.view(post())).toBeNull();
  });
});
