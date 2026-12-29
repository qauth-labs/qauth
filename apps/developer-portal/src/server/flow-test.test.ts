/**
 * The flow test console's server (#715): which client may run, the
 * authorization request it builds, the checks of the realm's answer, the
 * exchange with a secret used once, and what it keeps and logs.
 */
import { createHash } from 'node:crypto';

import type { AuthorizationServerMetadata } from '@qauth-labs/node';
import { beforeEach, describe, expect, it } from 'vitest';

import {
  admitClient,
  createFlowTestConsole,
  developerApiOver,
  type FlowTestClient,
  type FlowTestConsole,
  type FlowTestDeveloperApi,
  type FlowTestRealm,
} from './flow-test';
import { createFlowTestRuns, type FlowTestRuns } from './flow-test-runs';

const ISSUER = 'https://auth.example.com';
const PORTAL = 'https://portal.example.com';
const CALLBACK = `${PORTAL}/flow-test/callback`;
const SESSION = 'session-1';
const CLIENT_ROW = '7d4f3b0e-0a4e-4a43-9d5b-2a1b8f3c9e11';

const METADATA = {
  issuer: ISSUER,
  authorization_endpoint: `${ISSUER}/oauth/authorize`,
  token_endpoint: `${ISSUER}/oauth/token`,
  authorization_response_iss_parameter_supported: true,
} as AuthorizationServerMetadata;

const LIVE: FlowTestRealm = {
  name: 'acme',
  issuer: ISSUER,
  environmentCeiling: 'production',
  sandbox: false,
  pairedRealm: { name: 'acme-sandbox', issuer: 'https://sandbox.example.com' },
  flowTestEnvironments: ['development', 'staging'],
};

const SANDBOX: FlowTestRealm = {
  ...LIVE,
  environmentCeiling: 'staging',
  sandbox: true,
  pairedRealm: { name: 'acme', issuer: 'https://live.example.com' },
  flowTestEnvironments: ['development', 'staging', 'production'],
};

function client(overrides: Partial<FlowTestClient> = {}): FlowTestClient {
  return {
    id: CLIENT_ROW,
    clientId: 'dev-app',
    name: 'Dev app',
    redirectUris: ['https://app.example.com/callback', CALLBACK],
    scopes: ['openid', 'profile'],
    grantTypes: ['authorization_code', 'refresh_token'],
    responseTypes: ['code'],
    tokenEndpointAuthMethod: 'none',
    enabled: true,
    suspended: false,
    environment: 'development',
    ...overrides,
  };
}

/** A developer API that answers `realm` and the one `row`. */
function api(
  realm: FlowTestRealm,
  row: FlowTestClient
): FlowTestDeveloperApi & { reads: number } {
  const answers = {
    reads: 0,
    async realm() {
      answers.reads += 1;
      return { ok: true as const, data: realm };
    },
    async client(id: string) {
      answers.reads += 1;
      return id === row.id
        ? { ok: true as const, data: row }
        : { ok: false as const, reason: 'not_found' as const };
    },
  };
  return answers;
}

interface Sent {
  readonly url: string;
  readonly headers: Record<string, string>;
  readonly body: URLSearchParams;
}

interface Setup {
  readonly console: FlowTestConsole;
  readonly runs: FlowTestRuns;
  readonly sent: Sent[];
  readonly logged: string[];
  /** What the token endpoint answers next. */
  answer: () => Response;
}

const TOKENS = {
  access_token: 'eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJ1c2VyIn0.c2ln',
  token_type: 'Bearer',
  expires_in: 900,
  id_token:
    'eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJ1c2VyIiwiaXNzIjoiaHR0cHM6Ly9hdXRoLmV4YW1wbGUuY29tIn0.c2ln',
  refresh_token: 'refresh-1',
  scope: 'openid profile',
};

function setup(
  options: { metadata?: AuthorizationServerMetadata } = {}
): Setup {
  const runs = createFlowTestRuns();
  const sent: Sent[] = [];
  const logged: string[] = [];
  const state: Setup = {
    runs,
    sent,
    logged,
    answer: () => Response.json(TOKENS),
    console: createFlowTestConsole({
      issuer: ISSUER,
      publicOrigin: PORTAL,
      metadata: async () => options.metadata ?? METADATA,
      sessionId: async (request) =>
        request.headers.get('cookie') === 'session=1' ? SESSION : undefined,
      runs,
      fetch: async (url, init) => {
        sent.push({
          url,
          headers: Object.fromEntries(new Headers(init?.headers).entries()),
          body: new URLSearchParams(String(init?.body ?? '')),
        });
        return state.answer();
      },
      log: (level, message, fields) =>
        logged.push(JSON.stringify({ level, message, fields })),
    }),
  };
  return state;
}

/** A POST of the page to the portal's server, with the session cookie. */
function post(init: { origin?: string; cookie?: string } = {}): Request {
  return new Request(`${PORTAL}/_serverFn/flow-test`, {
    method: 'POST',
    headers: {
      origin: init.origin ?? PORTAL,
      cookie: init.cookie ?? 'session=1',
    },
  });
}

/** The browser coming back from the realm with `query`. */
function back(query: Record<string, string>, cookie = 'session=1'): Request {
  return new Request(`${CALLBACK}?${new URLSearchParams(query).toString()}`, {
    headers: { cookie },
  });
}

async function started(
  s: Setup,
  row = client(),
  realm = LIVE,
  scopes = ['openid']
) {
  const answer = await s.console.start(post(), api(realm, row), {
    clientId: row.id,
    scopes,
  });
  if (answer.kind !== 'started')
    throw new Error(`not started: ${JSON.stringify(answer)}`);
  const run = s.runs.get(SESSION);
  if (run === undefined) throw new Error('no run kept');
  return { view: answer.run, run };
}

describe('admitClient', () => {
  it('refuses a production client in a live realm, whatever else it has', () => {
    expect(
      admitClient(client({ environment: 'production' }), LIVE, CALLBACK)
    ).toEqual({
      stage: 'console',
      error: 'environment_refused',
    });
    // The environment comes first: a fix of anything else does not lift it.
    expect(
      admitClient(
        client({ environment: 'production', redirectUris: [] }),
        LIVE,
        CALLBACK
      )?.error
    ).toBe('environment_refused');
  });

  it('runs a production client in the sandbox realm', () => {
    expect(
      admitClient(client({ environment: 'production' }), SANDBOX, CALLBACK)
    ).toBeUndefined();
  });

  it('runs development and staging clients in a live realm', () => {
    expect(admitClient(client(), LIVE, CALLBACK)).toBeUndefined();
    expect(
      admitClient(client({ environment: 'staging' }), LIVE, CALLBACK)
    ).toBeUndefined();
  });

  it.each([
    ['client_disabled', { enabled: false }],
    ['client_disabled', { suspended: true }],
    ['grant_missing', { grantTypes: ['client_credentials'] }],
    ['grant_missing', { responseTypes: [] }],
    [
      'client_authentication_unsupported',
      { tokenEndpointAuthMethod: 'private_key_jwt' },
    ],
    [
      'redirect_uri_missing',
      { redirectUris: ['https://app.example.com/callback'] },
    ],
  ] as const)('refuses %s', (error, overrides) => {
    expect(admitClient(client(overrides), LIVE, CALLBACK)?.error).toBe(error);
  });

  it('refuses a scope the client does not have', () => {
    expect(
      admitClient(client(), LIVE, CALLBACK, ['openid', 'admin'])?.error
    ).toBe('scope_not_registered');
  });
});

describe('start', () => {
  let s: Setup;
  beforeEach(() => {
    s = setup();
  });

  it('builds an authorization request with state and an S256 challenge, and keeps the verifier', async () => {
    const { view, run } = await started(s);
    const url = new URL(view.authorizationUrl);
    expect(url.origin + url.pathname).toBe(`${ISSUER}/oauth/authorize`);
    const query = Object.fromEntries(url.searchParams);
    expect(query).toEqual({
      response_type: 'code',
      client_id: 'dev-app',
      redirect_uri: CALLBACK,
      scope: 'openid',
      state: run.state,
      code_challenge: createHash('sha256')
        .update(run.codeVerifier ?? '')
        .digest('base64url'),
      code_challenge_method: 'S256',
    });
    expect(run.state).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(run.codeVerifier).toMatch(/^[A-Za-z0-9._~-]{43,128}$/);
    // The page never gets the verifier.
    expect(JSON.stringify(view)).not.toContain(run.codeVerifier);
    expect(view.step).toBe('authorizing');
  });

  it('asks for no scope when none is picked', async () => {
    const { view } = await started(s, client(), LIVE, []);
    expect(new URL(view.authorizationUrl).searchParams.has('scope')).toBe(
      false
    );
  });

  it('refuses a production client in a live realm and keeps no run', async () => {
    const row = client({ environment: 'production' });
    const answer = await s.console.start(post(), api(LIVE, row), {
      clientId: row.id,
      scopes: [],
    });
    expect(answer).toEqual({
      kind: 'refused',
      failure: { stage: 'console', error: 'environment_refused' },
    });
    expect(s.runs.size()).toBe(0);
  });

  it('runs the same client in the sandbox realm', async () => {
    const { view } = await started(
      s,
      client({ environment: 'production' }),
      SANDBOX
    );
    expect(view.client.environment).toBe('production');
  });

  it("refuses a realm that is not the portal's", async () => {
    const answer = await s.console.start(
      post(),
      api({ ...SANDBOX, issuer: 'https://other.example.com' }, client()),
      { clientId: CLIENT_ROW, scopes: [] }
    );
    expect(answer).toEqual({
      kind: 'refused',
      failure: { stage: 'console', error: 'realm_mismatch' },
    });
  });

  it('refuses a client that is not the developer’s', async () => {
    const answer = await s.console.start(post(), api(LIVE, client()), {
      clientId: '00000000-0000-4000-8000-000000000000',
      scopes: [],
    });
    expect(answer).toEqual({
      kind: 'refused',
      failure: { stage: 'console', error: 'client_not_found' },
    });
  });

  it('refuses a POST from another origin, and a request with no session', async () => {
    const reader = api(LIVE, client());
    expect(
      await s.console.start(post({ origin: 'https://evil.example' }), reader, {
        clientId: CLIENT_ROW,
        scopes: [],
      })
    ).toEqual({ kind: 'forbidden' });
    expect(
      await s.console.start(post({ cookie: 'none' }), reader, {
        clientId: CLIENT_ROW,
        scopes: [],
      })
    ).toEqual({ kind: 'unauthenticated' });
    expect(reader.reads).toBe(0);
  });
});

describe('callback', () => {
  let s: Setup;
  beforeEach(() => {
    s = setup();
  });

  it('keeps the code of an answer with the right state and iss, and sends the browser on', async () => {
    const { run } = await started(s);
    const answer = await s.console.callback(
      back({ code: 'code-1', state: run.state, iss: ISSUER })
    );
    expect(answer.status).toBe(303);
    expect(answer.headers.get('location')).toBe('/flow-test');
    expect(run.step).toBe('code_received');
    expect(run.code).toBe('code-1');
    const view = await s.console.view(post());
    expect(view?.checks).toEqual({ state: 'matched', iss: 'matched' });
    expect(JSON.stringify(view)).not.toContain('code-1');
  });

  it('stops the run on a wrong state, and never keeps its code', async () => {
    const { run } = await started(s);
    await s.console.callback(
      back({ code: 'code-1', state: 'forged', iss: ISSUER })
    );
    expect(run.step).toBe('failed');
    expect(run.failure).toEqual({ stage: 'callback', error: 'state_mismatch' });
    expect(run.code).toBeUndefined();
    expect(run.codeVerifier).toBeUndefined();
  });

  it('stops the run on a wrong iss', async () => {
    const { run } = await started(s);
    await s.console.callback(
      back({
        code: 'code-1',
        state: run.state,
        iss: 'https://other.example.com',
      })
    );
    expect(run.failure).toEqual({ stage: 'callback', error: 'iss_mismatch' });
    expect(run.code).toBeUndefined();
  });

  it('stops the run when a realm that sends iss leaves it out', async () => {
    const { run } = await started(s);
    await s.console.callback(back({ code: 'code-1', state: run.state }));
    expect(run.failure).toEqual({ stage: 'callback', error: 'iss_missing' });
  });

  it('takes an answer with no iss from a realm that does not send it', async () => {
    s = setup({
      metadata: {
        ...METADATA,
        authorization_response_iss_parameter_supported: false,
      },
    });
    const { run } = await started(s);
    await s.console.callback(back({ code: 'code-1', state: run.state }));
    expect(run.step).toBe('code_received');
    expect((await s.console.view(post()))?.checks).toEqual({
      state: 'matched',
      iss: 'not-sent',
    });
  });

  it("shows the realm's error, with its description cut", async () => {
    const { run } = await started(s);
    await s.console.callback(
      back({
        error: 'access_denied',
        error_description: `The user said no.${'x'.repeat(400)}`,
        state: run.state,
        iss: ISSUER,
      })
    );
    expect(run.failure?.stage).toBe('authorization');
    expect(run.failure?.error).toBe('access_denied');
    expect(run.failure?.description?.length).toBe(300);
  });

  it("checks state before reading an error answer's error", async () => {
    const { run } = await started(s);
    await s.console.callback(
      back({ error: 'access_denied', state: 'forged', iss: ISSUER })
    );
    expect(run.failure).toEqual({ stage: 'callback', error: 'state_mismatch' });
  });

  it('stops a run whose answer has no code', async () => {
    const { run } = await started(s);
    await s.console.callback(back({ state: run.state, iss: ISSUER }));
    expect(run.failure).toEqual({ stage: 'callback', error: 'code_missing' });
  });

  it('sends a browser with no run waiting to the page, saying so', async () => {
    const answer = await s.console.callback(
      back({ code: 'code-1', state: 'x' })
    );
    expect(answer.headers.get('location')).toBe('/flow-test?returned=no_run');
    expect(answer.headers.get('cache-control')).toBe('no-store');
  });

  it('takes no second answer for one run', async () => {
    const { run } = await started(s);
    await s.console.callback(
      back({ code: 'code-1', state: run.state, iss: ISSUER })
    );
    const again = await s.console.callback(
      back({ code: 'code-2', state: run.state, iss: ISSUER })
    );
    expect(again.headers.get('location')).toBe('/flow-test?returned=no_run');
    expect(run.code).toBe('code-1');
  });
});

describe('exchange', () => {
  let s: Setup;
  beforeEach(() => {
    s = setup();
  });

  async function answered(row = client(), realm = LIVE) {
    const { run } = await started(s, row, realm);
    const verifier = run.codeVerifier;
    await s.console.callback(
      back({ code: 'code-1', state: run.state, iss: ISSUER })
    );
    return { run, verifier };
  }

  it('sends the code and verifier once, for a public client, and hands the page the tokens', async () => {
    const { run, verifier } = await answered();
    const answer = await s.console.exchange(
      post(),
      api(LIVE, client()),
      undefined
    );
    expect(answer.kind).toBe('exchanged');
    if (answer.kind !== 'exchanged') return;
    expect(answer.response).toEqual(TOKENS);
    expect(s.sent).toHaveLength(1);
    expect(s.sent[0]?.url).toBe(`${ISSUER}/oauth/token`);
    expect(Object.fromEntries(s.sent[0]?.body ?? [])).toEqual({
      grant_type: 'authorization_code',
      code: 'code-1',
      redirect_uri: CALLBACK,
      code_verifier: verifier,
      client_id: 'dev-app',
    });
    expect(s.sent[0]?.headers['authorization']).toBeUndefined();
    // Nothing of the exchange stays in the run.
    expect(run.step).toBe('finished');
    expect(JSON.stringify(run)).not.toContain('code-1');
    expect(JSON.stringify(run)).not.toContain(TOKENS.access_token);
    expect(JSON.stringify(run)).not.toContain(verifier);

    const again = await s.console.exchange(
      post(),
      api(LIVE, client()),
      undefined
    );
    expect(again.kind).toBe('no-code');
    expect(s.sent).toHaveLength(1);
  });

  it('sends a pasted secret form-encoded in Basic, once, for client_secret_basic', async () => {
    const row = client({
      tokenEndpointAuthMethod: 'client_secret_basic',
      clientId: 'dev app',
    });
    await answered(row);
    const answer = await s.console.exchange(
      post(),
      api(LIVE, row),
      'p@ss w:rd+'
    );
    expect(answer.kind).toBe('exchanged');
    const header = s.sent[0]?.headers['authorization'] ?? '';
    expect(header.startsWith('Basic ')).toBe(true);
    expect(Buffer.from(header.slice(6), 'base64').toString()).toBe(
      'dev+app:p%40ss+w%3Ard%2B'
    );
    expect(s.sent[0]?.body.has('client_secret')).toBe(false);
    expect(s.sent[0]?.body.has('client_id')).toBe(false);
  });

  it('sends a pasted secret in the body for client_secret_post', async () => {
    const row = client({ tokenEndpointAuthMethod: 'client_secret_post' });
    await answered(row);
    await s.console.exchange(post(), api(LIVE, row), 'the-secret');
    expect(s.sent[0]?.body.get('client_secret')).toBe('the-secret');
    expect(s.sent[0]?.body.get('client_id')).toBe('dev-app');
  });

  it('asks for the secret of a confidential client, and keeps the code meanwhile', async () => {
    const row = client({ tokenEndpointAuthMethod: 'client_secret_basic' });
    const { run } = await answered(row);
    const answer = await s.console.exchange(post(), api(LIVE, row), undefined);
    expect(answer.kind).toBe('needs-secret');
    expect(s.sent).toHaveLength(0);
    expect(run.step).toBe('code_received');
    expect(run.code).toBe('code-1');
  });

  it('checks the client again: one that became production in a live realm gets no tokens', async () => {
    const { run } = await answered();
    const answer = await s.console.exchange(
      post(),
      api(LIVE, client({ environment: 'production' })),
      undefined
    );
    expect(answer.kind).toBe('failed');
    expect(run.failure).toEqual({
      stage: 'console',
      error: 'environment_refused',
    });
    expect(s.sent).toHaveLength(0);
    expect(run.code).toBeUndefined();
  });

  it("shows the token endpoint's error and its description", async () => {
    const { run } = await answered();
    s.answer = () =>
      Response.json(
        { error: 'invalid_grant', error_description: 'The code was used.' },
        { status: 400 }
      );
    const answer = await s.console.exchange(
      post(),
      api(LIVE, client()),
      undefined
    );
    expect(answer.kind).toBe('failed');
    expect(run.failure).toEqual({
      stage: 'token',
      error: 'invalid_grant',
      description: 'The code was used.',
    });
  });

  it('names an answer that is no token response', async () => {
    const { run } = await answered();
    s.answer = () => new Response('<html>', { status: 200 });
    await s.console.exchange(post(), api(LIVE, client()), undefined);
    expect(run.failure).toEqual({ stage: 'token', error: 'token_unreadable' });
  });

  it('refuses a POST from another origin without touching the run', async () => {
    const { run } = await answered();
    expect(
      await s.console.exchange(
        post({ origin: 'https://evil.example' }),
        api(LIVE, client()),
        'x'
      )
    ).toEqual({ kind: 'forbidden' });
    expect(run.code).toBe('code-1');
  });

  it('logs no secret, state, verifier, code or token', async () => {
    const row = client({ tokenEndpointAuthMethod: 'client_secret_post' });
    const { run, verifier } = await answered(row);
    await s.console.exchange(post(), api(LIVE, row), 'the-secret');
    // And a run that stops, which logs.
    const { run: second } = await started(s, row);
    await s.console.callback(
      back({ code: 'code-2', state: 'forged', iss: ISSUER })
    );
    const log = s.logged.join('\n');
    expect(s.logged.length).toBeGreaterThan(0);
    for (const value of [
      'the-secret',
      run.state,
      second.state,
      verifier,
      'code-1',
      'code-2',
      TOKENS.access_token,
      TOKENS.id_token,
      TOKENS.refresh_token,
    ]) {
      expect(log).not.toContain(value);
    }
  });
});

describe('discard and expiry', () => {
  it('drops the run of the session', async () => {
    const s = setup();
    await started(s);
    expect(await s.console.discard(post())).toBe('discarded');
    expect(s.runs.size()).toBe(0);
    expect(await s.console.view(post())).toBeNull();
  });

  it('forgets a run past its time, and evicts the oldest past the cap', () => {
    let time = 1000;
    const runs = createFlowTestRuns({ now: () => time, max: 2 });
    const run = (expiresAt: number) =>
      ({ expiresAt }) as unknown as Parameters<FlowTestRuns['set']>[1];
    runs.set('a', run(1600));
    time = 1600;
    expect(runs.get('a')).toBeUndefined();
    runs.set('b', run(2000));
    runs.set('c', run(2000));
    runs.set('d', run(2000));
    expect(runs.get('b')).toBeUndefined();
    expect(runs.get('c')).toBeDefined();
    expect(runs.size()).toBe(2);
  });
});

describe('developerApiOver', () => {
  const realmWire = {
    name: 'acme',
    issuer: ISSUER,
    environmentCeiling: 'production',
    sandbox: false,
    pairedRealm: null,
    flowTestEnvironments: ['development', 'staging'],
  };
  const clientWire = {
    id: CLIENT_ROW,
    client_id: 'dev-app',
    client_name: 'Dev app',
    redirect_uris: [CALLBACK],
    scopes: ['openid'],
    grant_types: ['authorization_code'],
    response_types: ['code'],
    token_endpoint_auth_method: 'none',
    enabled: true,
    environment: 'staging',
  };

  it('reads the realm and a client with the bearer token', async () => {
    const seen: { url: string; authorization: string | null }[] = [];
    const reader = developerApiOver(
      async (url, init) => {
        seen.push({
          url,
          authorization: new Headers(init?.headers).get('authorization'),
        });
        return Response.json(url.endsWith('/realm') ? realmWire : clientWire);
      },
      'http://auth:3000',
      'token-1'
    );
    expect(await reader.realm()).toEqual({ ok: true, data: realmWire });
    expect(await reader.client(CLIENT_ROW)).toEqual({
      ok: true,
      data: expect.objectContaining({
        clientId: 'dev-app',
        environment: 'staging',
        suspended: false,
      }),
    });
    expect(seen).toEqual([
      {
        url: 'http://auth:3000/developer/v1-rc.1/realm',
        authorization: 'Bearer token-1',
      },
      {
        url: `http://auth:3000/developer/v1-rc.1/clients/${CLIENT_ROW}`,
        authorization: 'Bearer token-1',
      },
    ]);
  });

  it.each([
    [401, 'unauthenticated'],
    [404, 'not_found'],
    [500, 'unavailable'],
  ] as const)('names a %i answer %s', async (status, reason) => {
    const reader = developerApiOver(
      async () => new Response('{}', { status }),
      'http://a',
      't'
    );
    expect(await reader.realm()).toEqual({ ok: false, reason });
  });

  it('refuses an answer that is not the representation', async () => {
    const reader = developerApiOver(
      async () => Response.json({ ...realmWire, flowTestEnvironments: 'all' }),
      'http://a',
      't'
    );
    expect(await reader.realm()).toEqual({ ok: false, reason: 'unavailable' });
  });
});
