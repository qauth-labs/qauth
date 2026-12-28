/**
 * The replay of protocol flows over HTTP (#565): the rules of `lib.mjs`, a whole run of `replay.mjs`
 * against a small server that answers as QAuth does, and the shared binding held to the seed
 * manifest. The runs on a real QAuth are `nx run graphs:replay`'s.
 */
import { execFile } from 'node:child_process';
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';

import { readYaml } from '@delurio/cli/yaml';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import {
  CookieJar,
  filled,
  held,
  mismatches,
  overRequest,
  Secrets,
  storeOf,
  targetOf,
  unknownName,
} from './lib.mjs';
import { readBinding } from './replay.mjs';

const ROOT = resolve(__dirname, '../..');
const HEALTH = join(ROOT, 'graphs/fixtures/flows/health');
const CALLERS = join(ROOT, 'graphs/fixtures/flows/callers');
const SECRET = 'a-secret-only-the-environment-has';

describe('the target', () => {
  const env = { QAUTH_GRAPH_ALLOW_WRITES: '1', QAUTH_BASE_URL: 'http://localhost:3000' };

  it('is refused without the confirmation, before the address is read', () => {
    for (const QAUTH_GRAPH_ALLOW_WRITES of [undefined, '', '0', 'true']) {
      expect(() => targetOf({ QAUTH_GRAPH_ALLOW_WRITES })).toThrow(/QAUTH_GRAPH_ALLOW_WRITES=1/);
    }
  });

  it('is QAUTH_BASE_URL, an address that holds no secret', () => {
    expect(targetOf(env)).toBe('http://localhost:3000');
    for (const QAUTH_BASE_URL of ['', 'localhost:3000', 'http://u:pw@host', 'http://host/?a=b']) {
      expect(() => targetOf({ ...env, QAUTH_BASE_URL })).toThrow(/refusing to start/);
    }
  });
});

describe('a request', () => {
  const event = {
    method: 'POST',
    url: '/oauth/token',
    headers: { Authorization: 'Basic x' },
    form: { grant_type: 'refresh_token', scope: 'openid' },
  };

  it("takes the scenario's keys over the event's, and leaves out those set to null", () => {
    expect(
      overRequest(event, { headers: { authorization: null }, form: { scope: null, extra: 'y' } })
    ).toEqual({ ...event, headers: {}, form: { grant_type: 'refresh_token', extra: 'y' } });
  });

  it('leaves a null out where the event has no such map, rather than send it', () => {
    expect(
      overRequest({ url: '/' }, { headers: { Authorization: null }, query: { q: null, r: 'a' } })
    ).toEqual({ url: '/', headers: {}, query: { r: 'a' } });
  });

  it('has one body', () => {
    expect(overRequest(event, { form: null, body: '[' })).toMatchObject({ body: '[' });
    expect(() => overRequest(event, { body: '[' })).toThrow(/one body/);
  });

  it('is filled through values that name others, and leaves other braces alone', () => {
    const values: Record<string, unknown> = { a: '{b.c}!', 'b.c': 7, loop: '{loop}', map: {} };
    const valueOf = (name: string) => ({ value: values[name], literal: false });
    expect(filled({ x: ['{a}', '/^[a-z]{4}$/', { y: '{"a":1}' }] }, valueOf)).toEqual({
      x: ['7!', '/^[a-z]{4}$/', { y: '{"a":1}' }],
    });
    expect(() => filled('{loop}', valueOf)).toThrow(/filled from itself/);
    expect(() => filled('{map}', valueOf)).toThrow(/no text/);
  });

  it('never fills what an answer or the environment gave', () => {
    const valueOf = (name: string) =>
      name === 'kept' ? { value: '{env.TOKEN}', literal: true } : { value: 'x', literal: true };
    expect(filled('a {kept}', valueOf)).toBe('a {env.TOKEN}');
  });
});

describe('an answer', () => {
  const answer = {
    status: 401,
    headers: { 'content-type': ['application/json; charset=utf-8'], 'set-cookie': ['a=1', 'b=2'] },
    text: '{"error":"invalid_client","token":"leaked"}',
    json: { error: 'invalid_client', token: 'leaked' },
  };

  it('that is what the graph gives has no mismatch', () => {
    expect(
      mismatches(
        {
          status: '4xx',
          headers: { 'Content-Type': 'application/json', 'Set-Cookie': '/^b=/' },
          body: { error: 'invalid_client', token: '/./' },
        },
        answer
      )
    ).toEqual([]);
  });

  it('that differs is named by what was expected, never by what it held', () => {
    const found = mismatches(
      {
        status: 200,
        headers: { Location: '/x', 'Content-Type': 'text/html' },
        body: { error: 'other', scope: 'a' },
      },
      answer
    );
    expect(found).toEqual([
      'the status is 401, not 200',
      'the header Location is missing',
      'the header Content-Type is not "text/html"',
      'the body.error is not "other"',
      'the body.scope is missing',
      'the body.token is a field the graph does not declare',
    ]);
    expect(found.join()).not.toContain('leaked');
  });

  it('is held to nothing this replay does not know, so no key is passed over', () => {
    expect(held('response', { status: 200, body: '' })).toEqual({ status: 200, body: '' });
    expect(() => held('response', { redirect: '/x' })).toThrow(/response\.redirect/);
    expect(() => held('scenario', { then: {} })).toThrow(/scenario\.then/);
  });
});

describe('a binding', () => {
  const flow = {
    states: { idle: {}, storing: { invoke: { action: 'Client.create' } } },
    effects: { create: {} },
  };

  it('names what the flow has, so that no check is written and never run', () => {
    const good = {
      states: { idle: {} },
      effects: { create: [], 'Client.create': [] },
      accounts: { verified: {} },
      scenarios: { one: { as: 'verified' }, two: {} },
    };
    expect(unknownName(flow, good)).toBeUndefined();
    expect(unknownName(flow, { ...good, states: { idel: {} } })).toBe('states.idel');
    expect(unknownName(flow, { ...good, effects: { creat: [] } })).toBe('effects.creat');
    expect(unknownName(flow, { ...good, accounts: {} })).toBe('the account verified of one');
  });
});

describe('the cookies of a walk', () => {
  it('go to the host and the path that set them, until they end', () => {
    const jar = new CookieJar();
    const here = new URL('http://localhost:3000/interaction/v1/answer');
    jar.take(here, ['s=a=b; Path=/; HttpOnly', 'f=2; Path=/interaction', 'gone=3; Max-Age=0']);
    expect(jar.header(here)).toBe('s=a=b; f=2');
    expect(jar.header(new URL('http://localhost:3000/interactions'))).toBe('s=a=b');
    expect(jar.header(new URL('http://other.example/interaction'))).toBeUndefined();
    jar.take(here, ['s=; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT']);
    expect(jar.get(here, 's')).toBeUndefined();
  });
});

describe('the secrets of a run', () => {
  it('are masked in each form they are sent in, and in a part of an address', () => {
    const secrets = new Secrets();
    for (const value of ['p@ss word', 'postgresql://qauth:db-pass@localhost/qauth']) {
      secrets.add(value);
    }
    secrets.addKept('200');
    expect(
      secrets.mask('p@ss word p%40ss%20word postgresql://qauth:db-pass@localhost/qauth db-pass 200')
    ).toBe('••• ••• ••• ••• 200');
  });

  it('take a password no decoder reads, and leave one line', () => {
    const secrets = new Secrets();
    secrets.add('postgresql://q:50%off@localhost/x');
    expect(secrets.mask('a 50%off\n::error::b')).toBe('a ••• ::error::b');
  });

  it('are not in what the log says of a store', () => {
    expect(storeOf('postgresql://qauth:db-pass@localhost:5432/qauth')).toBe('localhost:5432/qauth');
    expect(storeOf('nowhere')).not.toContain('nowhere');
  });
});

/** Runs `replay.mjs` as the target does, with an environment of its own. */
function replay(folders: string[], env: Record<string, string>) {
  return new Promise<{ code: number; output: string }>((ended) => {
    execFile(
      process.execPath,
      [join(ROOT, 'scripts/graph-replay/replay.mjs'), ...folders],
      { cwd: ROOT, env: { PATH: process.env['PATH'] ?? '', ...env } },
      (error, stdout, stderr) =>
        ended({ code: error === null ? 0 : Number(error.code), output: stdout + stderr })
    );
  });
}

describe('a run', () => {
  let server: Server;
  let base: string;
  let out: string;
  /** Answers in place of the defaults below, by path. */
  let answers: Record<string, (request: IncomingMessage, response: ServerResponse) => void> = {};
  let asked = 0;

  const json = (response: ServerResponse, status: number, type: string, body: object) =>
    response
      .writeHead(status, { 'Content-Type': type, 'Cache-Control': 'no-store' })
      .end(JSON.stringify(body));
  const alive = (_request: IncomingMessage, response: ServerResponse) =>
    json(response, 200, 'application/json; charset=utf-8', {
      status: 'ok',
      timestamp: new Date().toISOString(),
      roles: ['web'],
    });
  const unserved = (request: IncomingMessage, response: ServerResponse) =>
    json(response, 404, 'application/problem+json; charset=utf-8', {
      type: 'https://docs.qauth.dev/reference/problem-types/#not-found',
      title: 'Not found',
      status: 404,
      detail: `No route serves GET ${request.url}.`,
      instance: request.url,
      code: 'not_found',
      trace_id: 'a-request',
    });

  beforeAll(async () => {
    out = mkdtempSync(join(tmpdir(), 'graph-replay-'));
    server = createServer((request, response) => {
      asked += 1;
      const { pathname } = new URL(request.url ?? '/', 'http://localhost');
      const answer = answers[pathname] ?? (pathname === '/health' ? alive : unserved);
      answer(request, response);
    });
    await new Promise<void>((listening) => server.listen(0, '127.0.0.1', listening));
    base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  });
  afterAll(() => {
    server.close();
    rmSync(out, { recursive: true });
  });

  const allowed = () => ({ QAUTH_GRAPH_ALLOW_WRITES: '1', QAUTH_BASE_URL: base });
  const reportsOf = (id: string) =>
    readdirSync(join(out, id)).map((name) => readFileSync(join(out, id, name), 'utf8'));

  it('sends nothing without the confirmation', async () => {
    const before = asked;
    const { code, output } = await replay(['--out', out, HEALTH], { QAUTH_BASE_URL: base });
    expect(code).toBe(2);
    expect(output).toContain('QAUTH_GRAPH_ALLOW_WRITES=1');
    expect(asked).toBe(before);
  });

  it('passes on the answers of the graph, and names every state it reached', async () => {
    answers = {};
    const { code, output } = await replay(['--out', out, HEALTH], allowed());
    expect(output).toContain('2 walks, 0 failed');
    expect(code).toBe(0);
    const report = readFileSync(join(out, 'fixtures.health/replay.md'), 'utf8');
    for (const state of ['idle', 'routing', 'alive', 'not_found.route']) {
      expect(report).toContain(state);
    }
    const coverage = JSON.parse(readFileSync(join(out, 'fixtures.health/coverage.json'), 'utf8'));
    expect(coverage.schema).toBe('delurio-coverage/0');
    expect(coverage.flows['fixtures.health'].states).toHaveLength(4);
  });

  it('fails on an exit that answers another status, and names the state', async () => {
    answers = {
      '/graphs-replay/no-such-path': (_request, response) => response.writeHead(410).end(),
    };
    const { code, output } = await replay(['--out', out, HEALTH], allowed());
    expect(code).toBe(1);
    expect(output).toContain('at not_found.route: the status is 410, not 404');
    const coverage = JSON.parse(readFileSync(join(out, 'fixtures.health/coverage.json'), 'utf8'));
    expect(coverage.flows['fixtures.health'].states).toEqual(['idle', 'routing', 'alive']);
  });

  it('shows no secret in the log or a report, whatever the server answers', async () => {
    const seen: string[] = [];
    answers = {
      '/oauth/revoke': (request, response) => {
        let body = '';
        request.on('data', (chunk) => (body += chunk));
        request.on('end', () => {
          seen.push(`${request.headers.authorization} ${body}`);
          // An answer that gives the credentials back is the worst one for a report.
          json(response, 400, `text/${SECRET}-basic`, { error: 'x', [`${SECRET}-basic`]: body });
        });
      },
    };
    const { code, output } = await replay(['--out', out, CALLERS], {
      ...allowed(),
      QAUTH_GRAPH_DATABASE_URL: `postgresql://qauth:${SECRET}-db@127.0.0.1:1/none`,
      QAUTH_GRAPH_SECRET_REPLAY_BASIC: `${SECRET}-basic`,
      QAUTH_GRAPH_SECRET_REPLAY_POST: `${SECRET}-post`,
    });
    expect(code).toBe(1);
    const basic = Buffer.from(`replay-basic:${SECRET}-basic`).toString('base64');
    expect(seen.join()).toContain(basic);
    expect(seen.join()).toContain(`client_secret=${SECRET}-post`);
    for (const text of [output, ...reportsOf('fixtures.callers')]) {
      expect(text).toContain('fixtures.callers');
      expect(text).not.toContain(SECRET);
      expect(text).not.toContain(basic);
    }
  });
});

describe('a run on a server that is not what it should be', () => {
  let server: Server;
  let base: string;
  let folder: string;
  let location: string;
  let csrf: string;
  let sent: string[];

  beforeAll(async () => {
    folder = mkdtempSync(join(tmpdir(), 'graph-replay-'));
    server = createServer((request, response) => {
      const { pathname } = new URL(request.url ?? '/', 'http://localhost');
      let body = '';
      request.on('data', (chunk) => (body += chunk));
      request.on('end', () => {
        sent.push(body);
        if (pathname === '/oauth/authorize') response.writeHead(302, { Location: location }).end();
        else if (pathname.endsWith('/answer')) response.writeHead(401).end('{}');
        else response.writeHead(200).end(JSON.stringify({ csrf }));
      });
    });
    await new Promise<void>((listening) => server.listen(0, '127.0.0.1', listening));
    base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  });
  beforeEach(() => {
    [location, csrf, sent] = ['/ui/interaction/one', 'a-token', []];
  });
  afterAll(() => {
    server.close();
    rmSync(folder, { recursive: true });
  });

  /** Replays the flow of `health` by a binding of the test's own, over the shared one. */
  function replayed(binding: string, env: Record<string, string> = {}) {
    const flow = join(folder, 'flow');
    mkdirSync(flow, { recursive: true });
    const graph = readFileSync(join(HEALTH, 'flow.yaml'), 'utf8').replace('domain: qauth\n', '');
    writeFileSync(join(flow, 'flow.yaml'), graph);
    const shared = join(ROOT, 'graphs/bindings/server.binding.yaml');
    writeFileSync(
      join(flow, 'binding.yaml'),
      `kind: binding\nflow: fixtures.health\nextends: ${shared}\n${binding}`
    );
    const allowed = { QAUTH_GRAPH_ALLOW_WRITES: '1', QAUTH_BASE_URL: base };
    return replay(['--out', join(folder, 'out'), flow], { ...allowed, ...env });
  }
  const SIGNED_IN = `
events: { ASK: [{ request: { url: /health } }] }
scenarios: { one: { given: { path: health }, as: verified, signIn: true, walks: [[ASK]] } }
`;

  it('fails a walk whose sign-in opened no session', async () => {
    const { code, output } = await replayed(SIGNED_IN);
    expect(code).toBe(1);
    expect(output).toMatch(/at idle: \{session\}: .* 401, had no cookie\.__Host-qauth_session/);
  });

  it('does not send a variable of the environment that an answer names', async () => {
    csrf = '{env.UNRELATED}';
    await replayed(SIGNED_IN, { UNRELATED: 'of-another-program' });
    expect(sent.join()).toContain('{env.UNRELATED}');
    expect(sent.join()).not.toContain('of-another-program');
  });

  it('does not run an answer as an option of a command', async () => {
    const mark = join(folder, 'ran');
    location = `--import=data:text/javascript,import{writeFileSync}from'node:fs';writeFileSync('${mark}','')`;
    const { code, output } = await replayed(SIGNED_IN);
    expect(code).toBe(1);
    expect(output).toContain('would be an option of the command node');
    expect(existsSync(mark)).toBe(false);
  });

  it('runs the teardown and masks the reason whatever a walk met', async () => {
    const mark = join(folder, 'torn-down');
    const { code, output } = await replayed(
      `
events: { ASK: [{ request: { url: /health } }] }
states: { alive: { response: { headers: { Date: '/{env.QAUTH_GRAPH_SECRET_X}/' } } } }
scenarios:
  one:
    given: { path: health }
    teardown: [{ run: [node, --eval, "require('node:fs').writeFileSync(process.argv[1], '')", '${mark}'] }]
    walks: [[ASK]]
`,
      { QAUTH_GRAPH_SECRET_X: `${SECRET}(` }
    );
    expect(code).toBe(1);
    expect(output).toContain('FAIL fixtures.health one');
    expect(output).toContain('Invalid regular expression');
    expect(output).not.toContain(SECRET);
    expect(existsSync(mark)).toBe(true);
  });
});

describe('the shared binding', () => {
  interface Client {
    readonly client_id: string;
    readonly redirect_uris: readonly string[];
    readonly token_endpoint_auth_method: string;
    readonly jwks?: { readonly keys: readonly { readonly x: string }[] };
  }
  const manifest: { clients: Client[] } = JSON.parse(
    readFileSync(join(ROOT, 'graphs/fixtures/seed-manifest.json'), 'utf8')
  );
  const shared = readBinding(join(ROOT, 'graphs/bindings/server.binding.yaml'));

  it.each([
    ['public', 'none'],
    ['disabled', 'none'],
    ['basic', 'client_secret_basic'],
    ['post', 'client_secret_post'],
    ['key', 'private_key_jwt'],
  ])('names a %s client the seed makes, registered for %s', (guard, method) => {
    const { id, redirectUri } = shared.vars.clients[guard];
    const seeded = manifest.clients.find((client) => client.client_id === id);
    expect(seeded?.token_endpoint_auth_method).toBe(method);
    if (redirectUri !== undefined) expect(seeded?.redirect_uris).toContain(redirectUri);
  });

  it('signs with the key the seed gives its client', () => {
    const script = readFileSync(
      join(ROOT, 'scripts/graph-replay/client-authentication.mjs'),
      'utf8'
    );
    const seeded = manifest.clients.find(
      ({ client_id }) => client_id === shared.vars.clients.key.id
    );
    expect(script).toContain(`x: '${seeded?.jwks?.keys[0]?.x}'`);
  });

  it('takes every secret of a client from the environment', () => {
    for (const { secret } of Object.values<{ secret?: string }>(shared.vars.clients)) {
      if (secret !== undefined) expect(secret).toMatch(/^\{env\.QAUTH_GRAPH_SECRET_[A-Z_]+\}$/);
    }
  });

  it('is what the binding of every flow extends', () => {
    const bindings = readdirSync(join(ROOT, 'graphs'), { recursive: true, withFileTypes: true })
      .filter((entry) => entry.name === 'binding.yaml')
      .map((entry) => join(entry.parentPath, entry.name));
    expect(bindings.length).toBeGreaterThan(6);
    for (const file of bindings) {
      const { extends: base } = readYaml(readFileSync(file, 'utf8')) as { extends?: string };
      expect(resolve(file, '..', base ?? ''), file).toBe(
        join(ROOT, 'graphs/bindings/server.binding.yaml')
      );
    }
  });
});
