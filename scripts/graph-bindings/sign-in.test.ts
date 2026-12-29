/**
 * The two commands of the bindings that talk to QAuth themselves (#568), against a server that
 * answers as QAuth does where they read it. The replays run them on a real one.
 */
import { execFile } from 'node:child_process';
import { createServer, type IncomingMessage } from 'node:http';
import type { AddressInfo } from 'node:net';
import { join, resolve } from 'node:path';
import { text } from 'node:stream/consumers';

import { afterEach, describe, expect, it } from 'vitest';

const ROOT = resolve(__dirname, '../..');
const ID = 'an-interaction_id';
const CALLBACK = 'https://client.example/callback';

interface Seen {
  readonly method: string;
  readonly path: string;
  readonly headers: IncomingMessage['headers'];
  readonly body: string;
}
type Answer = readonly [
  status: number,
  headers: Record<string, string | string[]>,
  body?: unknown,
];

let close: (() => void) | undefined;
afterEach(() => {
  close?.();
  close = undefined;
});

/** Starts the server, and gives its address and what it was sent. */
async function serve(
  answer: (request: Seen, before: readonly Seen[]) => Answer
) {
  const seen: Seen[] = [];
  const server = createServer(async (request, response) => {
    const { method = '', url = '', headers } = request;
    const one = {
      method,
      path: url.split('?')[0] ?? '',
      headers,
      body: await text(request),
    };
    const [status, answered, body] = answer(one, seen);
    seen.push(one);
    response
      .writeHead(status, answered)
      .end(body === undefined ? '' : JSON.stringify(body));
  });
  close = () => {
    server.closeAllConnections();
    server.close();
  };
  await new Promise<void>((done) => server.listen(0, '127.0.0.1', done));
  return {
    issuer: `http://127.0.0.1:${(server.address() as AddressInfo).port}`,
    seen,
  };
}

/** Runs one of the commands as a binding does. */
const run = (script: string, args: readonly string[]) =>
  new Promise<{ code: number; stdout: string; stderr: string }>((done) => {
    execFile(
      process.execPath,
      [join(ROOT, 'scripts/graph-bindings', script), ...args],
      (error, stdout, stderr) =>
        done({ code: Number(error?.code ?? 0), stdout, stderr })
    );
  });

const signIn = (kind: string, issuer: string, ...options: string[]) =>
  run('sign-in.mjs', [
    kind,
    issuer,
    'a@b.example',
    'pass',
    'client',
    CALLBACK,
    ...options,
  ]);

/** QAuth as the sign-in meets it: the steps in order, then the client's address with a code. */
function qauth({
  steps = ['identifier', 'password', 'consent'],
  codeTaken = [200, 400],
} = {}) {
  return (request: Seen, before: readonly Seen[]): Answer => {
    const count = (path: string) =>
      before.filter((one) => one.path === path).length;
    const answers = count(`/interaction/v1-rc.0/${ID}/answer`);
    switch (request.path) {
      case '/oauth/authorize':
        return [
          302,
          {
            location: `/ui/interaction/${ID}`,
            'set-cookie': 'flow=f1; Path=/',
          },
        ];
      case `/interaction/v1-rc.0/${ID}`:
        return [
          200,
          {},
          {
            step: `urn:qauth:ia:${steps[answers]}:v1-rc.0`,
            csrf: `c${answers}`,
          },
        ];
      case `/interaction/v1-rc.0/${ID}/answer`: {
        const headers: Record<string, string> =
          steps[answers] === 'password'
            ? { 'set-cookie': '__Host-qauth_session=s1; Path=/; HttpOnly' }
            : {};
        return answers === steps.length - 1
          ? [
              200,
              headers,
              {
                result: 'redirect',
                location: `${CALLBACK}?code=the-code&iss=x`,
              },
            ]
          : [200, headers, { result: 'step' }];
      }
      case '/oauth/token': {
        const status = codeTaken[count('/oauth/token')] ?? 500;
        const body =
          status === 200
            ? { access_token: 'the-token' }
            : { error: 'invalid_grant' };
        return [status, {}, body];
      }
      default:
        return [404, {}, {}];
    }
  };
}

describe('sign-in.mjs', () => {
  it('prints the session the password opened, and asks for nothing after it', async () => {
    const { issuer, seen } = await serve(qauth());
    expect(await signIn('session', issuer)).toEqual({
      code: 0,
      stdout: 's1',
      stderr: '',
    });
    const sent = seen
      .filter(({ method }) => method === 'POST')
      .map(({ body }) => JSON.parse(body));
    expect(sent).toEqual([
      {
        type: 'urn:qauth:ia:identifier:v1-rc.0',
        csrf: 'c0',
        login_hint: 'a@b.example',
      },
      { type: 'urn:qauth:ia:password:v1-rc.0', csrf: 'c1', password: 'pass' },
    ]);
    expect(seen.at(-1)?.headers).toMatchObject({
      cookie: 'flow=f1',
      origin: issuer,
    });
  });

  it('prints the access token, once the account agreed to the scopes', async () => {
    const { issuer, seen } = await serve(qauth());
    expect(await signIn('token', issuer)).toEqual({
      code: 0,
      stdout: 'the-token',
      stderr: '',
    });
    const redeemed = seen.filter(({ path }) => path === '/oauth/token');
    expect(redeemed).toHaveLength(1);
    expect(redeemed[0]?.headers['dpop']).toBeUndefined();
    expect(
      Object.fromEntries(new URLSearchParams(redeemed[0]?.body))
    ).toMatchObject({
      grant_type: 'authorization_code',
      code: 'the-code',
      redirect_uri: CALLBACK,
      client_id: 'client',
    });
  });

  it('sends a DPoP proof for the token endpoint with --dpop', async () => {
    const { issuer, seen } = await serve(qauth());
    expect((await signIn('token', issuer, '--dpop')).code).toBe(0);
    const [header, claims] = String(seen.at(-1)?.headers['dpop'])
      .split('.')
      .slice(0, 2)
      .map((part) => JSON.parse(Buffer.from(part, 'base64url').toString()));
    expect(header).toMatchObject({
      typ: 'dpop+jwt',
      alg: 'ES256',
      jwk: { kty: 'EC' },
    });
    expect(header.jwk).not.toHaveProperty('d');
    expect(claims).toMatchObject({ htm: 'POST', htu: `${issuer}/oauth/token` });
  });

  it('uses the code again with --code-twice, and fails if the server takes it', async () => {
    const refused = await serve(qauth());
    expect(await signIn('token', refused.issuer, '--code-twice')).toMatchObject(
      {
        code: 0,
        stdout: 'the-token',
      }
    );
    expect(
      refused.seen.filter(({ path }) => path === '/oauth/token')
    ).toHaveLength(2);

    const taken = await serve(qauth({ codeTaken: [200, 200] }));
    expect(await signIn('token', taken.issuer, '--code-twice')).toEqual({
      code: 1,
      stdout: '',
      stderr: 'sign-in: the used code was taken\n',
    });
  });

  it('fails when a step is asked again, as after a wrong password, without trying it twice', async () => {
    const { issuer, seen } = await serve(
      qauth({ steps: ['identifier', 'password', 'password'] })
    );
    // the session the server of this test opens is not asked for here
    expect(await signIn('token', issuer)).toEqual({
      code: 1,
      stdout: '',
      stderr:
        'sign-in: the server asked for urn:qauth:ia:password:v1-rc.0 again\n',
    });
    expect(seen.filter(({ method }) => method === 'POST')).toHaveLength(2);
  });

  it('names the request the server refused', async () => {
    const { issuer } = await serve(() => [403, {}, { code: 'invalid_csrf' }]);
    expect(await signIn('session', issuer)).toEqual({
      code: 1,
      stdout: '',
      stderr: 'sign-in: GET /oauth/authorize answered 403 invalid_csrf\n',
    });
  });

  it('says how it is used', async () => {
    expect((await run('sign-in.mjs', ['session'])).stderr).toMatch(
      /^sign-in: session\|token /
    );
  });
});

describe('spend-limit.mjs', () => {
  it('sends the request as often as it is told', async () => {
    const { issuer, seen } = await serve(() => [400, {}]);
    const args = [`${issuer}/oauth/register`, '60', 'application/json', '[]'];
    expect(await run('spend-limit.mjs', args)).toEqual({
      code: 0,
      stdout: '',
      stderr: '',
    });
    expect(seen).toHaveLength(60);
    expect(seen[59]).toMatchObject({
      method: 'POST',
      path: '/oauth/register',
      body: '[]',
    });
    expect(seen[59]?.headers['content-type']).toBe('application/json');
  });

  it('fails when the server does', async () => {
    const { issuer } = await serve(() => [500, {}]);
    expect(
      await run('spend-limit.mjs', [issuer, '60', 'text/plain', 'x'])
    ).toEqual({
      code: 1,
      stdout: '',
      stderr: 'spend-limit: the server answered 500\n',
    });
  });

  it.each([
    [[]],
    [['not a url', '1', 'a/b', 'x']],
    [['http://127.0.0.1', '0', 'a/b', 'x']],
  ])('says how it is used: %j', async (args) => {
    expect((await run('spend-limit.mjs', args)).stderr).toBe(
      'spend-limit: <url> <count> <content type> <body>\n'
    );
  });
});
