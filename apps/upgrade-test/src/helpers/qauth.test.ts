import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';

import { afterEach, describe, expect, it } from 'vitest';

import { createPkcePair } from './pkce';
import {
  authorizeInBrowser,
  createAccount,
  listConsents,
  passwordLogin,
} from './qauth';

/**
 * The sign-in against both kinds of server the upgrade test meets, imitated on
 * a loopback port: a release that renders its own pages, and one that sends the
 * browser to a ceremony page and serves the Interaction API. And where each
 * kind lists a person's consents.
 */

const REDIRECT_URI = 'http://127.0.0.1:9/callback';
const PASSWORD = 'right-password';
const API = '/interaction/v1-rc.0/';
const SIGN_IN_ID = 's'.repeat(43);
const CONSENT_ID = 'c'.repeat(43);

let server: Server | undefined;

interface Reply {
  readonly status: number;
  readonly headers?: Record<string, string>;
  readonly body?: string;
}

interface Received {
  readonly method: string;
  readonly url: URL;
  readonly headers: NodeJS.Dict<string | string[]>;
  readonly body: string;
}

async function start(handler: (request: Received) => Reply): Promise<string> {
  const started = createServer((request, response) => {
    let body = '';
    request.setEncoding('utf8');
    request.on('data', (chunk: string) => (body += chunk));
    request.on('end', () => {
      const reply = handler({
        method: request.method ?? 'GET',
        url: new URL(request.url ?? '/', `http://${request.headers.host}`),
        headers: request.headers,
        body,
      });
      response.writeHead(reply.status, reply.headers);
      response.end(reply.body);
    });
  });
  server = started;
  await new Promise<void>((resolve) => started.listen(0, '127.0.0.1', resolve));
  return `http://127.0.0.1:${(started.address() as AddressInfo).port}`;
}

afterEach(async () => {
  const running = server;
  server = undefined;
  if (running === undefined) return;
  running.closeAllConnections();
  await new Promise<void>((resolve) => running.close(() => resolve()));
});

const redirect = (location: string, cookie?: string): Reply => ({
  status: 302,
  headers: { location, ...(cookie ? { 'set-cookie': cookie } : {}) },
});

const json = (body: unknown, cookie?: string, status = 200): Reply => ({
  status,
  headers: {
    'content-type': 'application/json',
    ...(cookie ? { 'set-cookie': cookie } : {}),
  },
  body: JSON.stringify(body),
});

function authorize(baseUrl: string, password = PASSWORD) {
  return authorizeInBrowser({
    baseUrl,
    clientId: 'app',
    redirectUri: REDIRECT_URI,
    scope: 'openid',
    email: 'a@example.com',
    password,
    pkce: createPkcePair(),
    state: 'st',
    nonce: 'no',
  });
}

/** A release with its own sign-in and consent pages. */
function ownPages({ method, url, body }: Received): Reply {
  const form = new URLSearchParams(body);
  switch (`${method} ${url.pathname}`) {
    case 'GET /oauth/authorize':
      return redirect('/ui/login');
    case 'GET /ui/login':
      return {
        status: 200,
        body: '<form method="post" action="/ui/login"><input type="email" name="email"><input type="password" name="password"></form>',
      };
    case 'POST /ui/login':
      return form.get('password') === PASSWORD
        ? redirect('/ui/consent')
        : { status: 401 };
    case 'GET /ui/consent':
      return {
        status: 200,
        body: '<form method="post" action="/ui/consent"><button name="decision" value="allow">Allow</button></form>',
      };
    case 'POST /ui/consent':
      return redirect(`${REDIRECT_URI}?code=old&state=st`);
    default:
      return { status: 404 };
  }
}

/** A server whose authorization endpoint starts an interaction, and which serves no page. */
function interactions(
  consent: boolean,
  answers: Record<string, unknown>[] = []
) {
  return ({ method, url, headers, body }: Received): Reply => {
    const step = (name: string, error?: string) => ({
      step: `urn:qauth:ia:${name}:v1-rc.0`,
      csrf: `csrf-${name}`,
      params: {},
      ...(error === undefined ? {} : { error }),
    });
    if (url.pathname === '/oauth/authorize') {
      return redirect(
        `/ui/interaction/${SIGN_IN_ID}`,
        'flow=f1; Path=/; HttpOnly'
      );
    }
    if (method === 'GET' && url.pathname === `${API}${SIGN_IN_ID}`)
      return json(step('identifier'));
    if (method === 'GET' && url.pathname === `${API}${CONSENT_ID}`)
      return json(step('consent'));
    if (method !== 'POST' || !url.pathname.endsWith('/answer'))
      return { status: 404 };
    if (
      headers['origin'] !== url.origin ||
      headers['sec-fetch-site'] !== 'same-origin' ||
      !String(headers['cookie']).includes('flow=f1')
    ) {
      return json({ code: 'forbidden' }, undefined, 403);
    }
    const answer = JSON.parse(body) as Record<string, unknown>;
    answers.push(answer);
    switch (answer['type']) {
      case 'urn:qauth:ia:identifier:v1-rc.0':
        return json({ result: 'step', interaction: step('password') });
      case 'urn:qauth:ia:password:v1-rc.0':
        if (answer['password'] !== PASSWORD) {
          return json({
            result: 'step',
            interaction: step('password', 'invalid_credentials'),
          });
        }
        return json({
          result: 'redirect',
          location: consent
            ? `${url.origin}/ui/interaction/${CONSENT_ID}`
            : `${REDIRECT_URI}?code=new&state=st`,
        });
      default:
        return json({
          result: 'redirect',
          location: `${REDIRECT_URI}?code=new&state=st`,
        });
    }
  };
}

describe('authorizeInBrowser', () => {
  it('signs in and allows on the pages an old release renders', async () => {
    expect(await authorize(await start(ownPages))).toEqual({
      code: 'old',
      consented: true,
    });
  });

  it('answers the interaction a ceremony page names, and allows for good', async () => {
    const answers: Record<string, unknown>[] = [];
    const baseUrl = await start(interactions(true, answers));

    expect(await authorize(baseUrl)).toEqual({ code: 'new', consented: true });

    expect(answers).toEqual([
      {
        type: 'urn:qauth:ia:identifier:v1-rc.0',
        csrf: 'csrf-identifier',
        login_hint: 'a@example.com',
      },
      {
        type: 'urn:qauth:ia:password:v1-rc.0',
        csrf: 'csrf-password',
        password: PASSWORD,
      },
      {
        type: 'urn:qauth:ia:consent:v1-rc.0',
        csrf: 'csrf-consent',
        decision: 'allow',
        remember: true,
      },
    ]);
  });

  it('says that a stored consent was honoured when no consent step came', async () => {
    const baseUrl = await start(interactions(false));

    expect(await authorize(baseUrl)).toEqual({ code: 'new', consented: false });
  });

  it('submits a refused password once', async () => {
    const answers: Record<string, unknown>[] = [];
    const baseUrl = await start(interactions(true, answers));

    await expect(authorize(baseUrl, 'wrong')).rejects.toThrow(
      /password step again.*invalid_credentials/
    );
    expect(answers).toHaveLength(2);
  });
});

const TOKEN = 'a3'.repeat(32);
const CODE = '01234567';
/** An unsigned JWT for the subject `user-1`; the test reads its claims only. */
const DEVELOPER_TOKEN = `e30.${Buffer.from('{"sub":"user-1"}').toString('base64url')}.sig`;

/** Mailpit's API, holding one mail with `text`. */
function mailbox({ url }: Received, text: string): Reply | undefined {
  if (url.pathname === '/api/v1/search')
    return json({ messages: [{ ID: 'm1' }] });
  return url.pathname === '/api/v1/message/m1'
    ? json({ Text: text })
    : undefined;
}

describe('an account and a developer token on a release with the /auth routes', () => {
  /** The requests to the /auth routes, as `path` and body. */
  function legacy(requests: [string, unknown][]) {
    return (request: Received): Reply => {
      const mail = mailbox(
        request,
        `http://localhost:3000/auth/verify?token=${TOKEN}`
      );
      if (mail !== undefined) return mail;
      requests.push([request.url.pathname, JSON.parse(request.body)]);
      switch (request.url.pathname) {
        case '/auth/register':
          return json({}, undefined, 202);
        case '/auth/verify':
          return json({});
        case '/auth/login':
          return json({ access_token: DEVELOPER_TOKEN });
        default:
          return { status: 404 };
      }
    };
  }

  it('uses those routes, and the token of the mailed link', async () => {
    const requests: [string, unknown][] = [];
    const baseUrl = await start(legacy(requests));

    await createAccount(baseUrl, baseUrl, 'a@example.com', PASSWORD);
    expect(await passwordLogin(baseUrl, 'a@example.com', PASSWORD)).toEqual({
      accessToken: DEVELOPER_TOKEN,
      userId: 'user-1',
    });

    expect(requests).toEqual([
      ['/auth/register', { email: 'a@example.com', password: PASSWORD }],
      ['/auth/verify', { token: TOKEN, password: PASSWORD }],
      ['/auth/login', { email: 'a@example.com', password: PASSWORD }],
    ]);
  });
});

describe('an account and a developer token on a server without the /auth routes', () => {
  /** The hosted sign-up, the code flow and the token endpoint. */
  function hosted(
    authorizations: URLSearchParams[],
    answers: unknown[],
    exchanges: string[]
  ) {
    const signIn = interactions(true);
    return (request: Received): Reply => {
      const { method, url, body } = request;
      const mail = mailbox(request, `Enter this code:\n\n${CODE}\n`);
      if (mail !== undefined) return mail;
      const back = `?code=new&state=${authorizations.at(-1)?.get('state')}`;
      if (url.pathname === '/oauth/authorize')
        authorizations.push(url.searchParams);
      if (url.pathname === '/oauth/token') {
        exchanges.push(body);
        return json({ access_token: DEVELOPER_TOKEN });
      }
      if (method === 'POST' && url.pathname.endsWith('/answer')) {
        const answer = JSON.parse(body) as Record<string, unknown>;
        answers.push(answer);
        const next = (name: string) =>
          json({
            result: 'step',
            interaction: {
              step: `urn:qauth:ia:${name}:v1-rc.0`,
              csrf: `csrf-${name}`,
              params: {},
            },
          });
        if (authorizations.at(-1)?.get('prompt') === 'create') {
          if ('login_hint' in answer) return next('email_code');
          if (answer['otp'] === CODE) return next('new_password');
          if ('new_password' in answer) return next('profile');
        }
        if ('decision' in answer) {
          return json({
            result: 'redirect',
            location: `${authorizations.at(-1)?.get('redirect_uri')}${back}`,
          });
        }
        if (answer['type'] === 'urn:qauth:ia:profile:v1-rc.0') {
          return json({
            result: 'redirect',
            location: `${url.origin}/ui/interaction/${CONSENT_ID}`,
          });
        }
      }
      return signIn(request);
    };
  }

  it('signs up on the hosted steps, and gets the token through the code flow of the seeded client', async () => {
    const authorizations: URLSearchParams[] = [];
    const answers: unknown[] = [];
    const exchanges: string[] = [];
    const baseUrl = await start(hosted(authorizations, answers, exchanges));

    await createAccount(baseUrl, baseUrl, 'a@example.com', PASSWORD);

    expect(Object.fromEntries(authorizations[0] ?? [])).toMatchObject({
      client_id: 'upgrade-cli',
      prompt: 'create',
      code_challenge_method: 'S256',
    });
    expect(answers).toMatchObject([
      { login_hint: 'a@example.com' },
      { otp: CODE },
      { new_password: PASSWORD },
      { type: 'urn:qauth:ia:profile:v1-rc.0' },
      { decision: 'allow' },
    ]);
    expect(exchanges).toEqual([]);

    expect(await passwordLogin(baseUrl, 'a@example.com', PASSWORD)).toEqual({
      accessToken: DEVELOPER_TOKEN,
      userId: 'user-1',
    });

    expect(authorizations[1]?.get('resource')).toBe(
      'urn:qauth:aud:developer:v1-rc.1'
    );
    expect(authorizations[1]?.get('prompt')).toBeNull();
    expect(Object.fromEntries(new URLSearchParams(exchanges[0]))).toMatchObject(
      {
        grant_type: 'authorization_code',
        code: 'new',
        client_id: 'upgrade-cli',
        resource: 'urn:qauth:aud:developer:v1-rc.1',
      }
    );
  });
});

describe('the consents of a person', () => {
  const PERSON = {
    email: 'a@example.com',
    password: PASSWORD,
    accessToken: DEVELOPER_TOKEN,
  };

  it('are read from GET /api/consents on a release that has it, with the developer token', async () => {
    const seen: string[] = [];
    const baseUrl = await start(({ method, url, headers }) => {
      seen.push(
        `${method} ${url.pathname} ${String(headers['authorization'])}`
      );
      return json({ consents: [{ clientId: 'app', scopes: ['openid'] }] });
    });

    expect(await listConsents(baseUrl, PERSON)).toEqual([
      { clientId: 'app', scopes: ['openid'] },
    ]);
    expect(seen).toEqual([`GET /api/consents Bearer ${DEVELOPER_TOKEN}`]);
  });

  it('are read from the account API after #691, with a token for it that the seeded client gets', async () => {
    const signIn = interactions(false);
    let asked: URLSearchParams | undefined;
    let exchanged: URLSearchParams | undefined;
    const baseUrl = await start((request) => {
      const { method, url, headers, body } = request;
      switch (`${method} ${url.pathname}`) {
        case 'GET /api/consents':
          return { status: 404 };
        case 'GET /oauth/authorize':
          asked = url.searchParams;
          return signIn(request);
        case 'POST /oauth/token':
          exchanged = new URLSearchParams(body);
          return json({ access_token: 'account-token' });
        case 'GET /account/v1-rc.1/consents':
          return headers['authorization'] === 'Bearer account-token'
            ? json({
                items: [{ client_id: 'app', scopes: ['openid'] }],
                nextCursor: null,
              })
            : { status: 401 };
        default: {
          const reply = signIn(request);
          return reply.body?.includes(REDIRECT_URI)
            ? json({
                result: 'redirect',
                location: `${asked?.get('redirect_uri')}?code=new&state=${asked?.get('state')}`,
              })
            : reply;
        }
      }
    });

    expect(await listConsents(baseUrl, PERSON)).toEqual([
      { clientId: 'app', scopes: ['openid'] },
    ]);
    expect(Object.fromEntries(asked ?? [])).toMatchObject({
      client_id: 'upgrade-cli',
      scope: 'openid qauth:account:read',
      resource: 'urn:qauth:aud:account:v1-rc.1',
    });
    expect(exchanged?.get('resource')).toBe('urn:qauth:aud:account:v1-rc.1');
  });
});
