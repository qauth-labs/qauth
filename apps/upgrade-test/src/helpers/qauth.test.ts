import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';

import { afterEach, describe, expect, it } from 'vitest';

import { createPkcePair } from './pkce';
import { authorizeInBrowser } from './qauth';

/**
 * The sign-in against both kinds of server the upgrade test meets, imitated on
 * a loopback port: a release that renders its own pages, and one that sends the
 * browser to a ceremony page and serves the Interaction API.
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
  headers: { 'content-type': 'application/json', ...(cookie ? { 'set-cookie': cookie } : {}) },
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
      return form.get('password') === PASSWORD ? redirect('/ui/consent') : { status: 401 };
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
function interactions(consent: boolean, answers: Record<string, unknown>[] = []) {
  return ({ method, url, headers, body }: Received): Reply => {
    const step = (name: string, error?: string) => ({
      step: `urn:qauth:ia:${name}:v1-rc.0`,
      csrf: `csrf-${name}`,
      params: {},
      ...(error === undefined ? {} : { error }),
    });
    if (url.pathname === '/oauth/authorize') {
      return redirect(`/ui/interaction/${SIGN_IN_ID}`, 'flow=f1; Path=/; HttpOnly');
    }
    if (method === 'GET' && url.pathname === `${API}${SIGN_IN_ID}`) return json(step('identifier'));
    if (method === 'GET' && url.pathname === `${API}${CONSENT_ID}`) return json(step('consent'));
    if (method !== 'POST' || !url.pathname.endsWith('/answer')) return { status: 404 };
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
          return json({ result: 'step', interaction: step('password', 'invalid_credentials') });
        }
        return json({
          result: 'redirect',
          location: consent
            ? `${url.origin}/ui/interaction/${CONSENT_ID}`
            : `${REDIRECT_URI}?code=new&state=st`,
        });
      default:
        return json({ result: 'redirect', location: `${REDIRECT_URI}?code=new&state=st` });
    }
  };
}

describe('authorizeInBrowser', () => {
  it('signs in and allows on the pages an old release renders', async () => {
    expect(await authorize(await start(ownPages))).toEqual({ code: 'old', consented: true });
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
      { type: 'urn:qauth:ia:password:v1-rc.0', csrf: 'csrf-password', password: PASSWORD },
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
