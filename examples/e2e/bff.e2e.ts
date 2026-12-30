import { randomBytes, randomUUID } from 'node:crypto';
import { setTimeout as delay } from 'node:timers/promises';

import type { FastifyInstance } from 'fastify';
import { afterAll, beforeAll, describe, expect, inject, it } from 'vitest';

import { buildBff } from '../bff/src/app.js';
import { buildGuardedApi } from '../guarded-api/src/app.js';
import {
  answerPage,
  type CeremonyPage,
  CookieJar,
  refreshTarget,
  type User,
} from './browser.js';
import { waitForMailedCode } from './mail.js';

/**
 * examples/bff against the stack, driven as a browser drives it: sign in
 * through the BFF on the ceremony app's pages, use the notes API through it,
 * and sign out. The browser must never see a token.
 */
const stack = inject('stack');
let api: FastifyInstance;
let bff: FastifyInstance;

/** The BFF's cookies, as the browser holds them. */
const browser = new CookieJar();
/** QAuth's cookies, as the same browser holds them. */
const atQAuth = new CookieJar();
/** Every answer the BFF gave the browser, to search for a token afterwards. */
const seen: string[] = [];

const user: User = {
  email: `examples-${randomUUID()}@example.com`,
  password: `Examples-${randomBytes(12).toString('base64url')}-7`,
};

/** A request of the browser to the BFF, without following a redirect. */
async function toBff(
  path: string,
  init: {
    method?: string;
    body?: unknown;
    form?: true;
    origin?: string | null;
  } = {}
): Promise<Response> {
  const cookie = browser.header();
  const origin = init.origin === undefined ? stack.bffUrl : init.origin;
  const response = await fetch(new URL(path, stack.bffUrl), {
    method: init.method ?? 'GET',
    redirect: 'manual',
    headers: {
      ...(cookie === undefined ? {} : { cookie }),
      ...(init.method === undefined || origin === null ? {} : { origin }),
      ...(init.body === undefined
        ? {}
        : { 'content-type': 'application/json' }),
      // The page's sign-out form: no inputs, sent as text/plain.
      ...(init.form === undefined ? {} : { 'content-type': 'text/plain' }),
    },
    ...(init.body === undefined ? {} : { body: JSON.stringify(init.body) }),
    ...(init.form === undefined ? {} : { body: '' }),
  });
  browser.storeAll(response.headers.getSetCookie());
  seen.push(
    `${response.status} ${JSON.stringify([...response.headers])} ${await response.clone().text()}`
  );
  return response;
}

/**
 * QAuth's side of the sign-in or sign-up, from the authorization request the BFF sent
 * the browser to, until QAuth sends it back to the BFF's callback: answer each
 * ceremony page with its own form, as a browser without JavaScript does.
 * Everything goes to the realm origin, which serves the pages under /ui/ from
 * the ceremony app and the rest from the auth server.
 */
async function answerAtQAuth(
  authorizationUrl: string,
  cookies: CookieJar,
  person: User
): Promise<{
  readonly callback: string;
  readonly pages: readonly CeremonyPage[];
}> {
  let url = new URL(authorizationUrl);
  let body: URLSearchParams | undefined;
  const pages: CeremonyPage[] = [];
  const trail: string[] = [];
  for (let step = 0; step < 15; step++) {
    const method = body === undefined ? 'GET' : 'POST';
    trail.push(`${method} ${url.pathname}`);
    const cookie = cookies.header();
    const response = await fetch(url, {
      method,
      redirect: 'manual',
      headers: {
        accept: 'text/html',
        ...(cookie === undefined ? {} : { cookie }),
        // A form post names its page's origin: an answer from another is refused.
        ...(body === undefined
          ? {}
          : {
              origin: stack.issuer,
              'content-type': 'application/x-www-form-urlencoded',
            }),
      },
      ...(body === undefined ? {} : { body: body.toString() }),
    });
    cookies.storeAll(response.headers.getSetCookie());
    const text = await response.text();

    const redirected = response.status >= 300 && response.status < 400;
    if (!redirected && response.status !== 200) {
      throw new Error(
        `${trail.join(' → ')} answered ${response.status}: ${text.slice(0, 500)}`
      );
    }
    const target = redirected
      ? (response.headers.get('location') ?? '')
      : refreshTarget(text);
    if (target !== undefined) {
      const next = new URL(target, url);
      if (next.href.startsWith(`${stack.bffUrl}/callback`))
        return { callback: next.href, pages };
      if (next.origin !== stack.issuer)
        throw new Error(`QAuth sent the browser to ${next.href}`);
      url = next;
      body = undefined;
      continue;
    }

    const answer = await answerPage(text, person);
    if (answer === undefined) {
      throw new Error(
        `${trail.join(' → ')} showed no sign-in or consent form: ${text.slice(0, 500)}`
      );
    }
    // A page shown twice means its first answer was refused.
    if (pages.includes(answer.page)) {
      throw new Error(
        `the ${answer.page} page came back: ${text.slice(0, 500)}`
      );
    }
    pages.push(answer.page);
    url = new URL(answer.action || url.href, url);
    if (url.origin !== stack.issuer)
      throw new Error(`a form posts to ${url.href}`);
    body = answer.body;
  }
  throw new Error(`the sign-in did not reach the BFF: ${trail.join(' → ')}`);
}

beforeAll(async () => {
  api = await buildGuardedApi({ issuer: stack.issuer, resource: stack.apiUrl });
  await api.listen({
    host: '127.0.0.1',
    port: Number(new URL(stack.apiUrl).port),
  });
  bff = await buildBff({
    issuer: stack.issuer,
    clientId: stack.bff.clientId,
    clientSecret: stack.bff.clientSecret,
    origin: stack.bffUrl,
    apiUrl: stack.apiUrl,
  });
  await bff.listen({
    host: '127.0.0.1',
    port: Number(new URL(stack.bffUrl).port),
  });

  // A user of the realm, who makes an account from another browser: the BFF's
  // own authorization request, asking for a sign-up (`prompt=create`). The
  // code it ends with is not used; the first test signs in.
  const login = await fetch(`${stack.bffUrl}/login`, { redirect: 'manual' });
  const signUp = new URL(login.headers.get('location') ?? '');
  signUp.searchParams.set('prompt', 'create');
  const { callback, pages } = await answerAtQAuth(
    signUp.href,
    new CookieJar(),
    {
      ...user,
      mailedCode: () => waitForMailedCode(stack.mailUrl, user.email),
    }
  );
  if (!new URL(callback).searchParams.has('code')) {
    throw new Error(
      `the sign-up ended without a code, after ${pages.join(', ')}: ${callback}`
    );
  }
});

afterAll(async () => {
  await bff?.close();
  await api?.close();
});

describe('the BFF', () => {
  let sub: unknown;

  it('signs the browser in through QAuth', async () => {
    expect((await toBff('/me')).status).toBe(401);

    const login = await toBff('/login');
    expect(login.status).toBe(302);
    const authorizationUrl = login.headers.get('location') ?? '';
    expect(authorizationUrl.startsWith(`${stack.issuer}/`)).toBe(true);
    expect(
      new URL(authorizationUrl).searchParams.get('code_challenge_method')
    ).toBe('S256');

    const { callback, pages } = await answerAtQAuth(
      authorizationUrl,
      atQAuth,
      user
    );
    expect(pages).toEqual(['identifier', 'password', 'consent']);
    const landed = await toBff(callback);
    expect(landed.status).toBe(302);
    expect(landed.headers.get('location')).toBe('/');

    // One cookie: the session's random id.
    expect(browser.names()).toEqual(['qauth-session']);

    const me = await toBff('/me');
    expect(me.status).toBe(200);
    const body = (await me.json()) as Record<string, unknown>;
    expect(body['signedIn']).toBe(true);
    // QAuth puts only a verified address in the ID token's `email`; the mailed
    // code proved this one.
    expect(body['email']).toBe(user.email);
    sub = body['sub'];
    expect(typeof sub).toBe('string');
  });

  it('calls the API with the session’s DPoP-bound token', async () => {
    const created = await toBff('/api/notes', {
      method: 'POST',
      body: { text: 'from the BFF' },
    });
    expect(created.status).toBe(201);
    const listed = (await (await toBff('/api/notes')).json()) as {
      notes: { text: string }[];
    };
    expect(listed.notes.map((note) => note.text)).toEqual(['from the BFF']);

    const whoami = (await (await toBff('/api/whoami')).json()) as Record<
      string,
      unknown
    >;
    expect(whoami['sub']).toBe(sub);
    expect(whoami['clientId']).toBe(stack.bff.clientId);
    expect(whoami['actors']).toEqual([]);
    expect(whoami['dpopBound']).toBe(true);
  });

  it('refuses a state-changing request from another origin', async () => {
    const refused = await toBff('/api/notes', {
      method: 'POST',
      body: { text: 'forged' },
      origin: 'http://attacker.example',
    });
    expect(refused.status).toBe(403);
    const withoutOrigin = await toBff('/api/notes', {
      method: 'POST',
      body: { text: 'forged' },
      origin: null,
    });
    expect(withoutOrigin.status).toBe(403);
  });

  it('refreshes the session’s token as it nears its expiry', async () => {
    // The stack's tokens live 60 s, within the SDK's 60 s refresh window: each
    // use refreshes the token, so two calls a second apart carry two tokens.
    const first = (await (await toBff('/api/whoami')).json()) as Record<
      string,
      unknown
    >;
    await delay(1_100);
    const second = (await (await toBff('/api/whoami')).json()) as Record<
      string,
      unknown
    >;
    expect(second['sub']).toBe(sub);
    expect(second['issuedAt']).not.toBe(first['issuedAt']);
  });

  it('calls the API with a token exchanged for the user, which names the BFF as actor', async () => {
    const response = await toBff('/api/whoami/delegated');
    expect(response.status).toBe(200);
    const whoami = (await response.json()) as Record<string, unknown>;
    expect(whoami['sub']).toBe(sub);
    expect(whoami['scopes']).toEqual(['notes:read']);
    expect(whoami['actors']).toEqual([stack.bff.clientId]);
  });

  it('hands the browser no token while it is signed in', () => {
    // A JWT starts with a base64url JSON object: `eyJ`. (Signing out sends the
    // browser to QAuth's end-session endpoint with the ID token as
    // `id_token_hint`, as OpenID Connect RP-Initiated Logout has it; an ID
    // token is no key to an API.)
    for (const answer of seen) expect(answer).not.toMatch(/eyJ[\w-]+\.[\w-]+/);
  });

  it('signs the browser out, at the BFF and at QAuth', async () => {
    const logout = await toBff('/logout', { method: 'POST', form: true });
    expect(logout.status).toBe(303);
    const endSession = new URL(logout.headers.get('location') ?? '');
    expect(endSession.origin).toBe(stack.issuer);
    expect(endSession.searchParams.get('post_logout_redirect_uri')).toBe(
      `${stack.bffUrl}/`
    );
    expect(browser.names()).toEqual([]);
    expect((await toBff('/me')).status).toBe(401);
  });
});
