import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import { Browser } from './browser';
import { STEPS } from './interaction';
import { type LoopbackServer, startLoopbackServer } from './loopback-server';

/**
 * A loopback imitation of the server's browser flow: the authorization
 * endpoint sends a browser to an interaction's ceremony page, which this server
 * does not have, and the Interaction API reads and takes the steps. An answer
 * needs the flow cookie, the page's own origin and the step's CSRF value.
 * Consent is an interaction of its own, remembered per session when asked.
 */
const PASSWORD = 'right-password';
const REDIRECT_URI = 'http://127.0.0.1:9/wire-suite/callback';
const API = '/interaction/v1-rc.0/';
const SIGN_IN_ID = 's'.repeat(43);
const CONSENT_ID = 'c'.repeat(43);
const OTHER_ID = 'o'.repeat(43);
const SIGN_UP_ID = 'u'.repeat(43);
const MAILED_CODE = '01234567';

let server: LoopbackServer;
const remembered = new Set<string>();
let posts: Record<string, unknown>[] = [];
let requested: string[] = [];
/** The address the identifier step was answered with last. */
let address = '';

function cookieOf(
  header: string | undefined,
  name: string
): string | undefined {
  return header
    ?.split('; ')
    .find((pair) => pair.startsWith(`${name}=`))
    ?.slice(name.length + 1);
}

function step(name: string, error?: string) {
  return {
    step: name,
    csrf: `csrf-of-${name}`,
    alternatives: [],
    params: { [name]: {} },
    ...(error === undefined ? {} : { error }),
  };
}

const FIRST_STEP: Record<string, string> = {
  [SIGN_IN_ID]: STEPS.identifier,
  [CONSENT_ID]: STEPS.consent,
  [OTHER_ID]: 'urn:qauth:ia:totp:v1-rc.0',
  [SIGN_UP_ID]: STEPS.identifier,
};

beforeAll(async () => {
  server = await startLoopbackServer((request, response, rawBody) => {
    const url = new URL(request.url ?? '/', 'http://127.0.0.1');
    requested.push(`${request.method} ${url.pathname}`);
    const session = cookieOf(request.headers.cookie, 'sid');
    const json = (status: number, body: unknown, cookie?: string) => {
      response.writeHead(status, {
        'content-type': 'application/json; charset=utf-8',
        ...(cookie ? { 'set-cookie': cookie } : {}),
      });
      response.end(JSON.stringify(body));
    };
    const redirect = (location: string, cookie?: string) => {
      response.writeHead(302, {
        location,
        ...(cookie ? { 'set-cookie': cookie } : {}),
      });
      response.end();
    };
    const leave = (location: string, cookie?: string) =>
      json(200, { result: 'redirect', location }, cookie);

    if (url.pathname === '/authorize') {
      if (url.searchParams.has('other'))
        return redirect(`/ui/interaction/${OTHER_ID}`);
      if (url.searchParams.get('prompt') === 'create') {
        return redirect(
          `/ui/interaction/${SIGN_UP_ID}`,
          'flow=f1; Path=/; HttpOnly'
        );
      }
      if (!session)
        return redirect(
          `/ui/interaction/${SIGN_IN_ID}`,
          'flow=f1; Path=/; HttpOnly'
        );
      if (remembered.has(session))
        return redirect(`${REDIRECT_URI}?code=c2&state=s&iss=x`);
      return redirect(`/ui/interaction/${CONSENT_ID}`);
    }

    const [id, operation] = url.pathname.startsWith(API)
      ? url.pathname.slice(API.length).split('/')
      : [];
    const first = id === undefined ? undefined : FIRST_STEP[id];
    if (first === undefined) return json(404, { code: 'not_found' });
    if (request.method === 'GET') return json(200, step(first));

    const origin = `http://${request.headers.host}`;
    if (
      request.headers.origin !== origin ||
      request.headers['sec-fetch-site'] !== 'same-origin'
    ) {
      return json(403, { code: 'forbidden' });
    }
    if (
      operation !== 'answer' ||
      cookieOf(request.headers.cookie, 'flow') !== 'f1'
    ) {
      return json(410, { code: 'interaction_expired' });
    }
    const body = JSON.parse(rawBody) as Record<string, unknown>;
    posts.push(body);
    if (body['csrf'] !== `csrf-of-${String(body['type'])}`)
      return json(403, { code: 'forbidden' });

    switch (body['type']) {
      case STEPS.identifier:
        address = String(body['login_hint']);
        return json(200, {
          result: 'step',
          interaction: step(
            id === SIGN_UP_ID ? STEPS.emailCode : STEPS.password
          ),
        });
      case STEPS.emailCode:
        return json(200, {
          result: 'step',
          interaction:
            body['otp'] === MAILED_CODE
              ? step(STEPS.newPassword)
              : step(STEPS.emailCode, 'invalid_code'),
        });
      case STEPS.newPassword:
        return json(200, { result: 'step', interaction: step(STEPS.profile) });
      case STEPS.profile:
        return leave(`${origin}/ui/interaction/${CONSENT_ID}`);
      case STEPS.password:
        if (body['password'] !== PASSWORD) {
          return json(200, {
            result: 'step',
            interaction: step(STEPS.password, 'invalid_credentials'),
          });
        }
        // Signed in: the consent is a second interaction.
        return leave(
          `${origin}/ui/interaction/${CONSENT_ID}`,
          `sid=${address}; Path=/`
        );
      default:
        if (body['decision'] !== 'allow') {
          return leave(`${REDIRECT_URI}?error=access_denied&state=s&iss=x`);
        }
        if (body['remember'] === true && session) remembered.add(session);
        return leave(`${REDIRECT_URI}?code=c1&state=s&iss=x`);
    }
  });
});

beforeEach(() => {
  posts = [];
  requested = [];
});

afterAll(async () => {
  await server.close();
});

function authorizationUrl(): URL {
  return new URL('/authorize', server.url);
}

describe('a browser answering the sign-in and consent steps', () => {
  it('signs in, allows, and stops at the redirect URI, requesting neither it nor a ceremony page', async () => {
    const browser = new Browser();

    const response = await browser.authorize(authorizationUrl(), REDIRECT_URI, {
      credentials: { email: 'a@example.com', password: PASSWORD },
    });

    expect(response.pages).toEqual(['sign-in', 'consent']);
    expect(response.steps.map((shown) => shown.step)).toEqual([
      STEPS.identifier,
      STEPS.password,
      STEPS.consent,
    ]);
    expect(response.params.get('code')).toBe('c1');
    expect(response.url.origin + response.url.pathname).toBe(REDIRECT_URI);
    expect(posts).toEqual([
      {
        type: STEPS.identifier,
        csrf: `csrf-of-${STEPS.identifier}`,
        login_hint: 'a@example.com',
      },
      {
        type: STEPS.password,
        csrf: `csrf-of-${STEPS.password}`,
        password: PASSWORD,
      },
      {
        type: STEPS.consent,
        csrf: `csrf-of-${STEPS.consent}`,
        decision: 'allow',
        remember: true,
      },
    ]);
    expect(requested.filter((line) => line.includes('/ui/'))).toEqual([]);
    expect(response.hops.map((hop) => hop.status)).toEqual([302]);
  });

  it('goes straight to the redirect URI once the decision is remembered', async () => {
    const browser = new Browser();
    const credentials = { email: 'b@example.com', password: PASSWORD };
    await browser.authorize(authorizationUrl(), REDIRECT_URI, { credentials });

    const again = await browser.authorize(authorizationUrl(), REDIRECT_URI, {
      credentials,
    });

    expect(again.pages).toEqual([]);
    expect(again.steps).toEqual([]);
    expect(again.params.get('code')).toBe('c2');
    expect(again.hops.at(-1)?.location).toContain('code=c2');
  });

  it('denies and unticks "Remember this decision" when told to', async () => {
    const browser = new Browser();

    const denied = await browser.authorize(authorizationUrl(), REDIRECT_URI, {
      credentials: { email: 'c@example.com', password: PASSWORD },
      decision: 'deny',
      rememberConsent: false,
    });

    expect(denied.params.get('error')).toBe('access_denied');
    expect(posts.at(-1)).toMatchObject({ decision: 'deny', remember: false });
  });

  it('fails, naming the account and the refusal, when the server asks for the password again', async () => {
    const browser = new Browser();

    await expect(
      browser.authorize(authorizationUrl(), REDIRECT_URI, {
        credentials: { email: 'd@example.com', password: 'wrong' },
      })
    ).rejects.toThrow(
      /refused the answer of d@example\.com and asked again.*invalid_credentials/s
    );
  });

  it('signs up with the mailed code and a new password, gives no name, then allows', async () => {
    const response = await new Browser().authorize(
      new URL('/authorize?prompt=create', server.url),
      REDIRECT_URI,
      {
        credentials: { email: 'g@example.com', password: PASSWORD },
        mailedCode: async () => MAILED_CODE,
      }
    );

    expect(response.pages).toEqual(['sign-in', 'sign-up', 'consent']);
    expect(response.steps.map((shown) => shown.step)).toEqual([
      STEPS.identifier,
      STEPS.emailCode,
      STEPS.newPassword,
      STEPS.profile,
      STEPS.consent,
    ]);
    expect(posts.slice(1, 4)).toEqual([
      {
        type: STEPS.emailCode,
        csrf: `csrf-of-${STEPS.emailCode}`,
        otp: MAILED_CODE,
      },
      {
        type: STEPS.newPassword,
        csrf: `csrf-of-${STEPS.newPassword}`,
        new_password: PASSWORD,
      },
      { type: STEPS.profile, csrf: `csrf-of-${STEPS.profile}` },
    ]);
    expect(response.params.get('code')).toBe('c1');
  });

  it('does not sign up where a sign-in was meant', async () => {
    await expect(
      new Browser().authorize(
        new URL('/authorize?prompt=create', server.url),
        REDIRECT_URI,
        {
          credentials: { email: 'h@example.com', password: PASSWORD },
        }
      )
    ).rejects.toThrow(/asked a sign-in to sign up.*email_code/s);
  });

  it('refuses a step it has no answer for', async () => {
    const browser = new Browser();

    await expect(
      browser.authorize(
        new URL('/authorize?other=1', server.url),
        REDIRECT_URI,
        {
          credentials: { email: 'e@example.com', password: PASSWORD },
        }
      )
    ).rejects.toThrow(
      /expected the identifier, password or consent step.*totp/s
    );
    expect(posts).toEqual([]);
  });

  it('refuses an answer that is no redirect', async () => {
    const browser = new Browser();

    await expect(
      browser.authorize(new URL('/elsewhere', server.url), REDIRECT_URI, {
        credentials: { email: 'f@example.com', password: PASSWORD },
      })
    ).rejects.toThrow(
      /expected a redirect to a ceremony page or to the redirect URI.*404/s
    );
  });
});
