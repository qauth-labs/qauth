import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { createTestApp, INTERACTION_ID, json } from '../../testing/render';
import type { ScreenProps } from '../registry';
import { TryAnotherWay } from './another-way';

// The pages render the app's own screens: no registry mock here.
vi.mock('../../enhance/scripts', () => ({
  THEME_SCRIPT_URL: '/ui/assets/theme-T3sTHa5h.js',
  SIGN_IN_SCRIPT_URL: '/ui/assets/sign-in-S1gN1nHa.js',
  CHALLENGE_SCRIPT_URL: '/ui/assets/challenge-Ch4LL3ng.js',
  RESEND_SCRIPT_URL: '/ui/assets/resend-R3s3nDhA.js',
  SIGN_OUT_SCRIPT_URL: '/ui/assets/sign-out-S1gN0uTh.js',
  COPY_SCRIPT_URL: '/ui/assets/copy-C0pYsCr1.js',
  RECOVERY_CODES_SCRIPT_URL: '/ui/assets/recovery-codes-R3c0v3ry.js',
  PASSKEY_SCRIPT_URL: '/ui/assets/passkey-P4ssK3yS.js',
}));

const START_PAGE = `/ui/interaction/${INTERACTION_ID}`;
const ANSWER = `/interaction/v1-rc.0/${INTERACTION_ID}/answer`;

const urn = (name: string) => `urn:qauth:ia:${name}:v1-rc.0`;

/** A step read at `step`, with `alternatives`, as the Interaction API answers it. */
function read(step: string, extra: Record<string, unknown> = {}) {
  return {
    step: urn(step),
    alternatives: [],
    params: {},
    csrf: 'Y3NyZi12YWx1ZS1vZi0zMi1yYW5kb20tYnl0ZXMtLS0',
    brand: {},
    expiresAt: '2030-01-01T00:00:00Z',
    ...extra,
  };
}

async function page(body: unknown): Promise<string> {
  const app = createTestApp(() => json(200, body));
  const response = await app.fetch(START_PAGE);
  expect(response.status).toBe(200);
  return response.text();
}

/** The `<form>` elements of `html` that answer `step`, each as its markup. */
function formsAnswering(html: string, step: string): string[] {
  return [...html.matchAll(/<form[^>]*>.*?<\/form>/gs)]
    .map(([form]) => form)
    .filter((form) => form.includes(`name="type" value="${urn(step)}"`));
}

/**
 * "Try another way" for `body`, drawn alone: beside a step this app has no
 * screen for yet (a passkey's, #652), the way a later screen will draw it.
 */
function anotherWay(body: ReturnType<typeof read>): string {
  return renderToStaticMarkup(
    createElement(TryAnotherWay, {
      interactionId: INTERACTION_ID,
      interaction: body as unknown as ScreenProps['interaction'],
    })
  );
}

/** The one element of `html` that `pattern` matches. */
function only(html: string, pattern: RegExp): string {
  const found =
    html.match(new RegExp(pattern.source, `${pattern.flags}g`)) ?? [];
  expect(found).toHaveLength(1);
  return found[0] as string;
}

afterEach(() => {
  vi.unstubAllEnvs();
  vi.unstubAllGlobals();
});

/** A brand block with the realm's own heading of the sign-in page. */
const TITLED = {
  font: 'system',
  darkMode: 'enabled',
  strings: { en: { name: 'Example', title: 'Sign in to Example' } },
};

describe('the realm’s own words on the sign-in pages (#1599)', () => {
  it.each([
    ['identifier', {}],
    ['webauthn_get', { alternatives: [urn('password'), urn('identifier')] }],
    ['upstream', { params: { [urn('upstream')]: { providers: [] } } }],
  ] as const)(
    'head the first page of a sign-in, at the %s step',
    async (step, extra) => {
      const html = await page(read(step, { ...extra, brand: TITLED }));
      expect(only(html, /<h1[^>]*>.*?<\/h1>/)).toContain(
        '>Sign in to Example</h1>'
      );
      // The page's name for the browser stays QAuth's.
      expect(html).toContain('<title>Sign in</title>');
    }
  );

  it('mark a heading in another language than the page’s', async () => {
    const html = await page(
      read('identifier', {
        uiLocales: ['fr-CA'],
        brand: {
          ...TITLED,
          strings: { 'fr-CA': { title: 'Connexion à Exemple' } },
        },
      })
    );
    const heading = only(html, /<h1[^>]*>.*?<\/h1>/);
    expect(heading).toContain('lang="fr-CA"');
    expect(heading).toContain('dir="auto"');
    expect(heading).toContain('Connexion à Exemple');
  });

  it('leave the heading of a repeated sign-in, a registration and the password as they are', async () => {
    const again = await page(
      read('identifier', { alternatives: [urn('add_account')], brand: TITLED })
    );
    expect(again).toContain('>Confirm it’s you</h1>');
    const register = await page(
      read('identifier', { alternatives: [urn('sign_in')], brand: TITLED })
    );
    expect(register).toContain('>Create your account</h1>');
    const password = await page(read('password', { brand: TITLED }));
    expect(password).not.toContain('Sign in to Example');
  });

  it('are texts of the messages in the page’s locale, and QAuth’s where one cannot be formatted', async () => {
    const html = await page(
      read('identifier', {
        textOverrides: {
          en: {
            'ceremony.title': 'Welcome back',
            'ceremony.sign-in.identifier.label': 'Work <b>email</b>',
            'ceremony.sign-in.identifier.submit': 'Go on {nowhere',
          },
          de: { 'ceremony.sign-in.identifier.heading': 'Anmelden' },
        },
      })
    );
    expect(html).toContain('<title>Welcome back</title>');
    expect(html).toMatch(
      /<label[^>]*for="login-hint"[^>]*>Work email<\/label>/
    );
    expect(html).toContain('>Continue</button>');
    expect(html).toContain('>Sign in</h1>');
    expect(html).not.toContain('Go on');
    expect(html).not.toContain('Anmelden');
  });
});

describe('the identifier screen', () => {
  it('asks for the address in one field a password manager and a passkey fill', async () => {
    const html = await page(read('identifier'));
    expect(html).toContain('data-step="identifier"');
    expect(html).toContain('<h1');
    expect(html).toContain('>Sign in</h1>');
    const [form, ...others] = formsAnswering(html, 'identifier');
    expect(others).toEqual([]);
    expect(form).toContain(`action="${ANSWER}"`);
    expect(form).toContain('method="post"');
    expect(form).toContain('data-answer=""');
    const field = only(form as string, /<input[^>]*name="login_hint"[^>]*>/);
    expect(field).toContain('autoComplete="username webauthn"');
    expect(field).toContain('type="text"');
    expect(field).toContain('inputMode="email"');
    expect(field).toContain('required=""');
    expect(field).toContain('maxLength="254"');
    // Its label names it.
    expect(html).toMatch(
      /<label[^>]*for="login-hint"[^>]*>Email address<\/label>/
    );
    expect(field).toContain('id="login-hint"');
    // The request's login_hint is personal data: the server never renders a value.
    expect(field).not.toContain('value=');
  });

  it('links "Create account" and "Forgot password?" only while the read offers them', async () => {
    const plain = await page(read('identifier'));
    expect(plain).not.toContain('Create account');
    expect(plain).not.toContain('Forgot password?');
    expect(formsAnswering(plain, 'register')).toEqual([]);

    const offered = await page(
      read('identifier', {
        alternatives: [urn('register'), urn('password_reset')],
      })
    );
    const [register] = formsAnswering(offered, 'register');
    expect(register).toContain('>Create account</button>');
    const [reset] = formsAnswering(offered, 'password_reset');
    expect(reset).toContain('>Forgot password?</button>');
    // A path marker's form carries the step's CSRF value and nothing else.
    expect(register).not.toContain('login_hint');
  });

  it('shows the re-authentication variant when the app asked for a sign-in again', async () => {
    const html = await page(
      read('identifier', { alternatives: [urn('add_account')] })
    );
    expect(html).toContain('>Confirm it’s you</h1>');
    expect(html).toContain(
      'The app asked you to sign in again before it continues.'
    );
    const [another] = formsAnswering(html, 'add_account');
    expect(another).toContain('>Use another account</button>');
  });

  it('shows why the sign-in started again, naming no account', async () => {
    const html = await page(read('identifier', { notice: 'expired' }));
    expect(html).toContain('The sign-in took too long, so it started again.');
    expect(html).not.toContain('data-notice');
    const unknown = await page(read('identifier', { notice: 'not_a_notice' }));
    expect(unknown).toContain('>Sign in</h1>');
  });

  it('holds each restart notice hidden for the script, when the read names none', async () => {
    const html = await page(read('identifier'));
    for (const code of ['code_burned', 'subject_mismatch', 'expired']) {
      expect(html).toMatch(
        new RegExp(`<div role="status"[^>]*data-notice="${code}"[^>]*hidden=""`)
      );
    }
    const password = await page(read('password'));
    expect(password).not.toContain('data-notice');
  });

  it('holds the throttled and unavailable messages hidden in its form, for the script', async () => {
    const html = await page(read('identifier'));
    const [form] = formsAnswering(html, 'identifier');
    expect(form).toMatch(
      /<div role="alert"[^>]*data-answer-alert="429"[^>]*hidden=""/
    );
    expect(form).toMatch(
      /<div role="alert"[^>]*data-answer-alert="503"[^>]*hidden=""/
    );
    expect(form).toContain('Too many attempts');
    expect(form).toContain('<span data-wait="">in a little while</span>');
  });
});

describe('a form post the server refused (#1369)', () => {
  /** The markup of `html` before its first `<form>`: what is drawn above the step's screen. */
  const aboveTheForms = (html: string) => html.slice(0, html.indexOf('<form'));

  it('shows the wait the read names above the step, in the page’s words', async () => {
    const html = await page(
      read('identifier', { notice: 'throttled', retryAfter: 30 })
    );
    expect(html).toContain('>Sign in</h1>');
    const above = aboveTheForms(html);
    expect(above).toMatch(/<div role="alert"(?![^>]*hidden)[^>]*>/);
    expect(above).toContain('Too many attempts');
    expect(above).toContain('You can try again <span>in 30 seconds</span>.');
    // The form is the step's own, ready to answer again once the wait is over.
    expect(formsAnswering(html, 'identifier')).toHaveLength(1);
  });

  it('names a longer wait in whole minutes, and none it does not know', async () => {
    const minutes = await page(
      read('password', { notice: 'throttled', retryAfter: 900 })
    );
    expect(minutes).toContain('You can try again <span>in 15 minutes</span>.');
    const unknown = await page(read('password', { notice: 'throttled' }));
    expect(unknown).toContain(
      'You can try again <span>in a little while</span>.'
    );
  });

  it('says the service could not answer', async () => {
    const html = await page(read('password', { notice: 'unavailable' }));
    const above = aboveTheForms(html);
    expect(above).toContain('Sign-in is not available right now');
    expect(above).toContain('Try again in a few minutes.');
    expect(above).not.toContain('Too many attempts');
    expect(formsAnswering(html, 'password')).toHaveLength(1);
  });

  it('shows neither without the notice', async () => {
    const html = await page(read('password'));
    expect(aboveTheForms(html)).not.toContain('Too many attempts');
    expect(aboveTheForms(html)).not.toContain(
      'Sign-in is not available right now'
    );
  });
});

describe('the password screen', () => {
  const PASSWORD = read('password', { alternatives: [urn('identifier')] });

  it('asks for the password in a field a password manager fills, and allows pasting', async () => {
    const html = await page(PASSWORD);
    expect(html).toContain('>Enter your password</h1>');
    const [form] = formsAnswering(html, 'password');
    expect(form).toContain('data-answer=""');
    const field = only(form as string, /<input[^>]*name="password"[^>]*>/);
    expect(field).toContain('type="password"');
    expect(field).toContain('autoComplete="current-password"');
    expect(field).toContain('maxLength="256"');
    expect(field).not.toMatch(/onpaste|readonly/i);
    expect(html).not.toMatch(/onpaste|oncopy|autocomplete="off"/i);
    // The account a password manager stores the password for: an unnamed, hidden username input.
    const username = only(
      form as string,
      /<input[^>]*autoComplete="username"[^>]*>/
    );
    expect(username).toContain('hidden=""');
    expect(username).toContain('data-personal="identifier"');
    expect(username).not.toContain('name=');
  });

  it('says who is signing in only once the script reads it', async () => {
    const html = await page(PASSWORD);
    expect(html).toMatch(
      /<p[^>]*data-personal-line=""[^>]*hidden=""[^>]*>Signing in as <strong/
    );
  });

  it('offers "Not you? Sign out" as the switch the read offers', async () => {
    const html = await page(PASSWORD);
    const [notYou, ...others] = formsAnswering(html, 'identifier');
    expect(others).toEqual([]);
    expect(notYou).toContain('>Not you? Sign out</button>');
    expect(notYou).toContain(`action="${ANSWER}"`);
    expect(notYou).not.toContain('data-answer');

    const without = await page(read('password'));
    expect(without).not.toContain('Not you?');
  });

  it('says the same about a wrong password for any account, with the trace id', async () => {
    const html = await page({
      ...PASSWORD,
      error: 'invalid_credentials',
      trace_id: 'trace-1',
    });
    expect(html).toContain(
      'The email address or password is not right. Check them and try again.'
    );
    expect(html).toContain(
      '<code class="font-mono wrap-anywhere">trace-1</code>'
    );
    const field = only(html, /<input[^>]*name="password"[^>]*>/);
    expect(field).toContain('aria-invalid="true"');
    expect(field).toContain('aria-describedby="password-error"');
    expect(html).toContain('id="password-error"');
  });

  it('draws the same markup for every account: the read is all it shows', async () => {
    // Two reads of two accounts' password steps differ in their CSRF values alone.
    const first = await page({
      ...PASSWORD,
      csrf: 'Zmlyc3QtYWNjb3VudC1jc3JmLXZhbHVlLW9mLTMyLWI',
    });
    const second = await page({
      ...PASSWORD,
      csrf: 'c2Vjb25kLWFjY291bnQtY3NyZi12YWx1ZS1vZi0zMmI',
    });
    const strip = (html: string) =>
      html.replace(/name="csrf" value="[^"]*"/g, 'csrf');
    expect(strip(first)).toBe(strip(second));
  });

  it('shows the re-authentication variant beside "Use another account"', async () => {
    const html = await page(
      read('password', {
        alternatives: [urn('identifier'), urn('add_account')],
      })
    );
    expect(html).toContain('>Confirm it’s you</h1>');
    expect(formsAnswering(html, 'add_account')[0]).toContain(
      '>Use another account</button>'
    );
    expect(formsAnswering(html, 'identifier')[0]).toContain(
      '>Not you? Sign out</button>'
    );
  });
});

describe('try another way', () => {
  it('lists the methods the read offers that the app can show, each with its own form', () => {
    const html = anotherWay(
      read('webauthn_get', {
        alternatives: [
          urn('totp'),
          urn('password'),
          urn('register'),
          urn('upstream'),
        ],
      })
    );
    const section = only(
      html,
      /<section aria-labelledby="another-way".*?<\/section>/s
    );
    expect(section).toContain('>Try another way</h2>');
    // The TOTP code and the password, in the read's order, each with its form.
    expect(section).toContain('<summary');
    expect(
      [...section.matchAll(/<summary[^>]*>([^<]*)<\/summary>/g)].map(
        ([, label]) => label
      )
    ).toEqual(['Use a code from your authenticator app', 'Use your password']);
    expect(formsAnswering(section, 'totp')[0]).toContain(
      'id="another-way-totp-totp"'
    );
    // Path markers are not methods.
    expect(section).not.toContain('Create account');
    const [password] = formsAnswering(section, 'password');
    expect(password).toContain('id="another-way-password-password"');
    expect(password).toContain('autoComplete="current-password"');
  });

  it('is not drawn when the read offers no method', async () => {
    const html = await page(
      read('password', { alternatives: [urn('identifier')] })
    );
    expect(html).not.toContain('Try another way');
  });

  it('offers no password beside the identifier step, whose answer would need the address too', async () => {
    const html = await page(
      read('identifier', { alternatives: [urn('password')] })
    );
    expect(html).not.toContain('Try another way');
    expect(formsAnswering(html, 'password')).toEqual([]);
  });

  it('is the same for every account before a factor succeeds: it shows the read alone', () => {
    const offered = { alternatives: [urn('password'), urn('register')] };
    const first = anotherWay(
      read('webauthn_get', { ...offered, csrf: 'a'.repeat(43) })
    );
    const second = anotherWay(
      read('webauthn_get', { ...offered, csrf: 'b'.repeat(43) })
    );
    const section = (html: string) =>
      only(
        html,
        /<section aria-labelledby="another-way".*?<\/section>/s
      ).replace(/name="csrf" value="[^"]*"/g, 'csrf');
    expect(section(first)).toBe(section(second));
  });
});
