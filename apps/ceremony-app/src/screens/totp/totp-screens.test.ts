import { afterEach, describe, expect, it, vi } from 'vitest';

import { createTestApp, INTERACTION_ID, json } from '../../testing/render';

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
const CANCEL = `/interaction/v1-rc.0/${INTERACTION_ID}/cancel`;
const QR_CODE = `/interaction/v1-rc.0/${INTERACTION_ID}/qr-code`;
const TOTP_KEY = `/interaction/v1-rc.0/${INTERACTION_ID}/totp-key`;

const urn = (name: string) => `urn:qauth:ia:${name}:v1-rc.0`;

/** A step read at `step`, as the Interaction API answers it. */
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

/** A sign-in's TOTP: the account switch and a recovery code beside it. */
function totpRead(extra: Record<string, unknown> = {}) {
  return read('totp', {
    alternatives: [urn('recovery_code'), urn('identifier')],
    params: { [urn('totp')]: { digits: 6 } },
    ...extra,
  });
}

/** The required set-up, with the account switch beside it. */
function setupRead(extra: Record<string, unknown> = {}) {
  return read('totp_setup', {
    alternatives: [urn('identifier')],
    params: {
      [urn('totp_setup')]: { algorithm: 'SHA1', digits: 6, period: 30 },
    },
    ...extra,
  });
}

async function page(body: unknown): Promise<string> {
  const app = createTestApp(() => json(200, body));
  const response = await app.fetch(START_PAGE);
  expect(response.status).toBe(200);
  expect(app.logged).toEqual([]);
  return response.text();
}

/** The step each `<form>` of `html` answers, in the page's order. */
function answeredSteps(html: string): string[] {
  return [
    ...html.matchAll(/name="type" value="urn:qauth:ia:([a-z_]+):v1-rc\.0"/g),
  ].map(([, step]) => step as string);
}

/** The one element of `html` that `pattern` matches. */
function only(html: string, pattern: RegExp): string {
  const found =
    html.match(new RegExp(pattern.source, `${pattern.flags}g`)) ?? [];
  expect(found).toHaveLength(1);
  return found[0] as string;
}

/** The scripts the page names, besides the theme's. */
function scripts(html: string): string[] {
  return [...html.matchAll(/<script[^>]*src="([^"]+)"/g)]
    .map(([, src]) => src as string)
    .filter((src) => !src.includes('theme-'));
}

/** The elements that have no end tag. */
const VOID_ELEMENTS = new Set([
  'area',
  'br',
  'col',
  'embed',
  'hr',
  'img',
  'input',
  'link',
  'meta',
  'source',
  'wbr',
]);

/**
 * The visible text of `html`: its text between tags, without the elements
 * drawn hidden and what they hold. It reads the page as tokens rather than
 * stripping tags, so no markup is left to read as text.
 */
function shown(html: string): string {
  const text: string[] = [];
  // The open elements of a hidden subtree, innermost last.
  const hidden: string[] = [];
  for (const [, end, name, attributes, words] of html.matchAll(
    /<(\/?)(\w+)([^>]*)>|<[^>]*>|([^<]+)/g
  )) {
    if (words !== undefined) {
      if (hidden.length === 0) text.push(words);
    } else if (name === undefined || VOID_ELEMENTS.has(name)) {
      continue;
    } else if (end) {
      if (hidden.at(-1) === name) hidden.pop();
    } else if (hidden.length > 0 || /\shidden=""/.test(attributes ?? '')) {
      hidden.push(name);
    }
  }
  return text.join(' ').replace(/\s+/g, ' ');
}

afterEach(() => {
  vi.restoreAllMocks();
});

describe("a sign-in's TOTP code (#654)", () => {
  it('asks for six digits in a form that posts without JavaScript', async () => {
    const html = await page(totpRead());
    expect(html).toContain('>Enter the code from your authenticator app</h1>');
    expect(html).toContain(
      'Open the authenticator app you set up for this account and enter the code it shows.'
    );
    const field = only(html, /<input[^>]*name="otp"[^>]*>/);
    for (const attribute of [
      'inputMode="numeric"',
      'autoComplete="one-time-code"',
      'pattern="[0-9]{6}"',
      'minLength="6"',
      'maxLength="6"',
      'required=""',
    ]) {
      expect(field.toLowerCase()).toContain(attribute.toLowerCase());
    }
    const form = only(
      html,
      /<form[^>]*data-answer=""[^>]*>.*?name="otp".*?<\/form>/s
    );
    expect(form).toContain(`action="${ANSWER}"`);
    expect(form).toContain('method="post"');
    expect(form).toContain(`name="type" value="${urn('totp')}"`);
    expect(answeredSteps(html)).toEqual([
      'identifier',
      'totp',
      'recovery_code',
    ]);
    expect(scripts(html)).toEqual(['/ui/assets/sign-in-S1gN1nHa.js']);
  });

  it('names the account only through the script, and offers "Not you?"', async () => {
    const html = await page(totpRead());
    expect(html).toMatch(
      /<p[^>]*data-personal-line=""[^>]*hidden=""[^>]*>Signing in as <strong[^>]*data-personal="identifier"><\/strong>/
    );
    expect(shown(html)).not.toContain('Signing in as');
    expect(shown(html)).toContain('Not you? Sign out');
  });

  it('offers "Use another account" beside "Not you?" on a sign-in asked for again (#658)', async () => {
    const html = await page(
      totpRead({
        alternatives: [
          urn('recovery_code'),
          urn('identifier'),
          urn('add_account'),
        ],
      })
    );
    expect(html).toMatch(/<h1[^>]*>Confirm it’s you<\/h1>/);
    expect(answeredSteps(html)).toEqual([
      'identifier',
      'add_account',
      'totp',
      'recovery_code',
    ]);
    expect(shown(html)).toContain('Use another account');
    expect(shown(await page(totpRead()))).not.toContain('Use another account');
  });

  it('lists a recovery code under "Try another way"', async () => {
    const html = await page(totpRead());
    const item = only(html, /<li data-method="recovery_code">.*?<\/li>/s);
    expect(item).toContain('Use a recovery code');
    expect(item).toContain(`name="type" value="${urn('recovery_code')}"`);
    const bare = await page(totpRead({ alternatives: [urn('identifier')] }));
    expect(bare).not.toContain('Try another way');
  });

  it('says a refused code in words that fit a wrong code and a used one alike', async () => {
    const html = await page(
      totpRead({ error: 'invalid_credentials', trace_id: 'trace-7' })
    );
    const alert = only(
      html,
      /<div role="alert"[^>]*id="totp-error"[^>]*>.*?<\/div>/s
    );
    expect(alert).toContain(
      'That code did not work. Enter the code your app shows now. Each code works only once: if you just used this one, wait for the next.'
    );
    expect(alert).toContain('trace-7');
    expect(only(html, /<input[^>]*name="otp"[^>]*>/)).toContain(
      'aria-describedby="totp-hint totp-error"'
    );
  });

  it('holds the throttled and unavailable alerts the script shows', async () => {
    const html = await page(totpRead());
    const form = only(
      html,
      /<form[^>]*data-answer=""[^>]*>.*?name="otp".*?<\/form>/s
    );
    expect(form).toMatch(/data-answer-alert="429"[^>]*hidden=""/);
    expect(form).toMatch(/data-answer-alert="503"[^>]*hidden=""/);
  });

  it('is the reset’s factor page when no account switch is offered', async () => {
    const html = await page(
      read('totp', { alternatives: [urn('recovery_code')] })
    );
    expect(html).not.toContain('Not you? Sign out');
    expect(html).not.toContain(
      'Open the authenticator app you set up for this account'
    );
    expect(answeredSteps(html)).toEqual(['totp', 'recovery_code']);
  });

  it('says nothing about the account’s factors before a first factor (#654)', async () => {
    // The engine offers this step only after the first factor: the identifier
    // and password pages are the same for an account with a TOTP and one
    // without. Nothing on them names an authenticator app.
    const identifier = await page(
      read('identifier', { alternatives: [urn('password')] })
    );
    expect(identifier).not.toMatch(/authenticator|one-time-code/i);
  });
});

describe('setting up an authenticator app (#654)', () => {
  it('shows the QR code from the auth server, without JavaScript', async () => {
    const html = await page(setupRead());
    expect(html).toContain('>Set up an authenticator app</h1>');
    const image = only(html, /<img[^>]*data-qr-code=""[^>]*>/);
    expect(image).toContain(`src="${QR_CODE}"`);
    expect(image).toContain(
      'alt="QR code that adds your account to an authenticator app"'
    );
    expect(image).toContain('width="200"');
    expect(image).toContain('height="200"');
  });

  it('draws the key as text only for the script to fill, with a link to it in its place', async () => {
    const html = await page(setupRead());
    expect(html).toMatch(
      /<p[^>]*data-personal-line=""[^>]*hidden=""[^>]*><code[^>]*data-personal="secret"><\/code><\/p>/
    );
    const link = only(html, /<a[^>]*data-personal-missing=""[^>]*>.*?<\/a>/s);
    expect(link).toContain(`href="${TOTP_KEY}"`);
    expect(link).toContain('Show the key as text');
    expect(link).not.toContain('download');
    expect(html).toContain(
      'Can’t scan it? Enter this key in the app instead, as a time-based key:'
    );
  });

  it('asks for the first code, and offers no way past the set-up but cancelling', async () => {
    const html = await page(setupRead());
    const form = only(html, /<form[^>]*data-answer=""[^>]*>.*?<\/form>/s);
    expect(form).toContain(`action="${ANSWER}"`);
    expect(form).toContain(`name="type" value="${urn('totp_setup')}"`);
    expect(only(form, /<input[^>]*name="otp"[^>]*>/).toLowerCase()).toContain(
      'autocomplete="one-time-code"'
    );
    expect(form).toContain(
      'Then enter the 6 digits the app shows for this account.'
    );
    expect(answeredSteps(html)).toEqual(['identifier', 'totp_setup']);
    const cancel = only(
      html,
      new RegExp(`<form[^>]*action="${CANCEL}"[^>]*>.*?</form>`, 's')
    );
    expect(cancel).toMatch(/<button[^>]*type="submit"[^>]*>Cancel<\/button>/);
    expect(shown(html)).not.toMatch(/skip|later|not now/i);
    expect(scripts(html)).toEqual(['/ui/assets/sign-in-S1gN1nHa.js']);
  });

  it('offers no fixed parameter as a choice', async () => {
    const html = await page(setupRead());
    expect(html).not.toMatch(/SHA-?1|<select|period|30 seconds/i);
  });

  it('says a refused first code, and keeps the same QR code', async () => {
    const html = await page(setupRead({ error: 'invalid_credentials' }));
    const alert = only(
      html,
      /<div role="alert"[^>]*id="totp-setup-error"[^>]*>.*?<\/div>/s
    );
    expect(alert).toContain(
      'That code did not work. Check that you added this key, then enter the code your app shows now.'
    );
    expect(only(html, /<input[^>]*name="otp"[^>]*>/)).toContain(
      'aria-describedby="setup-totp-hint totp-setup-error"'
    );
    expect(html).toContain(`src="${QR_CODE}"`);
  });

  it('puts no secret in the page the app’s server draws', async () => {
    const html = await page(setupRead());
    expect(html).not.toMatch(/otpauth:|secret=|[A-Z2-7]{32}/);
  });

  it('offers "Use another account" beside "Not you?" on a sign-in asked for again (#658)', async () => {
    const html = await page(
      setupRead({ alternatives: [urn('identifier'), urn('add_account')] })
    );
    expect(answeredSteps(html)).toEqual([
      'identifier',
      'add_account',
      'totp_setup',
    ]);
  });

  it('draws without "Not you?" when the read offers no account switch', async () => {
    const html = await page(setupRead({ alternatives: [] }));
    expect(html).not.toContain('Not you? Sign out');
    expect(answeredSteps(html)).toEqual(['totp_setup']);
  });
});
