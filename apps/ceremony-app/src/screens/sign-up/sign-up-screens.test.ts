import { afterEach, describe, expect, it, vi } from 'vitest';

import { createTestApp, INTERACTION_ID, json } from '../../testing/render';

// The pages render the app's own screens: no registry mock here.
vi.mock('../../enhance/scripts', () => ({
  THEME_SCRIPT_URL: '/ui/assets/theme-T3sTHa5h.js',
  SIGN_IN_SCRIPT_URL: '/ui/assets/sign-in-S1gN1nHa.js',
  CHALLENGE_SCRIPT_URL: '/ui/assets/challenge-Ch4LL3ng.js',
  HOSTED_CHALLENGE_SCRIPT_URL: '/ui/assets/hosted-challenge-H0st3dCh.js',
  RESEND_SCRIPT_URL: '/ui/assets/resend-R3s3nDhA.js',
  SIGN_OUT_SCRIPT_URL: '/ui/assets/sign-out-S1gN0uTh.js',
  COPY_SCRIPT_URL: '/ui/assets/copy-C0pYsCr1.js',
  RECOVERY_CODES_SCRIPT_URL: '/ui/assets/recovery-codes-R3c0v3ry.js',
  PASSKEY_SCRIPT_URL: '/ui/assets/passkey-P4ssK3yS.js',
}));

const START_PAGE = `/ui/interaction/${INTERACTION_ID}`;
const ANSWER = `/interaction/v1-rc.0/${INTERACTION_ID}/answer`;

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

/** The email-code step's read with `params`. */
function codeRead(
  params: Record<string, unknown>,
  extra: Record<string, unknown> = {}
) {
  return read('email_code', {
    params: {
      [urn('email_code')]: {
        purpose: 'verify_account',
        length: 8,
        expires_in: 600,
        resend_after: 60,
        ...params,
      },
    },
    ...extra,
  });
}

/** The new-password step's read with `params`. */
function newPasswordRead(
  params: Record<string, unknown>,
  extra: Record<string, unknown> = {}
) {
  return read('new_password', {
    params: {
      [urn('new_password')]: {
        purpose: 'register',
        min_length: 15,
        max_length: 64,
        ...params,
      },
    },
    ...extra,
  });
}

/** The bot challenge's read with `params`. */
function challengeRead(
  params: Record<string, unknown>,
  extra: Record<string, unknown> = {}
) {
  return read('captcha', { params: { [urn('captcha')]: params }, ...extra });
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

/** The one element of `html` that `pattern` matches. */
function only(html: string, pattern: RegExp): string {
  const found =
    html.match(new RegExp(pattern.source, `${pattern.flags}g`)) ?? [];
  expect(found).toHaveLength(1);
  return found[0] as string;
}

/** The page's `<title>`. */
function title(html: string): string | undefined {
  return html.match(/<title>([^<]*)<\/title>/)?.[1];
}

/** The scripts the page names, besides the theme's. */
function scripts(html: string): string[] {
  return [...html.matchAll(/<script[^>]*src="([^"]+)"/g)]
    .map(([, src]) => src as string)
    .filter((src) => !src.includes('theme-'));
}

afterEach(() => {
  vi.unstubAllEnvs();
  vi.unstubAllGlobals();
});

describe('the sign-up start', () => {
  const TERMS = 'https://example.com/terms';

  it('is the address step beside "I have an account", with the terms of service linked', async () => {
    const html = await page(
      read('identifier', {
        alternatives: [urn('sign_in')],
        brand: { links: { terms: TERMS } },
      })
    );
    expect(title(html)).toBe('Create account');
    expect(html).toContain('>Create your account</h1>');
    const [form] = formsAnswering(html, 'identifier');
    expect(form).toContain('name="login_hint"');
    const [signIn] = formsAnswering(html, 'sign_in');
    expect(signIn).toContain('>I have an account</button>');
    const terms = only(html, /<a[^>]*>terms of service<\/a>/);
    expect(terms).toContain(`href="${TERMS}"`);
    expect(html).toContain('Before you create an account, read the');
    expect(scripts(html)).toEqual(['/ui/assets/sign-in-S1gN1nHa.js']);
  });

  it('has no terms line when the realm names no terms, or a link that is not http', async () => {
    for (const links of [
      undefined,
      { terms: 'javascript:alert(1)' },
      { privacy: TERMS },
    ]) {
      const html = await page(
        read('identifier', { alternatives: [urn('sign_in')], brand: { links } })
      );
      expect(html).not.toContain('terms of service');
    }
  });

  it('is never the sign-in: the sign-in has no terms line and no sign-up title', async () => {
    const html = await page(
      read('identifier', { brand: { links: { terms: TERMS } } })
    );
    expect(title(html)).toBe('Sign in');
    expect(html).not.toContain('Before you create an account');
  });

  it('offers the address beside a registration that starts with a passkey', async () => {
    const html = await page(
      read('webauthn_create', {
        alternatives: [urn('identifier'), urn('sign_in')],
        brand: { links: { terms: TERMS } },
      })
    );
    expect(title(html)).toBe('Create account');
    expect(html).toContain('>Create your account</h1>');
    // The address form answers the address step beside the passkey, not the passkey's.
    expect(formsAnswering(html, 'webauthn_create')).toEqual([]);
    const [form] = formsAnswering(html, 'identifier');
    expect(form).toContain(`action="${ANSWER}"`);
    expect(form).toContain('name="login_hint"');
    expect(formsAnswering(html, 'sign_in')).toHaveLength(1);
    expect(html).toContain(`href="${TERMS}"`);
  });

  it('asks for a passkey alone where the realm allows no password (#1504)', async () => {
    const html = await page(
      read('webauthn_create', {
        alternatives: [urn('sign_in')],
        brand: { links: { terms: TERMS } },
        params: {
          [urn('webauthn_create')]: {
            optional: false,
            options: {
              challenge: 'Y3JlYXRpb24',
              rp: { id: 'id.example.com', name: 'Example' },
            },
          },
        },
      })
    );
    expect(title(html)).toBe('Create account');
    expect(html).toContain('>Create your account</h1>');
    expect(formsAnswering(html, 'webauthn_create')).toHaveLength(1);
    expect(formsAnswering(html, 'sign_in')).toHaveLength(1);
    // No address leads anywhere, so nothing on the page points at one.
    expect(formsAnswering(html, 'identifier')).toEqual([]);
    expect(html).not.toContain('>or<');
    expect(html).not.toContain('Continue with your email address');
    expect(html).toContain(
      'Turn JavaScript on or open this page in another browser.'
    );
    expect(html).toContain(`href="${TERMS}"`);
  });

  it('shows the enrolment page, not the sign-up start, for a passkey creation that is no registration', async () => {
    const html = await page(read('webauthn_create'));
    expect(formsAnswering(html, 'identifier')).toEqual([]);
    expect(html).not.toContain('Create your account');
    expect(html).toContain('>Create a new passkey</h1>');
    expect(scripts(html)).toEqual([
      '/ui/assets/sign-in-S1gN1nHa.js',
      '/ui/assets/passkey-P4ssK3yS.js',
    ]);
  });
});

describe('the email-code screen', () => {
  it("asks for the registration's eight digits in a one-time-code field", async () => {
    const html = await page(codeRead({}));
    expect(title(html)).toBe('Create account');
    expect(html).toContain('>Check your email</h1>');
    expect(html).toContain(
      'It shows that the address is yours before your account is created.'
    );
    const [code, resend, ...others] = formsAnswering(html, 'email_code');
    expect(others).toEqual([]);
    expect(code).toContain(`action="${ANSWER}"`);
    expect(code).toContain('data-answer=""');
    const field = only(code as string, /<input[^>]*name="otp"[^>]*>/);
    expect(field).toMatch(/autoComplete="one-time-code"/i);
    expect(field).toMatch(/inputMode="numeric"/i);
    expect(field).toContain('pattern="[0-9]{8}"');
    expect(field).toMatch(/minLength="8"/i);
    expect(field).toMatch(/maxLength="8"/i);
    expect(field).toContain('required=""');
    expect(field).toContain('aria-describedby="otp-hint"');
    expect(code).toContain('8 digits. The code works for 10 minutes.');
    expect(scripts(html)).toEqual([
      '/ui/assets/sign-in-S1gN1nHa.js',
      '/ui/assets/resend-R3s3nDhA.js',
    ]);

    // The resend answers the same step with no code, which asks for a new one.
    expect(resend).not.toContain('name="otp"');
    expect(resend).toContain('data-answer=""');
    const button = only(
      resend as string,
      /<button[^>]*>Send a new code<\/button>/
    );
    expect(button).toContain('data-resend-after="60"');
    expect(button).toContain('aria-describedby="resend-wait"');
    expect(button).not.toContain('disabled=""');
    expect(resend).toContain('You can ask for a new code in 60 seconds.');
  });

  it("asks an unverified account's six digits to verify it, after the password", async () => {
    const html = await page(
      codeRead({ length: 6, expires_in: 900, resend_after: 0 })
    );
    expect(title(html)).toBe('Sign in');
    expect(html).toContain('Your account is not verified yet.');
    const [code, resend] = formsAnswering(html, 'email_code');
    expect(code).toContain('pattern="[0-9]{6}"');
    expect(code).toContain('6 digits. The code works for 15 minutes.');
    // A resend that is due has no wait to tell.
    expect(resend).not.toContain('You can ask for a new code');
    expect(resend).toContain('data-resend-after="0"');
  });

  it('says why the code was sent by its purpose, and minutes for a long wait', async () => {
    const recovery = await page(
      codeRead({ purpose: 'recovery', resend_after: 120 })
    );
    expect(recovery).toContain('to set a new password');
    expect(recovery).toContain('You can ask for a new code in 2 minutes.');
    const confirm = await page(
      codeRead({ purpose: 'confirm_sign_in', length: 6 })
    );
    expect(confirm).toContain('to finish signing in.');
  });

  it('names the address the code went to only once the script reads it', async () => {
    const html = await page(codeRead({}));
    expect(html).toMatch(
      /<p[^>]*data-personal-line=""[^>]*hidden=""[^>]*>Sent to <strong[^>]*data-personal="identifier"/
    );
  });

  it('says a wrong code and an expired one apart, with the trace id', async () => {
    const wrong = await page(
      codeRead({}, { error: 'invalid_credentials', trace_id: 'trace-1' })
    );
    expect(wrong).toContain('That code is not right. Check it and try again.');
    expect(wrong).toContain('trace-1');
    const [code] = formsAnswering(wrong, 'email_code');
    const field = only(code as string, /<input[^>]*name="otp"[^>]*>/);
    expect(field).toContain('aria-invalid="true"');
    expect(field).toContain('aria-describedby="otp-hint code-error"');

    const expired = await page(
      codeRead({ resend_after: 0 }, { error: 'code_expired' })
    );
    expect(expired).toContain('That code has expired.');
  });

  it('offers "Use another account" beside "Not you?" on a sign-in asked for again (#658)', async () => {
    const html = await page(
      codeRead(
        { length: 6 },
        { alternatives: [urn('identifier'), urn('add_account')] }
      )
    );
    expect(formsAnswering(html, 'identifier')).toHaveLength(1);
    expect(formsAnswering(html, 'add_account')[0]).toContain(
      'Use another account'
    );
  });

  it('offers "Not you?" while the read offers the address step', async () => {
    const html = await page(
      codeRead({ length: 6 }, { alternatives: [urn('identifier')] })
    );
    const [notYou] = formsAnswering(html, 'identifier');
    expect(notYou).toContain('Not you? Sign out');
    expect(formsAnswering(await page(codeRead({})), 'identifier')).toEqual([]);
  });

  it('shows the error page for a read without its params', async () => {
    const html = await page(read('email_code'));
    expect(formsAnswering(html, 'email_code')).toEqual([]);
  });
});

describe('the new-password screen', () => {
  it('asks for a new password a password manager saves for the account', async () => {
    const html = await page(newPasswordRead({}));
    expect(title(html)).toBe('Create account');
    expect(html).toContain('>Choose a password</h1>');
    const [form, ...others] = formsAnswering(html, 'new_password');
    expect(others).toEqual([]);
    expect(form).toContain('data-answer=""');
    const field = only(form as string, /<input[^>]*name="new_password"[^>]*>/);
    expect(field).toContain('type="password"');
    expect(field).toMatch(/autoComplete="new-password"/i);
    expect(field).toMatch(/maxLength="256"/i);
    // The engine says what is too short: the field does not.
    expect(field).not.toMatch(/minLength/i);
    expect(field).toContain('aria-describedby="new-password-rule"');
    const username = only(
      form as string,
      /<input[^>]*autoComplete="username"[^>]*>/i
    );
    expect(username).not.toContain('name=');
    expect(username).toContain('hidden=""');
    expect(username).toContain('data-personal="identifier"');
    expect(form).toContain('Use at least 15 characters, and at most 64.');
    expect(form).toContain('>Create account</button>');
    expect(scripts(html)).toEqual(['/ui/assets/sign-in-S1gN1nHa.js']);
  });

  it("lists the engine's reasons for a refused password, each in words", async () => {
    const html = await page(
      newPasswordRead(
        {
          reasons: [
            'too_short',
            'too_long',
            'blocklisted',
            'too_weak',
            'unheard_of',
          ],
        },
        { error: 'password_rejected', trace_id: 'trace-2' }
      )
    );
    const alert = only(
      html,
      /<div role="alert"[^>]*id="new-password-error"[^>]*>.*?<\/div>/s
    );
    expect(alert).toContain('Choose another password');
    const items = [...alert.matchAll(/<li>([^<]*)<\/li>/g)].map(
      ([, text]) => text
    );
    expect(items).toEqual([
      'It is shorter than 15 characters.',
      'It is longer than 64 characters.',
      'It is the password you have now, a common one or one built from your address or the name of this service, or it appeared in a data breach.',
      'It is too easy to guess. Add more words or characters.',
    ]);
    expect(html).toContain('trace-2');
    const [form] = formsAnswering(html, 'new_password');
    const field = only(form as string, /<input[^>]*name="new_password"[^>]*>/);
    expect(field).toContain('aria-invalid="true"');
    expect(field).toContain(
      'aria-describedby="new-password-rule new-password-error"'
    );
  });

  it('lists only the reasons the engine named', async () => {
    const html = await page(
      newPasswordRead(
        { reasons: ['blocklisted'] },
        { error: 'password_rejected' }
      )
    );
    expect(html).toContain('It is the password you have now, a common one');
    expect(html).not.toContain('It is shorter');
    expect(html).not.toContain('too easy to guess');
  });

  it('has its own heading and button for a reset and a forced update', async () => {
    const reset = await page(newPasswordRead({ purpose: 'reset' }));
    expect(title(reset)).toBe('Reset your password');
    expect(reset).toContain('>Set a new password</h1>');
    expect(reset).toContain('>Save password</button>');
    const update = await page(newPasswordRead({ purpose: 'update_required' }));
    expect(update).toContain('>Update your password</h1>');
    expect(update).toContain('You need a new password before you continue.');
  });
});

describe('the bot challenge', () => {
  it('carries the puzzle for its own script, with Continue disabled until it is solved', async () => {
    const html = await page(
      challengeRead({ provider: 'pow', challenge: 'puzzle-1', difficulty: 18 })
    );
    expect(html).toContain('>A quick check</h1>');
    const [form, ...others] = formsAnswering(html, 'captcha');
    expect(others).toEqual([]);
    expect(form).toContain(`action="${ANSWER}"`);
    expect(form).toContain('data-pow="puzzle-1"');
    expect(form).toContain('data-difficulty="18"');
    expect(form).toMatch(
      /<input type="hidden" name="captcha_token" value=""\/>/
    );
    expect(only(form as string, /<button[^>]*>Continue<\/button>/)).toContain(
      'disabled=""'
    );
    // Without JavaScript the page says the check needs it.
    expect(html).toMatch(
      /<noscript>.*This check needs JavaScript.*<\/noscript>/s
    );
    expect(
      only(html, /<div role="alert"[^>]*data-challenge-broken=""[^>]*>/)
    ).toContain('hidden=""');
    expect(scripts(html)).toEqual(['/ui/assets/challenge-Ch4LL3ng.js']);
  });

  it('says a refused answer did not pass, with a new puzzle to solve', async () => {
    const html = await page(
      challengeRead(
        { provider: 'pow', challenge: 'puzzle-2', difficulty: 18 },
        { error: 'captcha_failed' }
      )
    );
    expect(html).toContain('The check did not pass.');
    expect(formsAnswering(html, 'captcha')[0]).toContain('data-pow="puzzle-2"');
  });

  it('shows the error state for a hosted provider, which it cannot run', async () => {
    const html = await page(
      challengeRead({
        provider: 'hosted',
        name: 'example',
        site_key: 'site-key',
      })
    );
    const broken = only(
      html,
      /<div role="alert"[^>]*data-challenge-broken=""[^>]*>/
    );
    expect(broken).not.toContain('hidden');
    const [form] = formsAnswering(html, 'captcha');
    expect(form).not.toContain('data-pow');
    expect(only(form as string, /<button[^>]*>Continue<\/button>/)).toContain(
      'disabled=""'
    );
  });

  it('frames a hosted provider’s challenge from the challenge host, sandboxed (#1021)', async () => {
    vi.stubEnv('CEREMONY_CHALLENGE_ORIGIN', 'https://challenge.example');
    for (const name of ['turnstile', 'hcaptcha']) {
      const html = await page(
        challengeRead({ provider: 'hosted', name, site_key: 'site-key.1' })
      );
      expect(html).toContain('Complete the check below.');
      const frame = only(html, /<iframe[^>]*>/);
      expect(frame).toContain('src="https://challenge.example/ui/challenge/"');
      expect(frame).toContain(
        'sandbox="allow-scripts allow-same-origin allow-popups"'
      );
      expect(frame).toContain(`data-provider="${name}"`);
      expect(frame).toContain('data-site-key="site-key.1"');
      expect(frame).toContain(
        'title="Check that you are not an automated program"'
      );
      const [form, ...others] = formsAnswering(html, 'captcha');
      expect(others).toEqual([]);
      expect(form).toContain('data-hosted-challenge=""');
      expect(form).not.toContain('data-pow');
      expect(form).toMatch(
        /<input type="hidden" name="captcha_token" value=""\/>/
      );
      expect(only(form as string, /<button[^>]*>Continue<\/button>/)).toContain(
        'disabled=""'
      );
      expect(html).toMatch(
        /<noscript>.*This check needs JavaScript.*<\/noscript>/s
      );
      expect(
        only(html, /<div role="alert"[^>]*data-challenge-broken=""[^>]*>/)
      ).toContain('hidden=""');
      expect(scripts(html)).toEqual([
        '/ui/assets/hosted-challenge-H0st3dCh.js',
      ]);
      // The page names no host but the challenge host's: the provider's script runs in the frame
      // alone, and its hosts are the frame's (`enhance/challenge-frame.js`).
      const hosts = new Set(
        [...html.matchAll(/https?:\/\/([^/"'\s<>]+)/g)].map(
          ([, host]) => host as string
        )
      );
      hosts.delete('www.w3.org');
      expect([...hosts]).toEqual(['challenge.example']);
    }
  });

  it('says a refused hosted answer did not pass, to be completed again', async () => {
    vi.stubEnv('CEREMONY_CHALLENGE_ORIGIN', 'https://challenge.example');
    const html = await page(
      challengeRead(
        { provider: 'hosted', name: 'turnstile', site_key: 'site-key' },
        { error: 'captcha_failed' }
      )
    );
    expect(html).toContain(
      'The check did not pass. Complete it again, then press Continue.'
    );
  });

  it('shows the error state for a provider the frame cannot render, or with no challenge host of its own', async () => {
    for (const [origin, name] of [
      ['https://challenge.example', 'example'],
      ['', 'turnstile'],
      // The page's own origin is no challenge host: the provider's script would run on it.
      ['https://realm.example', 'turnstile'],
    ] as const) {
      vi.stubEnv('CEREMONY_CHALLENGE_ORIGIN', origin);
      const html = await page(
        challengeRead({ provider: 'hosted', name, site_key: 'site-key' })
      );
      expect(html, name).not.toContain('<iframe');
      expect(
        only(html, /<div role="alert"[^>]*data-challenge-broken=""[^>]*>/)
      ).not.toContain('hidden');
      expect(html).not.toContain('<noscript>');
      expect(scripts(html)).toEqual(['/ui/assets/challenge-Ch4LL3ng.js']);
    }
  });

  it('shows the error page for a read without its params', async () => {
    const html = await page(read('captcha'));
    expect(formsAnswering(html, 'captcha')).toEqual([]);
    // The error page's own copy button, and none of the step's scripts.
    expect(scripts(html)).toEqual(['/ui/assets/copy-C0pYsCr1.js']);
  });
});

describe('the notice of a recovery code used before a forced password update (#650)', () => {
  const USED = 'You used a recovery code, so it no longer works.';
  const updateRead = (extra: Record<string, unknown> = {}) =>
    newPasswordRead({ purpose: 'update_required' }, extra);

  it('shows it once the read carries it, above the step, as a status', async () => {
    const html = await page(updateRead({ notice: 'recovery_code_used' }));
    const shown = html.indexOf(USED);
    expect(shown).toBeGreaterThan(-1);
    expect(shown).toBeLessThan(html.indexOf('<h1'));
    expect(html).toMatch(new RegExp(`<div role="status"[^>]*>${USED}`));
    expect(html).not.toContain('data-notice');
  });

  it('holds it hidden for the sign-in script when the read carries none', async () => {
    const html = await page(updateRead());
    expect(html).toMatch(
      /<div role="status"[^>]*data-notice="recovery_code_used"[^>]*hidden=""[^>]*>You used a recovery code/
    );
  });
});
