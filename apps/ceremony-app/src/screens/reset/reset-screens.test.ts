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

/** The reset's code step: eight digits, `recovery`. */
function codeRead(extra: Record<string, unknown> = {}) {
  return read('email_code', {
    params: {
      [urn('email_code')]: { purpose: 'recovery', length: 8, expires_in: 600, resend_after: 60 },
    },
    ...extra,
  });
}

/** The new-password step's read with `params`. */
function newPasswordRead(params: Record<string, unknown>, extra: Record<string, unknown> = {}) {
  return read('new_password', {
    params: { [urn('new_password')]: { min_length: 15, max_length: 64, ...params } },
    ...extra,
  });
}

/** A factor step's read: the reset's, with a recovery code beside it. */
function factorRead(step: 'webauthn_get' | 'totp', extra: Record<string, unknown> = {}) {
  return read(step, {
    alternatives: [urn('recovery_code')],
    params:
      step === 'totp'
        ? { [urn('totp')]: { digits: 6 } }
        : {
            [urn('webauthn_get')]: {
              challenge: 'Y2hhbGxlbmdlLW9mLTMyLXJhbmRvbS1ieXRlcy0tLS0',
              rpId: 'id.example.com',
              userVerification: 'required',
            },
          },
    ...extra,
  });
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

/** The step each `<form>` of `html` answers, in the page's order. */
function answeredSteps(html: string): string[] {
  return [...html.matchAll(/name="type" value="urn:qauth:ia:([a-z_]+):v1-rc\.0"/g)].map(
    ([, step]) => step as string
  );
}

/** The one element of `html` that `pattern` matches. */
function only(html: string, pattern: RegExp): string {
  const found = html.match(new RegExp(pattern.source, `${pattern.flags}g`)) ?? [];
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

describe('"Forgot password"', () => {
  it('asks for the address alone, answering the reset step', async () => {
    const html = await page(read('password_reset'));
    expect(title(html)).toBe('Reset your password');
    expect(html).toContain('>Reset your password</h1>');
    expect(html).toContain('If an account uses it, we send a code to it');
    expect(answeredSteps(html)).toEqual(['password_reset']);
    const [form] = formsAnswering(html, 'password_reset');
    expect(form).toContain(`action="${ANSWER}"`);
    const field = only(form as string, /<input[^>]*name="login_hint"[^>]*>/);
    expect(field).toContain('required=""');
    expect(form).toContain('>Email address</label>');
    expect(form).toContain('>Continue</button>');
    expect(scripts(html)).toEqual(['/ui/assets/sign-in-S1gN1nHa.js']);
  });
});

describe("the reset's code", () => {
  it('says a code went out only if an account uses the address', async () => {
    const html = await page(codeRead());
    expect(title(html)).toBe('Reset your password');
    expect(html).toContain(
      'If an account uses this email address, we sent a code to it. Enter the code to set a new password.'
    );
    // No account switch: a reset has no account to leave.
    expect(formsAnswering(html, 'identifier')).toEqual([]);
    expect(answeredSteps(html)).toEqual(['email_code', 'email_code']);
  });

  it("says the code went out on a forced update's, whose account the sign-in proved", async () => {
    const html = await page(codeRead({ alternatives: [urn('identifier')] }));
    expect(title(html)).toBe('Sign in');
    expect(html).toContain('Enter the code we sent to your email address to set a new password.');
    expect(html).not.toContain('If an account uses');
    expect(formsAnswering(html, 'identifier')).toHaveLength(1);
  });
});

describe("the reset's factor page", () => {
  it('asks a TOTP account for its code, offers a recovery code, and never an email code', async () => {
    const html = await page(factorRead('totp'));
    // The account page's sign-in shows this page too: the read does not say it is a reset's.
    expect(title(html)).toBe('Sign in');
    expect(html).toContain('>Enter the code from your authenticator app</h1>');
    expect(html).toContain('protected by more than its password');
    expect(answeredSteps(html)).toEqual(['totp', 'recovery_code']);
    const [form] = formsAnswering(html, 'totp');
    const field = only(form as string, /<input[^>]*name="otp"[^>]*>/);
    expect(field).toContain('inputMode="numeric"');
    expect(field).toMatch(/autoComplete="one-time-code"/i);
    expect(field).toContain('pattern="[0-9]{6}"');
    expect(field).toContain('aria-describedby="totp-hint"');
    expect(form).toContain('The 6 digits your authenticator app shows now.');
    expect(html).toContain('>Try another way</h2>');
    expect(formsAnswering(html, 'recovery_code')).toHaveLength(1);
    expect(html).not.toContain('email');
    expect(scripts(html)).toEqual(['/ui/assets/sign-in-S1gN1nHa.js']);
  });

  it('asks a passkey account for its passkey, with a recovery code beside it', async () => {
    const html = await page(factorRead('webauthn_get'));
    expect(title(html)).toBe('Sign in');
    expect(html).toContain('>Use your passkey</h1>');
    expect(html).toContain('protected by more than its password');
    // The passkey's own control (#652), in the page's passkey slot, hidden until its script runs.
    expect(answeredSteps(html)).toEqual(['webauthn_get', 'recovery_code']);
    expect(html).toMatch(/<div data-slot="passkey">.*?data-passkey-control="" hidden=""/s);
    expect(html).toContain('This browser cannot use passkeys here, or JavaScript is off.');
    expect(html).not.toContain('email');
    expect(scripts(html)).toEqual([
      '/ui/assets/sign-in-S1gN1nHa.js',
      '/ui/assets/passkey-P4ssK3yS.js',
    ]);
  });

  it('asks an account with both for its TOTP first, with the passkey under "Try another way"', async () => {
    // The engine asks for the second factor first, with the passkey beside it (#651).
    const both = factorRead('totp', { alternatives: [urn('webauthn_get'), urn('recovery_code')] });
    const passkey = factorRead('webauthn_get').params;
    const html = await page({ ...both, params: { ...both.params, ...passkey } });
    expect(html).toContain('>Enter the code from your authenticator app</h1>');
    expect(answeredSteps(html)).toEqual(['totp', 'webauthn_get', 'recovery_code']);
    // Drawn hidden: without JavaScript the list holds the recovery code alone.
    expect(html).toMatch(/<li data-method="webauthn_get" data-passkey-control="" hidden=""/);
  });

  it('asks for the passkey alone where no way the page can draw is beside it, with a cancel', async () => {
    // A passkey-only account with no unused recovery code: the passkey's own page (#652).
    for (const alternatives of [[], [urn('email_code')]]) {
      const app = createTestApp(() => json(200, factorRead('webauthn_get', { alternatives })));
      const html = await (await app.fetch(START_PAGE)).text();
      expect(html).toContain('>Use your passkey</h1>');
      expect(answeredSteps(html)).toEqual(['webauthn_get']);
      expect(html).toContain(`action="/interaction/v1-rc.0/${INTERACTION_ID}/cancel"`);
      expect(html).toContain('>Cancel sign-in</button>');
      expect(app.logged).toEqual([]);
    }
  });

  it('says a refused factor in its own words, with the trace id', async () => {
    const totp = await page(
      factorRead('totp', { error: 'invalid_credentials', trace_id: 'trace-9' })
    );
    const alert = only(totp, /<div role="alert"[^>]*id="factor-error"[^>]*>.*?<\/div>/s);
    expect(alert).toContain('That code is not right. Check your authenticator app and try again.');
    expect(alert).toContain('trace-9');
    expect(only(totp, /<input[^>]*name="otp"[^>]*>/)).toContain(
      'aria-describedby="totp-hint factor-error"'
    );
    const passkey = await page(factorRead('webauthn_get', { error: 'invalid_credentials' }));
    expect(passkey).toContain('That passkey did not work. Try again, or try another way.');
  });

  it("shows the error page for a sign-in's TOTP, which offers the account switch", async () => {
    // A passkey's is the passkey screens' (#652); a TOTP's waits for the TOTP screens (#654).
    const app = createTestApp(() =>
      json(200, factorRead('totp', { alternatives: [urn('recovery_code'), urn('identifier')] }))
    );
    const html = await (await app.fetch(START_PAGE)).text();
    expect(answeredSteps(html)).toEqual([]);
    expect(scripts(html)).toEqual(['/ui/assets/copy-C0pYsCr1.js']);
    expect(app.logged.map(({ message }) => message)).toEqual([
      'the current step has no screen in this ceremony app',
    ]);
  });
});

describe("the reset's new password", () => {
  it('says what saving it ends before it is saved', async () => {
    const html = await page(newPasswordRead({ purpose: 'reset' }));
    expect(html).toContain('>Set a new password</h1>');
    expect(html).toContain(
      'When you save it, you are signed out on your other devices and browsers, and apps you signed in to ask you to sign in again.'
    );
    expect(answeredSteps(html)).toEqual(['new_password']);
  });
});

describe('the forced password update', () => {
  it('says why it is due, by its cause', async () => {
    const lead = async (cause?: string) =>
      page(
        newPasswordRead(
          { purpose: 'update_required', ...(cause === undefined ? {} : { cause }) },
          { alternatives: [urn('identifier')] }
        )
      );
    expect(await lead('breached')).toContain(
      'The password you signed in with appeared in a data breach, so others may know it.'
    );
    expect(await lead('admin')).toContain('An administrator asked you to change your password.');
    expect(await lead('user_report')).toContain(
      'You reported a sign-in that was not you, so your password must change.'
    );
    // No cause, or one this app does not know: it says only that one is needed.
    for (const html of [await lead(), await lead('unheard_of')]) {
      expect(html).toContain('You need a new password before you continue.');
      expect(html).not.toContain('data breach');
    }
  });

  it('has no way past it: the new password, and "Not you? Sign out", which signs out', async () => {
    const html = await page(
      newPasswordRead(
        { purpose: 'update_required', cause: 'breached' },
        { alternatives: [urn('identifier')] }
      )
    );
    expect(title(html)).toBe('Sign in');
    expect(html).toContain('>Update your password</h1>');
    expect(answeredSteps(html)).toEqual(['identifier', 'new_password']);
    expect(formsAnswering(html, 'identifier')[0]).toContain('Not you? Sign out');
    expect(html).not.toMatch(/<a [^>]*href="[^"]*interaction/);
  });
});
