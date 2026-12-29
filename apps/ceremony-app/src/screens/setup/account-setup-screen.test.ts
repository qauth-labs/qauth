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
const SETUP = 'urn:qauth:ia:account_setup:v1-rc.0';

const OPTIONS = {
  challenge: 'c3R1Yi1wYXNza2V5LWNoYWxsZW5nZS1vZi0zMi1ieXQ',
  rp: { id: 'auth.example.com', name: 'Example realm' },
  pubKeyCredParams: [{ type: 'public-key', alg: -8 }],
  timeout: 300000,
  authenticatorSelection: {
    residentKey: 'required',
    userVerification: 'required',
  },
  attestation: 'none',
};

/** An account set-up's read: what it offers, and an error when given. */
function setupRead(
  params: Record<string, unknown>,
  extra: Record<string, unknown> = {}
) {
  return {
    step: SETUP,
    alternatives: [],
    params: { [SETUP]: params },
    csrf: 'Y3NyZi12YWx1ZS1vZi0zMi1yYW5kb20tYnl0ZXMtLS0',
    brand: {},
    expiresAt: '2030-01-01T00:00:00Z',
    ...extra,
  };
}

const PASSWORD = { min_length: 15, max_length: 64 };

async function page(body: unknown): Promise<string> {
  const app = createTestApp(() => json(200, body));
  const response = await app.fetch(START_PAGE);
  expect(response.status).toBe(200);
  expect(app.logged).toEqual([]);
  return response.text();
}

/** The forms of `html`: where each posts and the step it answers, in the page's order. */
function forms(html: string): string[] {
  return [
    ...html.matchAll(/<form[^>]*action="([^"]+)"[^>]*>([\s\S]*?)<\/form>/g),
  ].map(([, action, inner]) => {
    const step = /name="type" value="([^"]+)"/.exec(inner ?? '')?.[1];
    return step === undefined ? `${action}` : `${action} ${step}`;
  });
}

/** The scripts the page names, besides the theme's. */
function scripts(html: string): string[] {
  return [...html.matchAll(/<script[^>]*src="([^"]+)"/g)]
    .map(([, src]) => src as string)
    .filter((src) => !src.includes('theme-'));
}

afterEach(() => {
  vi.restoreAllMocks();
});

describe('the account set-up page (#1388)', () => {
  it('offers a passkey and a password, each answering the set-up step, and a cancel', async () => {
    const html = await page(
      setupRead({ password: PASSWORD, options: OPTIONS })
    );

    expect(html).toContain('<title>Set up your account</title>');
    expect(html).toContain('Set up your account</h1>');
    expect(html).toContain('Choose how you will sign in');
    expect(forms(html)).toEqual([
      `${ANSWER} ${SETUP}`,
      `${ANSWER} ${SETUP}`,
      CANCEL,
    ]);
    // The passkey's options are the engine's; nothing personal is in the page.
    expect(html).toContain('data-passkey="create"');
    expect(html).toContain('c3R1Yi1wYXNza2V5LWNoYWxsZW5nZS1vZi0zMi1ieXQ');
    expect(html).toContain('Create a passkey');
    expect(html).toMatch(/autoComplete="new-password"/i);
    expect(html).toContain('Use at least 15 characters, and at most 64.');
    expect(html).toContain('Set password');
    expect(html).toContain('Set a password instead.');
    expect(scripts(html)).toEqual([
      '/ui/assets/sign-in-S1gN1nHa.js',
      '/ui/assets/passkey-P4ssK3yS.js',
    ]);
  });

  it('works without JavaScript for a password: a plain form post with the new password', async () => {
    const html = await page(setupRead({ password: PASSWORD }));

    expect(forms(html)).toEqual([`${ANSWER} ${SETUP}`, CANCEL]);
    expect(html).toContain('name="new_password"');
    expect(html).not.toContain('data-passkey=');
    expect(html).toContain('Set a password to sign in to your new account.');
  });

  it('offers a passkey alone for a link with no address, and says what to do without one', async () => {
    const html = await page(setupRead({ options: OPTIONS }));

    expect(html).not.toContain('name="new_password"');
    expect(html).toContain('Create a passkey on this device');
    expect(html).toContain(
      'Turn JavaScript on or open the link in another browser.'
    );
  });

  it("lists a refused password's reasons, tied to the field", async () => {
    const html = await page(
      setupRead(
        {
          password: { ...PASSWORD, reasons: ['too_short', 'blocklisted'] },
          options: OPTIONS,
        },
        {
          error: 'password_rejected',
          trace_id: '7f3a9c1e-2b4d-4e6f-8a0b-1c2d3e4f5a6b',
        }
      )
    );

    expect(html).toContain('Choose another password');
    expect(html).toContain('It is shorter than 15 characters.');
    expect(html).toContain('It is the password you have now, a common one');
    expect(html).toContain('aria-invalid="true"');
    expect(html).toContain('aria-describedby="new-password-rule setup-error"');
  });

  it('says a refused passkey was not saved', async () => {
    const html = await page(
      setupRead(
        { password: PASSWORD, options: OPTIONS },
        {
          error: 'invalid_credentials',
          trace_id: '7f3a9c1e-2b4d-4e6f-8a0b-1c2d3e4f5a6b',
        }
      )
    );

    expect(html).toContain('The passkey could not be saved. Try again.');
    expect(html).not.toContain('aria-invalid="true"');
  });

  it('shows the error page for a read without the step’s params', async () => {
    const app = createTestApp(() =>
      json(200, { ...setupRead({}), params: {} } as Record<string, unknown>)
    );
    const response = await app.fetch(START_PAGE);
    const html = await response.text();
    expect(html).not.toContain('Set up your account</h1>');
  });
});
