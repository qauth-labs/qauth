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
const LOGOUT_CONFIRM = 'urn:qauth:ia:logout_confirm:v1-rc.0';
const CSRF = 'Y3NyZi12YWx1ZS1vZi0zMi1yYW5kb20tYnl0ZXMtLS0';

/** A logout_confirm step read, with `client` when the request named an app. */
function read(client?: Record<string, unknown>) {
  return {
    step: LOGOUT_CONFIRM,
    alternatives: [],
    params: { [LOGOUT_CONFIRM]: {} },
    csrf: CSRF,
    ...(client === undefined ? {} : { client }),
    brand: {},
    expiresAt: '2030-01-01T00:00:00Z',
  };
}

async function page(body: unknown): Promise<string> {
  const app = createTestApp(() => json(200, body));
  const response = await app.fetch(START_PAGE);
  expect(response.status).toBe(200);
  return response.text();
}

afterEach(() => {
  vi.unstubAllEnvs();
});

describe('the sign-out page (#708)', () => {
  it('asks "Sign out of this account?" with one form of three buttons, which works without JavaScript', async () => {
    const html = await page(read());
    expect(html).toContain('<title>Sign out</title>');
    expect(html).toMatch(/<h1[^>]*>Sign out of this account\?<\/h1>/);
    // One form, posting the step with its CSRF value straight to the Interaction API.
    expect(html.match(/<form/g)).toHaveLength(1);
    expect(html).toContain(`action="${ANSWER}"`);
    expect(html).toContain('method="post"');
    expect(html).toContain(`name="type" value="${LOGOUT_CONFIRM}"`);
    expect(html).toContain(`name="csrf" value="${CSRF}"`);
    const decisions = [...html.matchAll(/<button[^>]*>/g)]
      .map((match) => match[0])
      .filter((button) => button.includes('name="decision"'))
      .map((button) => /value="([a-z_]+)"/.exec(button)?.[1]);
    expect(decisions).toEqual(['logout', 'logout_all', 'stay']);
    expect(html).toContain('>Sign out</button>');
    expect(html).toContain(
      '>Sign out of all accounts on this browser</button>'
    );
    expect(html).toContain('>Stay signed in</button>');
  });

  it('draws "all accounts" without JavaScript, for the script to hide when one account is signed in', async () => {
    const html = await page(read());
    const button = /<button[^>]*value="logout_all"[^>]*>/.exec(html)?.[0] ?? '';
    expect(button).toContain('data-all-accounts=""');
    expect(button).not.toContain('hidden');
  });

  it('leaves the account to the script, which reads it from the personal data', async () => {
    const html = await page(read());
    expect(html).toMatch(/<p[^>]*data-personal-line=""[^>]*hidden=""/);
    expect(html).toContain(
      '<strong class="wrap-anywhere" data-personal="identifier"></strong>'
    );
    expect(html).not.toContain('@');
  });

  it('loads the sign-out script, and no other of its own', async () => {
    const html = await page(read());
    expect(html).toContain(
      '<script src="/ui/assets/sign-out-S1gN0uTh.js" defer=""></script>'
    );
    expect(html).not.toContain('sign-in-S1gN1nHa');
    expect(html).not.toContain('copy-C0pYsCr1');
  });

  it('names the app by the domain the server verified for it, in ASCII form', async () => {
    const html = await page(
      read({
        kind: 'admin_registered',
        verifiedDomain: {
          host: 'xn--nts-noa.example',
          registrableDomain: 'xn--nts-noa.example',
        },
        declaredName: 'Notes',
        newClient: false,
      })
    );
    expect(html).toContain(
      '<strong class="text-foreground wrap-anywhere">xn--nts-noa.example</strong> asked to sign you out.'
    );
    // The name an app gives itself would stand alone here: it is not shown.
    expect(html).not.toContain('Notes');
  });

  it('says only that an app asked, for an app nothing about which is verified', async () => {
    const html = await page(
      read({
        kind: 'unverified',
        declaredName: 'Totally Your Bank',
        newClient: true,
      })
    );
    expect(html).toContain('An app asked to sign you out.');
    expect(html).not.toContain('Totally Your Bank');
  });

  it('says that a sign-out was asked for, when the request named no app', async () => {
    const html = await page(read());
    expect(html).toContain('A sign-out was asked for on this browser.');
  });
});
