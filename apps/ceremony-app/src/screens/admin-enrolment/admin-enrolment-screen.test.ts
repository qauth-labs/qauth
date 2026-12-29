import { describe, expect, it, vi } from 'vitest';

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
  APPROVAL_SCRIPT_URL: '/ui/assets/approval-4ppr0v4l.js',
  ADMIN_ENROLMENT_SCRIPT_URL: '/ui/assets/admin-enrolment-3nr0lm3n.js',
}));

const START_PAGE = `/ui/interaction/${INTERACTION_ID}`;
const ANSWER = `/interaction/v1-rc.0/${INTERACTION_ID}/answer`;
const CANCEL = `/interaction/v1-rc.0/${INTERACTION_ID}/cancel`;
const ENROLMENT = 'urn:qauth:ia:admin_enrolment:v1-rc.0';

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

function enrolmentRead(extra: Record<string, unknown> = {}) {
  return {
    step: ENROLMENT,
    alternatives: [],
    params: { [ENROLMENT]: { options: OPTIONS } },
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
  expect(app.logged).toEqual([]);
  return response.text();
}

function forms(html: string): string[] {
  return [
    ...html.matchAll(/<form[^>]*action="([^"]+)"[^>]*>([\s\S]*?)<\/form>/g),
  ].map(([, action, inner]) => {
    const step = /name="type" value="([^"]+)"/.exec(inner ?? '')?.[1];
    return step === undefined ? `${action}` : `${action} ${step}`;
  });
}

function scripts(html: string): string[] {
  return [...html.matchAll(/<script[^>]*src="([^"]+)"/g)]
    .map(([, src]) => src as string)
    .filter((src) => !src.includes('theme-'));
}

describe('the admin enrolment’s ceremony page (#622)', () => {
  it('explains, says the 7-day wait first, and registers a passkey with the engine’s options', async () => {
    const html = await page(enrolmentRead());

    expect(html).toContain('<title>Set up your admin passkey</title>');
    expect(html).toContain('Register your admin passkey</h1>');
    expect(html).toContain('has no password');
    expect(html).toContain('Approvals start after 7 days');
    expect(html).toContain(
      'Once your passkey is registered, your account cannot approve another admin’s request for 7 days.'
    );
    expect(html.indexOf('Approvals start after 7 days')).toBeLessThan(
      html.indexOf('Register a passkey')
    );
    expect(forms(html)).toEqual([`${ANSWER} ${ENROLMENT}`, CANCEL]);
    expect(html).toContain('data-passkey="create"');
    expect(html).toContain('c3R1Yi1wYXNza2V5LWNoYWxsZW5nZS1vZi0zMi1ieXQ');
    // The step's answer takes no name for the passkey.
    expect(html).not.toContain('name="nickname"');
    expect(html).toContain('open the enrolment link in another browser');
    expect(scripts(html)).toEqual([
      '/ui/assets/sign-in-S1gN1nHa.js',
      '/ui/assets/passkey-P4ssK3yS.js',
    ]);
  });

  it('says a refused passkey was not saved', async () => {
    const html = await page(
      enrolmentRead({
        error: 'invalid_credentials',
        trace_id: '7f3a9c1e-2b4d-4e6f-8a0b-1c2d3e4f5a6b',
      })
    );
    expect(html).toContain('The passkey could not be saved. Try again.');
  });

  it('shows the error page for a read without the step’s params', async () => {
    const app = createTestApp(() =>
      json(200, { ...enrolmentRead(), params: {} })
    );
    const html = await (await app.fetch(START_PAGE)).text();
    expect(html).not.toContain('Register your admin passkey</h1>');
  });
});

describe('the admin enrolment page, /ui/admin-enrolment (#622)', () => {
  it('explains the link and starts nothing: a hidden form that posts the token to the auth server', async () => {
    const app = createTestApp();
    const response = await app.fetch('/ui/admin-enrolment');
    expect(response.status).toBe(200);
    expect(response.headers.get('cache-control')).toBe('no-store');
    const html = await response.text();

    expect(html).toContain('<title>Set up your admin passkey</title>');
    expect(html).toContain('Set up your admin passkey</h1>');
    expect(html).toContain('Approvals start after 7 days');
    expect(html).toContain('This page needs JavaScript');
    const form =
      /<form[^>]*data-enrolment-start=""[^>]*>/.exec(html)?.[0] ?? '';
    expect(form).toContain('hidden=""');
    expect(form).toContain('action="/auth/admin-enrolment"');
    expect(form).toContain('method="post"');
    expect(form).toContain('encType="application/x-www-form-urlencoded"');
    expect(html).toContain('<input type="hidden" name="token" value=""/>');
    expect(html).toMatch(/data-enrolment-missing=""[^>]*hidden=""/);
    expect(scripts(html)).toEqual(['/ui/assets/admin-enrolment-3nr0lm3n.js']);
    // The page reads no interaction, and nothing of the request.
    expect(app.apiCalls).toHaveLength(0);
  });

  it('shows nothing of its query', async () => {
    const app = createTestApp();
    const html = await (
      await app.fetch(
        '/ui/admin-enrolment?token=c2VjcmV0LXRva2VuLW9mLTMyLWJ5dGVzLS0tLS0tLS0&next=https%3A%2F%2Fattacker.example'
      )
    ).text();
    expect(html).not.toContain('c2VjcmV0LXRva2VuLW9mLTMyLWJ5dGVzLS0tLS0tLS0');
    expect(html).not.toContain('attacker');
  });
});
