import { afterEach, describe, expect, it, vi } from 'vitest';

import { createTestApp, INTERACTION_ID, json } from '../../testing/render';
import { expiresIn, timeLeft } from './approval-screen';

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
const APPROVAL = 'urn:qauth:ia:approval:v1-rc.0';
const NOW = Date.parse('2030-01-01T10:00:00Z');

const PARAMS = {
  challenge: 'c3R1Yi1wYXNza2V5LWNoYWxsZW5nZS1vZi0zMi1ieXQ',
  rpId: 'auth.example.com',
  timeout: 300000,
  userVerification: 'required',
};

/** An approval's read: its request options, expiring at `expiresAt`, and an error when given. */
function approvalRead(extra: Record<string, unknown> = {}) {
  return {
    step: APPROVAL,
    alternatives: [],
    params: { [APPROVAL]: PARAMS },
    csrf: 'Y3NyZi12YWx1ZS1vZi0zMi1yYW5kb20tYnl0ZXMtLS0',
    brand: {},
    expiresAt: '2030-01-01T10:04:30Z',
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

/** The forms of `html`: where each posts, the step it answers and its decision, in order. */
function forms(html: string): string[] {
  return [
    ...html.matchAll(/<form[^>]*action="([^"]+)"[^>]*>([\s\S]*?)<\/form>/g),
  ].map(([, action, inner]) => {
    const step = /name="type" value="([^"]+)"/.exec(inner ?? '')?.[1];
    const decision = /name="decision" value="([^"]+)"/.exec(inner ?? '')?.[1];
    return [action, step, decision]
      .filter((part) => part !== undefined)
      .join(' ');
  });
}

/** The scripts the page names, besides the theme's. */
function scripts(html: string): string[] {
  return [...html.matchAll(/<script[^>]*src="([^"]+)"/g)]
    .map(([, src]) => src as string)
    .filter((src) => !src.includes('theme-'));
}

afterEach(() => {
  vi.useRealTimers();
});

describe('the approval page (#622)', () => {
  it('approves with a passkey, declines or decides later, each a form of its own', async () => {
    vi.useFakeTimers({ now: NOW, toFake: ['Date'] });
    const html = await page(approvalRead());

    expect(html).toContain('<title>Review a request</title>');
    expect(html).toContain('Review this request</h1>');
    expect(forms(html)).toEqual([
      `${ANSWER} ${APPROVAL} approve`,
      `${ANSWER} ${APPROVAL} deny`,
      CANCEL,
    ]);
    // The approval's request options are the engine's, in the assertion form.
    expect(html).toContain('data-passkey="get"');
    expect(html).toContain('c3R1Yi1wYXNza2V5LWNoYWxsZW5nZS1vZi0zMi1ieXQ');
    expect(html).toContain('auth.example.com');
    expect(html).toContain('Approve with a passkey');
    expect(html).toContain('Decline');
    expect(html).toContain('Declining is final');
    expect(html).toContain('Decide later');
    expect(scripts(html)).toEqual([
      '/ui/assets/sign-in-S1gN1nHa.js',
      '/ui/assets/passkey-P4ssK3yS.js',
      '/ui/assets/approval-4ppr0v4l.js',
    ]);
  });

  it('draws "Approve" disabled, for the script to enable once the operation is shown', async () => {
    const html = await page(approvalRead());
    const approve =
      /<button[^>]*data-passkey-start=""[^>]*>Approve with/.exec(html)?.[0] ??
      '';
    expect(approve).toContain('disabled=""');
    // The operation's part is drawn hidden, with the template its lines are made from.
    expect(html).toMatch(
      /<section[^>]*data-approval-operation=""[^>]*hidden=""/
    );
    expect(html).toContain('<template data-approval-field="">');
    expect(html).toContain('What you are asked to approve');
    expect(html).toContain(
      'The details of the change show here with JavaScript on.'
    );
  });

  it('holds nothing of the request: the operation, the note and the requester come from the personal read', async () => {
    const html = await page(approvalRead());
    expect(html).not.toContain('keys.rotate');
    expect(html).not.toContain('ownRequest');
    // Both lines of who asked are drawn hidden; the script shows the one the read names.
    expect(html).toMatch(
      /data-approval-own="true" hidden="">You asked for this change/
    );
    expect(html).toMatch(
      /data-approval-own="false" hidden="">Another admin, or a service account/
    );
    expect(html).toMatch(/<figure[^>]*data-approval-note=""[^>]*hidden=""/);
    expect(html).toContain('<blockquote');
  });

  it('says when the request expires, from the read’s expiresAt', async () => {
    vi.useFakeTimers({ now: NOW, toFake: ['Date'] });
    const html = await page(approvalRead());
    expect(html).toContain(
      'This request expires <time dateTime="2030-01-01T10:04:30Z" data-approval-expires="" data-approval-left="270000">in 5 minutes</time>.'
    );
  });

  it('says a refused passkey approved nothing', async () => {
    const html = await page(
      approvalRead({
        error: 'invalid_credentials',
        trace_id: '7f3a9c1e-2b4d-4e6f-8a0b-1c2d3e4f5a6b',
      })
    );
    expect(html).toContain('That passkey did not approve the request.');
    expect(html).toContain('7f3a9c1e-2b4d-4e6f-8a0b-1c2d3e4f5a6b');
  });

  it('shows the error page for a read without the step’s params', async () => {
    const app = createTestApp(() =>
      json(200, { ...approvalRead(), params: {} })
    );
    const html = await (await app.fetch(START_PAGE)).text();
    expect(html).not.toContain('Review this request</h1>');
  });
});

describe('the approval of a change to the person’s own account (#1665)', () => {
  const ownRead = (extra: Record<string, unknown> = {}) =>
    approvalRead({
      params: { [APPROVAL]: { ...PARAMS, operationOf: 'account' } },
      ...extra,
    });

  it('speaks of their own change, and nowhere of an admin', async () => {
    const pages = [
      await page(ownRead()),
      await page(
        ownRead({ error: 'invalid_credentials', trace_id: 'trace-1' })
      ),
    ];
    for (const html of pages) {
      expect(html).toContain('<title>Approve a change</title>');
      expect(html).toContain('Approve this change?</h1>');
      expect(html).toContain(
        'A change to your account waits for your approval.'
      );
      expect(html).toContain('You asked for this change.');
      expect(html).toContain(
        'Go back to the page you came from and start again.'
      );
      expect(html).not.toMatch(/admin/i);
      expect(html).not.toContain('data-approval-own="false"');
      expect(html).not.toContain('data-approval-count');
    }
    expect(pages[1]).toContain('Try again with a passkey of this account.');
  });

  it('recommends a separate device, and says why (ADR-015 Decision 10)', async () => {
    const html = await page(ownRead());
    expect(html).toContain('A separate device is safer');
    expect(html).toContain('approve on another device, such as your phone');
    expect(html).toContain('a PIN or password that a program here could type');
    expect(await page(approvalRead())).not.toContain('separate device');
  });

  it('has the forms and scripts of every approval, and hands the browser the WebAuthn options alone', async () => {
    const own = await page(ownRead());
    const other = await page(approvalRead());
    expect(forms(own)).toEqual(forms(other));
    expect(scripts(own)).toEqual(scripts(other));
    const options = (html: string) => /data-options="([^"]*)"/.exec(html)?.[1];
    expect(options(own)).toContain('challenge');
    expect(options(own)).toBe(options(other));
    expect(own).not.toContain('operationOf');
  });

  it('is an admin’s page for `admin`, as with no `operationOf`', async () => {
    vi.useFakeTimers({ now: NOW, toFake: ['Date'] });
    const named = await page(
      approvalRead({
        params: { [APPROVAL]: { ...PARAMS, operationOf: 'admin' } },
      })
    );
    expect(named).toContain('Review this request</h1>');
    expect(named).toBe(await page(approvalRead()));
  });
});

describe('the expiry line', () => {
  it('counts whole minutes, rounded up, never under one', () => {
    const at = '2030-01-01T10:05:00Z';
    expect(expiresIn('en', at, NOW)).toBe('in 5 minutes');
    expect(expiresIn('en', at, NOW + 1)).toBe('in 5 minutes');
    expect(expiresIn('en', at, NOW + 60_001)).toBe('in 4 minutes');
    expect(expiresIn('en', at, NOW + 299_000)).toBe('in 1 minute');
    expect(expiresIn('en', at, NOW + 400_000)).toBe('in 1 minute');
    expect(expiresIn('en', 'not a time', NOW)).toBe('in 1 minute');
  });
});

describe('the time left the page carries for its script', () => {
  it('is the milliseconds to the expiry by the server’s clock, never under zero', () => {
    expect(timeLeft('2030-01-01T10:05:00Z', NOW)).toBe(300_000);
    expect(timeLeft('2030-01-01T10:05:00Z', NOW + 400_000)).toBe(0);
    expect(timeLeft('not a time', NOW)).toBeUndefined();
  });
});
