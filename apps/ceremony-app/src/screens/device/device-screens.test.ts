import { afterEach, describe, expect, it, vi } from 'vitest';

import { createTestApp, INTERACTION_ID, json } from '../../testing/render';
import { startedAgo } from './confirm-screen';

// The pages render the app's own screens: no registry mock here.
vi.mock('../../enhance/scripts', () => ({
  THEME_SCRIPT_URL: '/ui/assets/theme-T3sTHa5h.js',
  SIGN_IN_SCRIPT_URL: '/ui/assets/sign-in-S1gN1nHa.js',
  COPY_SCRIPT_URL: '/ui/assets/copy-C0pYsCr1.js',
  DEVICE_CODE_SCRIPT_URL: '/ui/assets/device-code-D3v1c3Cd.js',
  DEVICE_CONFIRM_SCRIPT_URL: '/ui/assets/device-confirm-C0nf1rmD.js',
  CONSENT_SCRIPT_URL: '/ui/assets/consent-C0ns3ntA.js',
}));

const START_PAGE = `/ui/interaction/${INTERACTION_ID}`;
const ANSWER = `/interaction/v1-rc.0/${INTERACTION_ID}/answer`;
const DEVICE_CODE = 'urn:qauth:ia:device_code:v1-rc.0';
const DEVICE_CONFIRM = 'urn:qauth:ia:device_confirm:v1-rc.0';
const CSRF = 'Y3NyZi12YWx1ZS1vZi0zMi1yYW5kb20tYnl0ZXMtLS0';
const NOW = Date.parse('2030-01-01T10:02:10Z');

function read(
  step: string,
  params: Record<string, unknown>,
  extra: Record<string, unknown> = {}
) {
  return {
    step,
    alternatives: [],
    params: { [step]: params },
    csrf: CSRF,
    brand: {},
    expiresAt: '2030-01-01T10:04:30Z',
    ...extra,
  };
}

const codeRead = (extra: Record<string, unknown> = {}) =>
  read(DEVICE_CODE, { length: 8 }, extra);
const confirmRead = (extra: Record<string, unknown> = {}) =>
  read(
    DEVICE_CONFIRM,
    { user_code: 'WDJB-MJHT', requested_at: '2030-01-01T10:00:00Z' },
    {
      client: {
        kind: 'cimd',
        verifiedDomain: {
          host: 'tv.example.com',
          registrableDomain: 'example.com',
          sharedHosting: false,
        },
        declaredName: 'Example TV',
        newClient: false,
      },
      ...extra,
    }
  );

async function page(body: unknown): Promise<string> {
  const app = createTestApp(() => json(200, body));
  const response = await app.fetch(START_PAGE);
  expect(response.status).toBe(200);
  // The one read is the step's, with the id alone: nothing asks for the personal data.
  expect(app.apiCalls.map((call) => new URL(call.url).pathname)).toEqual([
    `/interaction/v1-rc.0/${INTERACTION_ID}`,
  ]);
  return response.text();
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

describe('the device code screen (#661)', () => {
  it('asks for the code in one plain form, in capitals and with no autocomplete', async () => {
    const html = await page(codeRead());
    expect(html).toContain('<title>Connect a device</title>');
    expect(html).toContain('Enter the code from your device</h1>');
    expect(html).toContain('8 letters, such as WDJB-MJHT.');
    const field = /<input[^>]*name="user_code"[^>]*>/.exec(html)?.[0] ?? '';
    expect(field).toContain('autoCapitalize="characters"');
    expect(field).toContain('autoComplete="off"');
    expect(field).toContain('spellCheck="false"');
    expect(field).toContain('required=""');
    expect(field).toContain('maxLength="32"');
    expect(field).not.toContain('aria-invalid=');
    expect(html.match(/<form/g)).toHaveLength(1);
    const form = /<form[^>]*>/.exec(html)?.[0] ?? '';
    expect(form).toContain('method="post"');
    expect(form).toContain(`action="${ANSWER}"`);
    expect(html).toContain(`name="type" value="${DEVICE_CODE}"`);
    expect(html).toContain(`name="csrf" value="${CSRF}"`);
    expect(scripts(html)).toEqual([
      '/ui/assets/sign-in-S1gN1nHa.js',
      '/ui/assets/device-code-D3v1c3Cd.js',
    ]);
  });

  it('takes a code in any case, with or without the dash, and nothing that is no code', async () => {
    // Counted by the letters: `minlength` would count the dash, and not hold what the script wrote.
    const pattern = /pattern="([^"]+)"/.exec(await page(codeRead()))?.[1] ?? '';
    // As a browser compiles the attribute: anchored, with the `v` flag.
    const accepts = new RegExp(`^(?:${pattern})$`, 'v');
    for (const code of [
      'WDJB-MJHT',
      'wdjbmjht',
      'Wdjb mJht',
      'WDJBMJHT',
      ' w-d j b m j h t ',
    ]) {
      expect(accepts.test(code), code).toBe(true);
    }
    for (const typed of [
      'WDJ8-MJHT',
      'WDJB_MJHT',
      '<b>',
      'WDJB–MJHT',
      'WDJB',
      'WDJB-MJH',
      '--------',
      'WDJB-MJHTT',
    ]) {
      expect(accepts.test(typed), typed).toBe(false);
    }
  });

  it('says the same after any refused code, and never which it was', async () => {
    const html = await page(
      codeRead({
        error: 'invalid_user_code',
        trace_id: '7f3a9c1e-2b4d-4e6f-8a0b-1c2d3e4f5a6b',
      })
    );
    expect(html).toContain(
      'This code does not work. It may be mistyped, expired or used already. Check the code on your device, or get a new one there.'
    );
    expect(html).toContain('7f3a9c1e-2b4d-4e6f-8a0b-1c2d3e4f5a6b');
    const field = /<input[^>]*name="user_code"[^>]*>/.exec(html)?.[0] ?? '';
    expect(field).toContain('aria-invalid="true"');
    expect(field).toContain(
      'aria-describedby="device-code-hint device-code-error"'
    );
    expect(field).not.toContain(' value=');
  });

  it('shows the wait of a throttled form post above the step', async () => {
    const html = await page(codeRead({ notice: 'throttled', retryAfter: 900 }));
    expect(html).toContain('You can try again <span>in 15 minutes</span>.');
  });

  it('is not shown for a read without its params', async () => {
    const app = createTestApp(() => json(200, codeRead({ params: {} })));
    const html = await (await app.fetch(START_PAGE)).text();
    expect(html).not.toContain('name="user_code"');
    expect(html).toContain('This sign-in step cannot be shown</h1>');
  });
});

describe('the device confirmation (#661)', () => {
  it('warns first, then shows the code, the app’s verified domain and when it started', async () => {
    vi.useFakeTimers({ now: NOW, toFake: ['Date'] });
    const html = await page(confirmRead());
    expect(html).toContain('<title>Confirm your device</title>');
    const order = [
      'Is this your device?</h1>',
      'Only continue if you started this on a device in front of you. Nobody else should have given you this code.',
      'Check that your device shows this code',
      'WDJB-MJHT',
      'data-client-lead="verified"',
      'Name given by the app',
      'Where the request came from</h2>',
      'Started <time dateTime="2030-01-01T10:00:00Z">2 minutes ago</time>.',
      'Check where the request came from before you continue.',
      'See the location, network and device',
      'Deny</button>',
      'Continue</button>',
    ].map((text) => [text, html.indexOf(text)] as const);
    for (const [text, at] of order) expect(at, text).toBeGreaterThan(-1);
    expect(order.map(([, at]) => at)).toEqual(
      order.map(([, at]) => at).sort((a, b) => a - b)
    );
    // No redirect: a device gets its tokens itself.
    expect(html).not.toContain('data-redirect');
    expect(scripts(html)).toEqual([
      '/ui/assets/sign-in-S1gN1nHa.js',
      '/ui/assets/consent-C0ns3ntA.js',
      '/ui/assets/device-confirm-C0nf1rmD.js',
    ]);
  });

  it('confirms or denies with a press of one of two buttons of one plain form', async () => {
    const html = await page(confirmRead());
    const forms = [...html.matchAll(/<form[^>]*>[\s\S]*?<\/form>/g)].map(
      ([form]) => form
    );
    expect(forms).toHaveLength(1);
    const form = forms[0] ?? '';
    expect(form).toContain('method="post"');
    expect(form).toContain(`action="${ANSWER}"`);
    expect(form).toContain(`name="type" value="${DEVICE_CONFIRM}"`);
    const buttons = [...form.matchAll(/<button[^>]*>/g)].map(
      ([button]) => button
    );
    expect(buttons).toHaveLength(2);
    for (const button of buttons) expect(button).toContain('name="decision"');
    expect(buttons[0]).toContain('value="deny"');
    expect(buttons[1]).toContain('value="confirm"');
    // Neither is disabled without a script, and no script submits it (`data-answer`).
    expect(form).not.toContain('disabled=');
    expect(form).not.toContain('data-answer');
    expect(html).not.toMatch(/http-equiv="refresh"/i);
  });

  it('holds no personal data, and links to it as text for a page without JavaScript', async () => {
    const html = await page(confirmRead());
    expect(html).toContain(
      `href="/interaction/v1-rc.0/${INTERACTION_ID}/device-details"`
    );
    const text = /<div[^>]*data-device-text=""[^>]*>/.exec(html)?.[0] ?? '';
    expect(text).not.toBe('');
    expect(text).not.toContain('hidden');
    // The rows are drawn hidden and unknown, for the script to fill in.
    expect(html).toMatch(/<dl[^>]*data-device-details=""[^>]*hidden=""/);
    for (const name of ['loading', 'loaded', 'failed']) {
      expect(html).toMatch(
        new RegExp(`<[a-z]+[^>]*data-device-${name}=""[^>]*hidden=""`)
      );
    }
    for (const text of [
      'Location unknown',
      'Network unknown',
      'Device unknown',
    ]) {
      expect(html).toContain(text);
    }
  });

  it('names an app nothing is verified about as unverified', async () => {
    const html = await page(
      confirmRead({
        client: {
          kind: 'unverified',
          declaredName: 'Example CLI',
          newClient: true,
        },
      })
    );
    expect(html).toContain('data-client-lead="unverified"');
    expect(html.indexOf('Unverified app')).toBeLessThan(
      html.indexOf('Example CLI')
    );
    // It sends the browser nowhere, so no notice speaks of an address to check.
    expect(html).toContain(
      'Continue only if you started this yourself, on a device you trust.'
    );
    expect(html).toContain(
      'This service first saw it a short while ago. Continue only if you know this app.'
    );
    expect(html).not.toContain('where it sends you');
    expect(html).not.toContain('the address above');
  });

  it('never has the code in a link, a form’s address or a script’s', async () => {
    const html = await page(confirmRead());
    for (const [, url] of html.matchAll(/(?:href|src|action)="([^"]*)"/g)) {
      expect(url).not.toMatch(/WDJB/i);
    }
  });
});

describe('when a device asked (`startedAgo`)', () => {
  const at = (ms: number) =>
    startedAgo('en', '2030-01-01T10:00:00Z', NOW - 130_000 + ms);

  it('counts seconds under a minute, then whole minutes', () => {
    expect(at(0)).toBe('now');
    expect(at(30_500)).toBe('30 seconds ago');
    expect(at(60_000)).toBe('1 minute ago');
    expect(at(299_999)).toBe('4 minutes ago');
  });

  it('says "now" for a time ahead of this server’s clock', () => {
    expect(at(-5_000)).toBe('now');
  });
});
