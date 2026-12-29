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
  WALLET_SCRIPT_URL: '/ui/assets/wallet-W4LL3ts0.js',
}));

const START_PAGE = `/ui/interaction/${INTERACTION_ID}`;
const ANSWER = `/interaction/v1-rc.0/${INTERACTION_ID}/answer`;
const CANCEL = `/interaction/v1-rc.0/${INTERACTION_ID}/cancel`;
const QR_CODE = `/interaction/v1-rc.0/${INTERACTION_ID}/qr-code`;
const CSRF = 'Y3NyZi12YWx1ZS1vZi0zMi1yYW5kb20tYnl0ZXMtLS0';

const urn = (name: string) => `urn:qauth:ia:${name}:v1-rc.0`;

/** A step read at `step`, with `alternatives` and the step's own `params`. */
function read(
  step: string,
  alternatives: readonly string[] = [],
  params?: object
) {
  return {
    step: urn(step),
    alternatives: alternatives.map(urn),
    params: params === undefined ? {} : { [urn(step)]: params },
    csrf: CSRF,
    brand: {},
    expiresAt: '2030-01-01T00:00:00Z',
  };
}

/** The wait for a wallet: a sign-in's on another device, unless `params` says otherwise. */
function wait(params: Record<string, unknown> = {}) {
  const alternatives =
    params['purpose'] === 'link' ? ['wallet_link'] : ['wallet', 'sign_in'];
  return read('wallet_presentation', alternatives, {
    purpose: 'sign_in',
    device: 'other',
    presentable: true,
    poll_interval: 3,
    expires_at: '2030-01-01T00:00:00Z',
    ...params,
  });
}

/** How a presentation ended. */
function result(purpose: 'sign_in' | 'link', outcome: string) {
  const alternatives =
    purpose === 'sign_in' && outcome !== 'signed_in' ? ['sign_in'] : [];
  return read('wallet_result', alternatives, { purpose, outcome });
}

async function page(body: unknown): Promise<string> {
  const app = createTestApp(() => json(200, body));
  const response = await app.fetch(START_PAGE);
  expect(response.status).toBe(200);
  // The app's server reads the step alone: never the status, the link or the code (ADR-019).
  expect(app.apiCalls.map((call) => new URL(call.url).pathname)).toEqual([
    `/interaction/v1-rc.0/${INTERACTION_ID}`,
  ]);
  return response.text();
}

/** The forms of `html` that answer `step`, each as its markup. */
function formsAnswering(html: string, step: string): string[] {
  return [...html.matchAll(/<form[^>]*>.*?<\/form>/gs)]
    .map(([form]) => form)
    .filter((form) => form.includes(`name="type" value="${urn(step)}"`));
}

/** The one form of `html` that answers `step`: it posts it straight to the Interaction API. */
function formOf(html: string, step: string): string {
  const forms = formsAnswering(html, step);
  expect(forms).toHaveLength(1);
  expect(forms[0]).toContain(`action="${ANSWER}"`);
  expect(forms[0]).toContain('method="post"');
  expect(forms[0]).toContain(`name="csrf" value="${CSRF}"`);
  return forms[0] as string;
}

/** The scripts the page names, besides the theme's. */
function scripts(html: string): string[] {
  return [...html.matchAll(/<script[^>]*src="([^"]+)"/g)]
    .map(([, src]) => src as string)
    .filter((src) => !src.includes('theme-'));
}

const heading = (html: string) => /<h1[^>]*>(.*?)<\/h1>/s.exec(html)?.[1];

afterEach(() => {
  vi.unstubAllEnvs();
  vi.unstubAllGlobals();
});

describe('"Sign in with your wallet" on the first sign-in page (#620)', () => {
  it('is drawn only while the read offers the step', async () => {
    const without = await page(read('identifier', ['register']));
    expect(without).not.toContain('wallet');

    const html = await page(read('identifier', ['wallet']));
    const form = formOf(html, 'wallet');
    expect(form).toContain('>Sign in with your wallet</button>');
    // The path marker carries neither an account nor a device: it leads to the page.
    expect(form).not.toContain('login_hint');
    expect(form).not.toContain('device');
    expect(html).toContain('data-slot="wallet"');
  });

  it('is on the passkey-first page as well', async () => {
    const passkey = {
      ...read('webauthn_get', ['identifier', 'password', 'wallet'], {
        challenge: 'Y2hhbGxlbmdlLW9mLTMyLXJhbmRvbS1ieXRlcy0tLS0',
        rpId: 'realm.example',
        timeout: 300000,
        userVerification: 'required',
      }),
    };
    formOf(await page(passkey), 'wallet');
    const without = await page({
      ...passkey,
      alternatives: [urn('identifier'), urn('password')],
    });
    expect(without).not.toContain('data-slot="wallet"');
  });
});

describe('the wallet sign-in page (#620)', () => {
  it('asks for the account and where the wallet is, in one form that works without JavaScript', async () => {
    const html = await page(read('wallet', ['sign_in']));
    expect(html).toContain('<title>Sign in</title>');
    expect(heading(html)).toBe('Sign in with your wallet');
    const form = formOf(html, 'wallet');
    expect(form).toMatch(
      /<label[^>]*for="wallet-account"[^>]*>Email or username<\/label>/
    );
    const field = /<input[^>]*name="login_hint"[^>]*>/.exec(form)?.[0] ?? '';
    for (const attribute of [
      'id="wallet-account"',
      'type="text"',
      'autoComplete="username"',
      'required=""',
      'maxLength="320"',
      'aria-describedby="wallet-account-hint"',
    ]) {
      expect(field).toContain(attribute);
    }
    // The first button, which Enter presses, is the wallet on another device.
    const devices = [
      ...form.matchAll(/<button[^>]*name="device"[^>]*>([^<]*)</g),
    ];
    expect(
      devices.map(([button, label]) => [
        /value="(\w+)"/.exec(button)?.[1],
        label,
      ])
    ).toEqual([
      ['other', 'Scan with a wallet on another device'],
      ['this', 'Use a wallet on this device'],
    ]);
    expect(formOf(html, 'sign_in')).toContain('>Sign in another way</button>');
    // Its submit button is the answer, so no script sends the form.
    expect(form).not.toContain('data-answer');
    expect(scripts(html)).toEqual([]);
  });
});

describe('a sign-in that starts at the wallet (#1504)', () => {
  it('has no way back, and shows what the read offers beside it', async () => {
    const html = await page(read('wallet', ['add_account']));
    expect(heading(html)).toBe('Sign in with your wallet');
    formOf(html, 'wallet');
    formOf(html, 'add_account');
    expect(html).not.toContain('Sign in another way');
  });
});

describe('the wallet link page (#620)', () => {
  it('asks to use a wallet on this device, for no account, and can be cancelled', async () => {
    const html = await page(read('wallet_link'));
    expect(html).toContain('<title>Link a wallet credential</title>');
    expect(heading(html)).toBe('Link a wallet credential');
    const form = formOf(html, 'wallet_link');
    expect(form).not.toContain('login_hint');
    const devices = [...form.matchAll(/<button[^>]*name="device"[^>]*>/g)].map(
      ([button]) => button
    );
    expect(devices).toHaveLength(1);
    expect(devices[0]).toContain('value="this"');
    expect(html).toContain(`action="${CANCEL}"`);
    expect(html).toContain('>Cancel</button>');
    // Nothing leads to a sign-in: the person is signed in.
    expect(formsAnswering(html, 'sign_in')).toEqual([]);
  });
});

describe('the wait for a wallet (#620)', () => {
  it('shows a QR code alone for a wallet on another device', async () => {
    const html = await page(wait());
    expect(heading(html)).toBe('Present a credential');
    const image = /<img[^>]*data-qr-code=""[^>]*>/.exec(html)?.[0] ?? '';
    expect(image).toContain(`src="${QR_CODE}"`);
    expect(image).toContain('alt="QR code of a wallet request"');
    expect(html).toContain(
      'Scan this code with the wallet on your other device.'
    );
    expect(html).toMatch(
      /<p[^>]*role="status"[^>]*>Waiting for your wallet…<\/p>/
    );
    expect(html).not.toContain('data-wallet-link');
  });

  it('shows a link alone for a wallet on this device, whose address the server never holds', async () => {
    const html = await page(wait({ device: 'this' }));
    const link =
      /<a[^>]*data-wallet-link=""[^>]*>[^<]*<\/a>/.exec(html)?.[0] ?? '';
    expect(link).toContain('hidden=""');
    expect(link).toContain('>Open my wallet</a>');
    expect(link).not.toContain('href');
    expect(html).toMatch(
      /<div role="alert"(?![^>]*hidden)[^>]*data-wallet-no-link=""[^>]*>/
    );
    expect(html).toContain(
      'This page cannot open your wallet: JavaScript is off'
    );
    expect(html).not.toContain(QR_CODE);
  });

  it('checks the wallet’s response with a button without JavaScript', async () => {
    const form = formOf(await page(wait()), 'wallet_presentation');
    expect(form).toContain('data-wallet="waiting"');
    expect(form).toContain('data-poll="3"');
    expect(form).toContain('data-answer=""');
    expect(form).toContain('>Check whether your wallet has responded</button>');
    // A throttled or refused check is shown in place, once the script sent it.
    expect(form).toContain('data-answer-alert="429"');
    expect(form).toContain('data-answer-alert="503"');
  });

  it('starts again, or goes back to the sign-in, for a sign-in', async () => {
    const html = await page(wait());
    expect(html).toContain('<title>Sign in</title>');
    expect(formOf(html, 'wallet')).toContain('>Start again</button>');
    expect(formOf(html, 'sign_in')).toContain(
      '>Cancel and sign in with a password</button>'
    );
    expect(html).not.toContain(`action="${CANCEL}"`);
  });

  it('starts again, or cancels, for a link', async () => {
    const html = await page(wait({ purpose: 'link', device: 'this' }));
    expect(html).toContain('<title>Link a wallet credential</title>');
    expect(formOf(html, 'wallet_link')).toContain('>Start again</button>');
    expect(html).toContain(`action="${CANCEL}"`);
    expect(formsAnswering(html, 'sign_in')).toEqual([]);
  });

  it.each([
    ['other', 'This request is too large to show as a code'],
    ['this', 'This deployment cannot offer an open-my-wallet link.'],
  ])(
    'says so when the request cannot be shown (%s), and waits for nothing',
    async (device, why) => {
      const html = await page(wait({ device, presentable: false }));
      expect(html).toContain(why);
      expect(html).not.toContain(QR_CODE);
      expect(html).not.toContain('data-wallet=');
      expect(html).not.toContain('role="status"');
      expect(formOf(html, 'wallet')).toContain('>Start again</button>');
    }
  );

  it('loads the wallet script after the sign-in script, whose personal read it needs', async () => {
    expect(scripts(await page(wait()))).toEqual([
      '/ui/assets/sign-in-S1gN1nHa.js',
      '/ui/assets/wallet-W4LL3ts0.js',
    ]);
  });
});

describe('how a wallet’s presentation ended (#620)', () => {
  it.each([
    ['sign_in', 'signed_in', 'You’re signed in', 'Continue'],
    ['sign_in', 'rejected', 'Sign-in was not completed', 'Try again'],
    ['sign_in', 'expired', 'Sign-in request expired', 'Try again'],
    ['sign_in', 'unavailable', 'Wallet sign-in is not available', 'Continue'],
    ['link', 'linked', 'Wallet credential linked', 'Continue'],
    ['link', 'rebound', 'Wallet credential linked', 'Continue'],
    ['link', 'conflict', 'Already linked elsewhere', 'Continue'],
    ['link', 'rejected', 'Linking was not completed', 'Try again'],
    ['link', 'expired', 'Linking request expired', 'Try again'],
    ['link', 'unavailable', 'Wallet linking is not available', 'Continue'],
  ] as const)('says a %s ended %s', async (purpose, outcome, title, button) => {
    const html = await page(result(purpose, outcome));
    expect(heading(html)).toBe(title);
    const form = formOf(html, 'wallet_result');
    expect(form).toContain(`>${button}</button>`);
    const done = ['signed_in', 'linked', 'rebound'].includes(outcome);
    expect(html).toContain(
      done
        ? 'role="status" data-variant="success"'
        : 'role="alert" data-variant="error"'
    );
    // Only a sign-in the wallet completed goes on by itself.
    expect(form.includes('data-wallet="done"')).toBe(outcome === 'signed_in');
    const another = purpose === 'sign_in' && !done;
    expect(formsAnswering(html, 'sign_in')).toHaveLength(another ? 1 : 0);
    // It has no other step beside it, so a cancel is the way out of it.
    expect(html.includes(`action="${CANCEL}"`)).toBe(outcome === 'signed_in');
  });

  it('tells a new credential from one the account had', async () => {
    expect(await page(result('link', 'linked'))).toContain(
      'Your wallet credential is now linked to this account.'
    );
    expect(await page(result('link', 'rebound'))).toContain(
      'Your wallet credential was updated.'
    );
  });

  it('says one sentence for every refused sign-in, and never why', async () => {
    const html = await page(result('sign_in', 'rejected'));
    expect(html).toContain(
      'We could not complete that sign-in. Please try again.'
    );
    // An outcome of a later contract reads as a refusal.
    const later = await page(result('sign_in', 'something_new'));
    expect(heading(later)).toBe('Sign-in was not completed');
  });
});

describe('a wallet step without its params (#620)', () => {
  it.each(['wallet_presentation', 'wallet_result'])(
    'shows the error page for %s',
    async (step) => {
      const app = createTestApp(() => json(200, read(step)));
      const response = await app.fetch(START_PAGE);
      const html = await response.text();
      expect(html).not.toContain('Present a credential');
      expect(formsAnswering(html, step)).toEqual([]);
    }
  );
});
