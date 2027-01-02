import {
  createHmac,
  generateKeyPairSync,
  randomBytes,
  randomUUID,
} from 'node:crypto';
import { readFile } from 'node:fs/promises';

import {
  type BrowserContext,
  type CDPSession,
  type Download,
  expect,
  type Page,
  test,
} from '@playwright/test';

import { describeViolations, watchPolicy } from '../src/csp.js';
import {
  CHALLENGE_FRAME,
  CHALLENGE_HOST,
  HOSTED_HCAPTCHA,
  HOSTED_TURNSTILE,
  PROVIDER_HOSTS,
  standInProviders,
} from '../src/hosted-challenge.js';
import { solidPng } from '../src/png.js';
import { CEREMONY, inLocaleOf, PAGES, TARGETS } from './targets.js';

// #618, ADR-019 Decision 5: every ceremony page and state, served under the reference proxy's
// policy (the app's front sends the one deploy/reference/proxy sets on /ui/), with JavaScript
// on. The browser reports no violation of the policy, as an event or in the console, and no
// script error, while the page loads and while its dark mode switch, where it shows one, is
// pressed there and back. Unlike the size suite, the policy is enforced, not bypassed.
for (const target of CEREMONY.size) {
  inLocaleOf(target, () => {
    test(`${target.id} (${target.path})`, async ({ page }) => {
      const policy = await watchPolicy(page);
      const response = await page.goto(target.url, {
        waitUntil: 'networkidle',
      });
      const header = response?.headers()['content-security-policy'] ?? '';
      expect(
        header,
        'the page is served under a policy with no inline script'
      ).toContain("script-src 'self'");

      // A page that offers the switch (`data-theme-switch`, a realm with dark mode on) shows it
      // once its script has run: a hidden one means the script did not.
      const toggle = page.locator('button[data-theme-toggle]');
      const offersSwitch =
        (await page.locator('html[data-theme-switch]').count()) > 0;
      if (offersSwitch) {
        await expect(
          toggle,
          'a page that offers the switch has one'
        ).toHaveCount(1);
        await expect(
          toggle,
          'the dark mode switch shows once its script runs'
        ).toBeVisible();
        const pressed = await toggle.getAttribute('aria-pressed');
        await toggle.click();
        await expect(toggle).not.toHaveAttribute('aria-pressed', pressed ?? '');
        await toggle.click();
        await expect(toggle).toHaveAttribute('aria-pressed', pressed ?? '');
      }

      const violations = await policy.read();
      expect(violations, describeViolations(violations)).toEqual([]);
    });
  });
}

// #619: the sign-in screens' script, with JavaScript on, under the same enforced policy. It
// sends the identifier and the password as JSON: a throttled answer shows the wait its
// `Retry-After` names and keeps the address that was typed, an unavailable service shows its
// own message, and a sign-in leads on through the password page, which names the account from
// the personal read, to the client. The stub Interaction API answers `throttled@example.com`
// with a `429` and `Retry-After: 30`, and `unavailable@example.com` with a `503`.
const START = TARGETS.find((target) => target.id === 'ceremony-app/start');

test.describe('the sign-in script', () => {
  test.skip(
    START === undefined,
    'the ceremony app is not among the apps checked'
  );
  const start = START as NonNullable<typeof START>;

  test('shows a throttled answer’s wait and keeps the address', async ({
    page,
  }) => {
    const policy = await watchPolicy(page);
    await page.goto(start.url, { waitUntil: 'networkidle' });
    const field = page.getByLabel('Email address');
    await field.fill('throttled@example.com');
    await page.getByRole('button', { name: 'Continue' }).click();
    const alert = page.locator('[data-answer-alert="429"]');
    await expect(alert).toBeVisible();
    await expect(alert).toContainText('You can try again in 30 seconds.');
    await expect(field).toHaveValue('throttled@example.com');
    await expect(page).toHaveURL(start.url);
    const violations = await policy.read();
    expect(violations, describeViolations(violations)).toEqual([]);
  });

  test('says when the service is unavailable, and keeps the address', async ({
    page,
  }) => {
    const policy = await watchPolicy(page);
    await page.goto(start.url, { waitUntil: 'networkidle' });
    const field = page.getByLabel('Email address');
    await field.fill('unavailable@example.com');
    await page.getByRole('button', { name: 'Continue' }).click();
    await expect(page.locator('[data-answer-alert="503"]')).toBeVisible();
    await expect(page.locator('[data-answer-alert="429"]')).toBeHidden();
    await expect(field).toHaveValue('unavailable@example.com');
    const violations = await policy.read();
    expect(violations, describeViolations(violations)).toEqual([]);
  });

  // Without JavaScript the forms post as plain forms, and the policy is enforced here (the no-js
  // suite bypasses it): the last answer, which leaves the realm origin, must not be a `303` the
  // page's `form-action 'self'` refuses, but a page of the origin that leads on (#619).
  test('lets a sign-in without JavaScript reach the client', async ({
    browser,
  }) => {
    const context = await browser.newContext({ javaScriptEnabled: false });
    try {
      const page = await context.newPage();
      await page.goto(start.url);
      await page.getByLabel('Email address').fill('alice@example.com');
      await page.getByRole('button', { name: 'Continue' }).click();
      await expect(page.getByRole('heading', { level: 1 })).toHaveText(
        'Enter your password'
      );
      await page
        .getByLabel('Password', { exact: true })
        .fill('correct horse battery staple');
      await page.getByRole('button', { name: 'Sign in', exact: true }).click();
      await expect(page.getByRole('heading', { level: 1 })).toHaveText(
        'Signed in to the example client'
      );
    } finally {
      await context.close();
    }
  });

  test('signs in through the password page to the client', async ({ page }) => {
    const policy = await watchPolicy(page);
    await page.goto(start.url, { waitUntil: 'networkidle' });
    await page.getByLabel('Email address').fill('alice@example.com');
    await page.getByRole('button', { name: 'Continue' }).click();
    await expect(page.getByRole('heading', { level: 1 })).toHaveText(
      'Enter your password'
    );
    await expect(
      page.getByText('Signing in as alice@example.com')
    ).toBeVisible();
    const violations = await policy.read();
    expect(violations, describeViolations(violations)).toEqual([]);
    await page
      .getByLabel('Password', { exact: true })
      .fill('correct horse battery staple');
    await page.getByRole('button', { name: 'Sign in', exact: true }).click();
    await expect(page.getByRole('heading', { level: 1 })).toHaveText(
      'Signed in to the example client'
    );
  });
});

// #644: the sign-up screens, with JavaScript on, under the same enforced policy. The stub
// Interaction API answers a registration's address with the code step: `alice@example.com`, an
// address an account holds, with one interaction, and any other address with another, whose
// reads are the same. Its code step's `resend_after` is 60 seconds; `12345678` is the code, and a
// new password goes to the client unless it is short, `password1234567890` (listed) or
// `aaaaaaaaaaaaaaaa` (weak). Its bot challenge is the built-in proof of work at difficulty 12.
const SIGN_UP = TARGETS.find((target) => target.id === 'ceremony-app/sign-up');
const CODE = TARGETS.find((target) => target.id === 'ceremony-app/code');
const CHALLENGE = TARGETS.find(
  (target) => target.id === 'ceremony-app/challenge'
);
const CHALLENGE_HOSTED = TARGETS.find(
  (target) => target.id === 'ceremony-app/challenge/hosted'
);
const ALL_PATHS = TARGETS.find(
  (target) => target.id === 'ceremony-app/start/all-paths'
);

/**
 * A registration that started while the realm and the client allowed sign-up, and that the engine
 * ended once either stopped allowing it (`interaction_expired`, `410`), as the stub answers it.
 */
const REGISTRATION_CLOSED =
  '/ui/interaction/cmVnaXN0cmF0aW9uLWNsb3NlZC1pbnRlcmFjdGlvbi0';

/**
 * The code page's markup once its script has run, with what may differ between two
 * transactions taken out: the interaction id (in each form's action) and the personal data the
 * script filled in (the address the person typed).
 */
async function codePageMarkup(page: Page): Promise<string> {
  await expect(page.getByRole('heading', { level: 1 })).toHaveText(
    'Check your email'
  );
  await expect(page.locator('[data-personal-line]')).toBeVisible();
  const id = new URL(page.url()).pathname.split('/').pop() ?? '';
  const markup = await page.locator('main').evaluate((main) => {
    const copy = main.cloneNode(true) as HTMLElement;
    for (const element of copy.querySelectorAll('[data-personal]')) {
      element.textContent = '';
      element.removeAttribute('value');
    }
    return copy.outerHTML;
  });
  return markup.replaceAll(id, '{interactionId}');
}

test.describe('the sign-up screens', () => {
  test.skip(
    [SIGN_UP, CODE, CHALLENGE, CHALLENGE_HOSTED, ALL_PATHS].includes(undefined),
    'the ceremony app is not among the apps checked'
  );
  const signUp = SIGN_UP as NonNullable<typeof SIGN_UP>;
  const code = CODE as NonNullable<typeof CODE>;

  test('take a new and a held address to the same code page', async ({
    page,
  }) => {
    const policy = await watchPolicy(page);
    const pages: string[] = [];
    for (const address of ['new@example.com', 'alice@example.com']) {
      await page.goto(signUp.url, { waitUntil: 'networkidle' });
      await page.getByLabel('Email address').fill(address);
      await page.getByRole('button', { name: 'Continue' }).click();
      await expect(page.getByText(`Sent to ${address}`)).toBeVisible();
      pages.push(await codePageMarkup(page));
    }
    expect(
      pages[1],
      'the code page is the same for a new and a held address'
    ).toBe(pages[0]);
    const violations = await policy.read();
    expect(violations, describeViolations(violations)).toEqual([]);
  });

  test('keep "Send a new code" disabled until resend_after, then send it', async ({
    page,
  }) => {
    const policy = await watchPolicy(page);
    await page.clock.install();
    await page.goto(code.url, { waitUntil: 'networkidle' });
    const resend = page.getByRole('button', { name: 'Send a new code' });
    const wait = page.getByText('You can ask for a new code in 60 seconds.');
    await expect(resend).toBeDisabled();
    await expect(wait).toBeVisible();
    await page.clock.runFor(55_000);
    await expect(resend).toBeDisabled();
    await page.clock.runFor(5_000);
    await expect(resend).toBeEnabled();
    await expect(wait).toBeHidden();
    // A resend answers the step with no code: the stub brings the same step back, waiting again.
    await resend.click();
    await expect(page).toHaveURL(code.url);
    await expect(wait).toBeVisible();
    await expect(resend).toBeDisabled();
    const violations = await policy.read();
    expect(violations, describeViolations(violations)).toEqual([]);
  });

  test('sign up through the code and new-password pages to the client', async ({
    page,
  }) => {
    const policy = await watchPolicy(page);
    await page.goto(signUp.url, { waitUntil: 'networkidle' });
    await page.getByLabel('Email address').fill('new@example.com');
    await page.getByRole('button', { name: 'Continue' }).click();
    await page.getByLabel('Code', { exact: true }).fill('12345678');
    await page.getByRole('button', { name: 'Verify' }).click();
    await expect(page.getByRole('heading', { level: 1 })).toHaveText(
      'Choose a password'
    );
    await expect(page.getByText('For new@example.com')).toBeVisible();
    const field = page.getByLabel('New password', { exact: true });
    for (const [password, reason] of [
      ['too short', 'It is shorter than 15 characters.'],
      ['password1234567890', 'It is the password you have now, a common one'],
      ['aaaaaaaaaaaaaaaa', 'It is too easy to guess.'],
    ] as const) {
      await field.fill(password);
      await page.getByRole('button', { name: 'Create account' }).click();
      await expect(
        page.getByRole('alert').filter({ hasText: reason })
      ).toBeVisible();
    }
    const violations = await policy.read();
    expect(violations, describeViolations(violations)).toEqual([]);
    await field.fill('correct horse battery staple');
    await page.getByRole('button', { name: 'Create account' }).click();
    await expect(page.getByRole('heading', { level: 1 })).toHaveText(
      'Signed in to the example client'
    );
  });

  test('solve the bot challenge under the policy, then pass it', async ({
    page,
  }) => {
    const challenge = CHALLENGE as NonNullable<typeof CHALLENGE>;
    const policy = await watchPolicy(page);
    await page.goto(challenge.url, { waitUntil: 'networkidle' });
    const next = page.getByRole('button', { name: 'Continue' });
    await expect(page.locator('[data-challenge-status]')).toHaveText(
      'Done. Press Continue.'
    );
    await expect(next).toBeEnabled();
    await expect(page.locator('[data-challenge-broken]')).toBeHidden();
    const violations = await policy.read();
    expect(violations, describeViolations(violations)).toEqual([]);
    await next.click();
    await expect(page.getByRole('heading', { level: 1 })).toHaveText(
      'Create your account'
    );
  });

  test('let nobody pass the bot challenge without a token', async ({
    browser,
    page,
  }) => {
    const challenge = CHALLENGE as NonNullable<typeof CHALLENGE>;
    const hosted = CHALLENGE_HOSTED as NonNullable<typeof CHALLENGE_HOSTED>;
    // A provider the app cannot run: the error state, and Continue stays disabled.
    await page.goto(hosted.url, { waitUntil: 'networkidle' });
    await expect(page.locator('[data-challenge-broken]')).toBeVisible();
    await expect(page.getByRole('button', { name: 'Continue' })).toBeDisabled();
    // Without JavaScript: Continue stays disabled, and the page says the check needs JavaScript.
    const context = await browser.newContext({ javaScriptEnabled: false });
    try {
      const off = await context.newPage();
      const response = await off.goto(challenge.url);
      await expect(
        off.getByRole('button', { name: 'Continue' })
      ).toBeDisabled();
      // Chromium with JavaScript turned off by Playwright still parses `<noscript>` as text, so
      // its warning is read from the markup parsed as a browser with scripting off parses it
      // (as src/page-code.ts reads a `<noscript>` form).
      const html = (await response?.text()) ?? '';
      const warning = await page.evaluate(
        (markup) =>
          new DOMParser()
            .parseFromString(markup, 'text/html')
            .querySelector('noscript [role="alert"]')?.textContent ?? null,
        html
      );
      expect(warning).toContain('This check needs JavaScript.');
    } finally {
      await context.close();
    }
  });

  // A `prompt=create` the realm or the client does not allow never reaches this app:
  // `/oauth/authorize` answers the client with an OAuth error before any interaction starts
  // (apps/auth-server/src/app/registration.integration.test.ts, "refuses prompt=create while the
  // realm does not allow sign-up"). What this app shows of a sign-up that is off is a sign-in
  // with no "Create account", and its error page for a registration the engine ended.
  test('offer no "Create account" while sign-up is off, and end a closed registration', async ({
    page,
  }) => {
    const allPaths = ALL_PATHS as NonNullable<typeof ALL_PATHS>;
    // Sign-up off: the sign-in's read offers no register path, so no "Create account".
    await page.goto(
      new URL(signUp.url).origin +
        '/ui/interaction/aW50ZXJhY3Rpb24taWQtb2YtMzItcmFuZG9tLWJ5dGU'
    );
    await expect(page.getByRole('heading', { level: 1 })).toHaveText('Sign in');
    await expect(
      page.getByRole('button', { name: 'Create account' })
    ).toHaveCount(0);
    // Sign-up on: the read offers it.
    await page.goto(allPaths.url);
    await expect(
      page.getByRole('button', { name: 'Create account' })
    ).toHaveCount(1);
    // A registration whose realm or client stopped allowing sign-up has ended: the error page.
    const response = await page.goto(
      new URL(REGISTRATION_CLOSED, signUp.url).href
    );
    expect(response?.status()).toBe(410);
    await expect(page.getByRole('heading', { level: 1 })).toHaveText(
      'This sign-in has ended'
    );
  });
});

// #1021, ADR-019 Decision 5: a hosted bot challenge runs in a frame of the challenge host, whose
// document alone names the provider's script hosts. The app's front frames it from the challenge
// host (apps/ceremony-app/checks/serve.mts), with the policies of the reference proxy's nginx.conf
// and qauth/challenge.conf, and the providers' scripts are answered with stand-ins
// (src/hosted-challenge.ts). Turnstile's token goes on to a registration's address step, and
// hCaptcha's to a sign-in's password.
/** The pages where a secret or a decision is typed, which must name no provider host. */
const SECRET_PAGES = [
  'ceremony-app/start',
  'ceremony-app/password',
  'ceremony-app/sign-up',
  'ceremony-app/new-password',
  'ceremony-app/new-password/reset',
  'ceremony-app/reset',
  'ceremony-app/consent',
  'ceremony-app/sign-out',
].map((id) => TARGETS.find((target) => target.id === id));

test.describe('a hosted bot challenge', () => {
  test.skip(
    [CHALLENGE, ...SECRET_PAGES].includes(undefined),
    'the ceremony app is not among the apps checked'
  );
  // Read once the suite runs: where the ceremony app is not checked, `CHALLENGE` is undefined
  // and the skip above keeps this hook from running.
  let origin = '';
  test.beforeAll(() => {
    origin = new URL((CHALLENGE as NonNullable<typeof CHALLENGE>).url).origin;
  });

  test('names the provider hosts in the challenge document’s policy alone', async ({
    page,
  }) => {
    await standInProviders(page);
    // The challenge pages and every page where a secret or a decision is typed: a frame source,
    // the challenge host, at most, and never a provider's host.
    const pages = [
      ...[HOSTED_TURNSTILE, HOSTED_HCAPTCHA].map((path) => ({
        url: `${origin}${path}`,
        frames: true,
      })),
      ...SECRET_PAGES.map((target) => ({
        url: (target as NonNullable<typeof target>).url,
        frames: false,
      })),
    ];
    for (const { url, frames } of pages) {
      const frame = frames
        ? page.waitForResponse((response) => response.url() === CHALLENGE_FRAME)
        : undefined;
      const response = await page.goto(url, { waitUntil: 'networkidle' });
      const header =
        (await response?.headerValue('content-security-policy')) ?? '';
      expect(header, url).toContain("script-src 'self';");
      expect(header, url).toContain(`frame-src ${CHALLENGE_HOST};`);
      for (const host of PROVIDER_HOSTS)
        expect(header, url).not.toContain(host);

      if (frame !== undefined) {
        const document = await frame;
        const policy =
          (await document.headerValue('content-security-policy')) ?? '';
        expect(policy).toContain(
          `script-src 'self' ${PROVIDER_HOSTS.join(' ')};`
        );
        expect(policy).toContain(`frame-ancestors ${origin}`);
        expect(await document.headerValue('referrer-policy')).toBe(
          'strict-origin'
        );
      }
    }
    // The realm origin never serves the challenge document.
    expect((await page.request.get(`${origin}/ui/challenge/`)).status()).toBe(
      404
    );
  });

  test('passes Turnstile’s token from its frame, then goes on to the registration', async ({
    page,
  }) => {
    await standInProviders(page);
    const policy = await watchPolicy(page);
    await page.goto(`${origin}${HOSTED_TURNSTILE}`, {
      waitUntil: 'networkidle',
    });
    const next = page.getByRole('button', { name: 'Continue' });
    await expect(page.locator('[data-challenge-status]')).toHaveText(
      'Done. Press Continue.'
    );
    await expect(page.locator('[data-challenge-status]')).toBeVisible();
    await expect(next).toBeEnabled();
    await expect(page.locator('[data-challenge-broken]')).toBeHidden();
    await expect(page.locator('[name=captcha_token]')).toHaveValue(
      'ui-checks.turnstile-token'
    );
    const violations = await policy.read();
    expect(violations, describeViolations(violations)).toEqual([]);
    await next.click();
    await expect(page.getByRole('heading', { level: 1 })).toHaveText(
      'Create your account'
    );
  });

  test('passes hCaptcha’s token once its box is checked, then goes on to the password', async ({
    page,
  }) => {
    await standInProviders(page);
    const policy = await watchPolicy(page);
    await page.goto(`${origin}${HOSTED_HCAPTCHA}`, {
      waitUntil: 'networkidle',
    });
    const next = page.getByRole('button', { name: 'Continue' });
    await expect(next).toBeDisabled();
    await page
      .frameLocator('iframe[data-challenge-frame]')
      .getByRole('button', { name: 'I am human' })
      .click();
    await expect(page.locator('[data-challenge-status]')).toBeVisible();
    await expect(next).toBeEnabled();
    const violations = await policy.read();
    expect(violations, describeViolations(violations)).toEqual([]);
    await next.click();
    await expect(page.getByRole('heading', { level: 1 })).toHaveText(
      'Enter your password'
    );
  });

  test('shows the error state when the provider’s script does not load', async ({
    page,
  }) => {
    await page.route(`${PROVIDER_HOSTS[0]}/**`, (route) => route.abort());
    await page.goto(`${origin}${HOSTED_TURNSTILE}`, {
      waitUntil: 'networkidle',
    });
    await expect(page.locator('[data-challenge-broken]')).toBeVisible();
    await expect(page.getByRole('button', { name: 'Continue' })).toBeDisabled();
  });
});

// #650: the recovery-code screens, with JavaScript on and off, under the same enforced policy. The
// stub Interaction API's new set holds these ten codes (`RECOVERY_CODES` of
// apps/ceremony-app/checks/interaction-stub.mts), which also sign in, each once; it throttles
// `tttt-tttt-tttt-tttt`. Its sets at RECOVERY_CODES_ONCE and RECOVERY_CODES_ONCE_NO_JS are shown
// once, as the auth server shows them: the first read takes the codes, and the step's read says
// `shown` from then on. Each is taken by one check here alone.
const SET = [
  'b4xm-q7rd-n2kc-w5tz',
  'h3vp-z6ga-m4yl-e7sq',
  'r5tj-c2wn-k7fx-p3du',
  'm6ze-t4bh-q2vr-y5ka',
  'w7cn-e3pq-u5dg-z2lm',
  'f2ky-r6ux-a4tw-n7bh',
  'q5gd-l3mz-v7ec-t2ry',
  'y4ua-p5kt-h6zn-c3wf',
  'e7rb-w2dy-f3qm-k6vx',
  'n3lh-b7cs-y2ua-r4gp',
];
const SET_FILE = SET.map((code) => `${code}\n`).join('');
const RECOVERY_CODES_ONCE =
  '/ui/interaction/cmVjb3ZlcnktY29kZXMtb25jZS1qcy1pbnRlcmFjdGk';
const RECOVERY_CODES_ONCE_NO_JS =
  '/ui/interaction/cmVjb3ZlcnktY29kZXMtb25jZS1uby1qcy1pbnRlcmE';
const RECOVERY_CODE = TARGETS.find(
  (target) => target.id === 'ceremony-app/recovery-code'
);
const RECOVERY_CODE_REFUSED = TARGETS.find(
  (target) => target.id === 'ceremony-app/recovery-code/refused'
);
const RECOVERY_CODES = TARGETS.find(
  (target) => target.id === 'ceremony-app/recovery-codes'
);

/** The file a download saved, as text. */
async function downloaded(download: Download): Promise<string> {
  return readFile(await download.path(), 'utf8');
}

/** Press "Download the codes" on `page` and read the file it saves. */
async function download(page: Page): Promise<{ name: string; text: string }> {
  const [file] = await Promise.all([
    page.waitForEvent('download'),
    page.getByRole('link', { name: 'Download the codes' }).click(),
  ]);
  return { name: file.suggestedFilename(), text: await downloaded(file) };
}

/** The page a set already shown draws: no code, no download, the confirmation and a cancel. */
async function expectShown(page: Page): Promise<void> {
  await expect(page.getByRole('heading', { level: 1 })).toHaveText(
    'Save your recovery codes'
  );
  await expect(
    page.getByText('Your codes were already shown once')
  ).toBeVisible();
  await expect(page.locator('ol[data-codes]')).toHaveCount(0);
  await expect(
    page.getByRole('link', { name: 'Download the codes' })
  ).toHaveCount(0);
  await expect(
    page.getByRole('button', { name: 'Cancel sign-in' })
  ).toBeVisible();
  await expect(page.getByLabel('I have saved my recovery codes')).toBeVisible();
}

/** Continue without the box ticked, which goes nowhere, then with it, which signs in. */
async function confirmSaved(page: Page): Promise<void> {
  const url = page.url();
  const next = page.getByRole('button', { name: 'Continue' });
  await next.click();
  await expect(page).toHaveURL(url);
  expect(
    await page.getByLabel('I have saved my recovery codes').evaluate((box) => {
      return (box as HTMLInputElement).validity.valueMissing;
    }),
    'the confirmation is required: nothing skips it'
  ).toBe(true);
  await page.getByLabel('I have saved my recovery codes').check();
  await next.click();
  await expect(page.getByRole('heading', { level: 1 })).toHaveText(
    'Signed in to the example client'
  );
}

test.describe('the recovery-code screens', () => {
  test.skip(
    [RECOVERY_CODE, RECOVERY_CODE_REFUSED, RECOVERY_CODES].includes(undefined),
    'the ceremony app is not among the apps checked'
  );
  const code = RECOVERY_CODE as NonNullable<typeof RECOVERY_CODE>;
  const refused = RECOVERY_CODE_REFUSED as NonNullable<
    typeof RECOVERY_CODE_REFUSED
  >;
  const codes = RECOVERY_CODES as NonNullable<typeof RECOVERY_CODES>;

  test('show the ten codes once, with copy, print and download, and not after a reload', async ({
    page,
  }) => {
    const once = new URL(RECOVERY_CODES_ONCE, codes.url).href;
    await page
      .context()
      .grantPermissions(['clipboard-read', 'clipboard-write'], {
        origin: new URL(codes.url).origin,
      });
    // Printing opens no dialog here: the page's print is counted instead.
    await page.addInitScript(() => {
      Object.assign(window, { printed: 0 });
      window.print = () => {
        Object.assign(window, {
          printed: (window as unknown as { printed: number }).printed + 1,
        });
      };
    });
    const policy = await watchPolicy(page);
    await page.goto(once, { waitUntil: 'networkidle' });
    const list = page.getByRole('list', { name: 'Your recovery codes' });
    await expect(list.getByRole('listitem')).toHaveText(SET);
    await expect(page.getByText('They are shown only once')).toBeVisible();
    // Each code on one line, inside the list, on a phone and on a desktop.
    for (const width of [320, 360, 1280]) {
      await page.setViewportSize({ width, height: 800 });
      const fits = await list.evaluate((ol) => {
        const lineHeight = parseFloat(getComputedStyle(ol).lineHeight);
        return (
          ol.scrollWidth <= ol.clientWidth &&
          [...ol.children].every(
            (li) => li.getBoundingClientRect().height < 1.5 * lineHeight
          )
        );
      });
      expect(fits, `every code on one line at ${width} px`).toBe(true);
    }
    await page.setViewportSize({ width: 1280, height: 800 });

    await page.getByRole('button', { name: 'Copy the codes' }).click();
    await expect(page.locator('[data-codes-status]')).toHaveText(
      'Codes copied'
    );
    expect(await page.evaluate(() => navigator.clipboard.readText())).toBe(
      SET_FILE
    );

    await page.getByRole('button', { name: 'Print the codes' }).click();
    expect(
      await page.evaluate(
        () => (window as unknown as { printed: number }).printed
      )
    ).toBe(1);
    // What a print shows: the codes and their label, nothing else of the page.
    await page.emulateMedia({ media: 'print' });
    await expect(list).toBeVisible();
    await expect(page.getByRole('heading', { level: 1 })).toBeHidden();
    await expect(
      page.getByLabel('I have saved my recovery codes')
    ).toBeHidden();
    await expect(
      page.getByRole('link', { name: 'Download the codes' })
    ).toBeHidden();
    // In black on white, whatever the theme: a dark page prints no light text.
    await page.emulateMedia({ media: 'print', colorScheme: 'dark' });
    await expect(list.getByRole('listitem').first()).toHaveCSS(
      'color',
      'rgb(0, 0, 0)'
    );
    await expect(page.locator('[data-print-area]')).toHaveCSS(
      'background-color',
      'rgb(255, 255, 255)'
    );
    await page.emulateMedia({ media: null, colorScheme: null });

    // The download is the codes the page read: the server keeps them no longer.
    expect(await download(page)).toEqual({
      name: 'recovery-codes.txt',
      text: SET_FILE,
    });
    const violations = await policy.read();
    expect(violations, describeViolations(violations)).toEqual([]);

    await page.reload({ waitUntil: 'networkidle' });
    await expectShown(page);
    await confirmSaved(page);
  });

  test('download the codes and confirm them without JavaScript, shown once', async ({
    browser,
  }) => {
    const context = await browser.newContext({ javaScriptEnabled: false });
    try {
      const page = await context.newPage();
      await page.goto(new URL(RECOVERY_CODES_ONCE_NO_JS, codes.url).href);
      // No script reads the codes: the list stays empty and hidden, and copy and print with it.
      await expect(page.locator('ol[data-codes] li')).toHaveCount(0);
      await expect(
        page.getByRole('list', { name: 'Your recovery codes' })
      ).toBeHidden();
      await expect(
        page.getByRole('button', { name: 'Copy the codes' })
      ).toBeHidden();
      await expect(
        page.getByRole('button', { name: 'Print the codes' })
      ).toBeHidden();
      expect(await download(page)).toEqual({
        name: 'recovery-codes.txt',
        text: SET_FILE,
      });
      // The download took them: a reload, or a second download, finds them shown.
      await page.reload();
      await expectShown(page);
      // The download's own path: any other path of the stub is 410 too.
      const again = await page.request.get(
        new URL(
          RECOVERY_CODES_ONCE_NO_JS.replace(
            '/ui/interaction/',
            '/interaction/v1-rc.0/'
          ),
          codes.url
        ).href + '/recovery-codes'
      );
      expect(again.status()).toBe(410);
      expect(await again.json()).toMatchObject({ code: 'already_shown' });
      await confirmSaved(page);
    } finally {
      await context.close();
    }
  });

  test('ask to confirm the codes saved before going on, with JavaScript on', async ({
    page,
  }) => {
    const policy = await watchPolicy(page);
    await page.goto(codes.url, { waitUntil: 'networkidle' });
    await expect(
      page
        .getByRole('list', { name: 'Your recovery codes' })
        .getByRole('listitem')
    ).toHaveText(SET);
    const violations = await policy.read();
    expect(violations, describeViolations(violations)).toEqual([]);
    await confirmSaved(page);
  });

  test('sign in with a code once, and refuse it the second time', async ({
    page,
  }) => {
    const policy = await watchPolicy(page);
    await page.goto(code.url, { waitUntil: 'networkidle' });
    await expect(
      page.getByText('Signing in as alice@example.com')
    ).toBeVisible();
    await page.getByLabel('Recovery code').fill('H3VP-Z6GA-M4YL-E7SQ');
    await page.getByRole('button', { name: 'Use this code' }).click();
    await expect(page.getByRole('heading', { level: 1 })).toHaveText(
      'Signed in to the example client'
    );
    await page.goto(code.url, { waitUntil: 'networkidle' });
    await page.getByLabel('Recovery code').fill('h3vp-z6ga-m4yl-e7sq');
    await page.getByRole('button', { name: 'Use this code' }).click();
    await expect(page).toHaveURL(refused.url);
    await expect(page.getByRole('alert')).toContainText(
      'That code did not work. Check it, or try another of your codes.'
    );
    await expect(page.getByLabel('Recovery code')).toHaveAttribute(
      'aria-invalid',
      'true'
    );
    const violations = await policy.read();
    expect(violations, describeViolations(violations)).toEqual([]);
  });

  // The sign-in's first step offers a code beside it, for every account alike: it finds an account
  // with no address whose passkey was lost (#655). The stub's all-paths read offers it.
  test('take a code under "Try another way" on the address page, without JavaScript', async ({
    browser,
  }) => {
    const allPaths = TARGETS.find(
      (target) => target.id === 'ceremony-app/start/all-paths'
    );
    test.skip(
      allPaths === undefined,
      'the ceremony app is not among the apps checked'
    );
    const context = await browser.newContext({ javaScriptEnabled: false });
    try {
      const page = await context.newPage();
      await page.goto((allPaths as NonNullable<typeof allPaths>).url);
      await expect(page.getByRole('heading', { level: 1 })).toHaveText(
        'Sign in'
      );
      await page.getByText('Use a recovery code', { exact: true }).click();
      await page.getByLabel('Recovery code').fill('r5tj c2wn k7fx p3du');
      await page.getByRole('button', { name: 'Use this code' }).click();
      await expect(page.getByRole('heading', { level: 1 })).toHaveText(
        'Signed in to the example client'
      );
    } finally {
      await context.close();
    }
  });

  test('show a throttled answer’s wait, and keep the code', async ({
    page,
  }) => {
    const policy = await watchPolicy(page);
    await page.goto(code.url, { waitUntil: 'networkidle' });
    const field = page.getByLabel('Recovery code');
    await field.fill('tttt-tttt-tttt-tttt');
    await page.getByRole('button', { name: 'Use this code' }).click();
    const alert = page.locator('[data-answer-alert="429"]');
    await expect(alert).toBeVisible();
    await expect(alert).toContainText('You can try again in 30 seconds.');
    await expect(field).toHaveValue('tttt-tttt-tttt-tttt');
    await expect(page).toHaveURL(code.url);
    const violations = await policy.read();
    expect(violations, describeViolations(violations)).toEqual([]);
  });
});

// #654: the TOTP screens, with JavaScript on and off, under the same enforced policy. The stub
// Interaction API takes `135790` as the code at a sign-in and as the set-up's first code, refuses
// `864200` (a code the account's TOTP accepted already) and any other alike, as the engine does,
// and throttles `000000`. The set-up's personal read holds the key `TOTP_SECRET` and its
// `otpauth://` URI, and its QR read the image the auth server draws for that URI.
const TOTP_SECRET = 'JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP';
const TOTP_REFUSAL =
  'That code did not work. Enter the code your app shows now. Each code works only once: if you just used this one, wait for the next.';
const TOTP_PAGE = TARGETS.find((target) => target.id === 'ceremony-app/totp');
const TOTP_REFUSED = TARGETS.find(
  (target) => target.id === 'ceremony-app/totp/refused'
);
const TOTP_SETUP = TARGETS.find(
  (target) => target.id === 'ceremony-app/totp-setup'
);

test.describe('the TOTP screens', () => {
  test.skip(
    [TOTP_PAGE, TOTP_REFUSED, TOTP_SETUP].includes(undefined),
    'the ceremony app is not among the apps checked'
  );
  const totp = TOTP_PAGE as NonNullable<typeof TOTP_PAGE>;
  const refused = TOTP_REFUSED as NonNullable<typeof TOTP_REFUSED>;
  const setup = TOTP_SETUP as NonNullable<typeof TOTP_SETUP>;

  test('refuse a used code and a wrong one with the same page, then sign in, without JavaScript', async ({
    browser,
  }) => {
    const context = await browser.newContext({ javaScriptEnabled: false });
    try {
      const page = await context.newPage();
      const pages: string[] = [];
      for (const code of ['864200', '111111']) {
        await page.goto(totp.url);
        const field = page.getByLabel('Code', { exact: true });
        await expect(field).toHaveAttribute('inputmode', 'numeric');
        await expect(field).toHaveAttribute('autocomplete', 'one-time-code');
        await field.fill(code);
        await page.getByRole('button', { name: 'Verify' }).click();
        await expect(page).toHaveURL(refused.url);
        await expect(
          page.getByRole('alert').filter({ hasText: TOTP_REFUSAL })
        ).toBeVisible();
        await expect(field).toHaveAttribute('aria-invalid', 'true');
        pages.push(await page.locator('main').innerHTML());
      }
      // Nothing on the page tells a used code from a wrong one: the server does not either.
      expect(pages[1], 'a used and a wrong code get the same page').toBe(
        pages[0]
      );
      await page.getByLabel('Code', { exact: true }).fill('135790');
      await page.getByRole('button', { name: 'Verify' }).click();
      await expect(page.getByRole('heading', { level: 1 })).toHaveText(
        'Signed in to the example client'
      );
    } finally {
      await context.close();
    }
  });

  test('name the account, and show a throttled answer’s wait keeping the code', async ({
    page,
  }) => {
    const policy = await watchPolicy(page);
    await page.goto(totp.url, { waitUntil: 'networkidle' });
    await expect(
      page.getByText('Signing in as totp@example.com')
    ).toBeVisible();
    await expect(
      page.getByRole('button', { name: 'Not you? Sign out' })
    ).toBeVisible();
    const field = page.getByLabel('Code', { exact: true });
    await field.fill('000000');
    await page.getByRole('button', { name: 'Verify' }).click();
    const alert = page.locator(
      'form:has([name="otp"]) [data-answer-alert="429"]'
    );
    await expect(alert).toBeVisible();
    await expect(alert).toContainText('You can try again in 30 seconds.');
    await expect(field).toHaveValue('000000');
    await expect(page).toHaveURL(totp.url);
    const violations = await policy.read();
    expect(violations, describeViolations(violations)).toEqual([]);
  });

  test('take a recovery code under "Try another way" in place of the code', async ({
    page,
  }) => {
    await page.goto(totp.url, { waitUntil: 'networkidle' });
    await page.getByText('Use a recovery code', { exact: true }).click();
    await page.getByLabel('Recovery code').fill('w7cn-e3pq-u5dg-z2lm');
    await page.getByRole('button', { name: 'Use this code' }).click();
    await expect(page.getByRole('heading', { level: 1 })).toHaveText(
      'Signed in to the example client'
    );
  });

  test('set up an app without JavaScript: the QR code is there, nothing skips it, and the recovery codes follow', async ({
    browser,
  }) => {
    const context = await browser.newContext({ javaScriptEnabled: false });
    try {
      const page = await context.newPage();
      const qr = page.waitForResponse((response) =>
        response.url().endsWith('/qr-code')
      );
      await page.goto(setup.url);
      await expect(page.getByRole('heading', { level: 1 })).toHaveText(
        'Set up an authenticator app'
      );
      const image = page.getByRole('img', {
        name: 'QR code that adds your account to an authenticator app',
      });
      await expect(image).toBeVisible();
      expect(
        await image.evaluate((img) => (img as HTMLImageElement).naturalWidth),
        'the QR code loads without a script'
      ).toBeGreaterThan(0);
      const drawn = await qr;
      expect(drawn.status()).toBe(200);
      expect(drawn.headers()['content-type']).toBe(
        'image/svg+xml; charset=utf-8'
      );
      expect(drawn.headers()['cache-control']).toContain('no-store');
      // The key as text: the script does not run, so a link to the auth server's key read stands in
      // its place, which the browser shows as plain text; Back returns to the set-up.
      await expect(page.locator('[data-personal="secret"]')).toBeHidden();
      const [key] = await Promise.all([
        page.waitForResponse((response) =>
          response.url().endsWith('/totp-key')
        ),
        page.getByRole('link', { name: 'Show the key as text' }).click(),
      ]);
      expect(key.headers()['content-type']).toBe('text/plain; charset=utf-8');
      expect(key.headers()['cache-control']).toContain('no-store');
      await expect(page.locator('body')).toHaveText(TOTP_SECRET);
      await page.goBack();
      await expect(page.getByRole('heading', { level: 1 })).toHaveText(
        'Set up an authenticator app'
      );
      // The first code and "Cancel" are its only ways on: nothing skips the set-up.
      await expect(page.locator('main button:visible')).toHaveText([
        'Not you? Sign out',
        'Verify',
        'Cancel',
      ]);
      await expect(page.locator('main a')).toHaveText(['Show the key as text']);
      expect(await answeredSteps(page)).toEqual([
        'urn:qauth:ia:identifier:v1-rc.0',
        'urn:qauth:ia:totp_setup:v1-rc.0',
      ]);
      const field = page.getByLabel('Code', { exact: true });
      await expect(field).toHaveAttribute('inputmode', 'numeric');
      await expect(field).toHaveAttribute('autocomplete', 'one-time-code');
      await field.fill('111111');
      await page.getByRole('button', { name: 'Verify' }).click();
      await expect(
        page
          .getByRole('alert')
          .filter({ hasText: 'Check that you added this key' })
      ).toBeVisible();
      await expect(image).toBeVisible();
      await page.getByLabel('Code', { exact: true }).fill('135790');
      await page.getByRole('button', { name: 'Verify' }).click();
      await expect(page.getByRole('heading', { level: 1 })).toHaveText(
        'Save your recovery codes'
      );
    } finally {
      await context.close();
    }
  });

  test('show the key as text with JavaScript, and keep it out of every URL, header and cache', async ({
    page,
  }) => {
    const policy = await watchPolicy(page);
    const seen: { url: string; headers: string; store: string | undefined }[] =
      [];
    page.on('response', (response) => {
      const headers = response.headers();
      seen.push({
        url: response.url(),
        headers: JSON.stringify(headers),
        store: headers['cache-control'],
      });
    });
    const html = await (
      await page.goto(setup.url, { waitUntil: 'networkidle' })
    )?.text();
    await expect(page.locator('[data-personal="secret"]')).toHaveText(
      TOTP_SECRET
    );
    await expect(
      page.getByText('Signing in as totp@example.com')
    ).toBeVisible();
    await expect(
      page.getByRole('link', { name: 'Show the key as text' })
    ).toBeHidden();
    // The page the app's server drew holds no secret: only the personal read, with the flow
    // cookie, carries it, and the QR read draws it.
    expect(html).not.toContain(TOTP_SECRET);
    for (const { url, headers } of seen) {
      expect(url, 'no URL holds the secret').not.toContain(TOTP_SECRET);
      expect(headers, `no header of ${url} holds the secret`).not.toContain(
        TOTP_SECRET
      );
    }
    for (const path of [new URL(setup.url).pathname, '/personal', '/qr-code']) {
      const response = seen.find(({ url }) =>
        new URL(url).pathname.endsWith(path)
      );
      expect(response, `${path} was read`).toBeDefined();
      expect(response?.store, `${path} is never stored`).toContain('no-store');
    }
    const violations = await policy.read();
    expect(violations, describeViolations(violations)).toEqual([]);
  });
});

// #645: the password reset and the forced update, with JavaScript on and off, under the same
// enforced policy. The stub Interaction API answers "Forgot password" with the reset's code page
// for every address, the same read: `alice@example.com` holds an account with a password alone,
// `passkey@example.com` one with a passkey and `totp@example.com` one with an authenticator app;
// any other address holds none, so no code works for it. `24681357` is the reset's code, and the
// forced update's; `135790` the TOTP code. A recovery code of the set stands in for a factor, each
// once. `listed horse battery staple` is a password on the breach list: it signs in to the forced
// update. A new password goes to the client unless it is short or `password1234567890` (listed).
const RESET = TARGETS.find((target) => target.id === 'ceremony-app/reset');
const PASSWORD_PAGE = TARGETS.find(
  (target) => target.id === 'ceremony-app/password'
);
const PASSWORD_RESET_OFFERED = TARGETS.find(
  (target) => target.id === 'ceremony-app/password/reset-offered'
);
const UPDATE_ADMIN = TARGETS.find(
  (target) => target.id === 'ceremony-app/new-password/update-admin'
);
const UPDATE_REPORT = TARGETS.find(
  (target) => target.id === 'ceremony-app/new-password/update-user-report'
);

/** Types `address` into "Forgot password" and sends it, then the reset's code. */
async function resetAs(
  page: Page,
  url: string,
  address: string
): Promise<void> {
  await page.goto(url);
  await page.getByLabel('Email address').fill(address);
  await page.getByRole('button', { name: 'Continue' }).click();
  await expect(page.getByRole('heading', { level: 1 })).toHaveText(
    'Check your email'
  );
  await page.getByLabel('Code', { exact: true }).fill('24681357');
  await page.getByRole('button', { name: 'Verify' }).click();
}

/** The steps the page's forms answer, in its order. */
async function answeredSteps(page: Page): Promise<string[]> {
  return page
    .locator('main form input[name="type"]')
    .evaluateAll((inputs) =>
      inputs.map((input) => (input as HTMLInputElement).value)
    );
}

test.describe('the password reset and the forced update', () => {
  test.skip(
    [
      RESET,
      PASSWORD_PAGE,
      PASSWORD_RESET_OFFERED,
      UPDATE_ADMIN,
      UPDATE_REPORT,
    ].includes(undefined),
    'the ceremony app is not among the apps checked'
  );
  const reset = RESET as NonNullable<typeof RESET>;

  test('take a known and an unknown address to the same code page, with the same text', async ({
    page,
  }) => {
    const policy = await watchPolicy(page);
    const pages: string[] = [];
    for (const address of ['alice@example.com', 'nobody@example.com']) {
      await page.goto(reset.url, { waitUntil: 'networkidle' });
      await page.getByLabel('Email address').fill(address);
      await page.getByRole('button', { name: 'Continue' }).click();
      await expect(page.getByText(`Sent to ${address}`)).toBeVisible();
      await expect(
        page.getByText(
          'If an account uses this email address, we sent a code to it.'
        )
      ).toBeVisible();
      pages.push(await codePageMarkup(page));
    }
    expect(
      pages[1],
      'the code page is the same for a known and an unknown address'
    ).toBe(pages[0]);
    const violations = await policy.read();
    expect(violations, describeViolations(violations)).toEqual([]);
  });

  test('ask a passkey account for its passkey or a recovery code, never an email code', async ({
    page,
  }) => {
    const policy = await watchPolicy(page);
    await resetAs(page, reset.url, 'passkey@example.com');
    await expect(page.getByRole('heading', { level: 1 })).toHaveText(
      'Use your passkey'
    );
    await expect(page.getByText('Confirm it’s you to go on.')).toBeVisible();
    // The passkey (#652) and a recovery code; no form answers an email code.
    expect(await answeredSteps(page)).toEqual([
      'urn:qauth:ia:webauthn_get:v1-rc.0',
      'urn:qauth:ia:recovery_code:v1-rc.0',
    ]);
    await expect(
      page.getByRole('button', { name: 'Use a passkey' })
    ).toBeVisible();
    await expect(page.locator('main')).not.toContainText('email');
    await page.getByText('Use a recovery code', { exact: true }).click();
    await page.getByLabel('Recovery code').fill('m6ze-t4bh-q2vr-y5ka');
    await page.getByRole('button', { name: 'Use this code' }).click();
    await expect(page.getByRole('heading', { level: 1 })).toHaveText(
      'Set a new password'
    );
    await expect(
      page.getByText(
        'When you save it, you are signed out on your other devices and browsers'
      )
    ).toBeVisible();
    await expect(page.getByText('For alice@example.com')).toBeVisible();
    const violations = await policy.read();
    expect(violations, describeViolations(violations)).toEqual([]);
  });

  test('ask a TOTP account for its code without JavaScript, then hold the new password to the rules and the breach list', async ({
    browser,
  }) => {
    const context = await browser.newContext({ javaScriptEnabled: false });
    try {
      const page = await context.newPage();
      await resetAs(page, reset.url, 'totp@example.com');
      await expect(page.getByRole('heading', { level: 1 })).toHaveText(
        'Enter the code from your authenticator app'
      );
      expect(await answeredSteps(page)).toEqual([
        'urn:qauth:ia:totp:v1-rc.0',
        'urn:qauth:ia:recovery_code:v1-rc.0',
      ]);
      const totp = page.getByLabel('Code', { exact: true });
      await totp.fill('000000');
      await page.getByRole('button', { name: 'Verify' }).click();
      await expect(
        page
          .getByRole('alert')
          .filter({ hasText: 'Check your authenticator app' })
      ).toBeVisible();
      await expect(totp).toHaveAttribute('aria-invalid', 'true');
      await totp.fill('135790');
      await page.getByRole('button', { name: 'Verify' }).click();
      await expect(page.getByRole('heading', { level: 1 })).toHaveText(
        'Set a new password'
      );
      const field = page.getByLabel('New password', { exact: true });
      for (const [password, reason] of [
        ['too short', 'It is shorter than 15 characters.'],
        ['password1234567890', 'or it appeared in a data breach.'],
      ] as const) {
        await field.fill(password);
        await page.getByRole('button', { name: 'Save password' }).click();
        await expect(page.getByRole('heading', { level: 1 })).toHaveText(
          'Set a new password'
        );
        await expect(
          page.getByRole('alert').filter({ hasText: reason })
        ).toBeVisible();
      }
      await field.fill('a new horse battery staple');
      await page.getByRole('button', { name: 'Save password' }).click();
      await expect(page.getByRole('heading', { level: 1 })).toHaveText(
        'Signed in to the example client'
      );
    } finally {
      await context.close();
    }
  });

  test('offer "Forgot password?" beside the password only while the read offers the reset', async ({
    page,
  }) => {
    const policy = await watchPolicy(page);
    const forgot = page.getByRole('button', { name: 'Forgot password?' });
    await page.goto((PASSWORD_PAGE as NonNullable<typeof PASSWORD_PAGE>).url);
    await expect(page.getByRole('heading', { level: 1 })).toHaveText(
      'Enter your password'
    );
    await expect(forgot).toHaveCount(0);
    const offered = PASSWORD_RESET_OFFERED as NonNullable<
      typeof PASSWORD_RESET_OFFERED
    >;
    await page.goto(offered.url, { waitUntil: 'networkidle' });
    await forgot.click();
    // The sign-in holds the address, so the code goes to it straight away.
    await expect(page.getByRole('heading', { level: 1 })).toHaveText(
      'Check your email'
    );
    await expect(page.getByText('Sent to alice@example.com')).toBeVisible();
    const violations = await policy.read();
    expect(violations, describeViolations(violations)).toEqual([]);
  });

  test('make a listed password’s update before the sign-in goes on, with no way past it', async ({
    page,
  }) => {
    const policy = await watchPolicy(page);
    await page.goto((PASSWORD_PAGE as NonNullable<typeof PASSWORD_PAGE>).url, {
      waitUntil: 'networkidle',
    });
    await page
      .getByLabel('Password', { exact: true })
      .fill('listed horse battery staple');
    await page.getByRole('button', { name: 'Sign in', exact: true }).click();
    await expect(page.getByRole('heading', { level: 1 })).toHaveText(
      'Check your email'
    );
    await page.getByLabel('Code', { exact: true }).fill('24681357');
    await page.getByRole('button', { name: 'Verify' }).click();
    await expect(page.getByRole('heading', { level: 1 })).toHaveText(
      'Update your password'
    );
    await expect(
      page.getByText(
        'The password you signed in with appeared in a data breach, so others may know it.'
      )
    ).toBeVisible();
    // The new password and the sign-out are the page's only actions: nothing skips the update.
    expect(await answeredSteps(page)).toEqual([
      'urn:qauth:ia:identifier:v1-rc.0',
      'urn:qauth:ia:new_password:v1-rc.0',
    ]);
    await expect(page.locator('main button:visible')).toHaveText([
      'Not you? Sign out',
      'Save password',
    ]);
    await expect(page.locator('main a')).toHaveCount(0);
    const field = page.getByLabel('New password', { exact: true });
    await field.fill('password1234567890');
    await page.getByRole('button', { name: 'Save password' }).click();
    await expect(
      page
        .getByRole('alert')
        .filter({ hasText: 'It is the password you have now, a common one' })
    ).toBeVisible();
    await expect(page.getByRole('heading', { level: 1 })).toHaveText(
      'Update your password'
    );
    const violations = await policy.read();
    expect(violations, describeViolations(violations)).toEqual([]);
    await field.fill('a new horse battery staple');
    await page.getByRole('button', { name: 'Save password' }).click();
    await expect(page.getByRole('heading', { level: 1 })).toHaveText(
      'Signed in to the example client'
    );
  });

  test('say why an admin or the person’s own report asks for the update', async ({
    page,
  }) => {
    for (const [target, cause] of [
      [UPDATE_ADMIN, 'An administrator asked you to change your password.'],
      [
        UPDATE_REPORT,
        'You reported a sign-in that was not you, so your password must change.',
      ],
    ] as const) {
      await page.goto((target as NonNullable<typeof target>).url);
      await expect(page.getByRole('heading', { level: 1 })).toHaveText(
        'Update your password'
      );
      await expect(page.getByText(cause)).toBeVisible();
      await expect(page.locator('main')).not.toContainText('data breach');
    }
  });
});

// #652: the passkey screens, with JavaScript on and off, under the same enforced policy. A
// passkey's RP ID is never an IP address, so the stub's passkeys are for `localhost`, and the
// tests that run a ceremony open the front by that name: Chromium's virtual authenticator (the
// DevTools protocol's WebAuthn domain) stands in for the person's device, with user verification.
// The stub reads the response the browser made: its challenge, its origin, the RP ID and the
// flags; a right passkey signs in, a created one leads to a new set of recovery codes, and the
// new passkey a recovery code binds to the page that asks for it.
const PASSKEY_FIRST = TARGETS.find(
  (target) => target.id === 'ceremony-app/passkey'
);
const PASSKEY_ACCOUNT = TARGETS.find(
  (target) => target.id === 'ceremony-app/passkey/account'
);
const ENROL = TARGETS.find(
  (target) => target.id === 'ceremony-app/passkey-enrol'
);
const ENROL_REQUIRED = TARGETS.find(
  (target) => target.id === 'ceremony-app/passkey-enrol/required'
);
const PASSKEY_SIGN_UP = TARGETS.find(
  (target) => target.id === 'ceremony-app/sign-up/passkey-first'
);

/** `url` on the front by the name `localhost`, the stub's RP ID. */
const byName = (url: string) => url.replace('//127.0.0.1:', '//localhost:');

/** A virtual authenticator on `page`: a platform one that verifies the user, with no prompt. */
async function authenticator(
  page: Page
): Promise<{ cdp: CDPSession; id: string }> {
  const cdp = await page.context().newCDPSession(page);
  await cdp.send('WebAuthn.enable', { enableUI: false });
  const { authenticatorId } = await cdp.send(
    'WebAuthn.addVirtualAuthenticator',
    {
      options: {
        protocol: 'ctap2',
        transport: 'internal',
        hasResidentKey: true,
        hasUserVerification: true,
        isUserVerified: true,
        automaticPresenceSimulation: true,
      },
    }
  );
  return { cdp, id: authenticatorId };
}

/** Puts a discoverable passkey of the realm (`localhost`) on the authenticator, as one made before. */
async function holdPasskey({
  cdp,
  id,
}: {
  cdp: CDPSession;
  id: string;
}): Promise<void> {
  const { privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  await cdp.send('WebAuthn.addCredential', {
    authenticatorId: id,
    credential: {
      credentialId: randomBytes(16).toString('base64'),
      isResidentCredential: true,
      rpId: 'localhost',
      privateKey: privateKey
        .export({ format: 'der', type: 'pkcs8' })
        .toString('base64'),
      userHandle: Buffer.from('stub-passkey-user-handle-of-32b-').toString(
        'base64'
      ),
      signCount: 0,
    },
  });
}

/** The answers the page posts, as JSON bodies, from now on. */
function answersOf(page: Page): Record<string, unknown>[] {
  const answers: Record<string, unknown>[] = [];
  page.on('request', (request) => {
    if (request.method() === 'POST' && request.url().endsWith('/answer')) {
      const body = request.postData() ?? '';
      try {
        answers.push(JSON.parse(body) as Record<string, unknown>);
      } catch {
        answers.push(Object.fromEntries(new URLSearchParams(body)));
      }
    }
  });
  return answers;
}

const SIGNED_IN = 'Signed in to the example client';

test.describe('the passkey screens', () => {
  test.skip(
    [
      PASSKEY_FIRST,
      PASSKEY_ACCOUNT,
      ENROL,
      ENROL_REQUIRED,
      PASSKEY_SIGN_UP,
    ].includes(undefined),
    'the ceremony app is not among the apps checked'
  );
  const first = PASSKEY_FIRST as NonNullable<typeof PASSKEY_FIRST>;
  const account = PASSKEY_ACCOUNT as NonNullable<typeof PASSKEY_ACCOUNT>;
  const enrol = ENROL as NonNullable<typeof ENROL>;
  const required = ENROL_REQUIRED as NonNullable<typeof ENROL_REQUIRED>;
  const signUp = PASSKEY_SIGN_UP as NonNullable<typeof PASSKEY_SIGN_UP>;

  test('sign in with a passkey from the address field’s autofill on the passkey-first page', async ({
    page,
  }) => {
    // The page asks for the realm's passkeys for the address field's autofill (conditional
    // mediation) as it loads; the virtual authenticator picks its one passkey there, as a person
    // would in the field's list, with no button pressed.
    const policy = await watchPolicy(page);
    await holdPasskey(await authenticator(page));
    const answers = answersOf(page);
    await page.goto(byName(first.url));
    await expect(page.getByRole('heading', { level: 1 })).toHaveText(SIGNED_IN);
    expect(answers.map((answer) => answer['type'])).toEqual([
      'urn:qauth:ia:webauthn_get:v1-rc.0',
    ]);
    const violations = await policy.read();
    expect(violations, describeViolations(violations)).toEqual([]);
  });

  test('sign in with "Use a passkey" after the password of a passkey-bound account', async ({
    page,
  }) => {
    const policy = await watchPolicy(page);
    await holdPasskey(await authenticator(page));
    const answers = answersOf(page);
    await page.goto(byName(account.url), { waitUntil: 'networkidle' });
    await expect(page.getByRole('heading', { level: 1 })).toHaveText(
      'Use your passkey'
    );
    await expect(
      page.getByText('Signing in as alice@example.com')
    ).toBeVisible();
    await page.getByRole('button', { name: 'Use a passkey' }).click();
    await expect(page.getByRole('heading', { level: 1 })).toHaveText(SIGNED_IN);
    expect(answers.map((answer) => answer['type'])).toEqual([
      'urn:qauth:ia:webauthn_get:v1-rc.0',
    ]);
    const response = JSON.parse(String(answers[0]?.['webauthn_response'])) as {
      type: string;
      response: Record<string, string>;
    };
    expect(response.type).toBe('public-key');
    expect(Object.keys(response.response).sort()).toEqual([
      'authenticatorData',
      'clientDataJSON',
      'signature',
      'userHandle',
    ]);
    const violations = await policy.read();
    expect(violations, describeViolations(violations)).toEqual([]);
  });

  test('come back to the other ways when the prompt is cancelled', async ({
    page,
  }) => {
    // The person closes the browser's prompt: every request is refused as not allowed.
    await page.addInitScript(() => {
      navigator.credentials.get = () =>
        Promise.reject(
          new DOMException('The operation was cancelled.', 'NotAllowedError')
        );
    });
    const policy = await watchPolicy(page);
    await page.goto(account.url, { waitUntil: 'networkidle' });
    await expect(page.getByRole('heading', { level: 1 })).toHaveText(
      'Use your passkey'
    );
    await page.getByRole('button', { name: 'Use a passkey' }).click();
    const cancelled = page.locator('[data-passkey-state="cancelled"]');
    await expect(cancelled).toBeVisible();
    await expect(cancelled).toContainText('The passkey request was cancelled');
    await expect(cancelled).toContainText('Try again, or try another way.');
    await expect(
      page.getByRole('button', { name: 'Use a passkey' })
    ).toBeEnabled();
    // The other ways are there: a recovery code, and the account switch, which goes on.
    await page.getByText('Use a recovery code', { exact: true }).click();
    await expect(page.getByLabel('Recovery code')).toBeVisible();
    await page.getByRole('button', { name: 'Not you? Sign out' }).click();
    await expect(page.getByRole('heading', { level: 1 })).toHaveText('Sign in');
    const violations = await policy.read();
    expect(violations, describeViolations(violations)).toEqual([]);
  });

  test('show the other ways in place of the passkey without JavaScript', async ({
    browser,
  }) => {
    const context = await browser.newContext({ javaScriptEnabled: false });
    try {
      const page = await context.newPage();
      await page.goto(first.url);
      await expect(page.getByRole('heading', { level: 1 })).toHaveText(
        'Sign in'
      );
      await expect(
        page.getByRole('button', { name: 'Use a passkey' })
      ).toBeHidden();
      await page.getByLabel('Email address').fill('alice@example.com');
      await page.getByRole('button', { name: 'Continue' }).click();
      await expect(page.getByRole('heading', { level: 1 })).toHaveText(
        'Enter your password'
      );
      await page.goto(account.url);
      await expect(
        page.getByRole('button', { name: 'Use a passkey' })
      ).toBeHidden();
      await expect(
        page.getByText('Passkeys are not available here')
      ).toBeVisible();
      await page.getByText('Use a recovery code', { exact: true }).click();
      await expect(page.getByLabel('Recovery code')).toBeVisible();
    } finally {
      await context.close();
    }
  });

  test('let an offered passkey be skipped with "Not now"', async ({ page }) => {
    const policy = await watchPolicy(page);
    await page.goto(enrol.url, { waitUntil: 'networkidle' });
    await expect(page.getByRole('heading', { level: 1 })).toHaveText(
      'Sign in faster next time'
    );
    await page.getByRole('button', { name: 'Not now' }).click();
    await expect(page.getByRole('heading', { level: 1 })).toHaveText(SIGNED_IN);
    const violations = await policy.read();
    expect(violations, describeViolations(violations)).toEqual([]);
  });

  test('add an offered passkey with its name, then save the first recovery codes', async ({
    page,
  }) => {
    const policy = await watchPolicy(page);
    await authenticator(page);
    const answers = answersOf(page);
    await page.goto(byName(enrol.url), { waitUntil: 'networkidle' });
    await page.getByLabel('Passkey name (optional)').fill('  Work laptop ');
    await page.getByRole('button', { name: 'Add a passkey' }).click();
    await expect(page.getByRole('heading', { level: 1 })).toHaveText(
      'Save your recovery codes'
    );
    expect(answers).toHaveLength(1);
    expect(answers[0]?.['nickname']).toBe('Work laptop');
    const response = JSON.parse(String(answers[0]?.['webauthn_response'])) as {
      response: Record<string, unknown>;
    };
    expect(response.response['attestationObject']).toEqual(expect.any(String));
    const violations = await policy.read();
    expect(violations, describeViolations(violations)).toEqual([]);
  });

  test('never skip a required passkey: create it, then sign in with it', async ({
    page,
  }) => {
    const policy = await watchPolicy(page);
    await authenticator(page);
    await page.goto(byName(required.url), { waitUntil: 'networkidle' });
    await expect(page.getByRole('heading', { level: 1 })).toHaveText(
      'Create a new passkey'
    );
    await expect(page.getByRole('button', { name: 'Not now' })).toHaveCount(0);
    await expect(page.locator('main button:visible')).toHaveText([
      'Add a passkey',
      'Cancel sign-in',
    ]);
    await page.getByRole('button', { name: 'Add a passkey' }).click();
    // The new passkey is on the authenticator: the sign-in completes with it alone.
    await expect(page.getByRole('heading', { level: 1 })).toHaveText(
      'Use your passkey'
    );
    await expect(page.locator('main button:visible')).toHaveText([
      'Use a passkey',
      'Cancel sign-in',
    ]);
    await page.getByRole('button', { name: 'Use a passkey' }).click();
    await expect(page.getByRole('heading', { level: 1 })).toHaveText(SIGNED_IN);
    const violations = await policy.read();
    expect(violations, describeViolations(violations)).toEqual([]);
  });

  test('end a required passkey only with "Cancel sign-in", which denies the client', async ({
    page,
  }) => {
    await page.goto(required.url, { waitUntil: 'networkidle' });
    await page.getByRole('button', { name: 'Cancel sign-in' }).click();
    await expect(page.getByRole('heading', { level: 1 })).toHaveText(
      'The example client was denied access'
    );
  });

  test('create an account with a passkey alone, ending on its recovery codes', async ({
    page,
  }) => {
    const policy = await watchPolicy(page);
    await authenticator(page);
    const answers = answersOf(page);
    await page.goto(byName(signUp.url), { waitUntil: 'networkidle' });
    await expect(page.getByRole('heading', { level: 1 })).toHaveText(
      'Create your account'
    );
    await page
      .getByRole('button', { name: 'Create account with a passkey' })
      .click();
    await expect(page.getByRole('heading', { level: 1 })).toHaveText(
      'Save your recovery codes'
    );
    expect(answers.map((answer) => answer['type'])).toEqual([
      'urn:qauth:ia:webauthn_create:v1-rc.0',
    ]);
    // No address and no name: the account is its passkey.
    expect(answers[0]).not.toHaveProperty('nickname');
    expect(answers[0]).not.toHaveProperty('login_hint');
    const violations = await policy.read();
    expect(violations, describeViolations(violations)).toEqual([]);
  });
});

// #620: the wallet screens, with JavaScript on, under the same enforced policy. The stub's wallet
// never answers on `WALLET_HERE_ID` and has answered on the page the scan leads to, so the first
// shows what a wait looks like and the second goes on by itself. No page leaves the realm origin
// but by the wallet's own link and the client's.
/** The address of a page a test cannot go on without. */
function urlOf(target: { url: string } | undefined): string {
  if (target === undefined)
    throw new Error('the page is not among the targets');
  return target.url;
}

const WITH_WALLET = TARGETS.find(
  (target) => target.id === 'ceremony-app/start/wallet'
);
const WALLET_HERE = TARGETS.find(
  (target) => target.id === 'ceremony-app/wallet-wait/this-device'
);
const WALLET_SCAN = TARGETS.find(
  (target) => target.id === 'ceremony-app/wallet-wait'
);
const WALLET_DONE = TARGETS.find(
  (target) => target.id === 'ceremony-app/wallet-result/signed-in'
);

test.describe('the wallet screens', () => {
  test.skip(
    WITH_WALLET === undefined,
    'the ceremony app is not among the apps checked'
  );

  test('sign in with a wallet on another device: the page goes on once it answered', async ({
    page,
  }) => {
    const policy = await watchPolicy(page);
    const asked: string[] = [];
    page.on('request', (request) =>
      asked.push(new URL(request.url()).pathname)
    );
    await page.goto(urlOf(WITH_WALLET), { waitUntil: 'networkidle' });
    await page
      .getByRole('button', { name: 'Sign in with your wallet' })
      .click();
    await page.getByLabel('Email or username').fill('alice@example.com');
    await page
      .getByRole('button', { name: 'Scan with a wallet on another device' })
      .click();
    await expect(page.getByRole('heading', { level: 1 })).toHaveText(
      'Present a credential'
    );
    const violations = await policy.read();
    expect(violations, describeViolations(violations)).toEqual([]);
    // Nothing is pressed: the script asks how it stands, and answers.
    await expect(page.getByRole('heading', { level: 1 })).toHaveText(
      'Signed in to the example client'
    );
    // The status is read through the Interaction API alone.
    const status = asked.filter((path) => /status/.test(path));
    expect(status.length).toBeGreaterThan(0);
    for (const path of status) {
      expect(path).toMatch(
        /^\/interaction\/v1-rc\.0\/[\w-]{43}\/wallet-status$/
      );
    }
  });

  test('draw the QR code, and keep waiting while the wallet has not answered', async ({
    page,
  }) => {
    await page.goto(urlOf(WALLET_SCAN), { waitUntil: 'networkidle' });
    const code = page.getByRole('img', { name: 'QR code of a wallet request' });
    await expect(code).toBeVisible();
    expect(
      await code.evaluate((image: HTMLImageElement) => image.naturalWidth)
    ).toBeGreaterThan(0);
    await expect(
      page.getByRole('status').filter({ hasText: 'Waiting for your wallet' })
    ).toBeVisible();
    // The script checks by itself, so the button that does it by hand is gone.
    await expect(
      page.getByRole('button', {
        name: 'Check whether your wallet has responded',
      })
    ).toBeHidden();
    await page.waitForResponse((response) =>
      response.url().endsWith('/wallet-status')
    );
    await expect(page).toHaveURL(urlOf(WALLET_SCAN));
  });

  test('give the link its address from the personal read, and keep it out of the page the server sent', async ({
    page,
  }) => {
    const response = await page.goto(urlOf(WALLET_HERE), {
      waitUntil: 'networkidle',
    });
    expect(await response?.text()).not.toContain('openid4vp');
    const link = page.getByRole('link', { name: 'Open my wallet' });
    await expect(link).toBeVisible();
    expect(await link.getAttribute('href')).toMatch(
      /^openid4vp:\/\/\?client_id=/
    );
    await expect(page.locator('[data-wallet-no-link]')).toBeHidden();
  });

  test('press nothing by itself in a browser that did not start the sign-in', async ({
    page,
  }) => {
    // The stub refuses this page's personal read, as the auth server does without the flow cookie.
    await page.goto(urlOf(WALLET_DONE), { waitUntil: 'networkidle' });
    await expect(page.getByRole('heading', { level: 1 })).toHaveText(
      'You’re signed in'
    );
    await expect(page).toHaveURL(urlOf(WALLET_DONE));
    await expect(page.getByRole('button', { name: 'Continue' })).toBeVisible();
  });
});

// #658: the account chooser, with JavaScript on, under the same enforced policy. The stub lists
// `alice@example.com`, the account this browser used last, and `alice@work.example`; an account
// it lists goes to the client, and a sign-out leads to the chooser with the account left.
const CHOOSER = TARGETS.find(
  (target) => target.id === 'ceremony-app/select-account'
);
const CHOOSER_ENDED = TARGETS.find(
  (target) => target.id === 'ceremony-app/select-account/ended'
);
/** A chooser whose accounts were all signed out since: its page moves on, so no check opens it. */
const CHOOSER_EMPTY =
  '/ui/interaction/c2VsZWN0LWFjY291bnQtZW1wdHktaW50ZXJhY3Rpb24';
const SELECT_ACCOUNT = 'urn:qauth:ia:select_account:v1-rc.0';

test.describe('the account chooser', () => {
  test.skip(
    CHOOSER === undefined,
    'the ceremony app is not among the apps checked'
  );

  const accounts = (page: Page) =>
    page
      .getByRole('list', { name: 'Accounts signed in on this browser' })
      .getByRole('listitem');

  test('list both accounts, and go on with one by keyboard alone, with no password', async ({
    page,
  }) => {
    const policy = await watchPolicy(page);
    const answers = answersOf(page);
    const response = await page.goto(urlOf(CHOOSER), {
      waitUntil: 'networkidle',
    });
    // The app's server knows nobody: the names are the browser's own read's.
    expect(await response?.text()).not.toContain('alice@');
    await expect(accounts(page)).toHaveCount(2);
    await expect(accounts(page).nth(0)).toContainText('alice@example.com');
    await expect(accounts(page).nth(0)).toContainText(
      'Signed in, last used on this browser'
    );
    await expect(accounts(page).nth(1)).toContainText('alice@work.example');
    const violations = await policy.read();
    expect(violations, describeViolations(violations)).toEqual([]);

    const work = page.getByRole('button', {
      name: 'alice@work.example Signed in',
      exact: true,
    });
    for (let presses = 0; presses < 20; presses += 1) {
      if (await work.evaluate((button) => button === document.activeElement))
        break;
      await page.keyboard.press('Tab');
    }
    await expect(work).toBeFocused();
    await page.keyboard.press('Enter');
    await expect(page.getByRole('heading', { level: 1 })).toHaveText(SIGNED_IN);
    // The one answer names the account by its reference: no password was asked for.
    expect(answers).toHaveLength(1);
    expect(answers[0]).toMatchObject({ type: SELECT_ACCOUNT });
    expect(answers[0]?.['account']).toMatch(/^[\w-]{43}$/);
    expect(answers[0]).not.toHaveProperty('decision');
  });

  test('sign out of one account: its row goes, and the other stays', async ({
    page,
  }) => {
    const answers = answersOf(page);
    await page.goto(urlOf(CHOOSER), { waitUntil: 'networkidle' });
    await page
      .getByRole('button', {
        name: 'Sign out of this account alice@work.example',
        exact: true,
      })
      .click();
    await expect(accounts(page)).toHaveCount(1);
    await expect(accounts(page)).toContainText('alice@example.com');
    await expect(page.getByRole('heading', { level: 1 })).toHaveText(
      'Choose an account'
    );
    expect(answers).toEqual([
      expect.objectContaining({ type: SELECT_ACCOUNT, decision: 'sign_out' }),
    ]);
  });

  test('reach the sign-in with "Use another account"', async ({ page }) => {
    await page.goto(urlOf(CHOOSER), { waitUntil: 'networkidle' });
    await page.getByRole('button', { name: 'Use another account' }).click();
    await expect(page.getByRole('heading', { level: 1 })).toHaveText('Sign in');
    await expect(page.getByLabel('Email address')).toBeVisible();
  });

  test('say why nobody is listed without JavaScript', async ({
    page,
    request,
  }) => {
    // Read from the markup parsed with scripting off, as the bot challenge's warning above is.
    const html = await (await request.get(urlOf(CHOOSER))).text();
    const line = await page.evaluate(
      (markup) =>
        new DOMParser()
          .parseFromString(markup, 'text/html')
          .querySelector('noscript p')?.textContent ?? null,
      html
    );
    expect(line).toBe(
      'The accounts signed in on this browser cannot be shown, because JavaScript is off. ' +
        'Use another account to sign in.'
    );
  });

  test('move on to the sign-in by itself when no account is left', async ({
    page,
  }) => {
    await page.goto(new URL(CHOOSER_EMPTY, urlOf(CHOOSER)).href);
    await expect(page.getByRole('heading', { level: 1 })).toHaveText('Sign in');
    await expect(page.getByLabel('Email address')).toBeVisible();
  });

  test('offer nothing to press once the sign-in has ended', async ({
    page,
  }) => {
    await page.goto(urlOf(CHOOSER_ENDED), { waitUntil: 'networkidle' });
    await expect(page.getByRole('alert')).toContainText(
      'This sign-in has ended'
    );
    await expect(
      page.getByRole('button', { name: 'Use another account' })
    ).toBeHidden();
    await expect(page).toHaveURL(urlOf(CHOOSER_ENDED));
  });

  test('send the flow cookie with the list request alone, never to the app’s server', async ({
    page,
    context,
  }) => {
    // By name: a browser keeps a `Secure` cookie of http://localhost, as the realm's is on https.
    const url = urlOf(CHOOSER).replace('127.0.0.1', 'localhost');
    await page.goto(new URL('/', url).href);
    await page.evaluate(() => {
      document.cookie = '__Host-qauth_flow=ui-checks-flow; Secure; Path=/';
    });
    expect((await context.cookies(url)).map((cookie) => cookie.name)).toEqual([
      '__Host-qauth_flow',
    ]);
    const listed = page.waitForRequest((request) =>
      request.url().endsWith('/personal')
    );
    // The app answers 400 to a request that brings it a QAuth cookie (its README, "Request
    // rules"): the page is there, so the front took the cookie off, as the reference proxy does.
    const response = await page.goto(url, { waitUntil: 'networkidle' });
    expect(response?.status()).toBe(200);
    expect((await (await listed).allHeaders())['cookie']).toContain(
      '__Host-qauth_flow=ui-checks-flow'
    );
    await expect(accounts(page)).toHaveCount(2);
  });
});

// #661: the device code's entry and confirmation, with JavaScript on, under the same enforced
// policy. The stub knows one code, `WDJB-MJHT`, read as the auth server reads it; it answers a
// wrong, an expired and a used one alike, and throttles `ZZZZ-ZZZZ` for 15 minutes. `/device` is
// the verification URI, which leads to the code entry, and with a `user_code` to the confirmation.
const DEVICE_CODE = TARGETS.find(
  (target) => target.id === 'ceremony-app/device-code'
);
const DEVICE_CONFIRM = TARGETS.find(
  (target) => target.id === 'ceremony-app/device-confirm'
);
const DEVICE_UNKNOWN = TARGETS.find(
  (target) => target.id === 'ceremony-app/device-confirm/unknown'
);
const DEVICE_FAILED = TARGETS.find(
  (target) => target.id === 'ceremony-app/device-confirm/failed'
);

test.describe('the device code screens', () => {
  test.skip(
    [DEVICE_CODE, DEVICE_CONFIRM, DEVICE_UNKNOWN, DEVICE_FAILED].includes(
      undefined
    ),
    'the ceremony app is not among the apps checked'
  );
  const code = DEVICE_CODE as NonNullable<typeof DEVICE_CODE>;
  const confirm = DEVICE_CONFIRM as NonNullable<typeof DEVICE_CONFIRM>;
  const unknown = DEVICE_UNKNOWN as NonNullable<typeof DEVICE_UNKNOWN>;
  const failed = DEVICE_FAILED as NonNullable<typeof DEVICE_FAILED>;

  const CONFIRM_STEP = 'urn:qauth:ia:device_confirm:v1-rc.0';
  const ASK = 'Is this your device?';
  const WARNING =
    'Only continue if you started this on a device in front of you. Nobody else should have given you this code.';
  const field = (page: Page) => page.getByLabel('Code', { exact: true });
  const press = (page: Page, name: string) =>
    page.getByRole('button', { name, exact: true });
  const heading = (page: Page) => page.getByRole('heading', { level: 1 });

  /** Every URL `page` shows from now on. */
  function shownBy(page: Page): string[] {
    const urls: string[] = [];
    page.on('framenavigated', (frame) => {
      if (frame === page.mainFrame()) urls.push(frame.url());
    });
    return urls;
  }

  for (const typed of [
    'WDJB-MJHT',
    'WDJBMJHT',
    'wdjb-mjht',
    'wdjbmjht',
    'Wdjb mJht',
  ]) {
    test(`take the code typed as "${typed}", with and without JavaScript`, async ({
      page,
      browser,
    }) => {
      await page.goto(code.url, { waitUntil: 'networkidle' });
      await field(page).pressSequentially(typed);
      // In two groups of capitals, as the device shows it.
      await expect(field(page)).toHaveValue('WDJB-MJHT');
      await press(page, 'Continue').click();
      await expect(heading(page)).toHaveText(ASK);
      await expect(page).toHaveURL(confirm.url);

      const context = await browser.newContext({ javaScriptEnabled: false });
      try {
        const plain = await context.newPage();
        await plain.goto(code.url);
        await field(plain).pressSequentially(typed);
        await expect(field(plain)).toHaveValue(typed);
        await press(plain, 'Continue').click();
        await expect(heading(plain)).toHaveText(ASK);
        await expect(plain).toHaveURL(confirm.url);
      } finally {
        await context.close();
      }
    });
  }

  test('say the same of a wrong, an expired and a used code', async ({
    page,
  }) => {
    const policy = await watchPolicy(page);
    const pages: string[] = [];
    for (const typed of ['BCDF-GHJK', 'KLMN-PQRS', 'TVWX-ZBCD']) {
      await page.goto(code.url, { waitUntil: 'networkidle' });
      await field(page).fill(typed);
      await press(page, 'Continue').click();
      await expect(page.getByRole('alert')).toContainText(
        'This code does not work. It may be mistyped, expired or used already.'
      );
      await expect(field(page)).toHaveAttribute('aria-invalid', 'true');
      pages.push(`${page.url()} ${await page.locator('main').innerText()}`);
    }
    expect(new Set(pages).size, 'the three pages are one').toBe(1);
    const violations = await policy.read();
    expect(violations, describeViolations(violations)).toEqual([]);
  });

  test('show the wait of a throttled code, and keep what was typed', async ({
    page,
  }) => {
    await page.goto(code.url, { waitUntil: 'networkidle' });
    await field(page).fill('zzzz-zzzz');
    await press(page, 'Continue').click();
    const alert = page.locator('[data-answer-alert="429"]');
    await expect(alert).toBeVisible();
    await expect(alert).toContainText('You can try again in 15 minutes.');
    await expect(field(page)).toHaveValue('ZZZZ-ZZZZ');
    await expect(page).toHaveURL(code.url);
  });

  test('refuse what is no code in the field itself, before it is sent', async ({
    page,
  }) => {
    const answers = answersOf(page);
    await page.goto(code.url, { waitUntil: 'networkidle' });
    // Too few letters too, whether or not the script rewrote them: neither counts as an attempt.
    for (const typed of ['WDJ8-MJHT', 'WDJB', 'wdjb', 'wdjbmjh']) {
      await field(page).fill('');
      await field(page).pressSequentially(typed);
      await press(page, 'Continue').click();
      expect(
        await field(page).evaluate(
          (input) => (input as HTMLInputElement).validity.valid
        ),
        typed
      ).toBe(false);
      await expect(field(page)).toBeFocused();
    }
    expect(answers).toEqual([]);
  });

  test('ask after the link with the code in it too, and go on only at a press', async ({
    page,
  }) => {
    const policy = await watchPolicy(page);
    const answers = answersOf(page);
    const shown = shownBy(page);
    const sent: string[] = [];
    page.on('request', (request) => sent.push(request.url()));
    const link = new URL('/device?user_code=WDJB-MJHT', confirm.url).href;
    const response = await page.goto(link, { waitUntil: 'networkidle' });
    await expect(page).toHaveURL(confirm.url);
    await expect(heading(page)).toHaveText(ASK);
    await expect(
      page.getByRole('note').filter({ hasText: WARNING })
    ).toBeVisible();
    await expect(page.locator('[data-user-code]')).toHaveText('WDJB-MJHT');

    // The requesting device, which the page's server never knew.
    const html = (await response?.text()) ?? '';
    for (const known of ['Bavaria', 'Example Broadband', 'ExampleTV/4.2']) {
      expect(html).not.toContain(known);
    }
    const details = page.locator('[data-device-details]');
    await expect(details).toContainText('Bavaria, Germany');
    await expect(details).toContainText('Example Broadband, AS64500');
    await expect(details).toContainText('ExampleTV/4.2 (Linux; Android 14)');
    await expect(page.getByText('Started 2 minutes ago.')).toBeVisible();
    await expect(page.locator('[data-client-lead]')).toHaveText(
      'tv.example.com'
    );
    // Drawn and at rest: nothing was answered for the person.
    await expect(press(page, 'Continue')).toBeEnabled();
    expect(answers).toEqual([]);
    await expect(page).toHaveURL(confirm.url);

    // By keyboard alone: to the consent, which follows always, and through it.
    for (const [name, next] of [
      ['Continue', 'Allow access to your account?'],
      ['Allow', 'Return to your device'],
    ] as const) {
      for (let presses = 0; presses < 30; presses += 1) {
        if (
          await press(page, name).evaluate(
            (button) => button === document.activeElement
          )
        )
          break;
        await page.keyboard.press('Tab');
      }
      await expect(press(page, name)).toBeFocused();
      // Allow waits until the page has been in front of the person for a second.
      await expect(press(page, name)).toBeEnabled();
      await page.keyboard.press('Enter');
      await expect(heading(page)).toHaveText(next);
      await page.waitForLoadState('networkidle');
    }
    expect(
      answers.map((answer) => [answer['type'], answer['decision']])
    ).toEqual([
      [CONFIRM_STEP, 'confirm'],
      ['urn:qauth:ia:consent:v1-rc.0', 'allow'],
    ]);
    // No screen has the code in its URL, and nothing but the link itself was asked for with it.
    expect(shown).toHaveLength(3);
    for (const url of shown) expect(url).not.toMatch(/wdjb/i);
    expect(sent.filter((url) => /wdjb/i.test(url))).toEqual([link]);
    const violations = await policy.read();
    expect(violations, describeViolations(violations)).toEqual([]);
  });

  test('ask after the link with the code in it without JavaScript too', async ({
    browser,
  }) => {
    const context = await browser.newContext({ javaScriptEnabled: false });
    try {
      const page = await context.newPage();
      const shown = shownBy(page);
      await page.goto(new URL('/device?user_code=WDJB-MJHT', confirm.url).href);
      await expect(heading(page)).toHaveText(ASK);
      await expect(page.getByText(WARNING)).toBeVisible();
      await press(page, 'Continue').click();
      await expect(heading(page)).toHaveText('Allow access to your account?');
      await press(page, 'Allow').click();
      await expect(heading(page)).toHaveText('Return to your device');
      expect(shown).toHaveLength(3);
      for (const url of shown) expect(url).not.toMatch(/wdjb/i);
    } finally {
      await context.close();
    }
  });

  test('deny, while where the request came from is still being read', async ({
    page,
  }) => {
    const answers = answersOf(page);
    await page.route('**/personal', () => undefined);
    await page.goto(confirm.url);
    await expect(
      page.getByRole('status').filter({ hasText: 'Loading' })
    ).toBeVisible();
    await expect(press(page, 'Continue')).toBeDisabled();
    await press(page, 'Deny').click();
    await expect(heading(page)).toHaveText('The request is denied');
    expect(answers.map((answer) => answer['decision'])).toEqual(['deny']);
  });

  test('say what is unknown of a request nothing is known about', async ({
    page,
  }) => {
    await page.goto(unknown.url, { waitUntil: 'networkidle' });
    const details = page.locator('[data-device-details]');
    for (const line of [
      'Location unknown',
      'Network unknown',
      'Device unknown',
    ]) {
      await expect(details.getByText(line, { exact: true })).toBeVisible();
    }
    await expect(page.locator('[data-client-lead]')).toHaveText(
      'Unverified app'
    );
    await expect(press(page, 'Continue')).toBeEnabled();
  });

  test('hold Continue back while the page could not load where the request came from', async ({
    page,
  }) => {
    await page.goto(failed.url, { waitUntil: 'networkidle' });
    await expect(page.getByRole('alert')).toContainText(
      'The location, network and device could not be loaded'
    );
    await expect(page.locator('[data-device-details]')).toBeHidden();
    await expect(
      page.getByRole('link', { name: 'See the location, network and device' })
    ).toBeHidden();
    await expect(press(page, 'Continue')).toBeDisabled();
    await expect(press(page, 'Deny')).toBeEnabled();

    // The read works again: "Try again" brings it.
    await page.route('**/personal', async (route) => {
      const { pathname } = new URL(confirm.url);
      const id = pathname.slice(pathname.lastIndexOf('/') + 1);
      await route.fulfill({
        response: await route.fetch({
          url: new URL(`/interaction/v1-rc.0/${id}/personal`, confirm.url).href,
        }),
      });
    });
    await page.getByRole('link', { name: 'Try again' }).click();
    await expect(page.locator('[data-device-details]')).toContainText(
      'Bavaria, Germany'
    );
    await expect(press(page, 'Continue')).toBeEnabled();
  });

  test('group a code an input method wrote, once it is done', async ({
    page,
  }) => {
    await page.goto(code.url, { waitUntil: 'networkidle' });
    await field(page).focus();
    const devtools = await page.context().newCDPSession(page);
    await devtools.send('Input.imeSetComposition', {
      text: 'wdjbmjht',
      selectionStart: 8,
      selectionEnd: 8,
    });
    await expect(field(page)).toHaveValue('wdjbmjht');
    await devtools.send('Input.insertText', { text: 'wdjbmjht' });
    await expect(field(page)).toHaveValue('WDJB-MJHT');
  });

  test('show where the request came from without JavaScript, as text', async ({
    browser,
  }) => {
    const context = await browser.newContext({ javaScriptEnabled: false });
    try {
      const page = await context.newPage();
      // From the verification URI the device shows.
      await page.goto(new URL('/device', code.url).href);
      await expect(page).toHaveURL(code.url);
      await field(page).fill('wdjb-mjht');
      await press(page, 'Continue').click();
      await expect(page).toHaveURL(confirm.url);
      await expect(page.getByText(WARNING)).toBeVisible();
      await expect(page.getByText('Started 2 minutes ago.')).toBeVisible();
      await expect(
        page.getByText('Check where the request came from before you continue.')
      ).toBeVisible();
      const [text] = await Promise.all([
        page.waitForResponse((response) =>
          response.url().endsWith('/device-details')
        ),
        page
          .getByRole('link', { name: 'See the location, network and device' })
          .click(),
      ]);
      expect(text.headers()['content-type']).toBe('text/plain; charset=utf-8');
      expect(text.headers()['cache-control']).toContain('no-store');
      const body = page.locator('body');
      await expect(body).toContainText(
        'Location (approximate): Bavaria, Germany'
      );
      await expect(body).toContainText('Example Broadband, AS64500');
      await expect(body).toContainText('ExampleTV/4.2 (Linux; Android 14)');
      await page.goBack();
      await expect(heading(page)).toHaveText(ASK);
      await press(page, 'Continue').click();
      await expect(heading(page)).toHaveText('Allow access to your account?');
    } finally {
      await context.close();
    }
  });
});

// The account set-up (#1388): the stub's set-up refuses a password shorter than 15 characters,
// and a saved password or passkey goes on to the sign-in's address step (`ceremony-app/start`).
const SETUP = TARGETS.find((target) => target.id === 'ceremony-app/setup');
const SETUP_REFUSED = TARGETS.find(
  (target) => target.id === 'ceremony-app/setup/refused'
);
const SETUP_PASSKEY = TARGETS.find(
  (target) => target.id === 'ceremony-app/setup/passkey-only'
);
const SIGN_IN_START = TARGETS.find(
  (target) => target.id === 'ceremony-app/start'
);

test.describe('the account set-up screen', () => {
  test.skip(
    [SETUP, SETUP_REFUSED, SETUP_PASSKEY, SIGN_IN_START].includes(undefined),
    'the ceremony app is not among the apps checked'
  );
  const setup = SETUP as NonNullable<typeof SETUP>;
  const refused = SETUP_REFUSED as NonNullable<typeof SETUP_REFUSED>;
  const passkeyOnly = SETUP_PASSKEY as NonNullable<typeof SETUP_PASSKEY>;
  const signIn = SIGN_IN_START as NonNullable<typeof SIGN_IN_START>;

  test('refuse a short password with why, then set one and go on to sign in, without JavaScript', async ({
    browser,
  }) => {
    const context = await browser.newContext({ javaScriptEnabled: false });
    try {
      const page = await context.newPage();
      await page.goto(setup.url);
      await expect(page.getByRole('heading', { level: 1 })).toHaveText(
        'Set up your account'
      );
      // No passkey without JavaScript: the page says so and points to the password.
      await expect(
        page.getByText('This browser cannot create passkeys here')
      ).toBeVisible();
      const field = page.getByLabel('New password', { exact: true });
      await expect(field).toHaveAttribute('autocomplete', 'new-password');
      await field.fill('short');
      await page.getByRole('button', { name: 'Set password' }).click();
      await expect(page).toHaveURL(refused.url);
      await expect(
        page.getByText('It is shorter than 15 characters.')
      ).toBeVisible();
      await expect(field).toHaveAttribute('aria-invalid', 'true');
      await field.fill('a long enough pass phrase');
      await page.getByRole('button', { name: 'Set password' }).click();
      await expect(page).toHaveURL(signIn.url);
    } finally {
      await context.close();
    }
  });

  test('name the account for a password manager, and set a password as JSON', async ({
    page,
  }) => {
    const policy = await watchPolicy(page);
    const answers = answersOf(page);
    await page.goto(setup.url, { waitUntil: 'networkidle' });
    await expect(page.locator('input[autocomplete="username"]')).toHaveValue(
      'alice@example.com'
    );
    await page
      .getByLabel('New password', { exact: true })
      .fill('a long enough pass phrase');
    await page.getByRole('button', { name: 'Set password' }).click();
    await expect(page).toHaveURL(signIn.url);
    expect(answers).toEqual([
      {
        type: 'urn:qauth:ia:account_setup:v1-rc.0',
        csrf: expect.any(String),
        new_password: 'a long enough pass phrase',
      },
    ]);
    const violations = await policy.read();
    expect(violations, describeViolations(violations)).toEqual([]);
  });

  test('set a passkey alone, with no exclude list in the personal data', async ({
    page,
  }) => {
    const policy = await watchPolicy(page);
    await authenticator(page);
    const answers = answersOf(page);
    await page.goto(byName(passkeyOnly.url), { waitUntil: 'networkidle' });
    await expect(page.getByLabel('New password', { exact: true })).toHaveCount(
      0
    );
    await page.getByRole('button', { name: 'Create a passkey' }).click();
    await expect(page).toHaveURL(byName(signIn.url));
    expect(answers.map((answer) => answer['type'])).toEqual([
      'urn:qauth:ia:account_setup:v1-rc.0',
    ]);
    expect(answers[0]).toHaveProperty('webauthn_response');
    expect(answers[0]).not.toHaveProperty('new_password');
    const violations = await policy.read();
    expect(violations, describeViolations(violations)).toEqual([]);
  });
});

// #622: the approval page and the admin enrolment, under the same enforced policy. The stub's
// approval is another admin's key rotation with a note, the second of two approvals, expiring five
// minutes after its read; a right passkey approves it, Decline declines it. The enrolment link's
// token is the stub's `ADMIN_ENROLMENT_TOKEN`; the start takes it to the enrolment step, where a
// new passkey enrols the account.
const APPROVAL = TARGETS.find(
  (target) => target.id === 'ceremony-app/approval'
);
const APPROVAL_OWN = TARGETS.find(
  (target) => target.id === 'ceremony-app/approval/own'
);
const ENROLMENT_LINK = TARGETS.find(
  (target) => target.id === 'ceremony-app/admin-enrolment'
);
const ENROLMENT_INCOMPLETE = TARGETS.find(
  (target) => target.id === 'ceremony-app/admin-enrolment/incomplete'
);
const APPROVAL_STEP = 'urn:qauth:ia:approval:v1-rc.0';

test.describe('the approval page', () => {
  test.skip(
    [APPROVAL, APPROVAL_OWN].includes(undefined),
    'the ceremony app is not among the apps checked'
  );
  const approval = APPROVAL as NonNullable<typeof APPROVAL>;
  const own = APPROVAL_OWN as NonNullable<typeof APPROVAL_OWN>;

  test('show the operation and the note as text, then approve it with a passkey', async ({
    page,
  }) => {
    const policy = await watchPolicy(page);
    await holdPasskey(await authenticator(page));
    const answers = answersOf(page);
    await page.goto(byName(approval.url), { waitUntil: 'networkidle' });
    await expect(page.getByRole('heading', { level: 1 })).toHaveText(
      'Review this request'
    );
    await expect(
      page.getByText(
        'Another admin, or a service account, asked for this change.'
      )
    ).toBeVisible();
    const operation = page.getByRole('region', {
      name: 'What you are asked to approve',
    });
    await expect(
      operation.getByText('Rotate the signing key signing-1')
    ).toBeVisible();
    await expect(operation.locator('dl > div')).toHaveText([
      'Keysigning-1',
      'Retire the old key after7 daysBefore: 30 days',
      'Comment(empty)Before: Yearly rotation',
    ]);
    await expect(operation.getByText('keys.rotate')).toBeVisible();
    // The requester's words, apart from the operation and marked as theirs: markup is text.
    await expect(operation.locator('figure')).toHaveCount(0);
    const note = page.locator('figure');
    await expect(
      note.getByText(
        'A note from the person who asked. It is not part of the change.'
      )
    ).toBeVisible();
    await expect(
      note.getByText('Your note. It is not part of the change.')
    ).toBeHidden();
    await expect(note.locator('blockquote')).toHaveText(
      'Rotating after the <b>incident</b> review. Approve before 18:00, please.'
    );
    await expect(note.locator('b')).toHaveCount(0);
    await expect(
      operation.getByText(
        'It needs two approvals, from two different admins, and has one. Yours will be the second.'
      )
    ).toBeVisible();
    await expect(
      page.getByText('This request expires in 5 minutes.')
    ).toBeVisible();

    await page.getByRole('button', { name: 'Approve with a passkey' }).click();
    await expect(page.getByRole('heading', { level: 1 })).toHaveText(
      'Your approval is recorded'
    );
    expect(
      answers.map((answer) => [answer['type'], answer['decision']])
    ).toEqual([[APPROVAL_STEP, 'approve']]);
    const response = JSON.parse(String(answers[0]?.['webauthn_response'])) as {
      response: Record<string, unknown>;
    };
    expect(Object.keys(response.response).sort()).toEqual([
      'authenticatorData',
      'clientDataJSON',
      'signature',
      'userHandle',
    ]);
    const violations = await policy.read();
    expect(violations, describeViolations(violations)).toEqual([]);
  });

  test('say the request is the reader’s own, and decline it with JavaScript on', async ({
    page,
  }) => {
    const policy = await watchPolicy(page);
    const answers = answersOf(page);
    await page.goto(own.url, { waitUntil: 'networkidle' });
    await expect(
      page.getByText(
        'You asked for this change. Approving it confirms that the request is yours.'
      )
    ).toBeVisible();
    await expect(
      page.getByText(
        'It needs two approvals, from two different admins. Yours will be the first.'
      )
    ).toBeVisible();
    await expect(page.locator('figure')).toBeHidden();
    await page.getByRole('button', { name: 'Decline' }).click();
    await expect(page.getByRole('heading', { level: 1 })).toHaveText(
      'The request is declined'
    );
    expect(answers).toEqual([
      { type: APPROVAL_STEP, csrf: expect.any(String), decision: 'deny' },
    ]);
    const violations = await policy.read();
    expect(violations, describeViolations(violations)).toEqual([]);
  });

  test('keep "Approve" disabled until the operation is shown', async ({
    page,
  }) => {
    // The personal read is held back: the page shows no operation, and nothing can approve.
    let release: () => void = () => undefined;
    const held = new Promise<void>((resolve) => {
      release = resolve;
    });
    await page.route('**/personal', async (route) => {
      await held;
      await route.continue();
    });
    await page.goto(approval.url);
    const approve = page.getByRole('button', {
      name: 'Approve with a passkey',
    });
    await expect(approve).toBeVisible();
    await expect(approve).toBeDisabled();
    await expect(
      page.getByRole('region', { name: 'What you are asked to approve' })
    ).toBeHidden();
    release();
    await expect(approve).toBeEnabled();
  });

  test('say a request whose read failed cannot be shown, and keep "Approve" disabled', async ({
    page,
  }) => {
    await page.route('**/personal', (route) =>
      route.fulfill({ status: 410, body: '' })
    );
    await page.goto(approval.url, { waitUntil: 'networkidle' });
    await expect(page.getByText('The change could not be shown')).toBeVisible();
    await expect(
      page.getByRole('button', { name: 'Approve with a passkey' })
    ).toBeDisabled();
    await expect(page.getByRole('button', { name: 'Decline' })).toBeEnabled();
  });

  test('count the expiry down, then say the request expired and disable "Approve"', async ({
    page,
  }) => {
    await page.clock.install();
    await page.goto(approval.url, { waitUntil: 'networkidle' });
    const approve = page.getByRole('button', {
      name: 'Approve with a passkey',
    });
    await expect(approve).toBeEnabled();
    await expect(
      page.getByText('This request expires in 5 minutes.')
    ).toBeVisible();
    await page.clock.fastForward('02:00');
    await expect(
      page.getByText('This request expires in 3 minutes.')
    ).toBeVisible();
    await page.clock.fastForward('03:01');
    await expect(page.getByText('This request has expired')).toBeVisible();
    await expect(page.getByText(/This request expires/)).toBeHidden();
    await expect(approve).toBeDisabled();
  });
});

test.describe('the admin enrolment', () => {
  test.skip(
    [ENROLMENT_LINK, ENROLMENT_INCOMPLETE].includes(undefined),
    'the ceremony app is not among the apps checked'
  );
  const link = ENROLMENT_LINK as NonNullable<typeof ENROLMENT_LINK>;
  const incomplete = ENROLMENT_INCOMPLETE as NonNullable<
    typeof ENROLMENT_INCOMPLETE
  >;
  // Read in each test, never while the file loads: without the ceremony app there is no link.
  const tokenOf = () => new URL(link.url).hash.replace('#token=', '');

  test('take the link’s token to the start on "Continue", then enrol a passkey', async ({
    page,
  }) => {
    const token = tokenOf();
    const policy = await watchPolicy(page);
    await authenticator(page);
    const answers = answersOf(page);
    const starts: { body: string; referer: string | undefined }[] = [];
    page.on('request', (request) => {
      if (
        request.method() === 'POST' &&
        request.url().endsWith('/auth/admin-enrolment')
      ) {
        starts.push({
          body: request.postData() ?? '',
          referer: request.headers()['referer'],
        });
      }
    });
    await page.goto(byName(link.url), { waitUntil: 'networkidle' });
    await expect(page.getByRole('heading', { level: 1 })).toHaveText(
      'Set up your admin passkey'
    );
    await expect(page.getByText('Approvals start after 7 days')).toBeVisible();
    // The token left the address bar, and nothing was posted before the person asked.
    expect(page.url()).not.toContain(token);
    expect(starts).toEqual([]);
    await expect(page.getByText('This page needs JavaScript')).toBeHidden();

    await page.getByRole('button', { name: 'Continue' }).click();
    await expect(page.getByRole('heading', { level: 1 })).toHaveText(
      'Register your admin passkey'
    );
    expect(starts).toEqual([{ body: `token=${token}`, referer: undefined }]);
    await expect(page.getByText('Approvals start after 7 days')).toBeVisible();
    await expect(page.getByLabel(/Passkey name/)).toHaveCount(0);
    await page.getByRole('button', { name: 'Register a passkey' }).click();
    await expect(page.getByRole('heading', { level: 1 })).toHaveText(
      'Your passkey is registered'
    );
    await expect(
      page.getByText(
        'Your account can approve another admin’s request after 7 days.'
      )
    ).toBeVisible();
    expect(answers.map((answer) => Object.keys(answer).sort())).toEqual([
      ['csrf', 'type', 'webauthn_response'],
    ]);
    expect(answers[0]?.['type']).toBe('urn:qauth:ia:admin_enrolment:v1-rc.0');
    const violations = await policy.read();
    expect(violations, describeViolations(violations)).toEqual([]);
  });

  test('end a token the start refuses on the refused page', async ({
    page,
  }) => {
    await page.goto(
      link.url.replace(
        tokenOf(),
        'bm90LWEtdG9rZW4tdGhlLXN0dWItdGFrZXMtLS0tLS0t'
      )
    );
    await page.getByRole('button', { name: 'Continue' }).click();
    await expect(page.getByRole('heading', { level: 1 })).toHaveText(
      'This enrolment link cannot be used'
    );
  });

  test('say a link without its token is incomplete, and offer nothing to start', async ({
    page,
  }) => {
    const policy = await watchPolicy(page);
    await page.goto(incomplete.url, { waitUntil: 'networkidle' });
    await expect(page.getByText('This link is incomplete')).toBeVisible();
    await expect(page.getByRole('button', { name: 'Continue' })).toBeHidden();
    const violations = await policy.read();
    expect(violations, describeViolations(violations)).toEqual([]);
  });

  test('say JavaScript is needed, and offer nothing to start, without it', async ({
    browser,
  }) => {
    const context = await browser.newContext({ javaScriptEnabled: false });
    try {
      const page = await context.newPage();
      await page.goto(link.url);
      await expect(page.getByText('This page needs JavaScript')).toBeVisible();
      await expect(page.getByRole('button', { name: 'Continue' })).toBeHidden();
    } finally {
      await context.close();
    }
  });
});

// #679: the admin console's admins screen, end to end with JavaScript on, under the console's own
// policy. An operator-realm admin picks the realm Acme and adds a realm-local admin: the form, the
// diff of the change, the step-up dialog, the approval page (the fake realm's, which approves once
// its button is pressed, as the realm's does once the admin's passkey answered: the ceremony app's
// approval page and its passkey are checked above, #622), and the one-time enrolment link and
// the date from which the new admin approves, which the console shows once the admin API ran the
// change. The admin signs in again first: a security operation needs a sign-in of the last five
// minutes (checks/serve.mts).
const CONSOLE_ADMINS = TARGETS.find(
  (target) => target.id === 'admin-console/admins'
);
const ACME_REALM_ID = '7d1e2f3a-4b5c-4d6e-8f70-81a2b3c4d5e6';
/**
 * The lock of every group that saves Acme's policies: the fake realm has one ETag for them all,
 * which a page reads when it loads and its Save sends back, so a save by a test running beside
 * another between its load and its Save would make the other's answer 412. Tests that share a
 * lock never run at the same time; every other test still runs beside them.
 */
const ACME_POLICIES = { lock: 'acme-realm-policies' };

test.describe('the admin console’s admins screen', () => {
  test.skip(
    CONSOLE_ADMINS === undefined,
    'the admin console is not among the apps checked'
  );
  const admins = CONSOLE_ADMINS as NonNullable<typeof CONSOLE_ADMINS>;

  test('adds a realm-local admin with a diff and a passkey approval', async ({
    page,
    context,
  }) => {
    const origin = new URL(admins.url).origin;
    expect(
      (await page.request.post(`${origin}/__checks/sign-in`)).status()
    ).toBe(204);
    const policy = await watchPolicy(page);
    await page.goto(`${origin}/admins?realm=${ACME_REALM_ID}`, {
      waitUntil: 'networkidle',
    });
    await expect(
      page.getByRole('heading', { level: 1, name: 'Admins' })
    ).toBeVisible();

    // The form: a built-in role of the realm.
    await page
      .getByRole('button', { name: 'Add an admin', exact: true })
      .click();
    const form = page.getByRole('region', { name: 'Add an admin' });
    await form
      .getByLabel('Role', { exact: true })
      .selectOption({ label: 'security-admin' });
    await form.getByRole('button', { name: 'Review the change' }).click();

    // The diff: a new account, its role on Acme, a security change.
    const diff = page.getByRole('table', {
      name: 'The changes this save makes',
    });
    await expect(diff).toBeVisible();
    const grant = diff.locator('tr[data-path="grant"]');
    await expect(grant).toContainText('security-admin on Acme');
    await expect(grant).toHaveAttribute('data-direction', 'loosening');
    await expect(grant).toHaveAttribute('data-class', 'security');

    // The step-up: the approval is filed, and the dialog links to its page.
    await page.getByRole('button', { name: 'Save changes' }).click();
    const dialog = page.getByRole('dialog', { name: 'Approve this change' });
    await dialog
      .getByLabel('Note to the approver (optional)')
      .fill('Onboarding the Acme admin');
    await dialog.getByRole('button', { name: 'Continue to approval' }).click();
    const approvalLink = dialog.getByRole('link', {
      name: 'Open the approval page',
    });
    await expect(approvalLink).toBeVisible();

    // The approval page, in a tab of its own: approved with the passkey.
    const [approvalPage] = await Promise.all([
      context.waitForEvent('page'),
      approvalLink.click(),
    ]);
    await approvalPage
      .getByRole('button', { name: 'Approve with a passkey' })
      .click();
    await expect(approvalPage.getByRole('status')).toContainText('approved');
    await approvalPage.close();

    // The change ran: the dialog closes, the link is shown once, with from when the admin approves.
    await expect(dialog).toBeHidden({ timeout: 30_000 });
    const outcome = page.locator('[data-outcome]');
    await expect(outcome).toContainText('added');
    await expect(outcome).toContainText(/Can approve from .+ \(UTC\)/);
    const link = outcome.getByText(/\/enrol#token=/);
    await expect(link).toBeVisible();
    const added = /Admin ([0-9a-f-]{36}) added/.exec(
      (await outcome.textContent()) ?? ''
    )?.[1];
    expect(added, 'the outcome names the new account').toBeDefined();
    await expect(page.locator(`[data-admin="${added}"]`)).toContainText(
      'security-admin on Acme'
    );

    const violations = await policy.read();
    expect(violations, describeViolations(violations)).toEqual([]);
  });
});

// #680: the two-admin rule and the approvals inbox, end to end with JavaScript on, under the
// console's own policy. Two admins of the fake realm in two browsers (checks/serve.mts), on Acme.
// Admin B, the first admin, makes the removal of a passkey two-admin on the two-admin rule page:
// an addition, which their own approval alone carries. Admin A, a security admin of Acme, asks to
// remove a passkey of one of Acme's admins through the console's step-up function (no console
// screen removes a passkey yet) and gives their own approval on the approval page, one of the two
// the request now needs. B finds it under Waiting for me, with its rendered operation and A's
// note, presses Approve, and gives the second on the approval page. A then runs the approved
// removal, and B's inbox no longer lists it. The approval page is the fake realm's, which takes
// the approval of the admin the browser is signed in as once its button is pressed, as the
// ceremony app's page does once that admin's passkey answered (#622). Each admin signs in first:
// a security operation needs a sign-in of the last five minutes.
const CONSOLE_APPROVALS = TARGETS.find(
  (target) => target.id === 'admin-console/approvals'
);
/** Admin A: an operator-realm security admin whose role covers Acme alone. */
const ACME_ADMIN_SUBJECT = '2b3c4d5e-6f7a-4b8c-9d0e-1f2a3b4c5d6e';
/** The Acme admin whose passkey A asks to remove, and the passkey. */
const ACME_USER_ID = '9f0a1b2c-3d4e-4f5a-8b6c-7d8e9f0a1b2c';
const ACME_PASSKEY_ID = '5b3c4d5e-6f7a-4b8c-9d0e-1f2a3b4c5d6e';

test.describe(
  'the admin console’s two-admin rule and approvals inbox',
  ACME_POLICIES,
  () => {
    test.skip(
      CONSOLE_APPROVALS === undefined,
      'the admin console is not among the apps checked'
    );
    const approvals = CONSOLE_APPROVALS as NonNullable<
      typeof CONSOLE_APPROVALS
    >;

    test('admin B makes a passkey removal two-admin, admin A asks for one, and B approves it', async ({
      page,
      context,
      browser,
    }) => {
      const origin = new URL(approvals.url).origin;
      const acme = `realm=${ACME_REALM_ID}`;
      expect(
        (await page.request.post(`${origin}/__checks/sign-in`)).status()
      ).toBe(204);
      const policy = await watchPolicy(page);

      // Admin B adds the operation to Acme's two-admin rule: one admin's approval, their own.
      await page.goto(`${origin}/two-admin?${acme}`, {
        waitUntil: 'networkidle',
      });
      await expect(
        page.getByRole('heading', { level: 1, name: 'Two-admin rule' })
      ).toBeVisible();
      await page
        .getByRole('checkbox', { name: 'users.passkeys.delete' })
        .check();
      await expect(page.locator('[data-needs="one"]')).toContainText(
        'only adds operations'
      );
      await page.getByRole('button', { name: 'Review the change' }).click();
      const diff = page.getByRole('table', {
        name: 'The changes this save makes',
      });
      await expect(
        diff.locator('tr[data-path="admin.twoAdminMandatoryOperations"]')
      ).toHaveAttribute('data-direction', 'tightening');
      await page.getByRole('button', { name: 'Save changes' }).click();
      const dialog = page.getByRole('dialog', { name: 'Approve this change' });
      await dialog
        .getByRole('button', { name: 'Continue to approval' })
        .click();
      const ruleApproval = dialog.getByRole('link', {
        name: 'Open the approval page',
      });
      const [rulePage] = await Promise.all([
        context.waitForEvent('page'),
        ruleApproval.click(),
      ]);
      await rulePage
        .getByRole('button', { name: 'Approve with a passkey' })
        .click();
      await expect(rulePage.getByRole('status')).toContainText('approved');
      await rulePage.close();
      await expect(dialog).toBeHidden({ timeout: 30_000 });
      await expect(page.locator('[data-outcome]')).toContainText(
        'Two-admin rule saved.'
      );
      await expect(page.locator('output[data-mandatory]')).toHaveAttribute(
        'data-mandatory',
        'users.passkeys.delete'
      );

      // Admin A, in a browser of their own, files the request through the step-up function and
      // gives their own approval: one of the two it needs.
      const requesterContext = await browser.newContext();
      try {
        const requester = await requesterContext.newPage();
        const signedIn = await requester.request.post(
          `${origin}/__checks/sign-in?as=${ACME_ADMIN_SUBJECT}`
        );
        expect(signedIn.status()).toBe(204);
        await requester.goto(`${origin}/approvals?${acme}`, {
          waitUntil: 'networkidle',
        });
        await expect(
          requester.getByRole('heading', { level: 1, name: 'Approvals' })
        ).toBeVisible();
        const csrf = await requester
          .locator('input[name="csrf"]')
          .first()
          .inputValue();
        const stepUp = (body: Record<string, unknown>) =>
          requester.evaluate(
            async ([sent, token]) => {
              const response = await fetch('/actions/step-up', {
                method: 'POST',
                headers: { 'content-type': 'application/json' },
                body: JSON.stringify({
                  ...sent,
                  csrf: token,
                  returnTo: '/approvals',
                }),
              });
              return (await response.json()) as Record<string, unknown>;
            },
            [body, csrf] as const
          );
        const started = await stepUp({
          action: 'start',
          operation: 'users.passkeys.delete',
          request: {
            path: {
              realmId: ACME_REALM_ID,
              userId: ACME_USER_ID,
              credentialId: ACME_PASSKEY_ID,
            },
            headers: { 'if-match': '*' },
          },
          reason: 'The <i>old</i> security key was lost',
        });
        expect(started['kind'], JSON.stringify(started)).toBe('approval');
        const filed = started['approval'] as {
          approvalId: string;
          approvalUrl: string;
        };
        const approvalId = filed.approvalId;
        await requester.goto(filed.approvalUrl);
        await requester
          .getByRole('button', { name: 'Approve with a passkey' })
          .click();
        await expect(requester.getByRole('status')).toContainText('pending');

        // A sees it among their own requests, and may not give it a second admin's approval.
        await requester.goto(`${origin}/approvals?${acme}`, {
          waitUntil: 'networkidle',
        });
        const own = requester.locator(`[data-approval="${approvalId}"]`);
        await expect(own).toHaveAttribute('data-standing', 'own_request');
        await expect(own).toContainText('Waiting for approval');
        await expect(own).toContainText('1 of 2');
        await expect(
          own.getByRole('link', { name: /approval page/ })
        ).toHaveCount(0);

        // Admin B finds it waiting for them on Acme.
        await page.goto(`${origin}/approvals?${acme}&tab=waiting`, {
          waitUntil: 'networkidle',
        });
        await expect(
          page.getByRole('link', { name: 'Waiting for me' })
        ).toHaveAttribute('aria-current', 'page');
        const waiting = page.locator(`[data-approval="${approvalId}"]`);
        await expect(waiting).toHaveAttribute('data-standing', 'may-approve');
        await expect(
          waiting.getByRole('heading', { name: 'Remove a passkey' })
        ).toBeVisible();
        await expect(waiting).toContainText(ACME_ADMIN_SUBJECT);
        await expect(waiting).toContainText('1 of 2');

        // Its details: the operation as rendered, and A's note as quoted text, not markup.
        await waiting.getByText('Details', { exact: true }).click();
        const rendered = waiting.getByRole('table', {
          name: 'What the request does',
        });
        await expect(
          rendered.getByRole('row', { name: /Passkey/ })
        ).toContainText(ACME_PASSKEY_ID);
        await expect(waiting.locator('blockquote')).toHaveText(
          'The <i>old</i> security key was lost'
        );
        await expect(waiting.locator('blockquote i')).toHaveCount(0);

        // Approve opens the approval page in a tab of its own: B's approval is the second.
        const approve = waiting.getByRole('link', {
          name: 'Approve on the approval page: Remove a passkey',
        });
        const [approvalPage] = await Promise.all([
          context.waitForEvent('page'),
          approve.click(),
        ]);
        await approvalPage
          .getByRole('button', { name: 'Approve with a passkey' })
          .click();
        await expect(approvalPage.getByRole('status')).toContainText(
          'approved'
        );
        await approvalPage.close();

        // A runs the approved removal; it no longer waits for anyone.
        const ran = await stepUp({ action: 'continue', approvalId });
        expect(ran, JSON.stringify(ran)).toMatchObject({
          kind: 'done',
          status: 200,
        });
        await page.reload({ waitUntil: 'networkidle' });
        await expect(
          page.locator(`[data-approval="${approvalId}"]`)
        ).toHaveCount(0);
        await requester.reload({ waitUntil: 'networkidle' });
        await expect(
          requester.locator(`[data-approval="${approvalId}"]`)
        ).toContainText('Approved and run');

        const violations = await policy.read();
        expect(violations, describeViolations(violations)).toEqual([]);
      } finally {
        await requesterContext.close();
      }
    });
  }
);

// #681: the admin console's users screens, end to end with JavaScript on, under the console's own
// policy, on Acme. An operator-realm admin invites a user with a contact address: the form, the
// diff of the invitation (a write, which runs with no approval) and its outcome, which says where
// the set-up link was mailed. The admin then finds the new account by searching the list, a GET
// form, opens it, and disables it through the enabled switch and its diff: the page loads again
// and shows the account disabled. Each run invites a user of its own name, so a retry finds one.
const CONSOLE_USERS = TARGETS.find(
  (target) => target.id === 'admin-console/users'
);

test.describe('the admin console’s users screens', () => {
  test.skip(
    CONSOLE_USERS === undefined,
    'the admin console is not among the apps checked'
  );
  const users = CONSOLE_USERS as NonNullable<typeof CONSOLE_USERS>;

  test('invites a user, finds them by search and disables them', async ({
    page,
  }) => {
    const origin = new URL(users.url).origin;
    const policy = await watchPolicy(page);
    const lastName = `Vaughan${Date.now().toString(36)}`;
    const address = `dorothy.${lastName.toLowerCase()}@acme.example`;
    await page.goto(`${origin}/users?realm=${ACME_REALM_ID}`, {
      waitUntil: 'networkidle',
    });
    await expect(
      page.getByRole('heading', { level: 1, name: 'Users' })
    ).toBeVisible();

    // The invitation: the names and the contact address, then its diff, a write.
    await page
      .getByRole('button', { name: 'Invite a user', exact: true })
      .click();
    const form = page.getByRole('region', { name: 'Invite a user' });
    await form.getByLabel('First name', { exact: true }).fill('Dorothy');
    await form.getByLabel('Last name', { exact: true }).fill(lastName);
    await form
      .getByLabel('Contact address (optional)', { exact: true })
      .fill(address);
    await form.getByRole('button', { name: 'Review the change' }).click();
    const diff = page.getByRole('table', {
      name: 'The changes this save makes',
    });
    await expect(diff).toBeVisible();
    const setup = diff.locator('tr[data-path="setup"]');
    await expect(setup).toContainText(`Mailed to ${address}`);
    await expect(setup).toHaveAttribute('data-class', 'write');

    // Saved at once: no step-up dialog, and the outcome says where the link went.
    await page.getByRole('button', { name: 'Save changes' }).click();
    const outcome = page.locator('[data-outcome]');
    await expect(outcome).toContainText(`Dorothy ${lastName} was invited`);
    await expect(outcome).toContainText(
      `A set-up link was mailed to ${address}`
    );
    await expect(page.getByRole('dialog')).toHaveCount(0);

    // Found by search: the list's GET form loads the page for the search.
    const search = page.getByRole('search', { name: 'Search the accounts' });
    await search.getByRole('searchbox', { name: 'Search' }).fill(lastName);
    await Promise.all([
      page.waitForURL(/[?&]q=/),
      search.getByRole('button', { name: 'Search', exact: true }).click(),
    ]);
    const found = page.locator('[data-user]');
    await expect(found).toHaveCount(1);
    await Promise.all([
      page.waitForURL(/\/users\/[0-9a-f-]{36}/),
      found.getByRole('link', { name: `Dorothy ${lastName}` }).click(),
    ]);
    await page.waitForLoadState('networkidle');

    // Disabled through the enabled switch and its diff: the page loads again, the switch off.
    const enabled = page.getByRole('switch', { name: 'Enabled' });
    await expect(enabled).toBeChecked();
    await enabled.click();
    const disabling = page.getByRole('table', {
      name: 'The changes this save makes',
    });
    await expect(disabling.locator('tr[data-path="enabled"]')).toHaveAttribute(
      'data-direction',
      'tightening'
    );
    await Promise.all([
      page.waitForURL(/[?&]done=disabled/),
      page.getByRole('button', { name: 'Save changes' }).click(),
    ]);
    await page.waitForLoadState('networkidle');
    await expect(page.locator('[data-outcome]')).toContainText(
      'The account was disabled'
    );
    await expect(
      page.getByRole('switch', { name: 'Enabled' })
    ).not.toBeChecked();

    const violations = await policy.read();
    expect(violations, describeViolations(violations)).toEqual([]);
  });
});

// #682: an account's credentials tab, end to end with JavaScript on, under the console's own
// policy, on Acme: an operator-realm admin removes the authenticator app (TOTP) of Christine
// Darden, Acme's account that no registered page shows: the confirmation, the diff of the
// removal (a security change), the step-up dialog and the approval page (the fake realm's, which
// approves once its button is pressed, as the realm's does once the admin's passkey answered,
// #622). Acme's two-admin rule does not list the removal, so the admin's own approval is the one
// it needs. The page then loads again on its tab, says the app was removed, and lists it no more.
// The admin signs in again first: a security operation needs a sign-in of the last five minutes.
const CONSOLE_CREDENTIALS = TARGETS.find(
  (target) => target.id === 'admin-console/user-credentials'
);
const CHRISTINE_USER_ID = 'e1000000-0000-4000-8000-000000000013';

test.describe('the admin console’s credentials tab', () => {
  test.skip(
    CONSOLE_CREDENTIALS === undefined,
    'the admin console is not among the apps checked'
  );
  const credentials = CONSOLE_CREDENTIALS as NonNullable<
    typeof CONSOLE_CREDENTIALS
  >;

  test('removes an authenticator app with a diff and a passkey approval', async ({
    page,
    context,
  }) => {
    const origin = new URL(credentials.url).origin;
    expect(
      (await page.request.post(`${origin}/__checks/sign-in`)).status()
    ).toBe(204);
    const policy = await watchPolicy(page);
    await page.goto(
      `${origin}/users/${CHRISTINE_USER_ID}?realm=${ACME_REALM_ID}&tab=credentials`,
      {
        waitUntil: 'networkidle',
      }
    );
    await expect(
      page.getByRole('heading', { level: 1, name: 'Christine Darden' })
    ).toBeVisible();
    await expect(
      page.getByRole('link', { name: 'Credentials', exact: true })
    ).toHaveAttribute('aria-current', 'page');
    await expect(page.locator('[data-credential="totp"]')).toHaveCount(1);

    // The confirmation first: nothing is sent yet.
    await page
      .getByRole('button', { name: 'Remove the authenticator app' })
      .click();
    const confirm = page.getByRole('alertdialog', {
      name: 'Remove the authenticator app?',
    });
    await expect(confirm).toContainText('Every session of the account ends');
    await confirm.getByRole('button', { name: 'Remove', exact: true }).click();

    // The diff: the app, from when it was added to none, tightening, a security change.
    const diff = page.getByRole('table', {
      name: 'The changes this save makes',
    });
    const totp = diff.locator('tr[data-path="totp"]');
    await expect(totp).toContainText('Added');
    await expect(totp).toHaveAttribute('data-direction', 'tightening');
    await expect(totp).toHaveAttribute('data-class', 'security');

    // The step-up: the approval is filed, and the dialog links to its page.
    await page.getByRole('button', { name: 'Save changes' }).click();
    const dialog = page.getByRole('dialog', { name: 'Approve this change' });
    await dialog.getByRole('button', { name: 'Continue to approval' }).click();
    const approvalLink = dialog.getByRole('link', {
      name: 'Open the approval page',
    });
    await expect(approvalLink).toBeVisible();

    // The approval page, in a tab of its own: approved with the passkey.
    const [approvalPage] = await Promise.all([
      context.waitForEvent('page'),
      approvalLink.click(),
    ]);
    await approvalPage
      .getByRole('button', { name: 'Approve with a passkey' })
      .click();
    await expect(approvalPage.getByRole('status')).toContainText('approved');
    await approvalPage.close();

    // The removal ran: the page loads again on the credentials tab, without the app.
    await page.waitForURL(/[?&]done=totp-removed/, { timeout: 30_000 });
    await page.waitForLoadState('networkidle');
    await expect(page.locator('[data-outcome]')).toContainText(
      'The authenticator app was removed.'
    );
    await expect(page.locator('[data-credential="totp"]')).toHaveCount(0);
    await expect(page.locator('[data-credential="password"]')).toHaveCount(1);

    const violations = await policy.read();
    expect(violations, describeViolations(violations)).toEqual([]);
  });
});

// #699: an account's Sessions, Consents and Linked accounts tabs and its export, end to end with
// JavaScript on, under the console's own policy, on Acme: an operator-realm admin opens the tabs of
// Christine Darden, Acme's account that no registered page shows, revokes her consent to the
// Notes app (the confirmation, then the diff of the revocation, a write, which runs at once
// with no step-up), and downloads her data from the overview: a JSON file of the account, its
// consents and its linked accounts, which holds no secret. The page loads again on the Consents
// tab after the revocation, says the consent was revoked, and lists it no more.
const CONSOLE_CONSENTS = TARGETS.find(
  (target) => target.id === 'admin-console/user-consents'
);
const CHRISTINE_CONSENT_ID = 'e4000000-0000-4000-8000-000000000013';
const CHRISTINE_OTHER_CONSENT_ID = 'e4000000-0000-4000-8000-000000000014';

test.describe('the admin console’s account data tabs', () => {
  test.skip(
    CONSOLE_CONSENTS === undefined,
    'the admin console is not among the apps checked'
  );
  const consents = CONSOLE_CONSENTS as NonNullable<typeof CONSOLE_CONSENTS>;

  test('opens the tabs, revokes a consent and exports the data', async ({
    page,
  }) => {
    const origin = new URL(consents.url).origin;
    expect(
      (await page.request.post(`${origin}/__checks/sign-in`)).status()
    ).toBe(204);
    const policy = await watchPolicy(page);
    await page.goto(
      `${origin}/users/${CHRISTINE_USER_ID}?realm=${ACME_REALM_ID}&tab=sessions`,
      {
        waitUntil: 'networkidle',
      }
    );
    await expect(
      page.getByRole('heading', { level: 1, name: 'Christine Darden' })
    ).toBeVisible();
    await expect(
      page.getByRole('link', { name: 'Sessions', exact: true })
    ).toHaveAttribute('aria-current', 'page');
    await expect(page.locator('[data-session]')).toHaveCount(1);
    await expect(
      page.getByRole('button', { name: 'Sign out everywhere' })
    ).toBeVisible();

    // The Linked accounts tab: she has none.
    await Promise.all([
      page.waitForURL(/[?&]tab=linked-accounts/),
      page.getByRole('link', { name: 'Linked accounts', exact: true }).click(),
    ]);
    await page.waitForLoadState('networkidle');
    await expect(
      page.getByText('The account has no linked account.')
    ).toBeVisible();

    // The Consents tab: two consents, each app named by what the server verified.
    await Promise.all([
      page.waitForURL(/[?&]tab=consents/),
      page.getByRole('link', { name: 'Consents', exact: true }).click(),
    ]);
    await page.waitForLoadState('networkidle');
    await expect(page.locator('[data-consent]')).toHaveCount(2);

    // The confirmation first: nothing is sent yet.
    await page
      .getByRole('button', { name: 'Revoke the consent to notes.example.com' })
      .click();
    const confirm = page.getByRole('alertdialog', {
      name: 'Revoke this consent?',
    });
    await expect(confirm).toContainText('asks the person for consent again');
    await confirm
      .getByRole('button', { name: 'Revoke consent', exact: true })
      .click();

    // The diff: the consent, to none, tightening, a write.
    const diff = page.getByRole('table', {
      name: 'The changes this save makes',
    });
    const row = diff.locator('tr[data-path="consent"]');
    await expect(row).toContainText('notes.example.com');
    await expect(row).toHaveAttribute('data-direction', 'tightening');
    await expect(row).toHaveAttribute('data-class', 'write');

    // Saved at once: no step-up dialog, and the page loads again on the Consents tab.
    await Promise.all([
      page.waitForURL(/[?&]done=consent-revoked/),
      page.getByRole('button', { name: 'Save changes' }).click(),
    ]);
    await page.waitForLoadState('networkidle');
    await expect(page.locator('[data-outcome]')).toContainText(
      'The consent was revoked.'
    );
    await expect(
      page.locator(`[data-consent="${CHRISTINE_CONSENT_ID}"]`)
    ).toHaveCount(0);
    await expect(
      page.locator(`[data-consent="${CHRISTINE_OTHER_CONSENT_ID}"]`)
    ).toHaveCount(1);

    // The export, from the overview: a file of her data, without the revoked consent.
    await Promise.all([
      page.waitForURL((url) => !url.search.includes('tab=')),
      page
        .getByRole('navigation', { name: 'The account' })
        .getByRole('link', { name: 'Overview', exact: true })
        .click(),
    ]);
    await page.waitForLoadState('networkidle');
    const [file] = await Promise.all([
      page.waitForEvent('download'),
      page.getByRole('link', { name: 'Download the data (JSON)' }).click(),
    ]);
    expect(file.suggestedFilename()).toBe(
      `qauth-user-${CHRISTINE_USER_ID}.json`
    );
    const text = await downloaded(file);
    expect(JSON.parse(text)).toMatchObject({
      format: 'qauth-user-export/1-rc.0',
      realmId: ACME_REALM_ID,
      account: { id: CHRISTINE_USER_ID, firstName: 'Christine' },
      consents: [{ id: CHRISTINE_OTHER_CONSENT_ID }],
      linkedAccounts: [],
    });
    expect(text).not.toMatch(/password_?hash|credential_?data|"secret"/i);

    const violations = await policy.read();
    expect(violations, describeViolations(violations)).toEqual([]);
  });
});

// #1730: the end of an agent's sessions, end to end with JavaScript on, under the console's own policy:
// an operator-realm admin opens Grace Hopper's agents, whose picture the console's own origin serves,
// opens the one with two live sessions, and ends them: the confirmation, the diff and the step-up. The
// page loads again, says so, links the owner's account and each agent type, and shows no session; nor
// does it once loaded anew. The admin is one of the check's own, at a realm of their own, so the pages
// other checks open keep theirs. What an approver is shown is the auth server's to test.
const CONSOLE_AGENT = TARGETS.find(
  (target) => target.id === 'admin-console/agent'
);
const AGENTS_OWNER_ID = 'e1000000-0000-4000-8000-000000000001';

test.describe('the admin console’s agents', () => {
  test.skip(
    CONSOLE_AGENT === undefined,
    'the admin console is not among the apps checked'
  );
  const agent = CONSOLE_AGENT as NonNullable<typeof CONSOLE_AGENT>;

  test('ends an agent’s two live sessions through the step-up, and shows none afterwards', async ({
    context,
    page,
  }) => {
    const { origin, pathname } = new URL(agent.url);
    const policy = await watchPolicy(page);
    const tab = `/users/${AGENTS_OWNER_ID}?tab=agents`;
    await page.goto(`${origin}/__checks/person?to=${encodeURIComponent(tab)}`, {
      waitUntil: 'networkidle',
    });
    await expect(
      page.getByRole('link', { name: 'Agents', exact: true })
    ).toHaveAttribute('aria-current', 'page');
    await expect(page.locator('[data-agent]')).toHaveCount(2);
    const picture = page.locator('[data-agent] img');
    await expect(picture).toHaveCount(1);
    await expect
      .poll(() =>
        picture.evaluate((img) => (img as HTMLImageElement).naturalWidth)
      )
      .toBeGreaterThan(0);

    await Promise.all([
      page.waitForURL((url) => url.pathname === pathname),
      page.getByRole('link', { name: 'Release bot' }).click(),
    ]);
    await page.waitForLoadState('networkidle');
    const sessions = page.locator('[data-agent-session]');
    await expect(sessions).toHaveCount(2);

    // The confirmation first: nothing is sent yet.
    await page
      .getByRole('button', { name: "Revoke this agent's sessions" })
      .click();
    const confirm = page.getByRole('alertdialog', {
      name: 'Revoke the sessions of Release bot?',
    });
    await expect(confirm).toContainText('This cannot be undone');
    await confirm
      .getByRole('button', { name: 'Revoke sessions', exact: true })
      .click();

    // The diff: every live session and node, to none, tightening, a security change.
    const row = page
      .getByRole('table', { name: 'The changes this save makes' })
      .locator('tr[data-path="sessions"]');
    await expect(row).toContainText('2 sessions with 3 live nodes');
    await expect(row).toHaveAttribute('data-direction', 'tightening');
    await expect(row).toHaveAttribute('data-class', 'security');

    // The step-up: the approval is filed, and given on its page with the passkey.
    await page.getByRole('button', { name: 'Save changes' }).click();
    const dialog = page.getByRole('dialog', { name: 'Approve this change' });
    await dialog.getByRole('button', { name: 'Continue to approval' }).click();
    const [approvalPage] = await Promise.all([
      context.waitForEvent('page'),
      dialog.getByRole('link', { name: 'Open the approval page' }).click(),
    ]);
    await expect(approvalPage.locator('body')).toContainText(
      'End every session of an agent'
    );
    await approvalPage
      .getByRole('button', { name: 'Approve with a passkey' })
      .click();
    await expect(approvalPage.getByRole('status')).toContainText('approved');
    await approvalPage.close();

    await page.waitForURL(/[?&]done=revoked/, { timeout: 30_000 });
    await page.waitForLoadState('networkidle');
    const outcome = page.locator('[data-outcome]');
    await expect(outcome).toContainText(
      'Every live session of the agent has ended.'
    );
    await expect(
      outcome.getByRole('link', { name: "The owner's account" })
    ).toHaveAttribute('href', `/users/${AGENTS_OWNER_ID}`);
    await expect(
      outcome.getByRole('link', { name: 'Agent type report-agent' })
    ).toHaveAttribute('href', /^\/clients\/[0-9a-f-]{36}\?tab=danger$/);
    await expect(sessions).toHaveCount(0);

    await page.goto(`${origin}${pathname}`, { waitUntil: 'networkidle' });
    await expect(outcome).toHaveCount(0);
    await expect(sessions).toHaveCount(0);

    const violations = await policy.read();
    expect(violations, describeViolations(violations)).toEqual([]);
  });
});

// #700: required actions, end to end with JavaScript on, under the console's own policy, on
// Acme: an operator-realm admin opens the Required actions tab of Christine Darden, Acme's account
// that no registered page shows, requires an authenticator app's set-up of her (its diff, a write
// that runs at once with no step-up), and clears it again (the confirmation, then the diff). Then
// the admin requires a new password of every member of Acme's Auditors, which no registered page
// shows: the confirmation, the diff, and the group's page on the job, which a link reads again.
const CONSOLE_REQUIRED_ACTIONS = TARGETS.find(
  (target) => target.id === 'admin-console/user-required-actions'
);
const AUDITORS_GROUP_ID = 'f2000000-0000-4000-8000-000000000011';

test.describe('the admin console’s required actions', () => {
  test.skip(
    CONSOLE_REQUIRED_ACTIONS === undefined,
    'the admin console is not among the apps checked'
  );
  const required = CONSOLE_REQUIRED_ACTIONS as NonNullable<
    typeof CONSOLE_REQUIRED_ACTIONS
  >;

  test('requires an action of an account and clears it, then of every member of a group', async ({
    page,
  }) => {
    const origin = new URL(required.url).origin;
    expect(
      (await page.request.post(`${origin}/__checks/sign-in`)).status()
    ).toBe(204);
    const policy = await watchPolicy(page);
    const diff = page.getByRole('table', {
      name: 'The changes this save makes',
    });
    await page.goto(
      `${origin}/users/${CHRISTINE_USER_ID}?realm=${ACME_REALM_ID}&tab=required-actions`,
      { waitUntil: 'networkidle' }
    );
    await expect(
      page.getByRole('heading', { level: 1, name: 'Christine Darden' })
    ).toBeVisible();
    await expect(
      page.getByText('The account owes no action at its next sign-in.')
    ).toBeVisible();

    // Required: the action picked, then its diff, tightening, a write that runs at once.
    const form = page.getByRole('region', { name: 'Require an action' });
    await form.getByLabel('Action', { exact: true }).selectOption('setup_mfa');
    await form.getByRole('button', { name: 'Review the change' }).click();
    const added = diff.locator('tr[data-path="requiredActions"]');
    await expect(added).toContainText('Set up an authenticator app');
    await expect(added).toHaveAttribute('data-direction', 'tightening');
    await expect(added).toHaveAttribute('data-class', 'write');
    await Promise.all([
      page.waitForURL(/[?&]done=required-action-added/),
      page.getByRole('button', { name: 'Save changes' }).click(),
    ]);
    await page.waitForLoadState('networkidle');
    await expect(page.locator('[data-outcome]')).toContainText(
      'The action was required'
    );
    const row = page.locator('[data-required-action="setup_mfa"]');
    await expect(row).toContainText('Asked by you on');

    // Cleared: the confirmation first, then the diff, loosening.
    await page
      .getByRole('button', {
        name: 'Clear the required action Set up an authenticator app',
      })
      .click();
    const confirm = page.getByRole('alertdialog', {
      name: 'Clear Set up an authenticator app?',
    });
    await expect(confirm).toContainText('no longer asks for it');
    await confirm
      .getByRole('button', { name: 'Clear the action', exact: true })
      .click();
    await expect(
      diff.locator('tr[data-path="requiredActions"]')
    ).toHaveAttribute('data-direction', 'loosening');
    await Promise.all([
      page.waitForURL(/[?&]done=required-action-cleared/),
      page.getByRole('button', { name: 'Save changes' }).click(),
    ]);
    await page.waitForLoadState('networkidle');
    await expect(page.locator('[data-outcome]')).toContainText(
      'The required action was cleared.'
    );
    await expect(row).toHaveCount(0);

    // Every member of a group: the action picked, the confirmation, the diff, then the job.
    await page.goto(
      `${origin}/groups/${AUDITORS_GROUP_ID}?realm=${ACME_REALM_ID}`,
      {
        waitUntil: 'networkidle',
      }
    );
    const bulk = page.getByRole('region', {
      name: 'Require an action of every member',
    });
    await bulk
      .getByLabel('Action', { exact: true })
      .selectOption('update_password');
    await bulk.getByRole('button', { name: 'Review the change' }).click();
    const job = page.getByRole('alertdialog', {
      name: 'Require “Choose a new password” of every member of Auditors?',
    });
    await expect(job).toContainText('keeps the first request');
    await job
      .getByRole('button', { name: 'Require of every member', exact: true })
      .click();
    const asked = diff.locator('tr[data-path="requiredAction"]');
    await expect(asked).toContainText('Choose a new password');
    await expect(asked).toHaveAttribute('data-class', 'write');
    await Promise.all([
      page.waitForURL(/[?&]done=job-started/),
      page.getByRole('button', { name: 'Save changes' }).click(),
    ]);
    await page.waitForLoadState('networkidle');
    expect(new URL(page.url()).searchParams.get('job')).toMatch(
      /^[0-9a-f-]{36}$/
    );
    await expect(page.locator('[data-outcome]')).toContainText('every member');
    await expect(page.locator('[data-job-state="completed"]')).toBeVisible();
    await Promise.all([
      page.waitForURL((url) => url.searchParams.get('done') === null),
      page.getByRole('link', { name: 'Read the job again' }).click(),
    ]);
    await page.waitForLoadState('networkidle');
    await expect(page.locator('[data-job-state="completed"]')).toBeVisible();

    const violations = await policy.read();
    expect(violations, describeViolations(violations)).toEqual([]);
  });
});

// #683: the roles and groups screens, end to end with JavaScript on, under the console's own
// policy, on Acme, whose groups no registered page lists: an Acme account's Groups tab offers them
// in its picker, whose first choice is Acme's Auditors, before any group this test names. An
// operator-realm admin creates a group,
// makes it carry Acme's role `analyst` and adds Mary Jackson to it with the member picker. Each is a
// security change: its diff, the step-up dialog and the approval page (the fake realm's, which
// approves once its button is pressed, as the realm's does once the admin's passkey answered,
// #622). After each, the page loads again and says what was done. Each run creates a group of its
// own name, so a retry finds none taken. The admin signs in again first: a security operation needs
// a sign-in of the last five minutes.
const CONSOLE_GROUPS = TARGETS.find(
  (target) => target.id === 'admin-console/groups'
);

const CONSOLE_ROLE_LIST = TARGETS.find(
  (target) => target.id === 'admin-console/roles'
);

test.describe('the admin console’s roles screens', () => {
  test.skip(
    CONSOLE_ROLE_LIST === undefined,
    'the admin console is not among the apps checked'
  );
  const roles = CONSOLE_ROLE_LIST as NonNullable<typeof CONSOLE_ROLE_LIST>;

  // A client role's draft that comes back from its review to the form, then turns into a realm
  // role, is reviewed as a realm role: the client typed before is not sent. Nothing is saved.
  test('reviews a realm role after a client role’s draft came back to the form', async ({
    page,
  }) => {
    const origin = new URL(roles.url).origin;
    expect(
      (await page.request.post(`${origin}/__checks/sign-in`)).status()
    ).toBe(204);
    await page.goto(roles.url, { waitUntil: 'networkidle' });
    await page.getByRole('button', { name: 'New role', exact: true }).click();
    const form = page.getByRole('form', { name: 'New role' });
    await form.getByLabel('Name', { exact: true }).fill('auditor');
    await form.getByLabel('Kind', { exact: true }).selectOption('client');
    await form.getByLabel('Client', { exact: true }).fill('docs-app');
    await form.getByRole('button', { name: 'Review the change' }).click();
    const diff = page.getByRole('table', {
      name: 'The changes this save makes',
    });
    await expect(diff).toContainText('docs-app');
    await page.getByRole('button', { name: 'Back to editing' }).click();
    await form.getByLabel('Kind', { exact: true }).selectOption('realm');
    await expect(form.getByLabel('Client', { exact: true })).toHaveCount(0);
    await form.getByRole('button', { name: 'Review the change' }).click();
    await expect(diff).toContainText('auditor');
    await expect(diff).not.toContainText('docs-app');
  });
});

test.describe('the admin console’s groups screens', () => {
  test.skip(
    CONSOLE_GROUPS === undefined,
    'the admin console is not among the apps checked'
  );
  const groups = CONSOLE_GROUPS as NonNullable<typeof CONSOLE_GROUPS>;

  test('creates a group, makes it carry a role and adds a member, each with a diff and a passkey', async ({
    page,
    context,
  }) => {
    test.setTimeout(120_000);
    const origin = new URL(groups.url).origin;
    expect(
      (await page.request.post(`${origin}/__checks/sign-in`)).status()
    ).toBe(204);
    const policy = await watchPolicy(page);
    const name = `Reviewers ${Date.now().toString(36)}`;
    const diff = page.getByRole('table', {
      name: 'The changes this save makes',
    });

    /** Save the change under review, approve it with the passkey, and wait for the page after it. */
    const approve = async (done: string) => {
      await page.getByRole('button', { name: 'Save changes' }).click();
      const dialog = page.getByRole('dialog', { name: 'Approve this change' });
      await dialog
        .getByRole('button', { name: 'Continue to approval' })
        .click();
      const approvalLink = dialog.getByRole('link', {
        name: 'Open the approval page',
      });
      await expect(approvalLink).toBeVisible();
      const [approvalPage] = await Promise.all([
        context.waitForEvent('page'),
        approvalLink.click(),
      ]);
      await approvalPage
        .getByRole('button', { name: 'Approve with a passkey' })
        .click();
      await expect(approvalPage.getByRole('status')).toContainText('approved');
      await approvalPage.close();
      await page.waitForURL(new RegExp(`[?&]done=${done}`), {
        timeout: 30_000,
      });
      await page.waitForLoadState('networkidle');
    };

    // The group: its form, then its diff, a security change.
    await page.goto(`${origin}/groups?realm=${ACME_REALM_ID}`, {
      waitUntil: 'networkidle',
    });
    await expect(
      page.getByRole('heading', { level: 1, name: 'Groups' })
    ).toBeVisible();
    await page.getByRole('button', { name: 'New group', exact: true }).click();
    const form = page.getByRole('form', { name: 'New group' });
    await form.getByLabel('Name', { exact: true }).fill(name);
    await form
      .getByLabel('Description', { exact: true })
      .fill('Review the quarterly reports');
    await form.getByRole('button', { name: 'Review the change' }).click();
    const created = diff.locator('tr[data-path="name"]');
    await expect(created).toContainText(name);
    await expect(created).toHaveAttribute('data-class', 'security');
    await approve('created');
    await expect(page.getByRole('heading', { level: 1, name })).toBeVisible();
    await expect(page.locator('[data-outcome]')).toContainText(
      'The group was created.'
    );

    // The role it carries: picked, then its diff, loosening: every member gains it.
    const roles = page.getByRole('region', { name: 'Roles it carries' });
    await roles
      .getByLabel('Add a role', { exact: true })
      .selectOption({ label: 'analyst' });
    await roles.getByRole('button', { name: 'Review the change' }).click();
    const carried = diff.locator('tr[data-path="roles"]');
    await expect(carried).toContainText('analyst');
    await expect(carried).toHaveAttribute('data-direction', 'loosening');
    await expect(carried).toHaveAttribute('data-class', 'security');
    await approve('role-added');
    await expect(page.locator('[data-outcome]')).toContainText(
      'The group carries the role.'
    );
    await expect(
      page.getByRole('link', { name: 'analyst', exact: true })
    ).toBeVisible();

    // The member: found with the picker's GET form, then its diff.
    const picker = page.getByRole('search', { name: 'Search the accounts' });
    await picker
      .getByRole('searchbox', { name: 'Name or address' })
      .fill('Jackson');
    await Promise.all([
      page.waitForURL(/[?&]q=Jackson/),
      picker.getByRole('button', { name: 'Search', exact: true }).click(),
    ]);
    await page.waitForLoadState('networkidle');
    await page.getByRole('button', { name: 'Add Mary Jackson' }).click();
    const member = diff.locator('tr[data-path="member"]');
    await expect(member).toContainText('Mary Jackson');
    await expect(member).toHaveAttribute('data-direction', 'loosening');
    await approve('member-added');
    await expect(page.locator('[data-outcome]')).toContainText(
      'The account was added to the group.'
    );
    await expect(
      page
        .getByRole('region', { name: 'Members' })
        .getByRole('link', { name: 'Mary Jackson' })
    ).toBeVisible();

    const violations = await policy.read();
    expect(violations, describeViolations(violations)).toEqual([]);
  });
});

// #702: the scope catalog screens, end to end with JavaScript on, under the console's own
// policy, on Acme, whose catalog no registered page lists. An operator-realm admin adds a scope
// open to two clients, one picked from Acme's clients and one typed (a client_id from a Client ID
// Metadata Document, which clients.list does not hold), changes its German text, which the admin
// API previews, and removes it. Each is a security change: its diff, the step-up dialog and the
// approval page. After each, the page loads again and says what was done. Each run adds a scope
// of its own value, so a retry finds none taken.
const CONSOLE_SCOPES_LIST = TARGETS.find(
  (target) => target.id === 'admin-console/scopes'
);

test.describe('the admin console’s scope catalog screens', () => {
  test.skip(
    CONSOLE_SCOPES_LIST === undefined,
    'the admin console is not among the apps checked'
  );
  const scopes = CONSOLE_SCOPES_LIST as NonNullable<typeof CONSOLE_SCOPES_LIST>;

  test('adds a scope, changes its text and removes it, each with a diff and a passkey', async ({
    page,
    context,
  }) => {
    test.setTimeout(120_000);
    const origin = new URL(scopes.url).origin;
    expect(
      (await page.request.post(`${origin}/__checks/sign-in`)).status()
    ).toBe(204);
    const policy = await watchPolicy(page);
    const value = `files-${Date.now().toString(36)}:read`;
    const typed = 'https://agent.example.com/client.json';
    const diff = page.getByRole('table', {
      name: 'The changes this save makes',
    });

    /** Save the change under review, approve it with the passkey, and wait for the page after it. */
    const approve = async (done: string) => {
      await page.getByRole('button', { name: 'Save changes' }).click();
      const dialog = page.getByRole('dialog', { name: 'Approve this change' });
      await dialog
        .getByRole('button', { name: 'Continue to approval' })
        .click();
      const approvalLink = dialog.getByRole('link', {
        name: 'Open the approval page',
      });
      await expect(approvalLink).toBeVisible();
      const [approvalPage] = await Promise.all([
        context.waitForEvent('page'),
        approvalLink.click(),
      ]);
      await approvalPage
        .getByRole('button', { name: 'Approve with a passkey' })
        .click();
      await expect(approvalPage.getByRole('status')).toContainText('approved');
      await approvalPage.close();
      await page.waitForURL(new RegExp(`[?&]done=${done}`), {
        timeout: 30_000,
      });
      await page.waitForLoadState('networkidle');
    };

    // The scope: its form, with a picked client and a typed one, then its diff.
    await page.goto(`${origin}/scopes?realm=${ACME_REALM_ID}`, {
      waitUntil: 'networkidle',
    });
    await expect(
      page.getByRole('heading', { level: 1, name: 'Scopes' })
    ).toBeVisible();
    await page.getByRole('button', { name: 'New scope', exact: true }).click();
    const form = page.getByRole('form', { name: 'New scope' });
    await form.getByLabel('Scope', { exact: true }).fill(value);
    await form
      .getByLabel('English (en)', { exact: true })
      .fill('Read your files');
    await form.getByRole('button', { name: 'Add a language' }).click();
    await form.getByLabel('Language 1', { exact: true }).fill('de');
    await form
      .getByLabel('Text in language 1', { exact: true })
      .fill('Ihre Dateien lesen');
    await form
      .getByRole('radio', { name: 'Only the clients listed below' })
      .check();
    await form.getByLabel('Find a client', { exact: true }).fill('portal');
    await form.getByRole('button', { name: 'Add acme-portal' }).click();
    await form.getByLabel('Client ID', { exact: true }).fill(typed);
    await form.getByRole('button', { name: 'Add client', exact: true }).click();
    await expect(
      form.getByRole('button', { name: `Remove ${typed}` })
    ).toBeVisible();
    await form.getByRole('button', { name: 'Review the change' }).click();
    await expect(diff.locator('tr[data-path="scope"]')).toContainText(value);
    const clients = diff.locator('tr[data-path="clients"]');
    await expect(clients).toContainText(typed);
    await expect(clients).toHaveAttribute('data-class', 'security');
    await approve('created');
    await expect(
      page.getByRole('heading', { level: 1, name: value })
    ).toBeVisible();
    await expect(page.locator('[data-outcome]')).toContainText(
      'The scope was added to the catalog.'
    );

    // Its German text: the admin API's preview, then its diff.
    const change = page.getByRole('form', { name: 'Change the scope' });
    await change
      .getByLabel('Text in language 1', { exact: true })
      .fill('Ihre Dateien ansehen');
    await change.getByRole('button', { name: 'Review the change' }).click();
    const text = diff.locator('tr[data-path="text.de"]');
    await expect(text).toContainText('Ihre Dateien ansehen');
    await expect(text).toHaveAttribute('data-class', 'security');
    await approve('updated');
    await expect(page.locator('[data-outcome]')).toContainText(
      'The scope was changed.'
    );
    await expect(page.getByText('Ihre Dateien ansehen').first()).toBeVisible();

    // Its removal: the typed confirmation, then its diff, loosening.
    await page
      .getByRole('button', { name: 'Remove scope', exact: true })
      .click();
    const confirm = page.getByRole('alertdialog', {
      name: `Remove the scope ${value}?`,
    });
    await confirm.getByRole('textbox').fill(value);
    await confirm
      .getByRole('button', { name: 'Review the removal', exact: true })
      .click();
    await expect(diff.locator('tr[data-path="scope"]')).toHaveAttribute(
      'data-direction',
      'loosening'
    );
    await approve('deleted');
    await expect(page.locator('[data-outcome]')).toContainText(
      'The scope was removed from the catalog.'
    );
    await expect(
      page.getByRole('link', { name: value, exact: true })
    ).toHaveCount(0);

    const violations = await policy.read();
    expect(violations, describeViolations(violations)).toEqual([]);
  });
});

// #705: the resource server screens, end to end with JavaScript on, under the console's own
// policy, on Acme, whose resource servers no registered page lists. An operator-realm admin opens
// the queue of the ones waiting for an admin, opens Acme's Reports MCP server from it and approves
// it: the admin API's preview shows the status change as a loosening security change in the diff,
// and the save asks for a passkey approval on the approval page. The review says its developer is
// told by mail, which the admin API sends once the approval runs: the fake realm records it, and
// the check server answers what it recorded. After it, the page loads again and says what was
// done, and the queue no longer holds it.
const CONSOLE_RESOURCE_SERVERS = TARGETS.find(
  (target) => target.id === 'admin-console/resource-servers'
);
/** Acme's Reports MCP server, which waits for an admin, and Mary, its developer (fake realm). */
const REPORTS_SERVER_ID = 'f5000000-0000-4000-8000-000000000011';
const MARY_USER_ID = 'e1000000-0000-4000-8000-000000000011';

test.describe('the admin console’s resource server screens', () => {
  test.skip(
    CONSOLE_RESOURCE_SERVERS === undefined,
    'the admin console is not among the apps checked'
  );
  const servers = CONSOLE_RESOURCE_SERVERS as NonNullable<
    typeof CONSOLE_RESOURCE_SERVERS
  >;

  test('approves a pending resource server with a diff and a passkey', async ({
    page,
    context,
  }) => {
    test.setTimeout(120_000);
    const origin = new URL(servers.url).origin;
    expect(
      (await page.request.post(`${origin}/__checks/sign-in`)).status()
    ).toBe(204);
    const policy = await watchPolicy(page);
    const diff = page.getByRole('table', {
      name: 'The changes this save makes',
    });

    await page.goto(`${origin}/resource-servers?realm=${ACME_REALM_ID}`, {
      waitUntil: 'networkidle',
    });
    await expect(
      page.getByRole('heading', { level: 1, name: 'Resource servers' })
    ).toBeVisible();
    const queue = page.getByRole('list', {
      name: 'Resource servers waiting for approval',
    });
    await queue.getByRole('link', { name: 'Reports MCP', exact: true }).click();
    await page.waitForLoadState('networkidle');
    await expect(
      page.getByRole('heading', { level: 1, name: 'Reports MCP' })
    ).toBeVisible();

    await page.getByRole('button', { name: 'Approve', exact: true }).click();
    const status = diff.locator('tr[data-path="status"]');
    await expect(status).toContainText('Waiting for approval');
    await expect(status).toContainText('Approved');
    await expect(status).toHaveAttribute('data-class', 'security');
    await expect(status).toHaveAttribute('data-direction', 'loosening');
    await expect(
      page.getByText('Its developer is told by mail.')
    ).toBeVisible();

    await page.getByRole('button', { name: 'Save changes' }).click();
    const dialog = page.getByRole('dialog', { name: 'Approve this change' });
    await dialog.getByRole('button', { name: 'Continue to approval' }).click();
    const approvalLink = dialog.getByRole('link', {
      name: 'Open the approval page',
    });
    await expect(approvalLink).toBeVisible();
    const [approvalPage] = await Promise.all([
      context.waitForEvent('page'),
      approvalLink.click(),
    ]);
    await approvalPage
      .getByRole('button', { name: 'Approve with a passkey' })
      .click();
    await expect(approvalPage.getByRole('status')).toContainText('approved');
    await approvalPage.close();
    await page.waitForURL(/[?&]done=approved/, { timeout: 30_000 });
    await page.waitForLoadState('networkidle');
    await expect(page.locator('[data-outcome]')).toContainText(
      'The resource server was approved'
    );
    await expect(
      page.getByRole('button', { name: 'Disable', exact: true })
    ).toBeVisible();
    const notices = await page.request.get(`${origin}/__checks/review-notices`);
    expect(await notices.json()).toContainEqual({
      realmId: ACME_REALM_ID,
      resourceServerId: REPORTS_SERVER_ID,
      owner: MARY_USER_ID,
      outcome: 'approved',
    });

    await page.goto(`${origin}/resource-servers?realm=${ACME_REALM_ID}`, {
      waitUntil: 'networkidle',
    });
    await expect(
      queue.getByRole('link', { name: 'Reports MCP', exact: true })
    ).toHaveCount(0);

    const violations = await policy.read();
    expect(violations, describeViolations(violations)).toEqual([]);
  });
});

// #704: the token mapper screens, end to end with JavaScript on, under the console's own policy,
// on the Mappers tab of Acme's mobile app, which no registered page shows. An operator-realm admin
// adds a group-to-claim mapper: its diff, the step-up dialog and the approval page. After it, the
// tab loads again and says it was added, and the preview runs the mapper for Mary, a member of
// Acme's Auditors, whose name it shows in the access token's claims, and never a token. Each run
// adds a mapper of its own name, so a retry finds none taken.
const CONSOLE_CLIENT_MAPPERS = TARGETS.find(
  (target) => target.id === 'admin-console/client/mappers'
);

test.describe('the admin console’s token mapper screens', () => {
  test.skip(
    CONSOLE_CLIENT_MAPPERS === undefined,
    'the admin console is not among the apps checked'
  );
  const mappers = CONSOLE_CLIENT_MAPPERS as NonNullable<
    typeof CONSOLE_CLIENT_MAPPERS
  >;
  const ACME_MOBILE = 'c1000000-0000-4000-8000-000000000012';

  test('adds a group-to-claim mapper with a diff and a passkey, and previews it', async ({
    page,
    context,
  }) => {
    test.setTimeout(120_000);
    const origin = new URL(mappers.url).origin;
    expect(
      (await page.request.post(`${origin}/__checks/sign-in`)).status()
    ).toBe(204);
    const policy = await watchPolicy(page);
    const name = `Groups ${Date.now().toString(36)}`;
    const diff = page.getByRole('table', {
      name: 'The changes this save makes',
    });

    await page.goto(
      `${origin}/clients/${ACME_MOBILE}?realm=${ACME_REALM_ID}&tab=mappers`,
      {
        waitUntil: 'networkidle',
      }
    );
    await expect(
      page.getByRole('heading', { level: 2, name: 'Token mappers' })
    ).toBeVisible();
    await page
      .getByRole('button', { name: 'Add a mapper', exact: true })
      .click();
    const form = page.getByRole('form', { name: 'New mapper' });
    await form.getByLabel('Name', { exact: true }).fill(name);
    await form.getByLabel('Type', { exact: true }).selectOption('group');
    await form.getByLabel('Claim', { exact: true }).fill('groups');
    await form.getByRole('button', { name: 'Review the change' }).click();
    const claim = diff.locator('tr[data-path="claim"]');
    await expect(claim).toContainText('groups');
    await expect(claim).toHaveAttribute('data-class', 'security');
    await expect(claim).toHaveAttribute('data-direction', 'loosening');

    await page.getByRole('button', { name: 'Save changes' }).click();
    const dialog = page.getByRole('dialog', { name: 'Approve this change' });
    await dialog.getByRole('button', { name: 'Continue to approval' }).click();
    const approvalLink = dialog.getByRole('link', {
      name: 'Open the approval page',
    });
    await expect(approvalLink).toBeVisible();
    const [approvalPage] = await Promise.all([
      context.waitForEvent('page'),
      approvalLink.click(),
    ]);
    await approvalPage
      .getByRole('button', { name: 'Approve with a passkey' })
      .click();
    await expect(approvalPage.getByRole('status')).toContainText('approved');
    await approvalPage.close();
    await page.waitForURL(/[?&]done=mapper-created/, { timeout: 30_000 });
    await page.waitForLoadState('networkidle');
    await expect(page.locator('[data-outcome]')).toContainText(
      'The mapper was added.'
    );
    await expect(
      page.getByRole('heading', { level: 3, name: new RegExp(name) })
    ).toBeVisible();

    // The preview: the new mapper, for Mary, claims only.
    const preview = page.locator('[data-mapper-preview]');
    await preview
      .getByLabel('Mapper to preview', { exact: true })
      .selectOption({ label: name });
    await preview.getByLabel('Find an account', { exact: true }).fill('Mary');
    await preview
      .getByRole('button', { name: 'Find accounts', exact: true })
      .click();
    await preview.getByRole('radio', { name: /^Mary/ }).first().check();
    await preview
      .getByRole('button', { name: 'Preview the claims', exact: true })
      .click();
    await expect(
      preview.locator('[data-preview-token="access_token"]')
    ).toContainText('Auditors');
    await expect(
      preview.locator('[data-preview-token="id_token"]')
    ).toContainText('Auditors');
    await expect(
      preview.locator('[data-preview-token="userinfo"]')
    ).toContainText('Adds nothing.');

    const violations = await policy.read();
    expect(violations, describeViolations(violations)).toEqual([]);
  });
});

// #714: the identity provider screens, end to end with JavaScript on, under the console's own
// policy, on Acme, whose provider list no registered page shows. An operator-realm admin adds a
// generic OpenID Connect provider: the redirect URI to register shows as the alias is typed, the
// client secret is sealed before the review, whose diff says only that one is set, and the save
// asks for a passkey approval. Then the admin tests the provider, which names the endpoints a
// sign-in would use, and moves it to the top of the list, which is one more change. Each run adds
// a provider of its own alias, so a retry finds none taken.
const CONSOLE_PROVIDERS = TARGETS.find(
  (target) => target.id === 'admin-console/identity-providers'
);

test.describe('the admin console’s identity provider screens', () => {
  test.skip(
    CONSOLE_PROVIDERS === undefined,
    'the admin console is not among the apps checked'
  );
  const providers = CONSOLE_PROVIDERS as NonNullable<typeof CONSOLE_PROVIDERS>;

  test('adds a generic OIDC provider with a diff and a passkey, tests it and moves it up', async ({
    page,
    context,
  }) => {
    test.setTimeout(120_000);
    const origin = new URL(providers.url).origin;
    expect(
      (await page.request.post(`${origin}/__checks/sign-in`)).status()
    ).toBe(204);
    const policy = await watchPolicy(page);
    const alias = `e2e_${Date.now().toString(36)}`;
    const type = `oidc_${alias}`;
    const name = `Northwind ${alias}`;
    const issuer = 'https://login.northwind.example';
    const secret = 'northwind client secret';
    const diff = page.getByRole('table', {
      name: 'The changes this save makes',
    });

    /** Save the change under review, approve it with the passkey, and wait for the page after it. */
    const approve = async (done: string) => {
      await page.getByRole('button', { name: 'Save changes' }).click();
      const dialog = page.getByRole('dialog', { name: 'Approve this change' });
      await dialog
        .getByRole('button', { name: 'Continue to approval' })
        .click();
      const approvalLink = dialog.getByRole('link', {
        name: 'Open the approval page',
      });
      await expect(approvalLink).toBeVisible();
      const [approvalPage] = await Promise.all([
        context.waitForEvent('page'),
        approvalLink.click(),
      ]);
      await approvalPage
        .getByRole('button', { name: 'Approve with a passkey' })
        .click();
      await expect(approvalPage.getByRole('status')).toContainText('approved');
      await approvalPage.close();
      await page.waitForURL(new RegExp(`[?&]done=${done}`), {
        timeout: 30_000,
      });
      await page.waitForLoadState('networkidle');
    };

    await page.goto(`${origin}/identity-providers?realm=${ACME_REALM_ID}`, {
      waitUntil: 'networkidle',
    });
    await expect(
      page.getByRole('heading', { level: 1, name: 'Identity providers' })
    ).toBeVisible();
    await page
      .getByRole('link', { name: 'Add an identity provider', exact: true })
      .click();
    await page.waitForLoadState('networkidle');

    // The form: the redirect URI follows the alias, and the client secret is typed hidden.
    const form = page.getByRole('form', { name: 'The new provider' });
    await form.getByLabel('Name', { exact: true }).fill(name);
    await form.getByLabel('Alias', { exact: true }).fill(alias);
    await expect(page.locator('[data-redirect-uri]')).toContainText(
      `/upstream/${type}/callback`
    );
    await form.getByLabel('Issuer', { exact: true }).fill(issuer);
    await form.getByLabel('Client ID', { exact: true }).fill('qauth-acme');
    await form.getByLabel('Client secret', { exact: true }).fill(secret);
    await form
      .getByLabel('Icon', { exact: true })
      .selectOption({ label: 'Building' });
    await form.getByRole('button', { name: 'Review the change' }).click();

    // The diff: the issuer as a loosening security change, the secret masked.
    const line = diff.locator('tr[data-path="issuer"]');
    await expect(line).toContainText(issuer);
    await expect(line).toHaveAttribute('data-class', 'security');
    await expect(line).toHaveAttribute('data-direction', 'loosening');
    await expect(diff.locator('tr[data-path="clientSecret"]')).toContainText(
      'never shown'
    );
    await expect(diff).not.toContainText(secret);
    await approve('created');
    await expect(page.getByRole('heading', { level: 1, name })).toBeVisible();
    await expect(page.locator('[data-outcome]')).toContainText(
      'The identity provider was added.'
    );
    await expect(page.locator('[data-redirect-uri]')).toContainText(
      `/upstream/${type}/callback`
    );
    expect(await page.content()).not.toContain(secret);

    // The test: the endpoints of the discovery document, with no approval.
    const check = page.locator('[data-provider-test]');
    await check.getByRole('button', { name: 'Test the provider' }).click();
    await expect(check.locator('[data-test-ok="true"]')).toBeVisible();
    await expect(check).toContainText(`${issuer}/token`);

    // The order: up to the top, then its diff, neutral.
    await page.goto(`${origin}/identity-providers?realm=${ACME_REALM_ID}`, {
      waitUntil: 'networkidle',
    });
    const up = page.getByRole('button', { name: `Move ${name} up` });
    while (await up.isEnabled()) await up.click();
    await page.getByRole('button', { name: 'Review the new order' }).click();
    await expect(diff.locator('tr[data-path="order"]')).toHaveAttribute(
      'data-direction',
      'neutral'
    );
    await approve('reordered');
    await expect(page.locator('[data-outcome]')).toContainText(
      'The new order is saved.'
    );
    await expect(page.locator('[data-provider]').first()).toHaveAttribute(
      'data-provider',
      type
    );

    const violations = await policy.read();
    expect(violations, describeViolations(violations)).toEqual([]);
  });
});

// #1509: the webhook screens, end to end with JavaScript on, under the console's own policy, on
// Acme, which holds no webhook and whose webhooks no registered page shows. An operator-realm admin
// adds a webhook with one event type picked from the catalog, whose signing secret shows once, in a
// dialog; sends it a test event and reads the destination's answer; finds the delivery in the
// history, narrowed by its result, and sends it again; rotates the secret, which shows the new one
// once and says how long the old one stays valid; and deletes the webhook. Each change is a diff
// and a passkey approval, and no page holds a secret. Each run adds a webhook of its own address.
const CONSOLE_WEBHOOKS = TARGETS.find(
  (target) => target.id === 'admin-console/webhooks'
);

test.describe('the admin console’s webhook screens', () => {
  test.skip(
    CONSOLE_WEBHOOKS === undefined,
    'the admin console is not among the apps checked'
  );
  const webhooks = CONSOLE_WEBHOOKS as NonNullable<typeof CONSOLE_WEBHOOKS>;

  test('adds a webhook, tests it, sends a delivery again, rotates its secret and deletes it', async ({
    page,
    context,
  }) => {
    test.setTimeout(180_000);
    const origin = new URL(webhooks.url).origin;
    expect(
      (await page.request.post(`${origin}/__checks/sign-in`)).status()
    ).toBe(204);
    const policy = await watchPolicy(page);
    const host = `hooks-${Date.now().toString(36)}.example`;
    const destination = `https://${host}/qauth`;
    const diff = page.getByRole('table', {
      name: 'The changes this save makes',
    });

    /** Save the change under review and approve it with the passkey. */
    const approve = async () => {
      await page.getByRole('button', { name: 'Save changes' }).click();
      const dialog = page.getByRole('dialog', { name: 'Approve this change' });
      await dialog
        .getByRole('button', { name: 'Continue to approval' })
        .click();
      const approvalLink = dialog.getByRole('link', {
        name: 'Open the approval page',
      });
      await expect(approvalLink).toBeVisible();
      const [approvalPage] = await Promise.all([
        context.waitForEvent('page'),
        approvalLink.click(),
      ]);
      await approvalPage
        .getByRole('button', { name: 'Approve with a passkey' })
        .click();
      await expect(approvalPage.getByRole('status')).toContainText('approved');
      await approvalPage.close();
    };
    const loaded = async (query: RegExp) => {
      await page.waitForURL(query, { timeout: 30_000 });
      await page.waitForLoadState('networkidle');
    };
    /** Read the secret its dialog shows, then close the dialog. */
    const takeSecret = async (title: string) => {
      const dialog = page.getByRole('dialog', { name: title });
      await expect(dialog).toBeVisible({ timeout: 30_000 });
      const secret = await dialog.getByText(/^whsec_/).innerText();
      expect(secret).toMatch(/^whsec_[A-Za-z0-9+/]{43}=$/);
      // Escape does not close it: the secret is gone once it does.
      await page.keyboard.press('Escape');
      await expect(dialog).toBeVisible();
      return { dialog, secret: secret.trim() };
    };

    // The empty list says what a webhook is for, and leads to the form.
    await page.goto(`${origin}/webhooks?realm=${ACME_REALM_ID}`, {
      waitUntil: 'networkidle',
    });
    await expect(
      page.getByRole('heading', { level: 1, name: 'Webhooks' })
    ).toBeVisible();
    await page
      .getByRole('link', { name: 'Add a webhook', exact: true })
      .click();
    await page.waitForLoadState('networkidle');

    // A destination the egress check refuses says why on its field, and the form keeps its values.
    const form = page.getByRole('form', { name: 'The new webhook' });
    const url = form.getByLabel('Destination', { exact: true });
    await url.fill('https://metadata.internal/hook');
    await form.getByLabel('Description', { exact: true }).fill('End to end');
    await form
      .getByLabel('Find an event type', { exact: true })
      .fill('signed in');
    await form
      .getByRole('checkbox', { name: 'Signed in', exact: true })
      .check();
    await form.getByRole('button', { name: 'Review the change' }).click();
    await approve();
    const refusal = page.getByRole('dialog', { name: 'Approve this change' });
    await expect(refusal).toContainText('The change was not made.', {
      timeout: 30_000,
    });
    await refusal.getByRole('button', { name: 'Cancel' }).click();
    await page.getByRole('button', { name: 'Back to editing' }).click();
    await expect(url).toHaveAccessibleDescription(/only to public addresses/);
    await expect(form.getByText('1 event type picked.')).toBeVisible();
    await url.fill(destination);
    await form.getByRole('button', { name: 'Review the change' }).click();
    await expect(diff.locator('tr[data-path="url"]')).toContainText(
      destination
    );
    await expect(diff.locator('tr[data-path="url"]')).toHaveAttribute(
      'data-class',
      'security'
    );
    await approve();
    const first = await takeSecret('Your webhook is added');
    await first.dialog
      .getByRole('button', { name: "I've stored the secret" })
      .click();
    await loaded(/[?&]done=created/);
    await expect(
      page.getByRole('heading', { level: 1, name: destination })
    ).toBeVisible();
    await expect(page.locator('[data-outcome]')).toContainText(
      'The webhook was added.'
    );
    expect(await page.content()).not.toContain(first.secret);

    // The test event: the page waits for the destination's answer and shows it.
    await page.getByRole('button', { name: 'Send a test event' }).click();
    await expect(diff.locator('tr[data-path="test"]')).toContainText(
      destination
    );
    await approve();
    await loaded(/[?&]test=/);
    await expect(page.locator('[data-test-answer="delivered"]')).toContainText(
      'The destination took the test event.'
    );

    // The history holds it, under its result alone too, with its attempt.
    const filters = page.getByRole('search', { name: 'Filter the deliveries' });
    await filters
      .getByLabel('Result', { exact: true })
      .selectOption({ label: 'Delivered' });
    await filters.getByRole('button', { name: 'Show deliveries' }).click();
    await loaded(/[?&]result=delivered/);
    const delivery = page.locator('[data-delivery]');
    await expect(delivery).toHaveCount(1);
    await expect(delivery).toContainText('Webhook test event');
    const event = await delivery.getAttribute('data-event');
    await delivery.getByText('1 attempt').click();
    await expect(delivery.locator('[data-attempt="delivered"]')).toContainText(
      '200'
    );

    // Send again: the same event, tried once more, to the destination the review names. The history
    // of delivered events no longer holds it, and links to every result, which does.
    await delivery.getByRole('button', { name: /^Send again/ }).click();
    await expect(diff.locator('tr[data-path="delivery"]')).toContainText(
      'Sent again'
    );
    await expect(diff.locator('tr[data-path="url"]')).toContainText(
      destination
    );
    await approve();
    await loaded(/[?&]done=redelivered/);
    await expect(page.locator('[data-outcome]')).toContainText(
      'The event is on its way again.'
    );
    await page
      .getByRole('link', { name: 'Show every result', exact: true })
      .click();
    await page.waitForLoadState('networkidle');
    await expect(delivery).toHaveAttribute('data-event', event ?? '');
    await expect(delivery).toHaveAttribute('data-status', 'delivered');
    await expect(delivery).toContainText('2 attempts');

    // The rotation: the new secret once, and how long the old one stays valid.
    await page.getByRole('link', { name: 'Settings', exact: true }).click();
    await page.waitForLoadState('networkidle');
    await page
      .getByLabel('Keep the old secret valid for', { exact: true })
      .selectOption('1 hour');
    await page.getByRole('button', { name: 'Make a new secret' }).click();
    await expect(diff.locator('tr[data-path="overlapSeconds"]')).toContainText(
      '1 hour'
    );
    await expect(diff).not.toContainText('whsec_');
    await approve();
    const second = await takeSecret('The new signing secret');
    expect(second.secret).not.toBe(first.secret);
    await expect(second.dialog.locator('[data-old-secret]')).toContainText(
      'The old secret stays valid until'
    );
    await second.dialog
      .getByRole('button', { name: "I've stored the secret" })
      .click();
    await loaded(/[?&]done=rotated/);
    await expect(page.getByText(/^Valid until /)).toBeVisible();
    expect(await page.content()).not.toContain('whsec_');

    // The deletion, behind a typed confirmation.
    await page
      .getByRole('button', { name: 'Delete the webhook', exact: true })
      .click();
    const confirmation = page.getByRole('alertdialog', {
      name: 'Delete this webhook?',
    });
    await confirmation.getByRole('textbox').fill(host);
    await confirmation
      .getByRole('button', { name: 'Review the deletion' })
      .click();
    await expect(diff.locator('tr[data-path="url"]')).toHaveAttribute(
      'data-direction',
      'tightening'
    );
    await approve();
    await loaded(/\/webhooks\?(?:.*&)?done=deleted/);
    await expect(page.locator('[data-outcome]')).toContainText(
      'The webhook was deleted.'
    );
    await expect(page.getByText(destination)).toHaveCount(0);

    const violations = await policy.read();
    expect(violations, describeViolations(violations)).toEqual([]);
  });
});

// #701: the client screens, end to end with JavaScript on, under the console's own policy, on
// Acme, whose clients no registered page shows. An operator-realm admin creates a web app with the
// type-first wizard (a security change: its diff, the step-up dialog and the approval page), adds
// a second secret to it and retires the first, then revokes one of Acme portal's refresh tokens,
// which only takes access away and runs at once. A redirect URI added to Acme's mobile app shows
// in the admin API's preview, and the save asks for a passkey approval. Acme portal's own sign-in
// policy asks for MFA and stops, and Acme's machine client is given a role and loses it (#1511),
// so each is left as it was. The operator realm's
// client registered from its metadata document is read-only. Each run creates a client of its
// own name, so a retry finds none taken.
const CONSOLE_CLIENT = TARGETS.find(
  (target) => target.id === 'admin-console/client'
);

test.describe('the admin console’s client screens', () => {
  test.skip(
    CONSOLE_CLIENT === undefined,
    'the admin console is not among the apps checked'
  );
  const client = CONSOLE_CLIENT as NonNullable<typeof CONSOLE_CLIENT>;
  const ACME_PORTAL = 'c1000000-0000-4000-8000-000000000011';
  const ACME_MOBILE = 'c1000000-0000-4000-8000-000000000012';
  const ACME_SYNC = 'c1000000-0000-4000-8000-000000000013';
  const CIMD_CLIENT = 'c1000000-0000-4000-8000-000000000004';

  /** Save the change under review and open its step-up dialog: Continue starts it. */
  const saveAndContinue = async (page: Page) => {
    await page.getByRole('button', { name: 'Save changes' }).click();
    const dialog = page.getByRole('dialog', { name: 'Approve this change' });
    await dialog.getByRole('button', { name: 'Continue to approval' }).click();
    return dialog;
  };

  /** Approve the change the step-up dialog filed, with the passkey, on the approval page. */
  const approveWithPasskey = async (page: Page, context: BrowserContext) => {
    const dialog = page.getByRole('dialog', { name: 'Approve this change' });
    const approvalLink = dialog.getByRole('link', {
      name: 'Open the approval page',
    });
    await expect(approvalLink).toBeVisible();
    const [approvalPage] = await Promise.all([
      context.waitForEvent('page'),
      approvalLink.click(),
    ]);
    await approvalPage
      .getByRole('button', { name: 'Approve with a passkey' })
      .click();
    await expect(approvalPage.getByRole('status')).toContainText('approved');
    await approvalPage.close();
  };

  const settled = async (page: Page, done: string) => {
    await page.waitForURL(new RegExp(`[?&]done=${done}`), { timeout: 30_000 });
    await page.waitForLoadState('networkidle');
  };

  test('creates a client with the wizard, rotates its secret and revokes a refresh token', async ({
    page,
    context,
  }) => {
    test.setTimeout(150_000);
    const origin = new URL(client.url).origin;
    expect(
      (await page.request.post(`${origin}/__checks/sign-in`)).status()
    ).toBe(204);
    const policy = await watchPolicy(page);
    const name = `Ledger ${Date.now().toString(36)}`;
    const diff = page.getByRole('table', {
      name: 'The changes this save makes',
    });

    // The wizard: a web app, its name and redirect URI, then its review and the step-up.
    await page.goto(`${origin}/clients/new?realm=${ACME_REALM_ID}`, {
      waitUntil: 'networkidle',
    });
    const web = page.getByRole('radio', { name: /^A web app with a backend/ });
    await web.check();
    await web.press('Enter');
    await page.getByRole('textbox', { name: 'Name', exact: true }).fill(name);
    await page
      .getByRole('textbox', { name: 'Redirect URIs' })
      .fill('https://ledger.acme.example/callback');
    await page
      .getByRole('textbox', { name: 'Name', exact: true })
      .press('Enter');
    await expect(
      page.getByRole('heading', { level: 2, name: 'Review your client' })
    ).toBeFocused();
    await page.getByRole('button', { name: 'Create client' }).click();
    await expect(diff.locator('tr[data-path="name"]')).toContainText(name);
    await saveAndContinue(page);
    await approveWithPasskey(page, context);
    await expect(
      page.getByRole('heading', { level: 2, name: `${name} is ready` })
    ).toBeVisible();
    await expect(
      page.getByRole('group', { name: 'Client secret' })
    ).toBeVisible();
    await page.getByRole('link', { name: `Open ${name}` }).click();
    await settled(page, 'created');
    await expect(page.getByRole('heading', { level: 1, name })).toBeVisible();

    // Its secret, rotated: a second one, shown once, then the first retired.
    await page.getByRole('link', { name: 'Credentials', exact: true }).click();
    await page.waitForLoadState('networkidle');
    await page.getByRole('textbox', { name: 'Label' }).fill('Rotation');
    await page.getByRole('button', { name: 'Add a secret' }).click();
    await expect(diff.locator('tr[data-path="secrets"]')).toBeVisible();
    await saveAndContinue(page);
    await approveWithPasskey(page, context);
    const reveal = page.getByRole('dialog', { name: 'New client secret' });
    await expect(reveal).toBeVisible();
    await reveal
      .getByRole('button', { name: "I've stored the secret" })
      .click();
    await settled(page, 'secret-added');
    await page.getByRole('button', { name: 'Retire Initial' }).click();
    await expect(diff.locator('tr[data-path="secret"]')).toHaveAttribute(
      'data-direction',
      'tightening'
    );
    await saveAndContinue(page);
    await settled(page, 'secret-retired');
    const secrets = page.getByRole('list', { name: 'Client secrets' });
    await expect(secrets).toContainText('Rotation');
    await expect(secrets).not.toContainText('Initial');

    // One of Acme portal's refresh tokens: its confirmation, then a write, with no approval.
    await page.goto(
      `${origin}/clients/${ACME_PORTAL}?realm=${ACME_REALM_ID}&tab=sessions`,
      {
        waitUntil: 'networkidle',
      }
    );
    // A retry finds one fewer: it revokes whichever is first.
    const revoke = page.getByRole('button', {
      name: /^Revoke the refresh token of /,
    });
    const before = await revoke.count();
    expect(before).toBeGreaterThan(0);
    await revoke.first().click();
    const confirm = page.getByRole('alertdialog', {
      name: 'Revoke this refresh token?',
    });
    await confirm.getByRole('button', { name: 'Revoke token' }).click();
    await expect(revoke).toHaveCount(before - 1);

    const violations = await policy.read();
    expect(violations, describeViolations(violations)).toEqual([]);
  });

  test('shows a redirect URI change in the diff and asks for a passkey approval', async ({
    page,
    context,
  }) => {
    test.setTimeout(120_000);
    const origin = new URL(client.url).origin;
    expect(
      (await page.request.post(`${origin}/__checks/sign-in`)).status()
    ).toBe(204);
    const policy = await watchPolicy(page);
    const added = `com.acme.mobile:/callback-${Date.now().toString(36)}`;
    const diff = page.getByRole('table', {
      name: 'The changes this save makes',
    });

    await page.goto(
      `${origin}/clients/${ACME_MOBILE}?realm=${ACME_REALM_ID}&tab=access`,
      {
        waitUntil: 'networkidle',
      }
    );
    const form = page.getByRole('form', { name: 'Access' });
    const uris = form.getByRole('textbox', {
      name: 'Redirect URIs',
      exact: true,
    });
    await uris.fill(`${await uris.inputValue()}\n${added}`);
    await form.getByRole('button', { name: 'Review the change' }).click();
    const row = diff.locator('tr[data-path="redirectUris"]');
    await expect(row).toContainText(added);
    await expect(row).toHaveAttribute('data-class', 'security');
    await expect(row).toHaveAttribute('data-direction', 'loosening');
    const dialog = await saveAndContinue(page);
    await expect(
      dialog.getByRole('link', { name: 'Open the approval page' })
    ).toBeVisible();
    await approveWithPasskey(page, context);
    await settled(page, 'updated');
    await expect(page.locator('[data-outcome]')).toContainText(
      'The client was changed.'
    );
    expect(
      await page
        .getByRole('textbox', { name: 'Redirect URIs', exact: true })
        .inputValue()
    ).toContain(added);

    const violations = await policy.read();
    expect(violations, describeViolations(violations)).toEqual([]);
  });

  // #1511: the client's own sign-in policy asks for MFA at once, a write; back to the realm's is a
  // security change, which a passkey approves. A retry may find the first already stored.
  test('asks more of one client’s sign-ins at once, and less only once approved', async ({
    page,
    context,
  }) => {
    test.setTimeout(120_000);
    const origin = new URL(client.url).origin;
    expect(
      (await page.request.post(`${origin}/__checks/sign-in`)).status()
    ).toBe(204);
    const policy = await watchPolicy(page);
    const row = page
      .getByRole('table', { name: 'The changes this save makes' })
      .locator('tr[data-path="signInPolicy"]');
    const form = page.getByRole('form', { name: 'Sign-in to this client' });
    const mfa = form.getByRole('combobox', {
      name: 'MFA for this client',
      exact: true,
    });
    const review = form.getByRole('button', { name: 'Review the change' });

    await page.goto(`${origin}/clients/${ACME_PORTAL}?realm=${ACME_REALM_ID}`, {
      waitUntil: 'networkidle',
    });
    if ((await mfa.inputValue()) !== 'required') {
      await mfa.selectOption('required');
      await review.click();
      await expect(row).toContainText('MFA: Required');
      await expect(row).toHaveAttribute('data-class', 'write');
      await page.getByRole('button', { name: 'Save changes' }).click();
      await settled(page, 'updated');
      await expect(mfa).toHaveValue('required');
    }

    await mfa.selectOption('');
    await review.click();
    await expect(row).toHaveAttribute('data-class', 'security');
    await expect(row).toHaveAttribute('data-direction', 'loosening');
    await saveAndContinue(page);
    await approveWithPasskey(page, context);
    await expect(mfa).toHaveValue('', { timeout: 30_000 });

    const violations = await policy.read();
    expect(violations, describeViolations(violations)).toEqual([]);
  });

  // #1511: a role given to a machine client's own service account, then taken away, each approved
  // with a passkey. A retry may find it held already.
  test('gives a client’s service account a role, and takes it away', async ({
    page,
    context,
  }) => {
    test.setTimeout(120_000);
    const origin = new URL(client.url).origin;
    expect(
      (await page.request.post(`${origin}/__checks/sign-in`)).status()
    ).toBe(204);
    const policy = await watchPolicy(page);
    const section = page.getByRole('region', { name: 'Service account roles' });
    const remove = section.getByRole('button', { name: 'Remove analyst' });

    await page.goto(
      `${origin}/clients/${ACME_SYNC}?realm=${ACME_REALM_ID}&tab=roles`,
      {
        waitUntil: 'networkidle',
      }
    );
    if ((await remove.count()) === 0) {
      await section
        .getByRole('combobox', { name: 'Role to assign' })
        .selectOption('analyst');
      await section.getByRole('button', { name: 'Review the change' }).click();
      await saveAndContinue(page);
      await approveWithPasskey(page, context);
      await settled(page, 'service-role-assigned');
    }
    await remove.click();
    await saveAndContinue(page);
    await approveWithPasskey(page, context);
    await settled(page, 'service-role-removed');
    await expect(remove).toHaveCount(0);

    const violations = await policy.read();
    expect(violations, describeViolations(violations)).toEqual([]);
  });

  test('keeps a client registered from its metadata document read-only', async ({
    page,
  }) => {
    const origin = new URL(client.url).origin;
    expect(
      (await page.request.post(`${origin}/__checks/sign-in`)).status()
    ).toBe(204);
    const policy = await watchPolicy(page);
    for (const tab of ['settings', 'access', 'credentials']) {
      await page.goto(`${origin}/clients/${CIMD_CLIENT}?tab=${tab}`, {
        waitUntil: 'networkidle',
      });
      await expect(
        page.getByRole('link', { name: 'Open its metadata document' })
      ).toHaveAttribute('href', 'https://agent.example.com/client.json');
      for (const review of await page
        .getByRole('button', { name: 'Review the change' })
        .all()) {
        await expect(review).toBeDisabled();
      }
      for (const field of await page
        .locator('main form input, main form textarea')
        .all()) {
        await expect(field).toBeDisabled();
      }
    }
    await page.goto(`${origin}/clients/${CIMD_CLIENT}?tab=danger`, {
      waitUntil: 'networkidle',
    });
    await expect(
      page.getByRole('button', { name: 'Delete the client' })
    ).toHaveCount(0);

    const violations = await policy.read();
    expect(violations, describeViolations(violations)).toEqual([]);
  });
});

// #1505: the realm screens, end to end with JavaScript on, under the console's own policy. An
// operator-realm admin creates a realm, adds an endpoint host (after a wildcard and a host another
// realm has are refused on the field), creates its sandbox, disables it, and deletes both, the
// sandbox first. The creations and the deletions are security operations: each goes through the
// step-up dialog and the approval page. The host and the disabling are writes, saved at once. The
// realms this browser creates are seen by it alone (the fake realm's `privateRealms`), so no other
// check's page changes under it. Then the operator realm's page offers no disable and no delete,
// and an admin who is listed the operator realm alone reads how to split it.
const CONSOLE_REALMS = TARGETS.find(
  (target) => target.id === 'admin-console/realms'
);
const OPERATOR_REALM_ID = '0b9c4f6e-6c3e-4c84-9d0e-5f3b7d2a1c01';
/** The operator realm's second security admin, whose grant names that realm alone (fake realm). */
const OPERATOR_ONLY_ADMIN_SUBJECT = '6c7d8e9f-0a1b-4c2d-8e3f-4a5b6c7d8e9f';

test.describe('the admin console’s realm screens', () => {
  test.skip(
    CONSOLE_REALMS === undefined,
    'the admin console is not among the apps checked'
  );
  const realms = CONSOLE_REALMS as NonNullable<typeof CONSOLE_REALMS>;

  test('creates a realm, adds a host, creates its sandbox, disables it and deletes both', async ({
    page,
    context,
  }) => {
    test.setTimeout(180_000);
    const origin = new URL(realms.url).origin;
    expect(
      (await page.request.post(`${origin}/__checks/sign-in`)).status()
    ).toBe(204);
    const policy = await watchPolicy(page);
    const run = Date.now().toString(36);
    const name = `Initech ${run}`;
    const host = `initech-${run}.example`;
    const diff = page.getByRole('table', {
      name: 'The changes this save makes',
    });
    const stepUp = page.getByRole('dialog', { name: 'Approve this change' });

    const landed = async (done: string) => {
      await page.waitForURL(new RegExp(`[?&]done=${done}`), {
        timeout: 30_000,
      });
      await page.waitForLoadState('networkidle');
    };
    /** Save the change under review, approve it with the passkey, and wait for the page after it. */
    const approve = async (done: string) => {
      await page.getByRole('button', { name: 'Save changes' }).click();
      await stepUp
        .getByRole('button', { name: 'Continue to approval' })
        .click();
      const approvalLink = stepUp.getByRole('link', {
        name: 'Open the approval page',
      });
      await expect(approvalLink).toBeVisible();
      const [approvalPage] = await Promise.all([
        context.waitForEvent('page'),
        approvalLink.click(),
      ]);
      await approvalPage
        .getByRole('button', { name: 'Approve with a passkey' })
        .click();
      await expect(approvalPage.getByRole('status')).toContainText('approved');
      await approvalPage.close();
      await landed(done);
    };
    /** Save a write under review: it runs at once, with no step-up. */
    const save = async (done: string) => {
      await page.getByRole('button', { name: 'Save changes' }).click();
      await landed(done);
      await expect(stepUp).toHaveCount(0);
    };
    /** Delete the realm the page shows, `realm`, behind its name typed. */
    const remove = async (realm: string) => {
      await page
        .getByRole('button', { name: 'Delete realm', exact: true })
        .click();
      const confirm = page.getByRole('alertdialog', {
        name: `Delete the realm ${realm}?`,
      });
      const goOn = confirm.getByRole('button', {
        name: 'Review the deletion',
        exact: true,
      });
      await confirm.getByRole('textbox').fill('another realm');
      await expect(goOn).toBeDisabled();
      await confirm.getByRole('textbox').fill(realm);
      await goOn.click();
      await expect(diff.locator('tr[data-path="realm"]')).toHaveAttribute(
        'data-class',
        'security'
      );
      await approve('deleted');
      await expect(page.locator('[data-outcome]')).toContainText(
        'The realm was deleted.'
      );
      await expect(
        page.getByRole('link', { name: realm, exact: true })
      ).toHaveCount(0);
    };

    // The new realm: what is permanent and what is the operator's is said before the save. A
    // wildcard is refused on the field, before anything is sent.
    await page.goto(`${origin}/realms`, { waitUntil: 'networkidle' });
    await expect(
      page.getByRole('heading', { level: 1, name: 'Realms' })
    ).toBeVisible();
    await page.getByRole('link', { name: 'New realm', exact: true }).click();
    const create = page.getByRole('form', { name: 'Name and issuer' });
    await expect(create).toContainText('The issuer host is permanent.');
    await expect(create).toContainText('DNS and TLS are yours to set up');
    await page.waitForLoadState('networkidle');
    await create.getByLabel('Name', { exact: true }).fill(name);
    const issuer = create.getByLabel('Issuer', { exact: true });
    await issuer.fill(`https://*.${host}`);
    await create.getByRole('button', { name: 'Review the change' }).click();
    await expect(issuer).toHaveAttribute('aria-invalid', 'true');
    await expect(create.locator('[data-field-error]')).toContainText(
      'wildcard'
    );
    await issuer.fill(`https://${host}`);
    await create.getByRole('button', { name: 'Review the change' }).click();
    const issuerHost = diff.locator('tr[data-path="issuerHost"]');
    await expect(issuerHost).toContainText(host);
    await expect(issuerHost).toHaveAttribute('data-class', 'security');
    await approve('created');
    await expect(page.getByRole('heading', { level: 1, name })).toBeVisible();
    await expect(page.locator('[data-outcome]')).toContainText(
      'The realm was created.'
    );

    // An endpoint host: the admin API's refusals come back to the field, with what was typed.
    const addHost = page.getByRole('form', { name: 'Add an endpoint host' });
    const field = addHost.getByLabel('Endpoint host', { exact: true });
    for (const [refused, reason] of [
      [`*.${host}`, 'Realm host is a wildcard; a realm owns exact hosts only'],
      ['acme.example', 'A realm of this deployment has this host already.'],
    ] as const) {
      await field.fill(refused);
      await addHost.getByRole('button', { name: 'Review the change' }).click();
      await page.getByRole('button', { name: 'Save changes' }).click();
      await expect(addHost.locator('[data-field-error]')).toContainText(reason);
      await expect(field).toHaveValue(refused);
      await expect(field).toHaveAttribute('aria-invalid', 'true');
      await expect(field).toBeFocused();
    }
    await field.fill(`auth-${run}.internal`);
    await addHost.getByRole('button', { name: 'Review the change' }).click();
    await expect(diff.locator('tr[data-path="host"]')).toHaveAttribute(
      'data-class',
      'write'
    );
    await save('host-added');
    await expect(
      page.locator(`[data-host="auth-${run}.internal"]`)
    ).toBeVisible();

    // Its paired sandbox, whose page links back to it.
    const sandbox = page.getByRole('form', { name: 'Create the sandbox' });
    await expect(sandbox).toContainText('The issuer host is permanent.');
    await sandbox.getByLabel('Name', { exact: true }).fill(`${name} sandbox`);
    await sandbox
      .getByLabel('Issuer', { exact: true })
      .fill(`https://sandbox.${host}`);
    await sandbox.getByRole('button', { name: 'Review the change' }).click();
    await expect(diff.locator('tr[data-path="sandboxOf"]')).toContainText(name);
    await approve('sandbox-created');
    await expect(
      page.getByRole('heading', { level: 1, name: `${name} sandbox` })
    ).toBeVisible();
    await page
      .getByRole('link', { name: `Open the live realm ${name}`, exact: true })
      .click();

    // The live realm: paired, disabled at once, and not deleted before its sandbox.
    await expect(
      page.getByRole('heading', { level: 1, name, exact: true })
    ).toBeVisible();
    await page.waitForLoadState('networkidle');
    await expect(
      page.getByRole('button', { name: 'Delete realm', exact: true })
    ).toHaveCount(0);
    await page
      .getByRole('button', { name: 'Disable realm', exact: true })
      .click();
    await expect(
      page.getByRole('heading', { name: `Review disabling ${name}` })
    ).toBeVisible();
    await expect(diff.locator('tr[data-path="enabled"]')).toContainText(
      'Disabled'
    );
    await save('disabled');
    await expect(page.locator('section[data-realm]')).toHaveAttribute(
      'data-enabled',
      'false'
    );
    await page
      .getByRole('region', { name: 'Delete the realm' })
      .getByRole('link', {
        name: `Open the sandbox ${name} sandbox`,
        exact: true,
      })
      .click();
    await page.waitForLoadState('networkidle');
    await remove(`${name} sandbox`);
    await page.getByRole('link', { name, exact: true }).click();
    await page.waitForLoadState('networkidle');
    await remove(name);

    const violations = await policy.read();
    expect(violations, describeViolations(violations)).toEqual([]);
  });

  test('offers no disable and no delete of the operator realm', async ({
    page,
  }) => {
    const origin = new URL(realms.url).origin;
    await page.goto(`${origin}/realms/${OPERATOR_REALM_ID}`, {
      waitUntil: 'networkidle',
    });
    await expect(
      page.getByText('The operator realm is never disabled or deleted')
    ).toBeVisible();
    for (const name of [/Disable/, /Enable/, /Delete/]) {
      await expect(page.getByRole('button', { name })).toHaveCount(0);
    }
    await expect(
      page.getByRole('form', { name: 'Create the sandbox' })
    ).toHaveCount(0);
  });

  test('explains the operator-realm split while the operator realm is the only one listed', async ({
    page,
  }) => {
    const origin = new URL(realms.url).origin;
    const signIn = `${origin}/__checks/sign-in?as=${OPERATOR_ONLY_ADMIN_SUBJECT}`;
    expect((await page.request.post(signIn)).status()).toBe(204);
    const policy = await watchPolicy(page);
    for (const path of ['/realms', '/realms/new']) {
      await page.goto(`${origin}${path}`, { waitUntil: 'networkidle' });
      const split = page.locator('[data-split-first]');
      await expect(split).toContainText('Split the operator realm first');
      await expect(split.locator('pre')).toContainText(
        `qauth realm split --realm ${OPERATOR_REALM_ID}`
      );
    }
    await expect(
      page.getByRole('form', { name: 'Name and issuer' })
    ).toHaveCount(0);
    await page
      .getByRole('link', { name: 'Create a realm anyway', exact: true })
      .click();
    await expect(
      page.getByRole('form', { name: 'Name and issuer' })
    ).toBeVisible();

    const violations = await policy.read();
    expect(violations, describeViolations(violations)).toEqual([]);
  });
});

// #707: the realm file screens, end to end with JavaScript on, under the console's own policy.
// An operator-realm admin exports Globex's sandbox (its file holds no secret), switches to the live
// realm and promotes the sandbox: every value that describes the sandbox's environment starts
// unselected, the admin selects the environment ceiling alone, and the plan, which holds a
// security change, applies through the step-up dialog and the approval page. Then, on the operator
// realm, a file with a neutral change alone applies at once, with no passkey, and a file with a
// section the format does not have is refused, naming it. Globex's and the operator realm's realm
// files are on no registered page.
const CONSOLE_REALM_FILE = TARGETS.find(
  (target) => target.id === 'admin-console/realm-file'
);
const GLOBEX_REALM_ID = '3e4f5a6b-7c8d-4e9f-8a0b-1c2d3e4f5a6b';
const GLOBEX_SANDBOX_REALM_ID = '4f5a6b7c-8d9e-4fa0-8b1c-2d3e4f5a6b7c';

test.describe('the admin console’s realm file screens', () => {
  test.skip(
    CONSOLE_REALM_FILE === undefined,
    'the admin console is not among the apps checked'
  );
  const realmFile = CONSOLE_REALM_FILE as NonNullable<
    typeof CONSOLE_REALM_FILE
  >;
  const origin = () => new URL(realmFile.url).origin;

  test('exports the sandbox, reviews its promotion in live, selects one environment value and applies it with a passkey', async ({
    page,
    context,
  }) => {
    test.setTimeout(120_000);
    expect(
      (await page.request.post(`${origin()}/__checks/sign-in`)).status()
    ).toBe(204);
    const policy = await watchPolicy(page);

    // The sandbox's export: a download that holds no secret.
    await page.goto(`${origin()}/realm-file?realm=${GLOBEX_SANDBOX_REALM_ID}`, {
      waitUntil: 'networkidle',
    });
    const environment = page.getByRole('navigation', { name: 'Environment' });
    await expect(
      environment.getByRole('link', { name: 'Sandbox' })
    ).toHaveAttribute('aria-current', 'true');
    const [file] = await Promise.all([
      page.waitForEvent('download'),
      page
        .getByRole('link', { name: 'Download Globex_sandbox.realm.json' })
        .click(),
    ]);
    expect(file.suggestedFilename()).toBe('Globex_sandbox.realm.json');
    const text = await downloaded(file);
    expect(JSON.parse(text)).toMatchObject({
      format: 'urn:qauth:realm-file:v1-rc.0',
      realm: 'Globex sandbox',
    });
    expect(text).not.toMatch(/"(client_secret|clientSecret|secret)"\s*:/);

    // Promote to live: the same review, in the live realm, nothing of the environment selected.
    await environment.getByRole('link', { name: 'Promote to live' }).click();
    await page.waitForLoadState('networkidle');
    await expect(
      page.getByRole('heading', { level: 1, name: 'Promote to live' })
    ).toBeVisible();
    const selection = page.getByRole('group', {
      name: 'Values that describe the sandbox’s environment',
    });
    await expect(selection.getByRole('checkbox')).toHaveCount(3);
    await expect(
      selection.getByRole('checkbox', { checked: true })
    ).toHaveCount(0);
    const changes = page.getByRole('table', { name: 'Changes', exact: true });
    await expect(
      changes.locator('tr[data-path="password.minLength"]')
    ).toHaveCount(1);
    await expect(
      changes.locator('tr[data-path="posture.maxEnvironmentLaxity"]')
    ).toHaveCount(0);

    // From here to the import, by keyboard alone: one value selected, and the plan made again.
    const ceiling = selection.getByRole('checkbox', {
      name: '/policies/posture/maxEnvironmentLaxity',
    });
    await ceiling.focus();
    await page.keyboard.press('Space');
    await expect(ceiling).toBeChecked();
    await page.getByRole('button', { name: 'Update the plan' }).focus();
    await page.keyboard.press('Enter');
    await page.waitForURL(/[?&]select=/);
    await page.waitForLoadState('networkidle');
    await expect(ceiling).toBeChecked();
    await expect(
      changes.locator('tr[data-path="posture.maxEnvironmentLaxity"]')
    ).toHaveAttribute('data-selected', 'true');
    await expect(changes.locator('tr[data-path="environment"]')).toHaveCount(0);
    await expect(page.locator('[data-plan-class]')).toHaveAttribute(
      'data-plan-class',
      'security'
    );

    // Apply: the step-up dialog, then the passkey on the approval page.
    await page.getByRole('button', { name: 'Apply this plan' }).focus();
    await page.keyboard.press('Enter');
    const dialog = page.getByRole('dialog', {
      name: 'Approve the import of this plan',
    });
    await dialog.getByRole('button', { name: 'Continue to approval' }).focus();
    await page.keyboard.press('Enter');
    const approvalLink = dialog.getByRole('link', {
      name: 'Open the approval page',
    });
    await expect(approvalLink).toBeVisible();
    // While the approval waits, the selection does not plan again: that would drop the apply.
    await expect(
      page.locator('[data-environment-selection] button[type="submit"]')
    ).toBeDisabled();
    const [approvalPage] = await Promise.all([
      context.waitForEvent('page'),
      approvalLink.click(),
    ]);
    await approvalPage
      .getByRole('button', { name: 'Approve with a passkey' })
      .click();
    await expect(approvalPage.getByRole('status')).toContainText('approved');
    await approvalPage.close();
    await expect(page.locator('[data-outcome]')).toContainText(
      'The import ran.',
      {
        timeout: 30_000,
      }
    );
    // The client the promotion created authenticates with a secret, shown this once.
    await expect(
      page.getByText('The client secret of globex-reports')
    ).toBeVisible();

    // The live realm now holds the selected ceiling, and the sandbox's environment no more.
    await page.goto(`${origin()}/realm-file?realm=${GLOBEX_REALM_ID}`, {
      waitUntil: 'networkidle',
    });
    const [live] = await Promise.all([
      page.waitForEvent('download'),
      page.getByRole('link', { name: 'Download Globex.realm.json' }).click(),
    ]);
    const promoted = JSON.parse(await downloaded(live)) as {
      policies: { posture: { maxEnvironmentLaxity: string } };
      clients: { client_id: string; environment?: string }[];
    };
    expect(promoted.policies.posture.maxEnvironmentLaxity).toBe('staging');
    expect(
      promoted.clients.find((client) => client.client_id === 'globex-portal')
    ).toMatchObject({
      environment: 'production',
    });

    const violations = await policy.read();
    expect(violations, describeViolations(violations)).toEqual([]);
  });

  test('applies a file with only neutral changes at once, with no passkey', async ({
    page,
  }) => {
    test.setTimeout(60_000);
    expect(
      (await page.request.post(`${origin()}/__checks/sign-in`)).status()
    ).toBe(204);
    const policy = await watchPolicy(page);
    await page.goto(`${origin()}/realm-file`, { waitUntil: 'networkidle' });
    const [file] = await Promise.all([
      page.waitForEvent('download'),
      page.getByRole('link', { name: 'Download Operator.realm.json' }).click(),
    ]);
    const exported = JSON.parse(await downloaded(file)) as {
      clients: { client_id: string; name: string }[];
    };
    const name = `Documentation ${Date.now().toString(36)}`;
    for (const client of exported.clients)
      if (client.client_id === 'docs-app') client.name = name;

    await page
      .getByRole('link', { name: 'Review and import a realm file' })
      .click();
    await page.waitForLoadState('networkidle');
    await page.getByLabel('Realm file', { exact: true }).setInputFiles({
      name: 'Operator.realm.json',
      mimeType: 'application/json',
      buffer: Buffer.from(JSON.stringify(exported)),
    });
    const changes = page.getByRole('table', { name: 'Changes', exact: true });
    const row = changes.locator('tr[data-path="name"]');
    await expect(row).toContainText(name);
    await expect(row).toHaveAttribute('data-direction', 'neutral');
    await expect(row).toHaveAttribute('data-class', 'write');
    await expect(page.locator('[data-plan-class]')).toHaveAttribute(
      'data-plan-class',
      'write'
    );
    await page.getByRole('button', { name: 'Apply this plan' }).click();
    await expect(page.locator('[data-outcome]')).toContainText(
      'The import ran.'
    );
    await expect(page.getByRole('dialog')).toHaveCount(0);

    const violations = await policy.read();
    expect(violations, describeViolations(violations)).toEqual([]);
  });

  test('names the section a file holds that the format does not have', async ({
    page,
  }) => {
    expect(
      (await page.request.post(`${origin()}/__checks/sign-in`)).status()
    ).toBe(204);
    await page.goto(`${origin()}/realm-file/import`, {
      waitUntil: 'networkidle',
    });
    await page.getByLabel('Realm file', { exact: true }).setInputFiles({
      name: 'later.realm.json',
      mimeType: 'application/json',
      buffer: Buffer.from(
        JSON.stringify({
          format: 'urn:qauth:realm-file:v1-rc.0',
          realm: 'Operator',
          webhooks: [],
        })
      ),
    });
    const issues = page.locator('[data-import-issues]');
    await expect(issues).toContainText(
      'The realm file cannot be imported into this realm.'
    );
    await expect(issues).toContainText('/webhooks');
    await expect(issues).toContainText(
      '"webhooks" is not a section of a realm file'
    );
    await expect(
      page.getByRole('button', { name: 'Apply this plan' })
    ).toHaveCount(0);
  });
});

// #706: the user events page, filtered by client through its GET form, and one event opened in
// the detail drawer, which the server renders and which takes the focus; closing it keeps the
// filter. With JavaScript on, under the console's enforced policy. It reads and changes nothing.
const CONSOLE_USER_EVENTS = TARGETS.find(
  (target) => target.id === 'admin-console/user-events'
);

test.describe('the admin console’s event viewers', () => {
  test.skip(
    CONSOLE_USER_EVENTS === undefined,
    'the admin console is not among the apps checked'
  );
  const userEvents = CONSOLE_USER_EVENTS as NonNullable<
    typeof CONSOLE_USER_EVENTS
  >;

  test('filters the user events by client and opens one', async ({ page }) => {
    const policy = await watchPolicy(page);
    await page.goto(userEvents.url, { waitUntil: 'networkidle' });
    await expect(
      page.getByRole('heading', { level: 1, name: 'User events' })
    ).toBeVisible();
    const table = page.getByRole('table', {
      name: 'User events, oldest first',
    });
    await expect(table.locator('tbody tr')).toHaveCount(5);

    const filters = page.getByRole('search', { name: 'Filter the events' });
    await filters.getByLabel('Client ID', { exact: true }).fill('notes-app');
    await Promise.all([
      page.waitForURL(/[?&]client=notes-app/),
      filters.getByRole('button', { name: 'Show events' }).click(),
    ]);
    await page.waitForLoadState('networkidle');
    const rows = table.locator('tbody tr');
    await expect(rows).toHaveCount(2);
    for (const row of await rows.all())
      await expect(row).toContainText('notes-app');
    await expect(filters.getByLabel('Client ID', { exact: true })).toHaveValue(
      'notes-app'
    );

    await Promise.all([
      page.waitForURL(/[?&]event=[0-9a-f-]{36}/),
      table.getByRole('link', { name: 'Consent granted' }).click(),
    ]);
    const drawer = page.getByRole('complementary', { name: 'Consent granted' });
    await expect(drawer).toBeVisible();
    await expect(drawer).toBeFocused();
    await expect(drawer).toContainText(
      'urn:qauth:event:consent.granted:v1-rc.0'
    );
    await expect(drawer).toContainText(
      'A user granted a client the scopes it asked for.'
    );
    await expect(drawer).toContainText('notes-app');
    await expect(drawer).toContainText('2001:db8::5');
    await expect(rows).toHaveCount(2);

    await Promise.all([
      page.waitForURL(
        (url) =>
          !url.searchParams.has('event') &&
          url.searchParams.get('client') === 'notes-app'
      ),
      drawer.getByRole('link', { name: 'Close the details' }).click(),
    ]);
    await expect(
      page.getByRole('complementary', { name: 'Consent granted' })
    ).toHaveCount(0);
    await expect(rows).toHaveCount(2);

    const violations = await policy.read();
    expect(violations, describeViolations(violations)).toEqual([]);
  });
});

// #695: the realm settings screens, end to end with JavaScript on, under the console's own
// policy, on Acme, whose settings no registered page shows. An operator-realm admin shortens
// Acme's access-token lifetime: the diff names it as a write that tightens, Save saves it at once
// with no step-up, and its row is then marked as not the default, after a reload too. A change of
// the realm's mail sender is a security change: Save opens the step-up dialog, which the admin
// closes, so nothing is filed. A change of a brand colour is a write: it saves at once, with no
// passkey. Each value is picked from the one stored, so a run on a realm an earlier run changed
// still changes it.
const CONSOLE_SETTINGS_SESSIONS = TARGETS.find(
  (target) => target.id === 'admin-console/settings-sessions'
);

test.describe(
  'the admin console’s realm settings screens',
  ACME_POLICIES,
  () => {
    test.skip(
      CONSOLE_SETTINGS_SESSIONS === undefined,
      'the admin console is not among the apps checked'
    );
    const sessions = CONSOLE_SETTINGS_SESSIONS as NonNullable<
      typeof CONSOLE_SETTINGS_SESSIONS
    >;
    const stepUpDialog = (page: Page) =>
      page.getByRole('dialog', { name: 'Approve this change' });

    test('changes an access-token lifetime through its diff, then shows it as not the default', async ({
      page,
    }) => {
      const origin = new URL(sessions.url).origin;
      expect(
        (await page.request.post(`${origin}/__checks/sign-in`)).status()
      ).toBe(204);
      const policy = await watchPolicy(page);
      await page.goto(`${origin}/settings/sessions?realm=${ACME_REALM_ID}`, {
        waitUntil: 'networkidle',
      });
      await expect(
        page.getByRole('heading', { level: 1, name: 'Sessions and tokens' })
      ).toBeVisible();
      await expect(page.locator('[data-rotation="always"]')).toBeVisible();

      // A shorter lifetime than the one stored, which the default (900) is not.
      const row = page.locator(
        '[data-setting="tokens.accessTokenLifespanSeconds"]'
      );
      const field = row.getByRole('spinbutton', {
        name: 'Access token lifetime (seconds)',
        exact: true,
      });
      const next = (await field.inputValue()) === '600' ? '300' : '600';
      await field.fill(next);
      await page.getByRole('button', { name: 'Review the change' }).click();

      // The diff: a write that tightens, saved at once.
      const changed = page
        .getByRole('table', { name: 'The changes this save makes' })
        .locator('tr[data-path="tokens.accessTokenLifespanSeconds"]');
      await expect(changed).toContainText(next);
      await expect(changed).toHaveAttribute('data-direction', 'tightening');
      await expect(changed).toHaveAttribute('data-class', 'write');
      await page.getByRole('button', { name: 'Save changes' }).click();
      await expect(page.locator('[data-outcome]')).toContainText(
        'The settings are saved.'
      );
      await expect(stepUpDialog(page)).toHaveCount(0);
      await expect(row).toHaveAttribute('data-not-default', '');
      await expect(field).toHaveValue(next);

      // Saved: the page loads it again so.
      await page.reload({ waitUntil: 'networkidle' });
      await expect(row).toHaveAttribute('data-not-default', '');
      await expect(field).toHaveValue(next);

      const violations = await policy.read();
      expect(violations, describeViolations(violations)).toEqual([]);
    });

    test('asks for a passkey to change the mail sender, and none to change a brand colour', async ({
      page,
    }) => {
      const origin = new URL(sessions.url).origin;
      expect(
        (await page.request.post(`${origin}/__checks/sign-in`)).status()
      ).toBe(204);
      const policy = await watchPolicy(page);
      const diff = page.getByRole('table', {
        name: 'The changes this save makes',
      });

      // The sender: a security change, whose Save opens the step-up dialog; closed, nothing is filed.
      await page.goto(`${origin}/settings/email?realm=${ACME_REALM_ID}`, {
        waitUntil: 'networkidle',
      });
      await expect(
        page.getByRole('heading', { level: 1, name: 'Email' })
      ).toBeVisible();
      await page
        .getByRole('textbox', { name: 'Sender address', exact: true })
        .fill(`no-reply-${randomBytes(4).toString('hex')}@acme.example`);
      await page.getByRole('button', { name: 'Review the change' }).click();
      const sender = diff.locator('tr[data-path="mail.fromAddress"]');
      await expect(sender).toHaveAttribute('data-class', 'security');
      await page.getByRole('button', { name: 'Save changes' }).click();
      const dialog = stepUpDialog(page);
      await expect(dialog).toBeVisible();
      await expect(
        dialog.getByRole('button', { name: 'Continue to approval' })
      ).toBeVisible();
      await dialog.getByRole('button', { name: 'Cancel', exact: true }).click();
      await expect(dialog).toBeHidden();
      await expect(page.locator('[data-outcome]')).toHaveCount(0);

      // A brand colour: a write, saved at once, with no dialog.
      await page.goto(`${origin}/settings/brand?realm=${ACME_REALM_ID}`, {
        waitUntil: 'networkidle',
      });
      await expect(
        page.getByRole('heading', { level: 1, name: 'Brand' })
      ).toBeVisible();
      const light = page.locator('[data-setting="brand.colors.light"]');
      await light.getByLabel('Use the realm’s own colours').check();
      const current = await light
        .locator('code[data-color="primary"]')
        .textContent();
      const next = current === '#1e40af' ? '#1d4ed8' : '#1e40af';
      await light.getByLabel(/^Primary/).fill(next);
      await expect(light.locator('code[data-color="primary"]')).toHaveText(
        next
      );
      await expect(light.locator('output[data-contrast]')).toContainText(
        'Contrast'
      );
      await page.getByRole('button', { name: 'Review the change' }).click();
      const colours = diff.locator('tr[data-path="brand.colors.light"]');
      await expect(colours).toHaveAttribute('data-class', 'write');
      await page.getByRole('button', { name: 'Save changes' }).click();
      await expect(page.locator('[data-outcome]')).toContainText(
        'The settings are saved.'
      );
      await expect(stepUpDialog(page)).toHaveCount(0);
      await expect(light).toHaveAttribute('data-not-default', '');

      const violations = await policy.read();
      expect(violations, describeViolations(violations)).toEqual([]);
    });
  }
);

// #696: the sign-in policy screens, end to end with JavaScript on, under the console's own policy,
// on Acme. Lowering the MFA policy from required to optional is a loosening: the diff says so, and
// Save opens the step-up dialog, which the admin closes, so nothing is filed and the policy stays
// required; raising it to required first is a write that saves at once. Tightening Acme's
// environment ceiling, which the fake realm seeds at development, is a write: it saves at once,
// with no passkey. Each value is picked from the one stored, so a run on a realm an earlier run
// changed still changes it.
test.describe(
  'the admin console’s sign-in policy screens (#696)',
  ACME_POLICIES,
  () => {
    test.skip(
      CONSOLE_SETTINGS_SESSIONS === undefined,
      'the admin console is not among the apps checked'
    );
    const sessions = CONSOLE_SETTINGS_SESSIONS as NonNullable<
      typeof CONSOLE_SETTINGS_SESSIONS
    >;
    const stepUpDialog = (page: Page) =>
      page.getByRole('dialog', { name: 'Approve this change' });
    const diffRow = (page: Page, path: string) =>
      page
        .getByRole('table', { name: 'The changes this save makes' })
        .locator(`tr[data-path="${path}"]`);

    test('shows lowering the MFA policy from required to optional as a loosening, and asks for a passkey', async ({
      page,
    }) => {
      const origin = new URL(sessions.url).origin;
      expect(
        (await page.request.post(`${origin}/__checks/sign-in`)).status()
      ).toBe(204);
      const policy = await watchPolicy(page);
      await page.goto(`${origin}/settings/sign-in?realm=${ACME_REALM_ID}`, {
        waitUntil: 'networkidle',
      });
      await expect(
        page.getByRole('heading', { level: 1, name: 'Sign-in methods' })
      ).toBeVisible();
      const mfa = page.getByRole('combobox', {
        name: 'MFA policy',
        exact: true,
      });

      // Required first, unless an earlier run left it so: a write that tightens, saved at once.
      if ((await mfa.inputValue()) !== 'required') {
        await mfa.selectOption('required');
        await page.getByRole('button', { name: 'Review the change' }).click();
        const raised = diffRow(page, 'signIn.mfa');
        await expect(raised).toHaveAttribute('data-direction', 'tightening');
        await expect(raised).toHaveAttribute('data-class', 'write');
        await page.getByRole('button', { name: 'Save changes' }).click();
        await expect(page.locator('[data-outcome]')).toContainText(
          'The settings are saved.'
        );
        await expect(stepUpDialog(page)).toHaveCount(0);
        await page.reload({ waitUntil: 'networkidle' });
      }
      await expect(mfa).toHaveValue('required');

      // Optional: a loosening, a security change, whose Save asks for the passkey.
      await mfa.selectOption('optional');
      await page.getByRole('button', { name: 'Review the change' }).click();
      const lowered = diffRow(page, 'signIn.mfa');
      await expect(lowered).toHaveAttribute('data-direction', 'loosening');
      await expect(lowered).toHaveAttribute('data-class', 'security');
      await page.getByRole('button', { name: 'Save changes' }).click();
      const dialog = stepUpDialog(page);
      await expect(dialog).toBeVisible();
      await expect(
        dialog.getByRole('button', { name: 'Continue to approval' })
      ).toBeVisible();
      await dialog.getByRole('button', { name: 'Cancel', exact: true }).click();
      await expect(dialog).toBeHidden();
      await expect(page.locator('[data-outcome]')).toHaveCount(0);

      // Nothing was filed: the page loads the policy as required again.
      await page.reload({ waitUntil: 'networkidle' });
      await expect(mfa).toHaveValue('required');

      const violations = await policy.read();
      expect(violations, describeViolations(violations)).toEqual([]);
    });

    test('saves a tighter environment ceiling at once, with no passkey', async ({
      page,
    }) => {
      const origin = new URL(sessions.url).origin;
      expect(
        (await page.request.post(`${origin}/__checks/sign-in`)).status()
      ).toBe(204);
      const policy = await watchPolicy(page);
      await page.goto(`${origin}/settings/environment?realm=${ACME_REALM_ID}`, {
        waitUntil: 'networkidle',
      });
      await expect(
        page.getByRole('heading', { level: 1, name: 'Environment posture' })
      ).toBeVisible();
      const ceiling = page.getByRole('combobox', {
        name: 'Environment ceiling',
        exact: true,
      });
      const stricter: Readonly<Record<string, string>> = {
        development: 'staging',
        staging: 'production',
      };
      const next = stricter[await ceiling.inputValue()];
      expect(
        next,
        'Acme’s ceiling is seeded laxer than production'
      ).toBeDefined();

      await ceiling.selectOption(next as string);
      await page.getByRole('button', { name: 'Review the change' }).click();
      const tightened = diffRow(page, 'posture.maxEnvironmentLaxity');
      await expect(tightened).toHaveAttribute('data-direction', 'tightening');
      await expect(tightened).toHaveAttribute('data-class', 'write');
      await page.getByRole('button', { name: 'Save changes' }).click();
      await expect(page.locator('[data-outcome]')).toContainText(
        'The settings are saved.'
      );
      await expect(stepUpDialog(page)).toHaveCount(0);

      await page.reload({ waitUntil: 'networkidle' });
      await expect(ceiling).toHaveValue(next as string);

      const violations = await policy.read();
      expect(violations, describeViolations(violations)).toEqual([]);
    });
  }
);

// #603: the developer portal's add-app wizard, end to end with JavaScript on, under the portal's
// own policy. A developer picks "A single-page app" by keyboard, gets the backend-for-frontend
// note, gives the app's name and redirect URI, creates it on the stub developer API (which
// answers the client it is asked for and stores nothing), and the last step shows the client ID,
// no secret, and the snippet for a browser app filled with it.
const PORTAL_NEW_CLIENT = TARGETS.find(
  (target) => target.id === 'developer-portal/client-new'
);

test.describe('the developer portal’s add-app wizard', () => {
  test.skip(
    PORTAL_NEW_CLIENT === undefined,
    'the developer portal is not among the apps checked'
  );
  const newClient = PORTAL_NEW_CLIENT as NonNullable<typeof PORTAL_NEW_CLIENT>;

  test('creates a single-page app by keyboard and shows its snippet', async ({
    page,
  }) => {
    const policy = await watchPolicy(page);
    await page.goto(newClient.url, { waitUntil: 'networkidle' });
    await expect(
      page.getByRole('heading', { level: 2, name: 'What are you building?' })
    ).toBeVisible();

    await page
      .getByRole('radio', { name: /^A web app with a backend/ })
      .focus();
    await page.keyboard.press('ArrowDown');
    const spa = page.getByRole('radio', { name: /^A single-page app/ });
    await expect(spa).toBeChecked();
    await expect(spa).toBeFocused();
    await page.keyboard.press('Enter');

    await expect(
      page.getByRole('heading', { level: 2, name: 'Tell us about your app' })
    ).toBeFocused();
    await expect(
      page.getByText('Consider a backend for frontend')
    ).toBeVisible();
    await page
      .getByRole('textbox', { name: 'Name', exact: true })
      .fill('Notes');
    await page
      .getByRole('textbox', { name: 'Redirect URIs' })
      .fill('https://notes.example.com/callback');
    await page
      .getByRole('textbox', { name: 'Name', exact: true })
      .press('Enter');

    await expect(
      page.getByRole('heading', { level: 2, name: 'Review your client' })
    ).toBeFocused();
    await expect(page.getByText('Public: it holds no secret')).toBeVisible();
    await page.getByRole('button', { name: 'Create client' }).focus();
    await page.keyboard.press('Enter');

    await expect(
      page.getByRole('heading', { level: 2, name: 'Notes is ready' })
    ).toBeFocused();
    await expect(
      page.getByRole('group', { name: 'Client secret' })
    ).toHaveCount(0);
    const code = page.getByRole('group', { name: 'Example code' });
    await expect(code).toContainText("clientId: 'created-app-3f9a1c'");
    await expect(code).toContainText(
      "redirectUri: 'https://notes.example.com/callback'"
    );
    await expect(code).toContainText("codeChallengeMethod: 'S256'");
    await expect(
      page.getByRole('link', { name: 'Read the guide' })
    ).toHaveAttribute(
      'href',
      'https://docs.qauth.dev/integrate/code-examples/#browser--javascript--authorization-code--pkce'
    );

    const violations = await policy.read();
    expect(violations, describeViolations(violations)).toEqual([]);
  });
});

// #604: the developer portal's CIMD validator, end to end with JavaScript on, under the portal's
// own policy. A developer pastes the URL of a document the stub developer API refuses, sends it
// with Enter, and sees the verdict and the findings grouped by severity, each with its fix; the
// URL lands in the page's query, so the result is a link.
const PORTAL_CIMD = TARGETS.find(
  (target) => target.id === 'developer-portal/cimd'
);

test.describe('the developer portal’s CIMD validator', () => {
  test.skip(
    PORTAL_CIMD === undefined,
    'the developer portal is not among the apps checked'
  );
  const cimd = PORTAL_CIMD as NonNullable<typeof PORTAL_CIMD>;

  test('shows the fix hint of a bad document', async ({ page }) => {
    const policy = await watchPolicy(page);
    await page.goto(cimd.url, { waitUntil: 'networkidle' });
    await expect(
      page.getByRole('heading', {
        level: 1,
        name: 'Validate a client metadata document',
      })
    ).toBeVisible();

    const url = page.getByRole('textbox', { name: 'Document URL' });
    await url.fill('https://bad.example.com/oauth/client.json');
    await url.press('Enter');

    await expect(page).toHaveURL(
      /\/cimd\?url=https%3A%2F%2Fbad\.example\.com%2Foauth%2Fclient\.json$/
    );
    await expect(
      page
        .getByRole('alert')
        .filter({ hasText: 'This realm would refuse the client.' })
    ).toBeVisible();
    await expect(
      page.getByRole('heading', { level: 3, name: 'Errors (2)' })
    ).toBeVisible();
    await expect(
      page.getByRole('heading', { level: 3, name: 'Warnings (1)' })
    ).toBeVisible();
    await expect(
      page.getByRole('heading', { level: 3, name: 'Notes (1)' })
    ).toBeVisible();
    await expect(
      page.getByText(
        'How to fix: Use https, or plain http only to 127.0.0.1, [::1] or localhost (RFC 8252 §7.3).'
      )
    ).toBeVisible();
    await expect(
      page.getByText('redirect_uris[0]', { exact: true })
    ).toBeVisible();
    await expect(url).toHaveValue('https://bad.example.com/oauth/client.json');

    const violations = await policy.read();
    expect(violations, describeViolations(violations)).toEqual([]);
  });
});

// #605: a developer registers an MCP server as a resource server, end to end with JavaScript on,
// under the portal's own policy. The add-app wizard's MCP server answer leads to the form; the
// stub developer API answers the registration with a pending resource server, as a realm that
// asks for an administrator's approval does, and keeps it for the run. Its page says it is
// pending and that its scopes are not granted for it yet, and gives the metadata it publishes and the
// resource-guard configuration that publishes it, each with a copy button.
const PORTAL_REGISTER = TARGETS.find(
  (target) => target.id === 'developer-portal/client-new/mcp-server'
);

test.describe('the developer portal’s resource server registration', () => {
  test.skip(
    PORTAL_REGISTER === undefined,
    'the developer portal is not among the apps checked'
  );
  const wizard = PORTAL_REGISTER as NonNullable<typeof PORTAL_REGISTER>;

  test('registers an MCP server and shows it pending, with its metadata and snippet', async ({
    page,
  }) => {
    const policy = await watchPolicy(page);
    await page.goto(wizard.url, { waitUntil: 'networkidle' });
    await page
      .getByRole('link', { name: 'Register a resource server' })
      .click();

    await expect(
      page.getByRole('heading', {
        level: 1,
        name: 'Register a resource server',
      })
    ).toBeVisible();
    await page
      .getByRole('textbox', { name: 'Server URL' })
      .fill('https://mcp.example.com/tasks');
    await page
      .getByRole('textbox', { name: 'Name', exact: true })
      .fill('Tasks MCP server');
    await page
      .getByRole('textbox', { name: 'Scopes' })
      .fill('tasks:read Read your tasks\ntasks:write Change your tasks');
    await page.getByRole('button', { name: 'Register', exact: true }).click();

    await expect(
      page.getByRole('heading', { level: 1, name: 'Tasks MCP server' })
    ).toBeVisible();
    await expect(page).toHaveURL(/\/resource-servers\/created-\d+$/);
    await expect(
      page.getByRole('status').filter({ hasText: 'Pending approval' })
    ).toContainText('its scopes are not granted for it');

    const url = page.getByRole('group', { name: 'Metadata URL' });
    await expect(url).toContainText(
      'https://mcp.example.com/.well-known/oauth-protected-resource/tasks'
    );
    await expect(
      url.getByRole('button', { name: 'Copy Metadata URL' })
    ).toBeVisible();
    const metadata = page.getByRole('group', { name: 'Metadata document' });
    await expect(metadata).toContainText(
      '"resource": "https://mcp.example.com/tasks"'
    );
    await expect(metadata).toContainText('"tasks:write"');
    await expect(
      metadata.getByRole('button', { name: 'Copy Metadata document' })
    ).toBeVisible();
    const code = page.getByRole('group', {
      name: 'Configure @qauth-labs/resource-guard',
    });
    await expect(code).toContainText(
      "resource: 'https://mcp.example.com/tasks'"
    );
    await expect(code).toContainText(
      "scopesSupported: ['tasks:read', 'tasks:write']"
    );
    await expect(
      code.getByRole('button', {
        name: 'Copy Configure @qauth-labs/resource-guard',
      })
    ).toBeVisible();

    const violations = await policy.read();
    expect(violations, describeViolations(violations)).toEqual([]);
  });
});

// #711: "Create account" on the developer portal's sign-in page, in a browser that is signed in
// nowhere (the front's `ui_checks_session=signed-out`). While the realm offers sign-up the link is
// there, and following it reaches the realm's authorization endpoint with `prompt=create` and every
// protection of a sign-in (state, nonce, PKCE with S256); the fake realm answers at once, and the
// new developer lands in the portal. On a portal whose realm offers none (`sign-up-off`) there is
// no link, and an old bookmark of `/register` leads to the sign-in page.
const PORTAL_CLIENTS = TARGETS.find(
  (target) => target.id === 'developer-portal/clients'
);

test.describe('the developer portal’s sign-up link', () => {
  test.skip(
    PORTAL_CLIENTS === undefined,
    'the developer portal is not among the apps checked'
  );
  const portalUrl = (path: string) =>
    new URL(path, (PORTAL_CLIENTS as NonNullable<typeof PORTAL_CLIENTS>).url)
      .href;
  const asBrowser = (page: Page, session: string) =>
    page
      .context()
      .addCookies([
        { name: 'ui_checks_session', value: session, url: portalUrl('/') },
      ]);

  test('leads to the realm’s hosted sign-up while the realm offers one', async ({
    page,
  }) => {
    const policy = await watchPolicy(page);
    await asBrowser(page, 'signed-out');
    await page.goto(portalUrl('/login'), { waitUntil: 'networkidle' });
    const link = page.getByRole('link', { name: 'Create account' });
    await expect(link).toBeVisible();
    const violations = await policy.read();
    expect(violations, describeViolations(violations)).toEqual([]);

    const authorization = page.waitForRequest(
      (request) => new URL(request.url()).pathname === '/oauth/authorize'
    );
    await link.click();
    const asked = new URL((await authorization).url());
    expect(asked.origin).not.toBe(new URL(portalUrl('/')).origin);
    expect(asked.searchParams.get('prompt')).toBe('create');
    expect(asked.searchParams.get('response_type')).toBe('code');
    expect(asked.searchParams.get('code_challenge_method')).toBe('S256');
    for (const name of ['code_challenge', 'state', 'nonce']) {
      expect(asked.searchParams.get(name), name).toBeTruthy();
    }
    await expect(page).toHaveURL(portalUrl('/dashboard'));
  });

  test('is not there while the realm offers no sign-up', async ({ page }) => {
    await asBrowser(page, 'sign-up-off');
    await page.goto(portalUrl('/login'), { waitUntil: 'networkidle' });
    await expect(page.getByRole('button', { name: 'Sign in' })).toBeVisible();
    await expect(
      page.getByRole('link', { name: 'Create account' })
    ).toHaveCount(0);

    await page.goto(portalUrl('/register'), { waitUntil: 'networkidle' });
    await expect(page).toHaveURL(portalUrl('/login'));
    await expect(page.getByRole('button', { name: 'Sign in' })).toBeVisible();
  });
});

// #1512: the portal's own address, `/`, draws no page: with a session it leads to the dashboard, whose
// every card leads to a page of the portal, and in a browser that is signed in nowhere it leads to
// the sign-in page. The consents page is gone: the account console lists a person's connected apps.
test.describe('the developer portal’s address and its dashboard', () => {
  test.skip(
    PORTAL_CLIENTS === undefined,
    'the developer portal is not among the apps checked'
  );
  const portalUrl = (path: string) =>
    new URL(path, (PORTAL_CLIENTS as NonNullable<typeof PORTAL_CLIENTS>).url)
      .href;

  test('lead a signed-in developer to each of the portal’s tools', async ({
    page,
  }) => {
    const policy = await watchPolicy(page);
    await page.goto(portalUrl('/'), { waitUntil: 'networkidle' });
    await expect(page).toHaveURL(portalUrl('/dashboard'));
    await expect(
      page.getByRole('heading', { level: 1, name: /^Welcome, / })
    ).toBeVisible();
    const violations = await policy.read();
    expect(violations, describeViolations(violations)).toEqual([]);

    const main = page.getByRole('main');
    await expect(main).not.toContainText(/coming soon/i);
    const tools = [
      ['Manage clients', '/clients'],
      ['Pick a client', '/clients'],
      ['Manage resource servers', '/resource-servers'],
      ['Validate a document', '/cimd'],
      ['Inspect a token', '/token-inspector'],
    ] as const;
    await expect(main.getByRole('link')).toHaveText(
      tools.map(([name]) => name)
    );
    for (const [name, path] of tools) {
      await page.goto(portalUrl('/dashboard'), { waitUntil: 'networkidle' });
      await main.getByRole('link', { name, exact: true }).click();
      await expect(page).toHaveURL(portalUrl(path));
      await expect(page.getByRole('heading', { level: 1 })).toBeVisible();
    }
  });

  test('lead a browser without a session to the sign-in page', async ({
    page,
  }) => {
    await page
      .context()
      .addCookies([
        { name: 'ui_checks_session', value: 'signed-out', url: portalUrl('/') },
      ]);
    for (const path of ['/', '/dashboard']) {
      await page.goto(portalUrl(path), { waitUntil: 'networkidle' });
      await expect(page).toHaveURL(portalUrl('/login'));
      await expect(page.getByRole('button', { name: 'Sign in' })).toBeVisible();
    }
  });

  test('have no consents page: its old address answers 404', async ({
    page,
  }) => {
    const response = await page.goto(portalUrl('/consents'), {
      waitUntil: 'networkidle',
    });
    expect(response?.status()).toBe(404);
    await page.goto(portalUrl('/clients'), { waitUntil: 'networkidle' });
    await expect(page.locator('a[href*="consents"]')).toHaveCount(0);
  });
});

// #685: the account console's sign-in and security page, with JavaScript on, under the console's
// own policy. The person the checks server signed in to the fake realm has a password alone,
// `violet-anchor-meadow-41` (apps/account-console/src/testing/fake-account-realm.ts), and the
// realm takes no new password shorter than 15 characters nor `qwertyuiopasdfghjkl`, which is on
// its breach list. A wrong current password is said under its field, and each refused new password
// under the new password, with its reason, the field focused. Nothing is changed: a change would
// end the refresh token of the one session every check of the console shares. A sign-in of the
// last five minutes is not asked for: the checks server's realm takes one of the last day
// (checks/serve.mts). A passkey-only account (`?state=passkey-only`) has no password block.
const ACCOUNT_SECURITY = TARGETS.find(
  (target) => target.id === 'account-console/security'
);

test.describe('the account console’s sign-in and security page', () => {
  test.skip(
    ACCOUNT_SECURITY === undefined,
    'the account console is not among the apps checked'
  );

  test('says why a password change was refused, under the field it is about', async ({
    page,
  }) => {
    const security = ACCOUNT_SECURITY as NonNullable<typeof ACCOUNT_SECURITY>;
    const policy = await watchPolicy(page);
    await page.goto(security.url, { waitUntil: 'networkidle' });
    const form = page.getByRole('region', { name: 'Change your password' });
    const current = form.getByLabel('Current password');
    const next = form.getByLabel('New password');
    const submit = form.getByRole('button', { name: 'Change password' });
    // The realm's rule, before anything is sent.
    await expect(next).toHaveAccessibleDescription(
      /^Use 15 to 256 characters\./
    );

    await current.fill('not the password');
    await next.fill('quiet lantern under a violet harbour');
    await submit.click();
    await expect(
      form.getByText('That is not your current password.')
    ).toBeVisible();
    await expect(current).toHaveAttribute('aria-invalid', 'true');
    await expect(current).toBeFocused();

    await current.fill('violet-anchor-meadow-41');
    await next.fill('too short');
    await submit.click();
    await expect(form.locator('[data-reason]')).toHaveText([
      'It has fewer than 15 characters.',
    ]);
    await expect(next).toHaveAttribute('aria-invalid', 'true');
    await expect(next).toHaveAccessibleDescription(
      /It has fewer than 15 characters\./
    );
    await expect(next).toBeFocused();
    // The current password was right: nothing more is said under it.
    await expect(current).not.toHaveAttribute('aria-invalid', 'true');

    await next.fill('qwertyuiopasdfghjkl');
    await submit.click();
    await expect(form.locator('[data-reason]')).toHaveText([
      'It appeared in a data breach, so others may know it.',
    ]);
    await expect(next).toBeFocused();

    const violations = await policy.read();
    expect(violations, describeViolations(violations)).toEqual([]);
  });

  test('shows a passkey-only account no password block', async ({ page }) => {
    const security = ACCOUNT_SECURITY as NonNullable<typeof ACCOUNT_SECURITY>;
    await page.goto(`${security.url}?state=passkey-only`, {
      waitUntil: 'networkidle',
    });
    await expect(
      page.getByRole('heading', { level: 1, name: 'Sign-in and security' })
    ).toBeVisible();
    await expect(
      page.getByRole('link', { name: 'Manage passkeys' })
    ).toBeVisible();
    await expect(
      page.getByRole('heading', { name: 'Password', exact: true })
    ).toHaveCount(0);
    await expect(
      page.getByRole('region', { name: 'Change your password' })
    ).toHaveCount(0);
    await expect(page.getByLabel('Current password')).toHaveCount(0);
  });
});

// #686: the account console's passkeys page, with JavaScript on, under the console's own policy.
// The passkeys are the checks' preview (`?state=with-passkeys`): a security key that never left
// its device and a phone's synced passkey (apps/account-console/src/components/passkeys-data.ts).
// Rename and Remove each open a modal dialog that keeps the focus inside while it is open and
// gives it back to the button that opened it when it closes, by Escape, by Cancel or by Keep it.
// Nothing is sent from those: a removal or a rename would act on passkeys the person does not
// hold. Adding one would change the pages the other checks of the console read at the same time,
// so the add is checked by a person of its own (below).
test.describe('the account console’s passkeys page', () => {
  const passkeysTarget = TARGETS.find(
    (target) => target.id === 'account-console/security-passkeys/with-passkeys'
  );
  test.skip(
    passkeysTarget === undefined,
    'the account console is not among the apps checked'
  );

  test('lists each passkey with what it is, and offers to add one once the page runs', async ({
    page,
  }) => {
    const passkeys = passkeysTarget as NonNullable<typeof passkeysTarget>;
    const policy = await watchPolicy(page);
    await page.goto(passkeys.url, { waitUntil: 'networkidle' });
    const entries = page
      .getByRole('region', { name: 'Your passkeys' })
      .getByRole('listitem');
    await expect(entries).toHaveCount(2);
    const key = entries.filter({
      has: page.getByRole('heading', { name: 'Blue security key' }),
    });
    await expect(key).toContainText('Only on the device that made it');
    await expect(key).toContainText('Never');
    await expect(
      key.getByRole('button', { name: 'Remove' })
    ).toHaveAccessibleDescription('Blue security key');
    const phone = entries.filter({
      has: page.getByRole('heading', { name: 'Phone' }),
    });
    await expect(phone).toContainText('Syncs to your other devices');
    await expect(phone).toContainText('Example Passkey Manager');
    await expect(
      page.getByRole('button', { name: 'Add a passkey' })
    ).toBeEnabled();

    const violations = await policy.read();
    expect(violations, describeViolations(violations)).toEqual([]);
  });

  for (const [opener, role, name, closer, kind] of [
    [
      'Remove',
      'alertdialog',
      'Remove Blue security key?',
      'Keep it',
      'an alert dialog',
    ],
    ['Rename', 'dialog', 'Rename passkey', 'Cancel', 'a dialog'],
  ] as const) {
    test(`asks in ${kind} that keeps the focus, and gives it back to ${opener} when it closes`, async ({
      page,
    }) => {
      const passkeys = passkeysTarget as NonNullable<typeof passkeysTarget>;
      const policy = await watchPolicy(page);
      await page.goto(passkeys.url, { waitUntil: 'networkidle' });
      const button = page
        .getByRole('listitem')
        .filter({
          has: page.getByRole('heading', { name: 'Blue security key' }),
        })
        .getByRole('button', { name: opener });
      const dialog = page.getByRole(role, { name });
      const focusInDialog = () =>
        page.evaluate(
          (selector) =>
            document
              .querySelector(selector)
              ?.contains(document.activeElement) ?? false,
          `[role="${role}"]`
        );

      // By keyboard: the button, then Enter. The dialog moves the focus in a frame after it
      // shows, so the check waits for it rather than reading it once.
      await button.focus();
      await page.keyboard.press('Enter');
      await expect(dialog).toBeVisible();
      await expect.poll(focusInDialog, { message: 'when it opens' }).toBe(true);
      // Tab and Shift+Tab go round inside it, past every control and back, never out.
      for (let step = 0; step < 5; step += 1) {
        await page.keyboard.press('Tab');
        await expect
          .poll(focusInDialog, { message: `after Tab ${step + 1}` })
          .toBe(true);
      }
      for (let step = 0; step < 5; step += 1) {
        await page.keyboard.press('Shift+Tab');
        await expect
          .poll(focusInDialog, { message: `after Shift+Tab ${step + 1}` })
          .toBe(true);
      }
      // Escape closes it, changing nothing, and the focus is back on the button.
      await page.keyboard.press('Escape');
      await expect(dialog).toHaveCount(0);
      await expect(button).toBeFocused();

      // Its own close button does the same.
      await button.click();
      await expect(dialog).toBeVisible();
      await dialog.getByRole('button', { name: closer }).click();
      await expect(dialog).toHaveCount(0);
      await expect(button).toBeFocused();
      await expect(
        page
          .getByRole('region', { name: 'Your passkeys' })
          .getByRole('listitem')
      ).toHaveCount(2);

      const violations = await policy.read();
      expect(violations, describeViolations(violations)).toEqual([]);
    });
  }

  // The add, by a person of the check's own, a new one each run, with no passkey yet: the front
  // keeps this browser's cookies (`qauth-checks-own-browser`), and the fake realm signs in the
  // person its cookie names (`fake-realm-person`; a cookie is its host's, on every port). Add a
  // passkey goes through the console's sign-in with `qauth_action=setup_passkey` to the realm's
  // set-up page on `localhost`, where the browser's virtual authenticator creates the passkey;
  // the realm binds it and sends the browser back, and the page names the new passkey
  // (apps/account-console/checks/serve.mts). The realm's own set-up pages, with the same
  // authenticator, are checked under "the passkey screens".
  test('adds a passkey the browser’s authenticator creates at the realm’s set-up', async ({
    browser,
  }) => {
    const passkeys = passkeysTarget as NonNullable<typeof passkeysTarget>;
    const front = new URL(passkeys.url).origin;
    const context = await browser.newContext();
    try {
      await context.addCookies([
        { name: 'qauth-checks-own-browser', value: '1', url: front },
        { name: 'fake-realm-person', value: randomUUID(), url: front },
      ]);
      const page = await context.newPage();
      const { cdp, id } = await authenticator(page);
      const policy = await watchPolicy(page);
      await page.goto(
        `${front}/auth/login?returnTo=${encodeURIComponent('/security/passkeys')}`,
        {
          waitUntil: 'networkidle',
        }
      );
      await expect(page.getByText('You have no passkeys yet.')).toBeVisible();
      const add = page.getByRole('button', { name: 'Add a passkey' });
      await expect(add).toBeEnabled();
      await add.click();

      await expect(page.getByRole('heading', { level: 1 })).toHaveText(
        'Create a passkey'
      );
      await page.getByRole('button', { name: 'Create a passkey' }).click();

      await expect(
        page.getByText('Your new passkey Firefox on Linux is added.')
      ).toBeVisible();
      const entries = page
        .getByRole('region', { name: 'Your passkeys' })
        .getByRole('listitem');
      await expect(entries).toHaveCount(1);
      await expect(
        entries.getByRole('heading', { name: 'Firefox on Linux' })
      ).toBeVisible();
      const { credentials } = await cdp.send('WebAuthn.getCredentials', {
        authenticatorId: id,
      });
      expect(credentials).toHaveLength(1);
      expect(credentials[0]?.rpId).toBe('localhost');

      const violations = await policy.read();
      expect(violations, describeViolations(violations)).toEqual([]);
    } finally {
      await context.close();
    }
  });
});

/**
 * The code an authenticator app shows for `secret` (base32) now: RFC 6238 as ADR-020 §3 fixes
 * it, HMAC-SHA-1, six digits, 30-second steps.
 */
function totpCodeOf(secret: string): string {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let bits = 0;
  let value = 0;
  const key: number[] = [];
  for (const char of secret) {
    value = (value << 5) | alphabet.indexOf(char);
    bits += 5;
    if (bits >= 8) {
      key.push((value >>> (bits - 8)) & 255);
      bits -= 8;
    }
  }
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30_000)));
  const mac = createHmac('sha1', Buffer.from(key)).update(counter).digest();
  const offset = (mac[mac.length - 1] ?? 0) & 15;
  return String((mac.readUInt32BE(offset) & 0x7fffffff) % 1_000_000).padStart(
    6,
    '0'
  );
}

// #687: the account console's authenticator app and recovery codes pages, with JavaScript on,
// under the console's own policy, by a person of the check's own, a new one each run, with no
// second factor yet: the front keeps this browser's cookies (`qauth-checks-own-browser`), and
// the fake realm signs in the person its cookie names (apps/account-console/checks/serve.mts).
// The set-up's QR code is an inline SVG the console's server drew, which the policy allows with
// no image source; the check reads the key as the page shows it, types the code an app would
// show for it, and saves the first recovery codes. Then a new set replaces them, and the app is
// removed: each behind its alert dialog, with nothing asked of the person's sign-in, which the
// checks' realm keeps fresh for a day.
test.describe('the account console’s authenticator app and recovery codes pages', () => {
  const appTarget = TARGETS.find(
    (target) => target.id === 'account-console/security-authenticator-app'
  );
  test.skip(
    appTarget === undefined,
    'the account console is not among the apps checked'
  );

  test('sets up an app with its first code, makes new recovery codes, and removes the app', async ({
    browser,
  }) => {
    const front = new URL((appTarget as NonNullable<typeof appTarget>).url)
      .origin;
    const context = await browser.newContext();
    try {
      await context.addCookies([
        { name: 'qauth-checks-own-browser', value: '1', url: front },
        { name: 'fake-realm-person', value: randomUUID(), url: front },
      ]);
      const page = await context.newPage();
      const policy = await watchPolicy(page);
      await page.goto(
        `${front}/auth/login?returnTo=${encodeURIComponent('/security/authenticator-app')}`,
        { waitUntil: 'networkidle' }
      );
      await expect(
        page.getByText('Your account has no authenticator app.')
      ).toBeVisible();
      const setUp = page.getByRole('button', { name: 'Set up', exact: true });
      await expect(setUp).toBeEnabled();
      await setUp.click();

      const qr = page.getByRole('img', {
        name: 'QR code that adds your account to an authenticator app',
      });
      await expect(qr).toBeVisible();
      expect(await page.locator('img').count()).toBe(0);
      const secret =
        (await page.locator('[data-totp-key]').textContent()) ?? '';
      expect(secret).toMatch(/^[A-Z2-7]{32}$/);
      expect(page.url()).not.toContain(secret);
      await page.getByLabel('Code from the app').fill(totpCodeOf(secret));
      await page.getByRole('button', { name: 'Verify and add' }).click();

      await expect(
        page.getByText('Your authenticator app is added.', { exact: false })
      ).toBeVisible();
      const firstCodes = page
        .getByRole('list', { name: 'Your recovery codes' })
        .getByRole('listitem');
      await expect(firstCodes).toHaveCount(10);
      const first = await firstCodes.allTextContents();
      await expect(
        page.getByRole('heading', { name: 'Save your recovery codes' })
      ).toBeFocused();
      await page.getByLabel('I have saved my recovery codes').check();
      await page.getByRole('button', { name: 'Done', exact: true }).click();
      await expect(
        page.getByRole('list', { name: 'Your recovery codes' })
      ).toHaveCount(0);
      await expect(
        page.getByRole('button', { name: 'Remove', exact: true })
      ).toBeVisible();

      // A new set, after the alert dialog: the old codes are gone, the new ones shown once.
      await page.goto(`${front}/security/recovery-codes`, {
        waitUntil: 'networkidle',
      });
      await expect(page.getByText('10 left')).toBeVisible();
      await page
        .getByRole('button', { name: 'Make new codes', exact: true })
        .click();
      const confirm = page.getByRole('alertdialog', {
        name: 'Make a new set of recovery codes?',
      });
      await confirm.getByRole('button', { name: 'Make new codes' }).click();
      const nextCodes = page
        .getByRole('list', { name: 'Your recovery codes' })
        .getByRole('listitem');
      await expect(nextCodes).toHaveCount(10);
      const next = await nextCodes.allTextContents();
      expect(next.some((code) => first.includes(code))).toBe(false);
      await page.reload({ waitUntil: 'networkidle' });
      await expect(
        page.getByRole('list', { name: 'Your recovery codes' })
      ).toHaveCount(0);
      for (const code of next)
        await expect(page.getByText(code)).toHaveCount(0);

      // The app removed, after its alert dialog.
      await page.goto(`${front}/security/authenticator-app`, {
        waitUntil: 'networkidle',
      });
      await page.getByRole('button', { name: 'Remove', exact: true }).click();
      await page
        .getByRole('alertdialog', { name: 'Remove the authenticator app?' })
        .getByRole('button', { name: 'Remove app' })
        .click();
      await expect(
        page.getByText('Your authenticator app is removed', { exact: false })
      ).toBeVisible();
      await expect(
        page.getByText('Your account has no authenticator app.')
      ).toBeVisible();

      const violations = await policy.read();
      expect(violations, describeViolations(violations)).toEqual([]);
    } finally {
      await context.close();
    }
  });
});

// #1507: the account console's linked sign-ins page, with JavaScript on, under the console's own
// policy, by a person of the check's own, a new one each run (as #687's), with nothing linked. The
// console's own sign-in asks the fake realm for the link (`qauth_link`, or
// `qauth_action=link_wallet`), whose mock provider and mock wallet are a page that asks first:
// Continue links, Cancel sends the browser back with `access_denied`, still signed in to the
// console. The page then lists what was linked, and removes it behind its alert dialog
// (apps/account-console/checks/serve.mts). The realm's own link pages are checked with the realm.
test.describe('the account console’s linked sign-ins page', () => {
  const linksTarget = TARGETS.find(
    (target) => target.id === 'account-console/security-linked-sign-ins'
  );
  test.skip(
    linksTarget === undefined,
    'the account console is not among the apps checked'
  );

  test('links an account at a mock provider, lists it, and removes it', async ({
    browser,
  }) => {
    const front = new URL((linksTarget as NonNullable<typeof linksTarget>).url)
      .origin;
    const context = await browser.newContext();
    try {
      await context.addCookies([
        { name: 'qauth-checks-own-browser', value: '1', url: front },
        { name: 'fake-realm-person', value: randomUUID(), url: front },
      ]);
      const page = await context.newPage();
      const policy = await watchPolicy(page);
      await page.goto(
        `${front}/auth/login?returnTo=${encodeURIComponent('/security')}`,
        {
          waitUntil: 'networkidle',
        }
      );
      await page.getByRole('link', { name: 'Link a sign-in' }).click();
      await expect(
        page.getByText('Nothing is linked to your account yet.')
      ).toBeVisible();
      const entries = page
        .getByRole('region', { name: 'Your linked sign-ins' })
        .getByRole('listitem');
      const link = page.getByRole('button', { name: 'Link Example Work' });

      // Cancelled at the provider: back on the page, still signed in, with nothing linked.
      await expect(link).toBeEnabled();
      await link.click();
      await expect(page.getByRole('heading', { level: 1 })).toHaveText(
        'Example Work'
      );
      await page.getByRole('button', { name: 'Cancel' }).click();
      await expect(
        page.getByText('Example Work was not linked.', { exact: false })
      ).toBeVisible();
      await expect(entries).toHaveCount(0);

      await expect(link).toBeEnabled();
      await link.click();
      await page.getByRole('button', { name: 'Continue' }).click();
      await expect(
        page.getByText('Example Work is linked.', { exact: false })
      ).toBeVisible();
      await expect(entries).toHaveCount(1);
      await expect(
        entries.getByRole('heading', { name: 'Example Work' })
      ).toBeVisible();
      await expect(entries).toContainText('ada@work.example');
      // An account holds one account of each provider: nothing is left to link.
      await expect(link).toHaveCount(0);

      await entries.getByRole('button', { name: 'Remove' }).click();
      const dialog = page.getByRole('alertdialog', {
        name: 'Remove Example Work?',
      });
      await dialog.getByRole('button', { name: 'Remove' }).click();
      const removed = page.getByText('Example Work is removed', {
        exact: false,
      });
      await expect(removed).toBeVisible();
      await expect(dialog).toHaveCount(0);
      await expect(entries).toHaveCount(0);
      // The account itself no longer has it.
      await page.goto(`${front}/security/linked-sign-ins`, {
        waitUntil: 'networkidle',
      });
      await expect(
        page.getByText('Nothing is linked to your account yet.')
      ).toBeVisible();
      await expect(link).toBeEnabled();

      const violations = await policy.read();
      expect(violations, describeViolations(violations)).toEqual([]);
    } finally {
      await context.close();
    }
  });

  test('adds a wallet, lists it, and keeps it when the removal is cancelled', async ({
    browser,
  }) => {
    const front = new URL((linksTarget as NonNullable<typeof linksTarget>).url)
      .origin;
    const context = await browser.newContext();
    try {
      await context.addCookies([
        { name: 'qauth-checks-own-browser', value: '1', url: front },
        { name: 'fake-realm-person', value: randomUUID(), url: front },
      ]);
      const page = await context.newPage();
      await page.goto(
        `${front}/auth/login?returnTo=${encodeURIComponent('/security/linked-sign-ins')}`,
        { waitUntil: 'networkidle' }
      );
      const add = page.getByRole('button', { name: 'Add a wallet' });
      await expect(add).toBeEnabled();
      await add.click();
      await expect(page.getByRole('heading', { level: 1 })).toHaveText(
        'Mock wallet'
      );
      await page.getByRole('button', { name: 'Continue' }).click();
      await expect(
        page.getByText('Your wallet is linked.', { exact: false })
      ).toBeVisible();
      const entries = page
        .getByRole('region', { name: 'Your linked sign-ins' })
        .getByRole('listitem');
      await expect(entries).toHaveCount(1);
      await expect(entries).toContainText('urn:eudi:pid:1');

      // By keyboard: the dialog takes the focus, and Escape gives it back to Remove.
      const remove = entries.getByRole('button', { name: 'Remove' });
      await remove.focus();
      await page.keyboard.press('Enter');
      const dialog = page.getByRole('alertdialog', { name: 'Remove Wallet?' });
      await expect(dialog).toBeVisible();
      await expect(dialog).toBeFocused();
      await page.keyboard.press('Escape');
      await expect(dialog).toHaveCount(0);
      await expect(remove).toBeFocused();
      await expect(entries).toHaveCount(1);
    } finally {
      await context.close();
    }
  });
});

// #690: the account console's profile and address page, with JavaScript on, under the console's
// own policy, by a person of the check's own, a new one each run (as #687's): the profile links
// to the page, the page mails a code to a new address, a wrong code is said under the field, and
// the right one, which the check reads from the fake realm's mailbox page, changes the address
// the person signs in with. The console's sign-in is then renewed, and the page says what
// happened. Neither the new address nor a code is ever in the page's URL. The shared person's
// address stays as it is.
test.describe('the account console’s address page', () => {
  const addressTarget = TARGETS.find(
    (target) => target.id === 'account-console/profile-address'
  );
  test.skip(
    addressTarget === undefined,
    'the account console is not among the apps checked'
  );

  test('changes the sign-in address with the code mailed to the new one', async ({
    browser,
  }) => {
    const front = new URL(
      (addressTarget as NonNullable<typeof addressTarget>).url
    ).origin;
    // The fake realm, whose mailbox page shows what it mailed about the person its cookie names.
    const realm = 'http://127.0.0.1:4442';
    const address = `${randomUUID()}@example.org`;
    const context = await browser.newContext();
    try {
      await context.addCookies([
        { name: 'qauth-checks-own-browser', value: '1', url: front },
        { name: 'fake-realm-person', value: randomUUID(), url: front },
      ]);
      const page = await context.newPage();
      const policy = await watchPolicy(page);
      const urls: string[] = [];
      page.on('framenavigated', (frame) => {
        if (frame === page.mainFrame()) urls.push(frame.url());
      });
      await page.goto(
        `${front}/auth/login?returnTo=${encodeURIComponent('/profile')}`,
        {
          waitUntil: 'networkidle',
        }
      );
      await expect(
        page.getByText('You sign in with person@example.com.')
      ).toBeVisible();
      await page
        .getByRole('link', { name: 'Change your email address' })
        .click();
      await expect(
        page.getByRole('heading', { level: 1, name: 'Email address' })
      ).toBeVisible();

      const send = page.getByRole('button', { name: 'Send code', exact: true });
      await expect(send).toBeEnabled();
      await page.getByLabel('New email address').fill(address);
      await send.click();
      await expect(
        page.getByText(`We sent an 8-digit code to ${address}.`, {
          exact: false,
        })
      ).toBeVisible();
      // The address it signs in with is still the old one.
      await expect(page.locator('[data-current-address]')).toHaveText(
        'person@example.com'
      );

      const mailbox = await context.newPage();
      await mailbox.goto(`${realm}/mailbox`);
      const code =
        (await mailbox.locator('[data-mail-code]').first().textContent()) ?? '';
      expect(code).toMatch(/^\d{8}$/);
      await mailbox.close();

      const field = page.getByLabel('Code from the email');
      await field.fill(code === '00000000' ? '11111111' : '00000000');
      await page.getByRole('button', { name: 'Confirm', exact: true }).click();
      await expect(
        page.getByText(
          'That code is not right. Check the email, then enter its code again.'
        )
      ).toBeVisible();
      await expect(field).toBeFocused();
      await field.fill(code);
      await page.getByRole('button', { name: 'Confirm', exact: true }).click();

      await expect(
        page.getByText(`You now sign in with ${address}.`, { exact: false })
      ).toBeVisible({
        timeout: 15_000,
      });
      await expect(page.locator('[data-current-address]')).toHaveText(address);
      await expect(page.locator('[data-address-outcome]')).toBeFocused();
      for (const url of [...urls, page.url()]) {
        expect(decodeURIComponent(url)).not.toContain(address);
        expect(url).not.toContain(code);
      }

      const violations = await policy.read();
      expect(violations, describeViolations(violations)).toEqual([]);
    } finally {
      await context.close();
    }
  });
});

// #698: the account console's profile section, with JavaScript on, under the console's own policy,
// by a person of the check's own, a new one each run (as #690's): a value the realm's schema
// refuses gets its field's message and is not sent, a change not saved is said and asked about
// before the page goes, a save is said and is there after a reload, and the groups and an
// administrator's fields have no control. No value is ever in the page's URL. The shared person's
// profile stays as it is.
test.describe('the account console’s profile section', () => {
  const profileTarget = TARGETS.find(
    (target) => target.id === 'account-console/profile'
  );
  test.skip(
    profileTarget === undefined,
    'the account console is not among the apps checked'
  );

  test('says a refused value under its field, saves a change, and shows the groups read only', async ({
    browser,
  }) => {
    const front = new URL(
      (profileTarget as NonNullable<typeof profileTarget>).url
    ).origin;
    const context = await browser.newContext();
    try {
      await context.addCookies([
        { name: 'qauth-checks-own-browser', value: '1', url: front },
        { name: 'fake-realm-person', value: randomUUID(), url: front },
      ]);
      const page = await context.newPage();
      const policy = await watchPolicy(page);
      await page.goto(
        `${front}/auth/login?returnTo=${encodeURIComponent('/profile')}`,
        {
          waitUntil: 'networkidle',
        }
      );

      const groups = page.getByRole('region', { name: 'Your groups' });
      await expect(groups.getByRole('listitem')).toHaveText([
        'Engineering',
        'Reading group',
      ]);
      const fixed = page.getByRole('region', {
        name: 'Set by your organization',
      });
      await expect(fixed.getByText('Analytical engines')).toBeVisible();
      for (const block of [groups, fixed]) {
        await expect(
          block.locator('input, select, textarea, button, a')
        ).toHaveCount(0);
      }

      const save = page.getByRole('button', {
        name: 'Save details',
        exact: true,
      });
      await expect(save).toBeEnabled();
      const website = page.getByLabel('Website');
      await website.click();
      await website.fill('example');
      await expect(page.getByText('You have unsaved changes.')).toBeVisible();
      await save.click();
      await expect(website).toHaveAccessibleDescription(
        'Enter a web address that starts with http:// or https://.'
      );
      await expect(website).toBeFocused();
      await expect(page.getByRole('alert')).toContainText('Nothing was saved.');

      // Leaving is asked about, and staying keeps what was typed.
      const asked = page.waitForEvent('dialog');
      const leaving = page
        .getByRole('navigation')
        .getByRole('link', { name: 'Sessions', exact: true })
        .click({ noWaitAfter: true });
      const question = await asked;
      expect(question.type()).toBe('beforeunload');
      await question.dismiss();
      await leaving;
      await expect(website).toHaveValue('example');

      await website.fill('https://countess.example.org/');
      await expect(website).toHaveAccessibleDescription('');
      await page.getByLabel('Office (required)').selectOption('Turin');
      await save.click();
      await expect(page.getByText('Your details are saved.')).toBeVisible();
      await expect(page.getByText('You have unsaved changes.')).toBeHidden();
      expect(new URL(page.url()).search).toBe('');

      // Nothing is unsaved now, so the page goes without a question.
      await page.reload({ waitUntil: 'networkidle' });
      await expect(website).toHaveValue('https://countess.example.org/');
      await expect(page.getByLabel('Office (required)')).toHaveValue('turin');

      const violations = await policy.read();
      expect(violations, describeViolations(violations)).toEqual([]);
    } finally {
      await context.close();
    }
  });
});

// #688: the account console's sessions page, with JavaScript on, under the console's own policy.
// The person the checks server signed in to the fake realm has three sessions: this browser's
// (Firefox on Linux, in Berlin), a phone's (in Tokyo) and a laptop's, whose location the realm does
// not know (apps/account-console/src/testing/fake-account-realm.ts). "Sign out everywhere" asks
// first, in a modal dialog that keeps the focus inside while it is open and gives it back to the
// button that opened it when it closes, by Escape or by Cancel. Nothing is ended: ending this
// browser's session would sign out every check of the console, and ending another would change
// the page the other checks open.
test.describe('the account console’s sessions page', () => {
  const sessionsTarget = TARGETS.find(
    (target) => target.id === 'account-console/sessions'
  );
  test.skip(
    sessionsTarget === undefined,
    'the account console is not among the apps checked'
  );

  test('lists where the person is signed in, this browser’s session marked', async ({
    page,
  }) => {
    const sessions = sessionsTarget as NonNullable<typeof sessionsTarget>;
    const policy = await watchPolicy(page);
    await page.goto(sessions.url, { waitUntil: 'networkidle' });
    const list = page.getByRole('region', { name: "Where you're signed in" });
    const entries = list.getByRole('listitem');
    await expect(entries).toHaveCount(3);
    const mine = entries.filter({ hasText: 'This session' });
    await expect(mine).toHaveCount(1);
    await expect(
      mine.getByRole('heading', { name: 'Firefox on Linux' })
    ).toBeVisible();
    await expect(mine).toContainText('Berlin, Germany');
    await expect(mine.getByRole('button')).toHaveCount(0);
    const phone = entries.filter({
      has: page.getByRole('heading', { name: 'Safari on iPhone' }),
    });
    await expect(phone).toContainText('Tokyo, Japan');
    await expect(
      phone.getByRole('button', { name: 'End session' })
    ).toHaveAccessibleDescription('Safari on iPhone');
    const laptop = entries.filter({
      has: page.getByRole('heading', { name: 'Edge on Windows' }),
    });
    await expect(laptop).toContainText('Unknown');

    const violations = await policy.read();
    expect(violations, describeViolations(violations)).toEqual([]);
  });

  test('asks first in a dialog that keeps the focus, and gives it back when it closes', async ({
    page,
  }) => {
    const sessions = sessionsTarget as NonNullable<typeof sessionsTarget>;
    const policy = await watchPolicy(page);
    await page.goto(sessions.url, { waitUntil: 'networkidle' });
    const opener = page.getByRole('button', { name: 'Sign out everywhere…' });
    const dialog = page.getByRole('alertdialog', {
      name: 'Sign out everywhere?',
    });
    const focusInDialog = () =>
      page.evaluate(
        () =>
          document
            .querySelector('[role="alertdialog"]')
            ?.contains(document.activeElement) ?? false
      );

    // By keyboard: the opener, then Enter. The dialog moves the focus in a frame after it
    // shows, so the check waits for it rather than reading it once.
    await opener.focus();
    await page.keyboard.press('Enter');
    await expect(dialog).toBeVisible();
    await expect.poll(focusInDialog, { message: 'when it opens' }).toBe(true);
    // Tab and Shift+Tab go round inside it, past every control and back, never out.
    for (let step = 0; step < 6; step += 1) {
      await page.keyboard.press('Tab');
      await expect
        .poll(focusInDialog, { message: `after Tab ${step + 1}` })
        .toBe(true);
    }
    for (let step = 0; step < 6; step += 1) {
      await page.keyboard.press('Shift+Tab');
      await expect
        .poll(focusInDialog, { message: `after Shift+Tab ${step + 1}` })
        .toBe(true);
    }
    // The choice to stay signed in here, by keyboard: the confirm button says what it does now.
    await dialog.getByLabel('Stay signed in on this browser').focus();
    await page.keyboard.press('Space');
    await expect(
      dialog.getByRole('button', { name: 'Sign out everywhere else' })
    ).toBeVisible();
    // Escape closes it, ending nothing, and the focus is back on the opener.
    await page.keyboard.press('Escape');
    await expect(dialog).toHaveCount(0);
    await expect(opener).toBeFocused();

    // Cancel does the same.
    await opener.click();
    await expect(dialog).toBeVisible();
    // It opens afresh: this browser's session is not kept unless asked again.
    await expect(
      dialog.getByLabel('Stay signed in on this browser')
    ).not.toBeChecked();
    await dialog.getByRole('button', { name: 'Cancel' }).click();
    await expect(dialog).toHaveCount(0);
    await expect(opener).toBeFocused();
    // Nothing ended: the three sessions are still listed.
    await expect(
      page
        .getByRole('region', { name: "Where you're signed in" })
        .getByRole('listitem')
    ).toHaveCount(3);

    const violations = await policy.read();
    expect(violations, describeViolations(violations)).toEqual([]);
  });
});

// #689: the account console's security log, with JavaScript on, under the console's own policy.
// The person the checks server signed in to the fake realm has a log with an entry of every kind
// (apps/account-console/src/testing/fake-account-realm.ts): the newest twenty show, this browser's
// sign-in first, which the account API never offers to report, and "This wasn't me" on the two
// sign-ins of other sessions not yet reported, a phone's and a laptop's. The filter by kind
// is a form that loads the page again. "This wasn't me" asks first, in a modal dialog that keeps
// the focus inside while it is open and gives it back to the button that opened it when it
// closes, by Escape or by Cancel. Nothing is reported: a report would end a session of the one
// person every check of the console shares, and change the page the other checks open.
test.describe('the account console’s security log', () => {
  const logTarget = TARGETS.find(
    (target) => target.id === 'account-console/security-log'
  );
  test.skip(
    logTarget === undefined,
    'the account console is not among the apps checked'
  );

  test('lists the newest entries, and filters them by kind with the form', async ({
    page,
  }) => {
    const log = logTarget as NonNullable<typeof logTarget>;
    const policy = await watchPolicy(page);
    await page.goto(log.url, { waitUntil: 'networkidle' });
    const list = page.getByRole('region', { name: 'Recent activity' });
    await expect(list.getByRole('listitem')).toHaveCount(20);
    const own = list.getByRole('listitem').first();
    await expect(own.getByRole('heading', { name: 'Signed in' })).toBeVisible();
    await expect(own).toContainText('Firefox on Linux');
    await expect(own).toContainText('Berlin, Germany');
    const phone = list.getByRole('listitem').filter({
      has: page.getByRole('heading', { name: 'Signed in on a new device' }),
    });
    await expect(phone).toContainText('Shibuya, Tokyo, Japan');
    await expect(own.getByRole('button')).toHaveCount(0);
    await expect(
      list.getByRole('button', { name: "This wasn't me" })
    ).toHaveCount(2);
    await expect(
      page.getByRole('link', { name: 'Show older' })
    ).toHaveAttribute('href', '/security-log?cursor=MjA');

    await page.getByLabel('Kind of activity').selectOption('new_device');
    await page.getByRole('button', { name: 'Show', exact: true }).click();
    await page.waitForURL(/\/security-log\?kind=new_device$/);
    await expect(list.getByRole('listitem')).toHaveCount(2);
    await expect(
      page.getByText('Showing only: Signed in on a new device.')
    ).toBeVisible();

    const violations = await policy.read();
    expect(violations, describeViolations(violations)).toEqual([]);
  });

  test('asks first in a dialog that keeps the focus, and gives it back when it closes', async ({
    page,
  }) => {
    const log = logTarget as NonNullable<typeof logTarget>;
    const policy = await watchPolicy(page);
    await page.goto(log.url, { waitUntil: 'networkidle' });
    const opener = page.getByRole('button', { name: "This wasn't me" }).first();
    const dialog = page.getByRole('alertdialog', {
      name: 'Report this sign-in?',
    });
    const focusInDialog = () =>
      page.evaluate(
        () =>
          document
            .querySelector('[role="alertdialog"]')
            ?.contains(document.activeElement) ?? false
      );

    // By keyboard: the opener, then Enter. The dialog moves the focus in a frame after it
    // shows, so the check waits for it rather than reading it once.
    await opener.focus();
    await page.keyboard.press('Enter');
    await expect(dialog).toBeVisible();
    await expect(dialog).toContainText('Safari on iPhone');
    await expect.poll(focusInDialog, { message: 'when it opens' }).toBe(true);
    // Tab and Shift+Tab go round inside it, past every control and back, never out.
    for (let step = 0; step < 4; step += 1) {
      await page.keyboard.press('Tab');
      await expect
        .poll(focusInDialog, { message: `after Tab ${step + 1}` })
        .toBe(true);
    }
    for (let step = 0; step < 4; step += 1) {
      await page.keyboard.press('Shift+Tab');
      await expect
        .poll(focusInDialog, { message: `after Shift+Tab ${step + 1}` })
        .toBe(true);
    }
    // Escape closes it, reporting nothing, and the focus is back on the opener.
    await page.keyboard.press('Escape');
    await expect(dialog).toHaveCount(0);
    await expect(opener).toBeFocused();

    // Cancel does the same.
    await opener.click();
    await expect(dialog).toBeVisible();
    await dialog.getByRole('button', { name: 'Cancel' }).click();
    await expect(dialog).toHaveCount(0);
    await expect(opener).toBeFocused();
    // Nothing reported: the two sign-ins can still be reported.
    await expect(
      page.getByRole('button', { name: "This wasn't me" })
    ).toHaveCount(2);

    const violations = await policy.read();
    expect(violations, describeViolations(violations)).toEqual([]);
  });
});

// #691: the account console's connected apps, with JavaScript on, under the console's own policy.
// The person the checks server signed in to the fake realm let four apps use their account
// (apps/account-console/src/testing/fake-account-realm.ts): an unverified one, one verified at its
// own host, one an admin registered and one on a shared hosting address. "Remove access" asks
// first, in a modal dialog that keeps the focus inside while it is open and gives it back to the
// button that opened it when it closes, by Escape or by Cancel; that check removes nothing, as
// every check of the console shares the person's apps. The one that removes an app signs in a
// person of its own, a new one each run (as #687's).
test.describe('the account console’s connected apps', () => {
  const appsTarget = TARGETS.find(
    (target) => target.id === 'account-console/connected-apps'
  );
  test.skip(
    appsTarget === undefined,
    'the account console is not among the apps checked'
  );

  test('asks first in a dialog that keeps the focus, and gives it back when it closes', async ({
    page,
  }) => {
    const apps = appsTarget as NonNullable<typeof appsTarget>;
    const policy = await watchPolicy(page);
    await page.goto(apps.url, { waitUntil: 'networkidle' });
    const list = page.getByRole('region', {
      name: 'Apps with access to your account',
    });
    const entries = list.locator('[data-connected-app]');
    await expect(entries).toHaveCount(4);
    // Each app leads with what the server verified, or that it verified nothing.
    await expect(list.getByRole('heading', { level: 3 })).toHaveText([
      'Unverified app',
      'notes.example.com',
      'dashboard.example.org',
      'quick-tasks.pages.example',
    ]);
    const notes = entries.filter({
      has: page.getByRole('heading', { name: 'notes.example.com' }),
    });
    const opener = notes.getByRole('button', { name: 'Remove access' });
    await expect(opener).toHaveAccessibleDescription(
      'notes.example.com Name given by the app: Example Notes App ID: https://notes.example.com/oauth/client.json'
    );
    const dialog = page.getByRole('alertdialog', {
      name: "Remove this app's access?",
    });
    const focusInDialog = () =>
      page.evaluate(
        () =>
          document
            .querySelector('[role="alertdialog"]')
            ?.contains(document.activeElement) ?? false
      );

    // By keyboard: the opener, then Enter. The dialog moves the focus in a frame after it
    // shows, so the check waits for it rather than reading it once.
    await opener.focus();
    await page.keyboard.press('Enter');
    await expect(dialog).toBeVisible();
    await expect(dialog).toContainText('notes.example.com');
    await expect.poll(focusInDialog, { message: 'when it opens' }).toBe(true);
    // Tab and Shift+Tab go round inside it, past every control and back, never out.
    for (let step = 0; step < 4; step += 1) {
      await page.keyboard.press('Tab');
      await expect
        .poll(focusInDialog, { message: `after Tab ${step + 1}` })
        .toBe(true);
    }
    for (let step = 0; step < 4; step += 1) {
      await page.keyboard.press('Shift+Tab');
      await expect
        .poll(focusInDialog, { message: `after Shift+Tab ${step + 1}` })
        .toBe(true);
    }
    // Escape closes it, removing nothing, and the focus is back on the opener.
    await page.keyboard.press('Escape');
    await expect(dialog).toHaveCount(0);
    await expect(opener).toBeFocused();

    // Cancel does the same.
    await opener.click();
    await expect(dialog).toBeVisible();
    await dialog.getByRole('button', { name: 'Cancel' }).click();
    await expect(dialog).toHaveCount(0);
    await expect(opener).toBeFocused();
    await expect(entries).toHaveCount(4);

    const violations = await policy.read();
    expect(violations, describeViolations(violations)).toEqual([]);
  });

  test('removes an app’s access by keyboard, and moves the focus to what it says', async ({
    browser,
  }) => {
    const front = new URL((appsTarget as NonNullable<typeof appsTarget>).url)
      .origin;
    const context = await browser.newContext();
    try {
      await context.addCookies([
        { name: 'qauth-checks-own-browser', value: '1', url: front },
        { name: 'fake-realm-person', value: randomUUID(), url: front },
      ]);
      const page = await context.newPage();
      const policy = await watchPolicy(page);
      await page.goto(
        `${front}/auth/login?returnTo=${encodeURIComponent('/connected-apps')}`,
        {
          waitUntil: 'networkidle',
        }
      );
      const entries = page.locator('[data-connected-app]');
      await expect(entries).toHaveCount(4);
      const notes = entries.filter({
        has: page.getByRole('heading', { name: 'notes.example.com' }),
      });
      await notes.getByRole('button', { name: 'Remove access' }).focus();
      await page.keyboard.press('Enter');
      const dialog = page.getByRole('alertdialog', {
        name: "Remove this app's access?",
      });
      await dialog.getByRole('button', { name: 'Remove access' }).focus();
      await page.keyboard.press('Enter');

      await expect(dialog).toHaveCount(0);
      await expect(notes).toHaveCount(0);
      const outcome = page.locator('[data-removal-outcome]');
      await expect(outcome).toContainText(
        'Access removed: notes.example.com (App ID https://notes.example.com/oauth/client.json).'
      );
      await expect(outcome).toBeFocused();
      await expect(entries).toHaveCount(3);
      // The account holds it so: the page loaded again does not list it.
      await page.reload({ waitUntil: 'networkidle' });
      await expect(entries).toHaveCount(3);
      await expect(notes).toHaveCount(0);

      const violations = await policy.read();
      expect(violations, describeViolations(violations)).toEqual([]);
    } finally {
      await context.close();
    }
  });
});

// #692: the account console's account deletion, with JavaScript on, under the console's own policy.
// The page asks for a typed word, then asks once more in a modal dialog that keeps the focus inside
// while it is open and gives it back to the button that opened it when it closes, by Escape or by
// Cancel; that check deletes nothing, as every check of the console shares the person's account. The
// one that deletes signs in a person of its own, a new one each run (as #691's).
test.describe('the account console’s account deletion', () => {
  const deletionTarget = TARGETS.find(
    (target) => target.id === 'account-console/security-delete-account'
  );
  test.skip(
    deletionTarget === undefined,
    'the account console is not among the apps checked'
  );

  test('asks for the word, then in a dialog that keeps the focus and gives it back when it closes', async ({
    page,
  }) => {
    const deletion = deletionTarget as NonNullable<typeof deletionTarget>;
    const policy = await watchPolicy(page);
    const posts: string[] = [];
    page.on('request', (request) => {
      if (request.method() === 'POST') posts.push(request.url());
    });
    await page.goto(deletion.url, { waitUntil: 'networkidle' });
    const goes = page.getByRole('region', { name: 'What is deleted' });
    await expect(goes).toContainText('Connected apps');
    await expect(goes).toContainText('4 apps');
    const field = page.getByLabel('Type “delete” to confirm');
    const opener = page.getByRole('button', { name: 'Delete account…' });
    const dialog = page.getByRole('alertdialog', {
      name: 'Delete your account for good?',
    });
    const focusInDialog = () =>
      page.evaluate(
        () =>
          document
            .querySelector('[role="alertdialog"]')
            ?.contains(document.activeElement) ?? false
      );

    // Another word opens nothing: it is said under the field, which keeps the focus.
    await field.focus();
    await page.keyboard.type('yes');
    await page.keyboard.press('Enter');
    await expect(field).toHaveAccessibleDescription(
      'That is not the word. Type “delete”, then try again.'
    );
    await expect(field).toBeFocused();
    await expect(dialog).toHaveCount(0);

    // By keyboard: the word, in any letter case, then the button.
    await field.fill('');
    await page.keyboard.type('Delete');
    await page.keyboard.press('Tab');
    await expect(opener).toBeFocused();
    await page.keyboard.press('Enter');
    await expect(dialog).toBeVisible();
    await expect(dialog).toContainText('Nobody can undo this.');
    await expect.poll(focusInDialog, { message: 'when it opens' }).toBe(true);
    // Tab and Shift+Tab go round inside it, past every control and back, never out.
    for (let step = 0; step < 4; step += 1) {
      await page.keyboard.press('Tab');
      await expect
        .poll(focusInDialog, { message: `after Tab ${step + 1}` })
        .toBe(true);
    }
    for (let step = 0; step < 4; step += 1) {
      await page.keyboard.press('Shift+Tab');
      await expect
        .poll(focusInDialog, { message: `after Shift+Tab ${step + 1}` })
        .toBe(true);
    }
    // Escape closes it, deleting nothing, and the focus is back on the opener.
    await page.keyboard.press('Escape');
    await expect(dialog).toHaveCount(0);
    await expect(opener).toBeFocused();

    // Cancel does the same.
    await opener.click();
    await expect(dialog).toBeVisible();
    await dialog.getByRole('button', { name: 'Keep my account' }).click();
    await expect(dialog).toHaveCount(0);
    await expect(opener).toBeFocused();
    expect(posts).toEqual([]);

    const violations = await policy.read();
    expect(violations, describeViolations(violations)).toEqual([]);
  });

  test('deletes the account by keyboard, and ends signed out', async ({
    browser,
  }) => {
    const front = new URL(
      (deletionTarget as NonNullable<typeof deletionTarget>).url
    ).origin;
    const context = await browser.newContext();
    try {
      await context.addCookies([
        { name: 'qauth-checks-own-browser', value: '1', url: front },
        { name: 'fake-realm-person', value: randomUUID(), url: front },
      ]);
      const page = await context.newPage();
      const policy = await watchPolicy(page);
      // From the sign-in and security section, whose last block links to the page.
      await page.goto(
        `${front}/auth/login?returnTo=${encodeURIComponent('/security')}`,
        {
          waitUntil: 'networkidle',
        }
      );
      await page.getByRole('link', { name: 'Go to account deletion' }).focus();
      await page.keyboard.press('Enter');
      await expect(page.getByRole('heading', { level: 1 })).toHaveText(
        'Delete your account'
      );
      const field = page.getByLabel('Type “delete” to confirm');
      // The button takes the press once the page's script runs.
      await expect(
        page.getByRole('button', { name: 'Delete account…' })
      ).toBeEnabled();
      await field.focus();
      await page.keyboard.type('delete');
      await page.keyboard.press('Enter');
      const dialog = page.getByRole('alertdialog', {
        name: 'Delete your account for good?',
      });
      await dialog.getByRole('button', { name: 'Delete account' }).focus();
      await page.keyboard.press('Enter');

      await page.waitForURL(`${front}/signed-out?deleted=true`);
      await expect(page.getByRole('heading', { level: 1 })).toHaveText(
        'Your account is deleted'
      );
      await expect(page.getByRole('button', { name: 'Sign in' })).toBeVisible();
      // The console keeps no session of the account: its cookie is gone, and its pages are shut.
      const cookies = await context.cookies(front);
      expect(
        cookies.filter((cookie) => cookie.name.endsWith('qauth-session'))
      ).toEqual([]);
      await page.goto(`${front}/security`, { waitUntil: 'networkidle' });
      expect(new URL(page.url()).pathname).toBe('/signed-out');

      const violations = await policy.read();
      expect(violations, describeViolations(violations)).toEqual([]);
    } finally {
      await context.close();
    }
  });
});

// The profile details (#1506): the stub's sign-up asks for them after this password, with a job
// title it refuses below two characters, and each later one's page holds what its account has.
const PROFILE_PASSWORD = 'tell us more about yourself';
const PROFILE_URN = 'urn:qauth:ia:profile:v1-rc.0';
const PROFILE_PAGE = TARGETS.find(
  (target) => target.id === 'ceremony-app/profile'
);
const PROFILE_REQUESTED = TARGETS.find(
  (target) => target.id === 'ceremony-app/profile/requested'
);
const PROFILE_MISSING = TARGETS.find(
  (target) => target.id === 'ceremony-app/profile/missing'
);

test.describe('the profile details', () => {
  test.skip(
    [SIGN_UP, PROFILE_PAGE, PROFILE_REQUESTED, PROFILE_MISSING].includes(
      undefined
    ),
    'the ceremony app is not among the apps checked'
  );
  const signUp = SIGN_UP as NonNullable<typeof SIGN_UP>;
  const requested = PROFILE_REQUESTED as NonNullable<typeof PROFILE_REQUESTED>;
  const missing = PROFILE_MISSING as NonNullable<typeof PROFILE_MISSING>;

  /** Signs up to the page that asks for the new account's details. */
  async function signUpToDetails(page: Page): Promise<void> {
    await page.goto(signUp.url, { waitUntil: 'networkidle' });
    await page.getByLabel('Email address').fill('new@example.com');
    await page.getByRole('button', { name: 'Continue' }).click();
    await page.getByLabel('Code', { exact: true }).fill('12345678');
    await page.getByRole('button', { name: 'Verify' }).click();
    await page
      .getByLabel('New password', { exact: true })
      .fill(PROFILE_PASSWORD);
    await page.getByRole('button', { name: 'Create account' }).click();
    await expect(page.getByRole('heading', { level: 1 })).toHaveText(
      'Your details'
    );
  }

  test('sign up with a required field, and leave an optional one empty', async ({
    page,
  }) => {
    const policy = await watchPolicy(page);
    await signUpToDetails(page);
    await expect(page.getByText('For new@example.com')).toBeVisible();
    const answers = answersOf(page);
    await page.getByLabel('Job title', { exact: true }).fill('x');
    await page.getByRole('button', { name: 'Continue' }).click();
    // Refused by the server, with the field named and what was typed kept.
    const title = page.getByLabel('Job title', { exact: true });
    await expect(page.getByText('Use at least 2 characters.')).toBeVisible();
    await expect(title).toHaveAttribute('aria-invalid', 'true');
    await expect(title).toHaveValue('x');
    await expect(page.getByLabel('Nickname (optional)')).toHaveValue('Ali');
    const violations = await policy.read();
    expect(violations, describeViolations(violations)).toEqual([]);
    await title.fill('Site engineer');
    await page.getByLabel('Department (optional)').selectOption('Support');
    await page.getByLabel('Nickname (optional)').fill('');
    await page.getByRole('button', { name: 'Continue' }).click();
    await expect(page.getByRole('heading', { level: 1 })).toHaveText(SIGNED_IN);
    expect(answers).toEqual([
      {
        type: PROFILE_URN,
        csrf: expect.any(String),
        values: { jobTitle: 'x', department: '', startDate: '', nickname: '' },
      },
      {
        type: PROFILE_URN,
        csrf: expect.any(String),
        values: {
          jobTitle: 'Site engineer',
          department: 'support',
          startDate: '',
          nickname: '',
        },
      },
    ]);
  });

  test('sign up with a required field, and leave an optional one empty, without JavaScript', async ({
    browser,
  }) => {
    const context = await browser.newContext({ javaScriptEnabled: false });
    try {
      const page = await context.newPage();
      await signUpToDetails(page);
      const answers = answersOf(page);
      // The browser holds a new account's required field to a value before it posts.
      await page.getByRole('button', { name: 'Continue' }).click();
      expect(answers).toEqual([]);
      await page.getByLabel('Job title', { exact: true }).fill('Site engineer');
      await page.getByLabel('Department (optional)').selectOption('Support');
      await page.getByRole('button', { name: 'Continue' }).click();
      await expect(page.getByRole('heading', { level: 1 })).toHaveText(
        SIGNED_IN
      );
      expect(answers).toEqual([
        {
          type: PROFILE_URN,
          csrf: expect.any(String),
          'values.jobTitle': 'Site engineer',
          'values.department': 'support',
          'values.startDate': '',
          'values.nickname': '',
        },
      ]);
    } finally {
      await context.close();
    }
  });

  test('show what the account has, and empty a field the person clears', async ({
    page,
  }) => {
    const policy = await watchPolicy(page);
    const answers = answersOf(page);
    await page.goto(requested.url, { waitUntil: 'networkidle' });
    await expect(page.getByLabel('Job title', { exact: true })).toHaveValue(
      'Site engineer'
    );
    const day = page.getByLabel('Start date (optional)');
    await expect(day).toHaveValue('2024-02-29');
    await day.fill('');
    const violations = await policy.read();
    expect(violations, describeViolations(violations)).toEqual([]);
    await page.getByRole('button', { name: 'Continue' }).click();
    await expect(page.getByRole('heading', { level: 1 })).toHaveText(SIGNED_IN);
    expect(answers[0]?.['values']).toEqual({
      jobTitle: 'Site engineer',
      department: '',
      startDate: '',
      nickname: '',
    });
  });

  test('say without JavaScript that an empty field keeps its value, and that a required one is missing', async ({
    browser,
  }) => {
    const context = await browser.newContext({ javaScriptEnabled: false });
    try {
      const page = await context.newPage();
      await page.goto(requested.url);
      // Playwright's text matching passes over what a `<noscript>` holds, so the note is read by its
      // element.
      const note = page.locator('noscript p');
      await expect(note).toBeVisible();
      expect(await note.textContent()).toContain(
        'A field you leave empty keeps what it has.'
      );
      await page.getByRole('button', { name: 'Continue' }).click();
      await expect(page.getByRole('heading', { level: 1 })).toHaveText(
        SIGNED_IN
      );
      await page.goto(missing.url);
      await page.getByRole('button', { name: 'Continue' }).click();
      await expect(page.getByText('Nothing was saved.')).toBeVisible();
    } finally {
      await context.close();
    }
  });
});

// #1510: the keys and realm sessions screens, end to end with JavaScript on, under the console's
// own policy, on Globex, whose keys and sessions no registered page shows beyond that it has no
// session. An operator-realm admin rotates Globex's token key before it is due, so its next key
// waits; retires the key in an emergency behind the realm's name typed, which puts a new key in its
// place and leads to the sign-out of the sessions it served; and signs the realm out, whose
// progress the page then shows. Each is a security change: its diff, the step-up dialog and the
// approval page (the fake realm's, #622).
const CONSOLE_KEYS = TARGETS.find(
  (target) => target.id === 'admin-console/keys'
);
const GLOBEX_KEY_ID = 'es384-2026-11-3e4f5a6b';

test.describe('the admin console’s keys and realm sessions screens', () => {
  test.skip(
    CONSOLE_KEYS === undefined,
    'the admin console is not among the apps checked'
  );
  const keys = CONSOLE_KEYS as NonNullable<typeof CONSOLE_KEYS>;

  test('rotates and retires a key, and signs the realm out, each with a diff and a passkey', async ({
    page,
    context,
  }) => {
    test.setTimeout(120_000);
    const origin = new URL(keys.url).origin;
    const globex = `realm=${GLOBEX_REALM_ID}`;
    expect(
      (await page.request.post(`${origin}/__checks/sign-in`)).status()
    ).toBe(204);
    const policy = await watchPolicy(page);
    const diff = page.getByRole('table', {
      name: 'The changes this save makes',
    });

    /** Save the change under review, approve it with the passkey, and wait for the page after it. */
    const approve = async (after: RegExp) => {
      await page.getByRole('button', { name: 'Save changes' }).click();
      const dialog = page.getByRole('dialog', { name: 'Approve this change' });
      await dialog
        .getByRole('button', { name: 'Continue to approval' })
        .click();
      const approvalLink = dialog.getByRole('link', {
        name: 'Open the approval page',
      });
      await expect(approvalLink).toBeVisible();
      const [approvalPage] = await Promise.all([
        context.waitForEvent('page'),
        approvalLink.click(),
      ]);
      await approvalPage
        .getByRole('button', { name: 'Approve with a passkey' })
        .click();
      await expect(approvalPage.getByRole('status')).toContainText('approved');
      await approvalPage.close();
      await page.waitForURL(after, { timeout: 30_000 });
      await page.waitForLoadState('networkidle');
    };
    /** Type the realm's name into the confirmation, and confirm. */
    const confirm = async (title: string, action: string) => {
      const dialog = page.getByRole('alertdialog', { name: title });
      const button = dialog.getByRole('button', { name: action, exact: true });
      await expect(button).toBeDisabled();
      await dialog.getByRole('textbox').fill('Globex');
      await button.click();
    };

    // The key, from the list.
    await page.goto(`${origin}/keys?${globex}`, { waitUntil: 'networkidle' });
    await page.getByRole('link', { name: GLOBEX_KEY_ID }).click();
    await expect(
      page.getByRole('heading', { level: 1, name: GLOBEX_KEY_ID })
    ).toBeVisible();
    await page.waitForLoadState('networkidle');

    // Rotated: the next key waits, and the key goes on signing.
    await page.getByRole('button', { name: 'Rotate now', exact: true }).click();
    await expect(diff.locator('tr[data-path="next"]')).toHaveAttribute(
      'data-class',
      'security'
    );
    await approve(/[?&]done=rotated/);
    await expect(page.locator('[data-outcome]')).toContainText(
      'The next key is published.'
    );
    await expect(
      page.getByRole('button', { name: 'Rotate now', exact: true })
    ).toHaveCount(0);

    // Retired: the realm's name typed, then the diff of what ends.
    await page
      .getByRole('button', { name: 'Retire this key', exact: true })
      .click();
    await confirm('Retire a key of Globex?', 'Retire the key');
    const tokens = diff.locator('tr[data-path="tokens"]');
    await expect(tokens).toContainText('Refused');
    await expect(tokens).toHaveAttribute('data-direction', 'tightening');
    await approve(/[?&]done=retired/);
    await expect(page.locator('[data-outcome]')).toContainText(
      'The key was retired.'
    );
    await expect(page.locator('[data-retirement="none"]')).toBeVisible();
    await page
      .getByRole('link', {
        name: 'Follow the sign-out of its sessions under Realm sessions',
      })
      .click();
    await expect(
      page.locator('[data-sign-out-state="completed"]')
    ).toContainText(GLOBEX_KEY_ID);
    await page.waitForLoadState('networkidle');

    // Signed out: the realm's name typed, the diff, then the progress.
    await page
      .getByRole('button', { name: 'Sign the realm out', exact: true })
      .click();
    await confirm('Sign Globex out?', 'Sign the realm out');
    await expect(diff.locator('tr[data-path="sessions"]')).toContainText(
      'Every one'
    );
    await approve(/[?&]revocation=[0-9a-f-]{36}(?:&|$)/);
    await expect(
      page.locator('[data-sign-out-state="completed"]')
    ).toContainText('Every one');

    const violations = await policy.read();
    expect(violations, describeViolations(violations)).toEqual([]);
  });
});

// #1599: the realm's brand and its own texts on the pages people see. An admin saves a logo, a
// colour, a name and a text in the admin console, each through its own form; the ceremony app then
// shows a sign-in of that realm, read by its server from a step read and drawn under the reference
// proxy's policy. Between the two stands the auth server, which the checks do not run: the ceremony
// app's stub makes the step read of what the fake realm holds, as `helpers/realm-brand.ts` does,
// and the auth server's own integration test holds that (`realm-brand.integration.test.ts`).
const CONSOLE_BRAND = TARGETS.find(
  (target) => target.id === 'admin-console/settings-brand'
);
/** A realm whose settings no other check opens or saves. */
const BRANDED_REALM_ID = '5a6b7c8d-9e0f-4a1b-8c2d-3e4f5a6b7c8e';

test.describe('a brand saved in the admin console', () => {
  test.skip(
    CONSOLE_BRAND === undefined,
    'the admin console is not among the apps checked'
  );

  test('is on the realm’s next sign-in page: the logo, the colour, the name and a text', async ({
    page,
    context,
  }) => {
    const origin = new URL(
      (CONSOLE_BRAND as NonNullable<typeof CONSOLE_BRAND>).url
    ).origin;
    const ceremony = PAGES.apps.find((app) => app.project === 'ceremony-app')
      ?.server.url;
    if (ceremony === undefined)
      throw new Error('pages.json lists no ceremony-app');
    expect(
      (await page.request.post(`${origin}/__checks/sign-in`)).status()
    ).toBe(204);
    const consolePolicy = await watchPolicy(page);
    const save = async () => {
      await page.getByRole('button', { name: 'Review the change' }).click();
      await page.getByRole('button', { name: 'Save changes' }).click();
      await expect(page.locator('[data-outcome]')).toContainText(
        'The settings are saved.'
      );
    };

    // The logo is saved as it is chosen; the colour and the name are one reviewed change.
    await page.goto(`${origin}/settings/brand?realm=${BRANDED_REALM_ID}`, {
      waitUntil: 'networkidle',
    });
    await page.getByLabel('Upload a light mode logo (PNG)').setInputFiles({
      name: 'logo.png',
      mimeType: 'image/png',
      buffer: solidPng(120, 40, [0x0f, 0x76, 0x6e]),
    });
    await expect(page.getByText('Logo saved.')).toBeVisible();
    const light = page.locator('[data-setting="brand.colors.light"]');
    await light.getByLabel('Use the realm’s own colours').check();
    await light.getByLabel(/^Primary/).fill('#0f766e');
    await page
      .getByRole('textbox', { name: 'Service name', exact: true })
      .fill('Example Clinic');
    await page
      .getByRole('textbox', { name: 'Sign-in heading', exact: true })
      .fill('Sign in to Example Clinic');
    await save();

    // A text of the sign-in page.
    await page.goto(
      `${origin}/settings/localization?realm=${BRANDED_REALM_ID}`,
      {
        waitUntil: 'networkidle',
      }
    );
    const key = 'ceremony.sign-in.identifier.label';
    if ((await page.getByLabel(key, { exact: true }).count()) === 0) {
      await page.getByLabel('Message to override', { exact: true }).fill(key);
      await page
        .getByRole('button', { name: 'Add override', exact: true })
        .click();
    }
    await page.getByLabel(key, { exact: true }).fill('Your clinic email');
    await save();
    const inConsole = await consolePolicy.read();
    expect(inConsole, describeViolations(inConsole)).toEqual([]);

    // The realm's next sign-in.
    const settings = await page.request.get(
      `${origin}/__checks/page-settings?realm=${BRANDED_REALM_ID}`
    );
    const started = await page.request.post(
      `${ceremony}/__checks/page-settings`,
      {
        data: await settings.json(),
      }
    );
    const { interactionId } = (await started.json()) as {
      interactionId: string;
    };
    const signIn = await context.newPage();
    const policy = await watchPolicy(signIn);
    await signIn.goto(`${ceremony}/ui/interaction/${interactionId}`, {
      waitUntil: 'networkidle',
    });
    await expect(signIn.getByRole('heading', { level: 1 })).toHaveText(
      'Sign in to Example Clinic'
    );
    const logo = signIn.getByRole('img', { name: 'Example Clinic' });
    await expect(logo).toBeVisible();
    expect(
      await logo.evaluate((image: HTMLImageElement) => [
        image.naturalWidth,
        image.naturalHeight,
      ])
    ).toEqual([120, 40]);
    await expect(signIn.getByRole('button', { name: 'Continue' })).toHaveCSS(
      'background-color',
      'rgb(15, 118, 110)'
    );
    await expect(signIn.getByLabel('Your clinic email')).toBeVisible();

    const violations = await policy.read();
    expect(violations, describeViolations(violations)).toEqual([]);
  });
});

/** The stub's interactions with a realm's own texts (`TEXTS_ID`, `TEXTS_CONSENT_ID`). */
const TEXTS_PAGE =
  '/ui/interaction/b3duLXRleHRzLXJlYWxtLWludGVyYWN0aW9uLS0tLS0';
const TEXTS_CONSENT_PAGE =
  '/ui/interaction/b3duLXRleHRzLWNvbnNlbnQtaW50ZXJhY3Rpb24tLS0';
const DARK_MODE_OFF = TARGETS.find(
  (target) => target.id === 'ceremony-app/start/dark-mode-off'
);

test.describe('the realm’s own texts on the sign-in pages', () => {
  test.skip(
    START === undefined,
    'the ceremony app is not among the apps checked'
  );
  const start = START as NonNullable<typeof START>;

  test('replace QAuth’s in the page’s language, but for one the page cannot format', async ({
    page,
  }) => {
    const policy = await watchPolicy(page);
    await page.goto(new URL(TEXTS_PAGE, start.url).href, {
      waitUntil: 'networkidle',
    });
    await expect(page).toHaveTitle('Welcome to Example');
    await expect(page.getByRole('heading', { level: 1 })).toHaveText(
      'Sign in to Example'
    );
    // Its markup is taken out, never drawn.
    await expect(page.getByLabel('Your work email')).toBeVisible();
    await expect(page.locator('label b')).toHaveCount(0);
    // `Go on {nowhere` is no message: QAuth's own is shown.
    await expect(page.getByRole('button', { name: 'Continue' })).toBeVisible();
    const violations = await policy.read();
    expect(violations, describeViolations(violations)).toEqual([]);
  });

  test('never change the consent, whatever its read carries', async ({
    page,
  }) => {
    await page.goto(new URL(TEXTS_CONSENT_PAGE, start.url).href, {
      waitUntil: 'networkidle',
    });
    await expect(page.getByRole('heading', { level: 1 })).toHaveText(
      'Allow access to your account?'
    );
    await expect(page.getByText('Nothing to see here')).toHaveCount(0);
    expect(await page.title()).not.toContain('Nothing to see here');
  });

  test('leave a realm with dark mode off light, on a device that prefers dark', async ({
    page,
  }) => {
    const target = DARK_MODE_OFF as NonNullable<typeof DARK_MODE_OFF>;
    const background = () =>
      page.evaluate(() => getComputedStyle(document.body).backgroundColor);
    await page.emulateMedia({ colorScheme: 'light' });
    await page.goto(target.url, { waitUntil: 'networkidle' });
    const light = await background();
    await page.emulateMedia({ colorScheme: 'dark' });
    await page.goto(target.url, { waitUntil: 'networkidle' });
    expect(await background()).toBe(light);
    await expect(page.locator('html')).toHaveAttribute('data-theme', 'light');
    await expect(page.locator('[data-theme-toggle]')).toHaveCount(0);
    // A realm with dark mode on does go dark there.
    await page.goto(start.url, { waitUntil: 'networkidle' });
    expect(await background()).not.toBe(light);
  });
});

// #1599: the same of the account console, on the pages of one person, whose realm's texts the
// check server sets (`apps/account-console/checks/serve.mts`): every other check reads QAuth's.
const TEXTS_PERSON = '1599f0a0-0000-4000-8000-000000001599';

test.describe('the realm’s own texts on the account console', () => {
  test.skip(
    ACCOUNT_SECURITY === undefined,
    'the account console is not among the apps checked'
  );

  test('replace QAuth’s once the person is signed in, and stay once the page runs', async ({
    browser,
  }) => {
    const front = new URL(
      (ACCOUNT_SECURITY as NonNullable<typeof ACCOUNT_SECURITY>).url
    ).origin;
    const context = await browser.newContext();
    try {
      await context.addCookies([
        { name: 'qauth-checks-own-browser', value: '1', url: front },
        { name: 'fake-realm-person', value: TEXTS_PERSON, url: front },
      ]);
      const page = await context.newPage();
      const policy = await watchPolicy(page);
      await page.goto(
        `${front}/auth/login?returnTo=${encodeURIComponent('/')}`,
        {
          waitUntil: 'networkidle',
        }
      );
      await expect(page.getByRole('heading', { level: 1 })).toHaveText(
        'Everything about you'
      );
      await expect(page).toHaveTitle(/Example account/);
      // `Leave {nowhere` is no message: QAuth's own is shown.
      await expect(
        page.getByRole('button', { name: 'Sign out', exact: true })
      ).toBeVisible();
      const violations = await policy.read();
      expect(violations, describeViolations(violations)).toEqual([]);
    } finally {
      await context.close();
    }
  });
});
