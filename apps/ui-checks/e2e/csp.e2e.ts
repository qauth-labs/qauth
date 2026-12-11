import { expect, type Page, test } from '@playwright/test';

import { describeViolations, watchPolicy } from '../src/csp.js';
import { CEREMONY, TARGETS } from './targets.js';

// #618, ADR-019 Decision 5: every ceremony page and state, served under the reference proxy's
// policy (the app's front sends the one deploy/reference/proxy sets on /ui/), with JavaScript
// on. The browser reports no violation of the policy, as an event or in the console, and no
// script error, while the page loads and while its dark mode switch, where it shows one, is
// pressed there and back. Unlike the size suite, the policy is enforced, not bypassed.
for (const target of CEREMONY.size) {
  test.describe(() => {
    // The context's own locale: a page's Accept-Language header loses to it.
    if (target.locale !== undefined) test.use({ locale: target.locale });
    test(`${target.id} (${target.path})`, async ({ page }) => {
      const policy = await watchPolicy(page);
      const response = await page.goto(target.url, { waitUntil: 'networkidle' });
      const header = response?.headers()['content-security-policy'] ?? '';
      expect(header, 'the page is served under a policy with no inline script').toContain(
        "script-src 'self'"
      );

      // A page that offers the switch (`data-theme-switch`, a realm with dark mode on) shows it
      // once its script has run: a hidden one means the script did not.
      const toggle = page.locator('button[data-theme-toggle]');
      const offersSwitch = (await page.locator('html[data-theme-switch]').count()) > 0;
      if (offersSwitch) {
        await expect(toggle, 'a page that offers the switch has one').toHaveCount(1);
        await expect(toggle, 'the dark mode switch shows once its script runs').toBeVisible();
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
  test.skip(START === undefined, 'the ceremony app is not among the apps checked');
  const start = START as NonNullable<typeof START>;

  test('shows a throttled answer’s wait and keeps the address', async ({ page }) => {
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

  test('says when the service is unavailable, and keeps the address', async ({ page }) => {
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
  test('lets a sign-in without JavaScript reach the client', async ({ browser }) => {
    const context = await browser.newContext({ javaScriptEnabled: false });
    try {
      const page = await context.newPage();
      await page.goto(start.url);
      await page.getByLabel('Email address').fill('alice@example.com');
      await page.getByRole('button', { name: 'Continue' }).click();
      await expect(page.getByRole('heading', { level: 1 })).toHaveText('Enter your password');
      await page.getByLabel('Password', { exact: true }).fill('correct horse battery staple');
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
    await expect(page.getByRole('heading', { level: 1 })).toHaveText('Enter your password');
    await expect(page.getByText('Signing in as alice@example.com')).toBeVisible();
    const violations = await policy.read();
    expect(violations, describeViolations(violations)).toEqual([]);
    await page.getByLabel('Password', { exact: true }).fill('correct horse battery staple');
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
const CHALLENGE = TARGETS.find((target) => target.id === 'ceremony-app/challenge');
const CHALLENGE_HOSTED = TARGETS.find((target) => target.id === 'ceremony-app/challenge/hosted');
const ALL_PATHS = TARGETS.find((target) => target.id === 'ceremony-app/start/all-paths');

/**
 * A registration that started while the realm and the client allowed sign-up, and that the engine
 * ended once either stopped allowing it (`interaction_expired`, `410`), as the stub answers it.
 */
const REGISTRATION_CLOSED = '/ui/interaction/cmVnaXN0cmF0aW9uLWNsb3NlZC1pbnRlcmFjdGlvbi0';

/**
 * The code page's markup once its script has run, with what may differ between two
 * transactions taken out: the interaction id (in each form's action) and the personal data the
 * script filled in (the address the person typed).
 */
async function codePageMarkup(page: Page): Promise<string> {
  await expect(page.getByRole('heading', { level: 1 })).toHaveText('Check your email');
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

  test('take a new and a held address to the same code page', async ({ page }) => {
    const policy = await watchPolicy(page);
    const pages: string[] = [];
    for (const address of ['new@example.com', 'alice@example.com']) {
      await page.goto(signUp.url, { waitUntil: 'networkidle' });
      await page.getByLabel('Email address').fill(address);
      await page.getByRole('button', { name: 'Continue' }).click();
      await expect(page.getByText(`Sent to ${address}`)).toBeVisible();
      pages.push(await codePageMarkup(page));
    }
    expect(pages[1], 'the code page is the same for a new and a held address').toBe(pages[0]);
    const violations = await policy.read();
    expect(violations, describeViolations(violations)).toEqual([]);
  });

  test('keep "Send a new code" disabled until resend_after, then send it', async ({ page }) => {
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

  test('sign up through the code and new-password pages to the client', async ({ page }) => {
    const policy = await watchPolicy(page);
    await page.goto(signUp.url, { waitUntil: 'networkidle' });
    await page.getByLabel('Email address').fill('new@example.com');
    await page.getByRole('button', { name: 'Continue' }).click();
    await page.getByLabel('Code', { exact: true }).fill('12345678');
    await page.getByRole('button', { name: 'Verify' }).click();
    await expect(page.getByRole('heading', { level: 1 })).toHaveText('Choose a password');
    await expect(page.getByText('For new@example.com')).toBeVisible();
    const field = page.getByLabel('New password', { exact: true });
    for (const [password, reason] of [
      ['too short', 'It is shorter than 15 characters.'],
      ['password1234567890', 'It is a common password'],
      ['aaaaaaaaaaaaaaaa', 'It is too easy to guess.'],
    ] as const) {
      await field.fill(password);
      await page.getByRole('button', { name: 'Create account' }).click();
      await expect(page.getByRole('alert').filter({ hasText: reason })).toBeVisible();
    }
    const violations = await policy.read();
    expect(violations, describeViolations(violations)).toEqual([]);
    await field.fill('correct horse battery staple');
    await page.getByRole('button', { name: 'Create account' }).click();
    await expect(page.getByRole('heading', { level: 1 })).toHaveText(
      'Signed in to the example client'
    );
  });

  test('solve the bot challenge under the policy, then pass it', async ({ page }) => {
    const challenge = CHALLENGE as NonNullable<typeof CHALLENGE>;
    const policy = await watchPolicy(page);
    await page.goto(challenge.url, { waitUntil: 'networkidle' });
    const next = page.getByRole('button', { name: 'Continue' });
    await expect(page.locator('[data-challenge-status]')).toHaveText('Done. Press Continue.');
    await expect(next).toBeEnabled();
    await expect(page.locator('[data-challenge-broken]')).toBeHidden();
    const violations = await policy.read();
    expect(violations, describeViolations(violations)).toEqual([]);
    await next.click();
    await expect(page.getByRole('heading', { level: 1 })).toHaveText('Create your account');
  });

  test('let nobody pass the bot challenge without a token', async ({ browser, page }) => {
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
      await expect(off.getByRole('button', { name: 'Continue' })).toBeDisabled();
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
      new URL(signUp.url).origin + '/ui/interaction/aW50ZXJhY3Rpb24taWQtb2YtMzItcmFuZG9tLWJ5dGU'
    );
    await expect(page.getByRole('heading', { level: 1 })).toHaveText('Sign in');
    await expect(page.getByRole('button', { name: 'Create account' })).toHaveCount(0);
    // Sign-up on: the read offers it.
    await page.goto(allPaths.url);
    await expect(page.getByRole('button', { name: 'Create account' })).toHaveCount(1);
    // A registration whose realm or client stopped allowing sign-up has ended: the error page.
    const response = await page.goto(new URL(REGISTRATION_CLOSED, signUp.url).href);
    expect(response?.status()).toBe(410);
    await expect(page.getByRole('heading', { level: 1 })).toHaveText('This sign-in has ended');
  });
});
