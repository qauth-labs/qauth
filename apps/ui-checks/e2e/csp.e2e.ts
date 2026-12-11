import { expect, test } from '@playwright/test';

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
