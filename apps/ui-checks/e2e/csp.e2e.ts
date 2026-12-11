import { expect, test } from '@playwright/test';

import { describeViolations, watchPolicy } from '../src/csp.js';
import { CEREMONY } from './targets.js';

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
