import { expect, test } from '@playwright/test';

import { checkPage } from '../src/axe.js';
import { askForLocale, TARGETS } from './targets.js';

// WCAG 2.2 A and AA rules of axe-core on every registered page and state, in light and dark.
for (const target of TARGETS) {
  test(`${target.id} (${target.path})`, async ({ page }) => {
    await askForLocale(page, target);
    await checkPage(page, target.url, { id: target.id });
  });
}

// #619: the sign-in page's two answer alerts, which its script shows (JavaScript on), so no URL
// opens them: a throttled answer and an unavailable service, each scanned once shown, in light
// and dark. The stub Interaction API answers these two addresses so.
const START = TARGETS.find((target) => target.id === 'ceremony-app/start');
for (const [address, status] of [
  ['throttled@example.com', '429'],
  ['unavailable@example.com', '503'],
] as const) {
  test(`ceremony-app/start, its ${status} alert`, async ({ page }) => {
    test.skip(START === undefined, 'the ceremony app is not among the apps checked');
    const start = START as NonNullable<typeof START>;
    await checkPage(page, start.url, {
      id: start.id,
      prepare: async (shown) => {
        await shown.getByLabel('Email address').fill(address);
        await shown.getByRole('button', { name: 'Continue' }).click();
        await expect(shown.locator(`[data-answer-alert="${status}"]`)).toBeVisible();
      },
    });
  });
}

// #650: "use a recovery code" shows the same throttled alert, which its script shows when the
// answer is throttled. The stub Interaction API answers this code with a `429`.
const RECOVERY_CODE = TARGETS.find((target) => target.id === 'ceremony-app/recovery-code');
test('ceremony-app/recovery-code, its 429 alert', async ({ page }) => {
  test.skip(RECOVERY_CODE === undefined, 'the ceremony app is not among the apps checked');
  const target = RECOVERY_CODE as NonNullable<typeof RECOVERY_CODE>;
  await checkPage(page, target.url, {
    id: target.id,
    prepare: async (shown) => {
      await shown.getByLabel('Recovery code').fill('tttt-tttt-tttt-tttt');
      await shown.getByRole('button', { name: 'Use this code' }).click();
      await expect(shown.locator('[data-answer-alert="429"]')).toBeVisible();
    },
  });
});
