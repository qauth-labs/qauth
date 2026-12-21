import { expect, test } from '@playwright/test';

import { checkPhone, PHONE_WIDTHS } from '../src/phone.js';
import { inLocaleOf, TARGETS } from './targets.js';

// No sideways scroll, 24 by 24 targets and nothing cut off at 200% text, at 360 and 320 px.
for (const target of TARGETS) {
  inLocaleOf(target, () => {
    for (const width of PHONE_WIDTHS) {
      test(`${target.id} (${target.path}) at ${width} px`, async ({ page }) => {
        await checkPhone(page, target.url, width, { id: target.id });
      });
    }
  });
}

// #688: the account console's "Sign out everywhere" confirmation, which a press opens, at 360 and
// 320 px. Nothing is confirmed: it would end the one session every check of the console shares.
const ACCOUNT_SESSIONS = TARGETS.find((target) => target.id === 'account-console/sessions');
for (const width of PHONE_WIDTHS) {
  test(`account-console/sessions, the sign out everywhere dialog at ${width} px`, async ({
    page,
  }) => {
    test.skip(ACCOUNT_SESSIONS === undefined, 'the account console is not among the apps checked');
    const sessions = ACCOUNT_SESSIONS as NonNullable<typeof ACCOUNT_SESSIONS>;
    await checkPhone(page, sessions.url, width, {
      id: sessions.id,
      prepare: async (loaded) => {
        await loaded.getByRole('button', { name: 'Sign out everywhere…' }).click();
        await expect(
          loaded.getByRole('alertdialog', { name: 'Sign out everywhere?' })
        ).toBeVisible();
      },
    });
  });
}
