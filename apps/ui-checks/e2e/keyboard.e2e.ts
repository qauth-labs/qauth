import { test } from '@playwright/test';

import { checkKeyboard } from '../src/keyboard.js';
import { COLOR_SCHEMES } from '../src/page.js';
import { APPS, inLocaleOf, TARGETS } from './targets.js';

// Every interactive element reachable with Tab, focus visible on each, and no trap, in both
// schemes: a focus ring that shows in light can vanish in dark.
for (const target of TARGETS) {
  inLocaleOf(target, () => {
    for (const scheme of COLOR_SCHEMES) {
      test(`${target.id} (${target.path}) ${scheme}`, async ({ page }) => {
        const app = APPS.find((candidate) => candidate.project === target.app);
        await checkKeyboard(page, target.url, {
          id: target.id,
          scheme,
          staticFocusRing: app?.staticFocusRing,
        });
      });
    }
  });
}
