import { test } from '@playwright/test';

import { checkPage } from '../src/axe.js';
import { askForLocale, TARGETS } from './targets.js';

// WCAG 2.2 A and AA rules of axe-core on every registered page and state, in light and dark.
for (const target of TARGETS) {
  test(`${target.id} (${target.path})`, async ({ page }) => {
    await askForLocale(page, target);
    await checkPage(page, target.url, { id: target.id });
  });
}
